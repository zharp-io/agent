// Package jobqueuereceiver is the zharp_jobqueues receiver: the job queues kept in a Redis the
// agent already watches. It finds BullMQ, Sidekiq, Celery and RQ queues by the keys those
// libraries write, and reports per queue (attributes jobqueue.system, jobqueue.name,
// server.address, server.port, redis.db):
//
//	zharp.jobqueue.waiting     jobs waiting to be picked up
//	zharp.jobqueue.active      jobs being worked on (BullMQ, Sidekiq, RQ)
//	zharp.jobqueue.failed      failed jobs kept (BullMQ, RQ)
//	zharp.jobqueue.delayed     jobs scheduled for later (BullMQ, RQ)
//	zharp.jobqueue.oldest_age  seconds the oldest waiting job has waited (BullMQ, Sidekiq, RQ)
//	zharp.jobqueue.workers     workers serving the queue (Sidekiq, RQ)
//	zharp.jobqueue.added       running total of jobs ever added (BullMQ)
//
// It only reads counts and the enqueue time of the oldest job: it never reads job arguments,
// never takes, adds or removes a job.
package jobqueuereceiver

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/receiver"
	"go.uber.org/zap"
)

const (
	typeStr   = "zharp_jobqueues"
	scopeName = "github.com/zharp-io/agent/jobqueuereceiver"
)

// Config is the zharp_jobqueues receiver's configuration. Endpoint, username and password are
// the same as the Redis receiver beside it.
type Config struct {
	Endpoint           string        `mapstructure:"endpoint"`
	Username           string        `mapstructure:"username"`
	Password           string        `mapstructure:"password"`
	CollectionInterval time.Duration `mapstructure:"collection_interval"`
	// DiscoveryInterval is how often the key space is looked through for new queues; counting
	// the known ones happens every collection interval.
	DiscoveryInterval time.Duration `mapstructure:"discovery_interval"`
	// MaxQueues caps how many queues one Redis reports.
	MaxQueues int `mapstructure:"max_queues"`
	// MaxScanKeys caps how many keys one discovery looks through per database, so a huge Redis
	// isn't walked end to end.
	MaxScanKeys int `mapstructure:"max_scan_keys"`
}

func (c *Config) Validate() error {
	if c.Endpoint == "" {
		return errors.New("zharp_jobqueues: endpoint is required")
	}
	if c.CollectionInterval < 5*time.Second {
		return errors.New("zharp_jobqueues: collection_interval must be at least 5s")
	}
	if c.MaxQueues < 1 || c.MaxScanKeys < 1 {
		return errors.New("zharp_jobqueues: max_queues and max_scan_keys must be positive")
	}
	return nil
}

// NewFactory creates the zharp_jobqueues receiver factory.
func NewFactory() receiver.Factory {
	return receiver.NewFactory(
		component.MustNewType(typeStr),
		func() component.Config {
			return &Config{
				Endpoint:           "localhost:6379",
				CollectionInterval: 30 * time.Second,
				DiscoveryInterval:  5 * time.Minute,
				MaxQueues:          200,
				MaxScanKeys:        200_000,
			}
		},
		receiver.WithMetrics(create, component.StabilityLevelAlpha),
	)
}

func create(_ context.Context, set receiver.Settings, cfg component.Config, next consumer.Metrics) (receiver.Metrics, error) {
	c := cfg.(*Config)
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &jobReceiver{cfg: c, logger: set.Logger, next: next, clients: map[int]*redis.Client{}}, nil
}

type jobReceiver struct {
	cfg     *Config
	logger  *zap.Logger
	next    consumer.Metrics
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	clients map[int]*redis.Client

	known        map[int][]Queue // per database, from the last discovery
	discoveredAt time.Time
	warned       bool
}

func (r *jobReceiver) Start(_ context.Context, _ component.Host) error {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		t := time.NewTicker(r.cfg.CollectionInterval)
		defer t.Stop()
		for {
			r.collectOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	return nil
}

func (r *jobReceiver) Shutdown(context.Context) error {
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
	for _, c := range r.clients {
		_ = c.Close()
	}
	return nil
}

func (r *jobReceiver) client(db int) *redis.Client {
	if c, ok := r.clients[db]; ok {
		return c
	}
	c := redis.NewClient(&redis.Options{
		Addr: r.cfg.Endpoint, Username: r.cfg.Username, Password: r.cfg.Password, DB: db,
		DialTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		PoolSize: 2, DisableIdentity: true,
	})
	r.clients[db] = c
	return c
}

func (r *jobReceiver) collectOnce(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.CollectionInterval)
	defer cancel()
	now := time.Now()

	if r.known == nil || now.Sub(r.discoveredAt) >= r.cfg.DiscoveryInterval {
		dbs, err := databases(ctx, r.client(0))
		if err != nil {
			r.warnOnce("can't reach Redis", err)
			return
		}
		known := map[int][]Queue{}
		total := 0
		for _, db := range dbs {
			qs, err := Discover(ctx, redisStore{r.client(db)}, r.cfg.MaxScanKeys)
			if err != nil {
				r.warnOnce("can't look for job queues", err)
				continue
			}
			if total+len(qs) > r.cfg.MaxQueues {
				qs = qs[:max(0, r.cfg.MaxQueues-total)]
			}
			total += len(qs)
			if len(qs) > 0 {
				known[db] = qs
			}
		}
		r.known, r.discoveredAt = known, now
	}
	if len(r.known) == 0 {
		return
	}

	host, port := splitEndpoint(r.cfg.Endpoint)
	var all []Counts
	for db, qs := range r.known {
		counts, err := Count(ctx, redisStore{r.client(db)}, qs, now)
		if err != nil {
			r.warnOnce("can't count job queues", err)
			continue
		}
		for i := range counts {
			counts[i].DB = db
		}
		all = append(all, counts...)
	}
	if len(all) == 0 {
		return
	}
	r.warned = false
	if err := r.next.ConsumeMetrics(ctx, Metrics(all, host, port, now)); err != nil {
		r.logger.Debug("zharp_jobqueues: metrics not taken", zap.Error(err))
	}
}

func (r *jobReceiver) warnOnce(what string, err error) {
	if r.warned {
		return
	}
	r.warned = true
	r.logger.Warn("zharp_jobqueues: "+what, zap.String("endpoint", r.cfg.Endpoint), zap.Error(err))
}

func splitEndpoint(ep string) (string, int) {
	h, p, err := net.SplitHostPort(ep)
	if err != nil {
		return ep, 0
	}
	n, _ := strconv.Atoi(p)
	return h, n
}

// Metrics turns the counts into one resource per queue.
func Metrics(all []Counts, host string, port int, now time.Time) pmetric.Metrics {
	md := pmetric.NewMetrics()
	ts := pcommon.NewTimestampFromTime(now)
	for _, c := range all {
		rm := md.ResourceMetrics().AppendEmpty()
		a := rm.Resource().Attributes()
		a.PutStr("jobqueue.system", c.Queue.System)
		a.PutStr("jobqueue.name", c.Queue.Name)
		a.PutStr("server.address", host)
		if port > 0 {
			a.PutInt("server.port", int64(port))
		}
		a.PutStr("redis.db", strconv.Itoa(c.DB))
		sm := rm.ScopeMetrics().AppendEmpty()
		sm.Scope().SetName(scopeName)
		gauge := func(name, unit string, v *int64) {
			if v == nil {
				return
			}
			m := sm.Metrics().AppendEmpty()
			m.SetName(name)
			m.SetUnit(unit)
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetIntValue(*v)
		}
		gauge("zharp.jobqueue.waiting", "{jobs}", &c.Waiting)
		gauge("zharp.jobqueue.active", "{jobs}", c.Active)
		gauge("zharp.jobqueue.failed", "{jobs}", c.Failed)
		gauge("zharp.jobqueue.delayed", "{jobs}", c.Delayed)
		gauge("zharp.jobqueue.oldest_age", "s", c.OldestAge)
		gauge("zharp.jobqueue.workers", "{workers}", c.Workers)
		if c.Added != nil {
			m := sm.Metrics().AppendEmpty()
			m.SetName("zharp.jobqueue.added")
			m.SetUnit("{jobs}")
			s := m.SetEmptySum()
			s.SetIsMonotonic(true)
			s.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
			dp := s.DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetIntValue(*c.Added)
		}
	}
	return md
}

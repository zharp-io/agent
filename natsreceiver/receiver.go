// Package natsreceiver is the zharp_nats receiver: NATS JetStream read through the server's HTTP
// monitoring port (8222 by default, `-m 8222` / `http_port: 8222`). It reads /varz and
// /jsz?accounts=true&streams=true&consumers=true&config=true and reports
//
// per JetStream consumer (resource attributes nats.stream, nats.consumer, nats.account,
// nats.server_name, nats.version, server.address, server.port):
//
//	zharp.nats.consumer.pending      gauge   messages waiting for this consumer (num_pending)
//	zharp.nats.consumer.ack_pending  gauge   delivered, not acknowledged yet (num_ack_pending)
//	zharp.nats.consumer.waiting      gauge   pull requests waiting (num_waiting); push consumers: 1 when bound, else 0
//	zharp.nats.consumer.redelivered  gauge   messages redelivered (num_redelivered)
//	zharp.nats.consumer.delivered    counter last stream sequence delivered (delivered.stream_seq)
//	zharp.nats.consumer.oldest_age   gauge s 0 with nothing pending; now - the stream's first message
//	                                         time when every message in the stream is pending; else not sent
//
// per stream (nats.stream, nats.account, nats.server_name, nats.version, server.address, server.port):
//
//	zharp.nats.stream.messages   gauge   messages stored (state.messages)
//	zharp.nats.stream.last_seq   counter last sequence written (state.last_seq)
//	zharp.nats.stream.consumers  gauge   consumers (state.consumer_count)
//
// per server (nats.server_name, nats.version, server.address, server.port):
//
//	zharp.nats.slow_consumers    counter slow consumers since the server started (varz slow_consumers)
//
// The monitoring port is read-only and unauthenticated; the receiver never connects as a client.
package natsreceiver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/receiver"
	"go.uber.org/zap"
)

const (
	typeStr   = "zharp_nats"
	scopeName = "github.com/zharp-io/agent/natsreceiver"
)

// Config is the zharp_nats receiver's configuration.
type Config struct {
	// Endpoint is the monitoring port's base URL, e.g. http://localhost:8222.
	Endpoint           string        `mapstructure:"endpoint"`
	CollectionInterval time.Duration `mapstructure:"collection_interval"`
	// MaxConsumers caps how many consumers one server reports.
	MaxConsumers int `mapstructure:"max_consumers"`
}

func (c *Config) Validate() error {
	if c.Endpoint == "" {
		return errors.New("zharp_nats: endpoint is required")
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("zharp_nats: endpoint must be an http(s) URL, got %q", c.Endpoint)
	}
	if c.CollectionInterval < 5*time.Second {
		return errors.New("zharp_nats: collection_interval must be at least 5s")
	}
	if c.MaxConsumers < 1 {
		return errors.New("zharp_nats: max_consumers must be positive")
	}
	return nil
}

// NewFactory creates the zharp_nats receiver factory.
func NewFactory() receiver.Factory {
	return receiver.NewFactory(
		component.MustNewType(typeStr),
		func() component.Config {
			return &Config{Endpoint: "http://localhost:8222", CollectionInterval: 30 * time.Second, MaxConsumers: 500}
		},
		receiver.WithMetrics(create, component.StabilityLevelAlpha),
	)
}

func create(_ context.Context, set receiver.Settings, cfg component.Config, next consumer.Metrics) (receiver.Metrics, error) {
	c := cfg.(*Config)
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &natsReceiver{cfg: c, logger: set.Logger, next: next, client: &http.Client{Timeout: 10 * time.Second}}, nil
}

type natsReceiver struct {
	cfg    *Config
	logger *zap.Logger
	next   consumer.Metrics
	client *http.Client
	cancel context.CancelFunc
	wg     sync.WaitGroup
	start  time.Time
	warned bool
}

func (r *natsReceiver) Start(_ context.Context, _ component.Host) error {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.start = time.Now()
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

func (r *natsReceiver) Shutdown(context.Context) error {
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
	return nil
}

func (r *natsReceiver) collectOnce(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.CollectionInterval)
	defer cancel()
	now := time.Now()
	md, err := Scrape(ctx, r.client, r.cfg.Endpoint, r.cfg.MaxConsumers, r.start, now)
	if err != nil {
		if !r.warned {
			r.warned = true
			r.logger.Warn("zharp_nats: can't read the monitoring port", zap.String("endpoint", r.cfg.Endpoint), zap.Error(err))
		}
		return
	}
	r.warned = false
	if err := r.next.ConsumeMetrics(ctx, md); err != nil {
		r.logger.Debug("zharp_nats: metrics not taken", zap.Error(err))
	}
}

// Varz is the part of /varz the receiver reads.
type Varz struct {
	ServerName    string `json:"server_name"`
	Version       string `json:"version"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	SlowConsumers int64  `json:"slow_consumers"`
}

// Jsz is the part of /jsz?accounts=true&streams=true&consumers=true the receiver reads.
type Jsz struct {
	AccountDetails []struct {
		Name    string   `json:"name"`
		Streams []Stream `json:"stream_detail"`
	} `json:"account_details"`
}

type Stream struct {
	Name  string `json:"name"`
	State struct {
		Messages      int64     `json:"messages"`
		FirstSeq      int64     `json:"first_seq"`
		FirstTS       time.Time `json:"first_ts"`
		LastSeq       int64     `json:"last_seq"`
		ConsumerCount int64     `json:"consumer_count"`
	} `json:"state"`
	Consumers []Consumer `json:"consumer_detail"`
}

type Consumer struct {
	Name   string `json:"name"`
	Config struct {
		DeliverSubject string `json:"deliver_subject"`
	} `json:"config"`
	Delivered struct {
		StreamSeq int64 `json:"stream_seq"`
	} `json:"delivered"`
	NumAckPending  int64 `json:"num_ack_pending"`
	NumRedelivered int64 `json:"num_redelivered"`
	NumWaiting     int64 `json:"num_waiting"`
	NumPending     int64 `json:"num_pending"`
	PushBound      bool  `json:"push_bound"`
}

// Scrape reads /varz and /jsz from the monitoring endpoint and turns them into metrics.
func Scrape(ctx context.Context, c *http.Client, endpoint string, maxConsumers int, start, now time.Time) (pmetric.Metrics, error) {
	base := strings.TrimRight(endpoint, "/")
	var v Varz
	if err := getJSON(ctx, c, base+"/varz", &v); err != nil {
		return pmetric.Metrics{}, err
	}
	var j Jsz
	if err := getJSON(ctx, c, base+"/jsz?accounts=true&streams=true&consumers=true&config=true", &j); err != nil {
		return pmetric.Metrics{}, err
	}
	host := v.Host
	if u, err := url.Parse(endpoint); err == nil && u.Hostname() != "" {
		host = u.Hostname() // the address the agent reaches it on, not the bind address (0.0.0.0)
	}
	return Metrics(v, j, host, maxConsumers, start, now), nil
}

func getJSON(ctx context.Context, c *http.Client, u string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(into)
}

// Metrics turns one server's /varz and /jsz into a resource per server, stream and consumer.
func Metrics(v Varz, j Jsz, host string, maxConsumers int, start, now time.Time) pmetric.Metrics {
	md := pmetric.NewMetrics()
	ts := pcommon.NewTimestampFromTime(now)
	st := pcommon.NewTimestampFromTime(start)

	resource := func(set func(pcommon.Map)) pmetric.MetricSlice {
		rm := md.ResourceMetrics().AppendEmpty()
		a := rm.Resource().Attributes()
		set(a)
		if v.ServerName != "" {
			a.PutStr("nats.server_name", v.ServerName)
		}
		if v.Version != "" {
			a.PutStr("nats.version", v.Version)
		}
		a.PutStr("server.address", host)
		if v.Port > 0 {
			a.PutInt("server.port", int64(v.Port))
		}
		sm := rm.ScopeMetrics().AppendEmpty()
		sm.Scope().SetName(scopeName)
		return sm.Metrics()
	}
	gauge := func(ms pmetric.MetricSlice, name, unit string, val int64) {
		m := ms.AppendEmpty()
		m.SetName(name)
		m.SetUnit(unit)
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetIntValue(val)
	}
	counter := func(ms pmetric.MetricSlice, name, unit string, val int64) {
		m := ms.AppendEmpty()
		m.SetName(name)
		m.SetUnit(unit)
		s := m.SetEmptySum()
		s.SetIsMonotonic(true)
		s.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
		dp := s.DataPoints().AppendEmpty()
		dp.SetStartTimestamp(st)
		dp.SetTimestamp(ts)
		dp.SetIntValue(val)
	}

	server := resource(func(pcommon.Map) {})
	counter(server, "zharp.nats.slow_consumers", "{consumers}", v.SlowConsumers)

	consumers := 0
	for _, acc := range j.AccountDetails {
		for _, s := range acc.Streams {
			account := acc.Name
			ms := resource(func(a pcommon.Map) {
				a.PutStr("nats.stream", s.Name)
				a.PutStr("nats.account", account)
			})
			gauge(ms, "zharp.nats.stream.messages", "{messages}", s.State.Messages)
			counter(ms, "zharp.nats.stream.last_seq", "{messages}", s.State.LastSeq)
			gauge(ms, "zharp.nats.stream.consumers", "{consumers}", s.State.ConsumerCount)

			for _, c := range s.Consumers {
				if consumers >= maxConsumers {
					break
				}
				consumers++
				ms := resource(func(a pcommon.Map) {
					a.PutStr("nats.stream", s.Name)
					a.PutStr("nats.consumer", c.Name)
					a.PutStr("nats.account", account)
				})
				gauge(ms, "zharp.nats.consumer.pending", "{messages}", c.NumPending)
				gauge(ms, "zharp.nats.consumer.ack_pending", "{messages}", c.NumAckPending)
				gauge(ms, "zharp.nats.consumer.waiting", "{requests}", waiting(c))
				gauge(ms, "zharp.nats.consumer.redelivered", "{messages}", c.NumRedelivered)
				counter(ms, "zharp.nats.consumer.delivered", "{messages}", c.Delivered.StreamSeq)
				if age, ok := oldestAge(s, c, now); ok {
					gauge(ms, "zharp.nats.consumer.oldest_age", "s", age)
				}
			}
		}
	}
	return md
}

// waiting is how many workers are idle and asking: pull requests for a pull consumer; for a push
// consumer (it has a deliver subject) 1 when a subscriber is bound, else 0.
func waiting(c Consumer) int64 {
	if c.Config.DeliverSubject != "" {
		if c.PushBound {
			return 1
		}
		return 0
	}
	return c.NumWaiting
}

// oldestAge is only known when nothing is pending (0) or when every message the stream holds is
// pending for this consumer: then the oldest pending one is the stream's first.
func oldestAge(s Stream, c Consumer, now time.Time) (int64, bool) {
	if c.NumPending == 0 {
		return 0, true
	}
	if c.NumPending == s.State.Messages && !s.State.FirstTS.IsZero() && s.State.FirstTS.Year() > 1 {
		return max(0, int64(now.Sub(s.State.FirstTS).Seconds())), true
	}
	return 0, false
}

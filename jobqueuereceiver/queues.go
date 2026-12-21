package jobqueuereceiver

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
)

// Queue is one job queue found in a Redis database.
type Queue struct {
	System string // bullmq | sidekiq | celery | rq
	Name   string
	Prefix string // BullMQ key prefix ("bull" by default)
}

// Counts is what one collection measured for a queue. Nil means the library doesn't keep it.
type Counts struct {
	Queue     Queue
	DB        int
	Waiting   int64
	Active    *int64
	Failed    *int64
	Delayed   *int64
	OldestAge *int64
	Workers   *int64
	Added     *int64
}

// Store is the handful of read-only Redis commands the receiver uses.
type Store interface {
	Scan(ctx context.Context, cursor uint64, match string, count int64) ([]string, uint64, error)
	Type(ctx context.Context, key string) (string, error)
	SMembers(ctx context.Context, key string) ([]string, error)
	LLen(ctx context.Context, key string) (int64, error)
	ZCard(ctx context.Context, key string) (int64, error)
	// LIndex returns "" when the list is empty.
	LIndex(ctx context.Context, key string, i int64) (string, error)
	// HGet returns "" when the field isn't there.
	HGet(ctx context.Context, key, field string) (string, error)
	HKeys(ctx context.Context, key string) ([]string, error)
	HVals(ctx context.Context, key string) ([]string, error)
	// Get returns "" when the key isn't there.
	Get(ctx context.Context, key string) (string, error)
}

// celerySep separates the parts of a kombu binding, and a queue from its priority.
const celerySep = "\x06\x16"

// Discover finds the job queues in one database. maxKeys caps each key-space walk.
func Discover(ctx context.Context, s Store, maxKeys int) ([]Queue, error) {
	var out []Queue
	seen := map[Queue]bool{}
	add := func(q Queue) {
		if q.Name != "" && !seen[q] {
			seen[q] = true
			out = append(out, q)
		}
	}

	// BullMQ: every queue has a <prefix>:<name>:meta hash.
	metas, err := scanAll(ctx, s, "*:meta", maxKeys)
	if err != nil {
		return nil, err
	}
	for _, k := range metas {
		parts := strings.Split(k, ":")
		if len(parts) < 3 {
			continue
		}
		if t, _ := s.Type(ctx, k); t != "hash" {
			continue
		}
		fields, _ := s.HKeys(ctx, k)
		if !looksLikeBullMeta(fields) {
			continue
		}
		add(Queue{System: "bullmq", Name: parts[len(parts)-2], Prefix: strings.Join(parts[:len(parts)-2], ":")})
	}

	// Sidekiq: the "queues" set names every queue; each is the list queue:<name>.
	if t, _ := s.Type(ctx, "queues"); t == "set" {
		names, _ := s.SMembers(ctx, "queues")
		for _, n := range names {
			add(Queue{System: "sidekiq", Name: n})
		}
	}

	// RQ: "rq:queues" holds rq:queue:<name>.
	if t, _ := s.Type(ctx, "rq:queues"); t == "set" {
		keys, _ := s.SMembers(ctx, "rq:queues")
		for _, k := range keys {
			add(Queue{System: "rq", Name: strings.TrimPrefix(k, "rq:queue:")})
		}
	}

	// Celery (kombu): _kombu.binding.<exchange> sets name the queues; the default queue is "celery".
	bindings, err := scanAll(ctx, s, "_kombu.binding.*", maxKeys)
	if err != nil {
		return nil, err
	}
	for _, b := range bindings {
		members, _ := s.SMembers(ctx, b)
		for _, m := range members {
			parts := strings.Split(m, celerySep)
			add(Queue{System: "celery", Name: parts[len(parts)-1]})
		}
	}
	if len(bindings) == 0 {
		if t, _ := s.Type(ctx, "celery"); t == "list" {
			add(Queue{System: "celery", Name: "celery"})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].System != out[j].System {
			return out[i].System < out[j].System
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// looksLikeBullMeta: BullMQ writes opts.maxLenEvents and, since v4, version="bullmq:x.y.z".
func looksLikeBullMeta(fields []string) bool {
	for _, f := range fields {
		if f == "version" || f == "paused" || strings.HasPrefix(f, "opts.") {
			return true
		}
	}
	return false
}

func scanAll(ctx context.Context, s Store, match string, maxKeys int) ([]string, error) {
	var out []string
	var cursor uint64
	walked := 0
	for {
		keys, next, err := s.Scan(ctx, cursor, match, 1000)
		if err != nil {
			return nil, err
		}
		out = append(out, keys...)
		walked += 1000
		if next == 0 || walked >= maxKeys {
			return out, nil
		}
		cursor = next
	}
}

// Count measures each queue. A queue whose keys are gone reports zero waiting.
func Count(ctx context.Context, s Store, qs []Queue, now time.Time) ([]Counts, error) {
	var out []Counts
	var sidekiqBusy, sidekiqWorkers map[string]int64
	var rqWorkers map[string]int64
	for _, q := range qs {
		c := Counts{Queue: q}
		var err error
		switch q.System {
		case "bullmq":
			err = countBull(ctx, s, q, now, &c)
		case "sidekiq":
			if sidekiqBusy == nil {
				sidekiqBusy, sidekiqWorkers = sidekiqProcesses(ctx, s)
			}
			err = countSidekiq(ctx, s, q, now, &c, sidekiqBusy, sidekiqWorkers)
		case "rq":
			if rqWorkers == nil {
				rqWorkers = rqWorkerCounts(ctx, s)
			}
			err = countRQ(ctx, s, q, now, &c, rqWorkers)
		case "celery":
			err = countCelery(ctx, s, q, &c)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func ptr(v int64) *int64 { return &v }

func countBull(ctx context.Context, s Store, q Queue, now time.Time, c *Counts) error {
	k := func(suffix string) string { return q.Prefix + ":" + q.Name + ":" + suffix }
	wait, err := s.LLen(ctx, k("wait"))
	if err != nil {
		return err
	}
	paused, _ := s.LLen(ctx, k("paused"))
	prioritized, _ := s.ZCard(ctx, k("prioritized"))
	c.Waiting = wait + paused + prioritized
	active, _ := s.LLen(ctx, k("active"))
	failed, _ := s.ZCard(ctx, k("failed"))
	delayed, _ := s.ZCard(ctx, k("delayed"))
	c.Active, c.Failed, c.Delayed = ptr(active), ptr(failed), ptr(delayed)

	// Jobs are pushed on the left and taken from the right: the oldest is the last one.
	age := int64(0)
	if id, _ := s.LIndex(ctx, k("wait"), -1); id != "" {
		if ts, _ := s.HGet(ctx, k(id), "timestamp"); ts != "" {
			age = ageFromMillis(ts, now)
		}
	}
	c.OldestAge = ptr(age)
	if id, _ := s.Get(ctx, k("id")); id != "" {
		if n, err := strconv.ParseInt(id, 10, 64); err == nil {
			c.Added = ptr(n)
		}
	}
	return nil
}

func countSidekiq(ctx context.Context, s Store, q Queue, now time.Time, c *Counts, busy, workers map[string]int64) error {
	n, err := s.LLen(ctx, "queue:"+q.Name)
	if err != nil {
		return err
	}
	c.Waiting = n
	c.Active = ptr(busy[q.Name])
	c.Workers = ptr(workers[q.Name])
	age := int64(0)
	if job, _ := s.LIndex(ctx, "queue:"+q.Name, -1); job != "" {
		var j struct {
			EnqueuedAt json.Number `json:"enqueued_at"`
		}
		if json.Unmarshal([]byte(job), &j) == nil && j.EnqueuedAt != "" {
			if f, err := j.EnqueuedAt.Float64(); err == nil {
				age = ageFromEpoch(f, now)
			}
		}
	}
	c.OldestAge = ptr(age)
	return nil
}

// sidekiqProcesses reads each running Sidekiq process: which queues it serves (info.queues) and
// which queue each job it's working on came from (<identity>:work).
func sidekiqProcesses(ctx context.Context, s Store) (busy, workers map[string]int64) {
	busy, workers = map[string]int64{}, map[string]int64{}
	ids, _ := s.SMembers(ctx, "processes")
	for _, id := range ids {
		if info, _ := s.HGet(ctx, id, "info"); info != "" {
			var p struct {
				Queues []string `json:"queues"`
			}
			if json.Unmarshal([]byte(info), &p) == nil {
				seen := map[string]bool{}
				for _, q := range p.Queues {
					// Weighted queues are listed once per weight, and may carry ",weight".
					q = strings.SplitN(q, ",", 2)[0]
					if !seen[q] {
						seen[q] = true
						workers[q]++
					}
				}
			}
		}
		works, _ := s.HVals(ctx, id+":work")
		for _, w := range works {
			var j struct {
				Queue string `json:"queue"`
			}
			if json.Unmarshal([]byte(w), &j) == nil && j.Queue != "" {
				busy[j.Queue]++
			}
		}
	}
	return busy, workers
}

func countRQ(ctx context.Context, s Store, q Queue, now time.Time, c *Counts, workers map[string]int64) error {
	n, err := s.LLen(ctx, "rq:queue:"+q.Name)
	if err != nil {
		return err
	}
	c.Waiting = n
	started, _ := s.ZCard(ctx, "rq:wip:"+q.Name)
	failed, _ := s.ZCard(ctx, "rq:failed:"+q.Name)
	scheduled, _ := s.ZCard(ctx, "rq:scheduled:"+q.Name)
	c.Active, c.Failed, c.Delayed = ptr(started), ptr(failed), ptr(scheduled)
	c.Workers = ptr(workers[q.Name])
	// RQ pushes on the right and pops from the left: the oldest is the first one.
	age := int64(0)
	if id, _ := s.LIndex(ctx, "rq:queue:"+q.Name, 0); id != "" {
		if at, _ := s.HGet(ctx, "rq:job:"+id, "enqueued_at"); at != "" {
			if t, err := parseRQTime(at); err == nil {
				age = max(0, int64(now.Sub(t).Seconds()))
			}
		}
	}
	c.OldestAge = ptr(age)
	return nil
}

// rqWorkerCounts reads rq:workers and each worker's comma-separated queues.
func rqWorkerCounts(ctx context.Context, s Store) map[string]int64 {
	out := map[string]int64{}
	keys, _ := s.SMembers(ctx, "rq:workers")
	for _, k := range keys {
		qs, _ := s.HGet(ctx, k, "queues")
		for _, q := range strings.Split(qs, ",") {
			if q = strings.TrimSpace(q); q != "" {
				out[q]++
			}
		}
	}
	return out
}

func countCelery(ctx context.Context, s Store, q Queue, c *Counts) error {
	n, err := s.LLen(ctx, q.Name)
	if err != nil {
		return err
	}
	// With priorities on, kombu keeps one extra list per priority step.
	for _, p := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"} {
		m, _ := s.LLen(ctx, q.Name+celerySep+p)
		n += m
	}
	c.Waiting = n
	return nil
}

func ageFromMillis(v string, now time.Time) int64 {
	ms, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0
	}
	return max(0, int64(now.Sub(time.UnixMilli(int64(ms))).Seconds()))
}

// ageFromEpoch takes seconds (Sidekiq up to 7, a float) or milliseconds (Sidekiq 8, an integer).
func ageFromEpoch(f float64, now time.Time) int64 {
	if f > 1e12 {
		return max(0, int64(now.Sub(time.UnixMilli(int64(f))).Seconds()))
	}
	return max(0, int64(now.Sub(time.Unix(0, int64(f*1e9))).Seconds()))
}

func parseRQTime(v string) (time.Time, error) {
	for _, layout := range []string{"2006-01-02T15:04:05.000000Z", "2006-01-02T15:04:05Z", time.RFC3339Nano} {
		if t, err := time.Parse(layout, v); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.New("unknown time format")
}

// databases lists the databases that hold keys (INFO keyspace), 0 when none do.
func databases(ctx context.Context, c *redis.Client) ([]int, error) {
	info, err := c.Info(ctx, "keyspace").Result()
	if err != nil {
		return nil, err
	}
	return parseKeyspace(info), nil
}

func parseKeyspace(info string) []int {
	var dbs []int
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "db") {
			continue
		}
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(name, "db")); err == nil {
			dbs = append(dbs, n)
		}
	}
	if len(dbs) == 0 {
		return []int{0}
	}
	sort.Ints(dbs)
	return dbs
}

// redisStore is Store over go-redis; missing keys and fields read as empty, not as errors.
type redisStore struct{ c *redis.Client }

func (r redisStore) Scan(ctx context.Context, cursor uint64, match string, count int64) ([]string, uint64, error) {
	return r.c.Scan(ctx, cursor, match, count).Result()
}
func (r redisStore) Type(ctx context.Context, key string) (string, error) {
	return r.c.Type(ctx, key).Result()
}
func (r redisStore) SMembers(ctx context.Context, key string) ([]string, error) {
	return r.c.SMembers(ctx, key).Result()
}
func (r redisStore) LLen(ctx context.Context, key string) (int64, error) {
	return r.c.LLen(ctx, key).Result()
}
func (r redisStore) ZCard(ctx context.Context, key string) (int64, error) {
	return r.c.ZCard(ctx, key).Result()
}
func (r redisStore) LIndex(ctx context.Context, key string, i int64) (string, error) {
	return nilEmpty(r.c.LIndex(ctx, key, i).Result())
}
func (r redisStore) HGet(ctx context.Context, key, field string) (string, error) {
	return nilEmpty(r.c.HGet(ctx, key, field).Result())
}
func (r redisStore) HKeys(ctx context.Context, key string) ([]string, error) {
	return r.c.HKeys(ctx, key).Result()
}
func (r redisStore) HVals(ctx context.Context, key string) ([]string, error) {
	return r.c.HVals(ctx, key).Result()
}
func (r redisStore) Get(ctx context.Context, key string) (string, error) {
	return nilEmpty(r.c.Get(ctx, key).Result())
}

func nilEmpty(v string, err error) (string, error) {
	if errors.Is(err, redis.Nil) {
		return "", nil
	}
	return v, err
}

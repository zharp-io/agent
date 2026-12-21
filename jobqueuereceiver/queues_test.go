package jobqueuereceiver

import (
	"context"
	"path"
	"strconv"
	"testing"
	"time"
)

// fakeStore is an in-memory Redis with just the shapes the libraries write.
type fakeStore struct {
	lists  map[string][]string
	sets   map[string][]string
	zsets  map[string]int64
	hashes map[string]map[string]string
	strs   map[string]string
}

func newFake() *fakeStore {
	return &fakeStore{lists: map[string][]string{}, sets: map[string][]string{}, zsets: map[string]int64{},
		hashes: map[string]map[string]string{}, strs: map[string]string{}}
}

func (f *fakeStore) keys() []string {
	var out []string
	for k := range f.lists {
		out = append(out, k)
	}
	for k := range f.sets {
		out = append(out, k)
	}
	for k := range f.zsets {
		out = append(out, k)
	}
	for k := range f.hashes {
		out = append(out, k)
	}
	for k := range f.strs {
		out = append(out, k)
	}
	return out
}

func (f *fakeStore) Scan(_ context.Context, _ uint64, match string, _ int64) ([]string, uint64, error) {
	var out []string
	for _, k := range f.keys() {
		if ok, _ := path.Match(match, k); ok {
			out = append(out, k)
		}
	}
	return out, 0, nil
}
func (f *fakeStore) Type(_ context.Context, k string) (string, error) {
	switch {
	case f.lists[k] != nil:
		return "list", nil
	case f.sets[k] != nil:
		return "set", nil
	case f.hashes[k] != nil:
		return "hash", nil
	}
	return "none", nil
}
func (f *fakeStore) SMembers(_ context.Context, k string) ([]string, error) { return f.sets[k], nil }
func (f *fakeStore) LLen(_ context.Context, k string) (int64, error)       { return int64(len(f.lists[k])), nil }
func (f *fakeStore) ZCard(_ context.Context, k string) (int64, error)      { return f.zsets[k], nil }
func (f *fakeStore) LIndex(_ context.Context, k string, i int64) (string, error) {
	l := f.lists[k]
	if len(l) == 0 {
		return "", nil
	}
	if i < 0 {
		i += int64(len(l))
	}
	return l[i], nil
}
func (f *fakeStore) HGet(_ context.Context, k, field string) (string, error) {
	return f.hashes[k][field], nil
}
func (f *fakeStore) HKeys(_ context.Context, k string) ([]string, error) {
	var out []string
	for f := range f.hashes[k] {
		out = append(out, f)
	}
	return out, nil
}
func (f *fakeStore) HVals(_ context.Context, k string) ([]string, error) {
	var out []string
	for _, v := range f.hashes[k] {
		out = append(out, v)
	}
	return out, nil
}
func (f *fakeStore) Get(_ context.Context, k string) (string, error) { return f.strs[k], nil }

var now = time.Unix(1_800_000_000, 0)

func TestDiscoverFindsEveryLibrary(t *testing.T) {
	f := newFake()
	f.hashes["bull:emails:meta"] = map[string]string{"opts.maxLenEvents": "10000", "version": "bullmq:5.1.0"}
	f.hashes["cache:user:meta"] = map[string]string{"name": "not a queue"} // an app's own key
	f.sets["queues"] = []string{"default", "mailers"}
	f.sets["rq:queues"] = []string{"rq:queue:high"}
	f.sets["_kombu.binding.celery"] = []string{"celery" + celerySep + celerySep + "celery"}
	f.sets["_kombu.binding.reports"] = []string{"reports" + celerySep + celerySep + "reports"}

	qs, err := Discover(context.Background(), f, 1000)
	if err != nil {
		t.Fatal(err)
	}
	want := []Queue{
		{System: "bullmq", Name: "emails", Prefix: "bull"},
		{System: "celery", Name: "celery"},
		{System: "celery", Name: "reports"},
		{System: "rq", Name: "high"},
		{System: "sidekiq", Name: "default"},
		{System: "sidekiq", Name: "mailers"},
	}
	if len(qs) != len(want) {
		t.Fatalf("got %v", qs)
	}
	for i := range want {
		if qs[i] != want[i] {
			t.Fatalf("queue %d: got %v, want %v", i, qs[i], want[i])
		}
	}
}

func TestDiscoverDefaultCeleryWithoutBindings(t *testing.T) {
	f := newFake()
	f.lists["celery"] = []string{"{}"}
	qs, _ := Discover(context.Background(), f, 1000)
	if len(qs) != 1 || qs[0].Name != "celery" {
		t.Fatalf("got %v", qs)
	}
}

func TestCountBullMQ(t *testing.T) {
	f := newFake()
	f.lists["bull:emails:wait"] = []string{"12", "11", "10"} // 10 is the oldest
	f.lists["bull:emails:active"] = []string{"9"}
	f.zsets["bull:emails:failed"] = 4
	f.zsets["bull:emails:delayed"] = 2
	f.zsets["bull:emails:prioritized"] = 1
	f.hashes["bull:emails:10"] = map[string]string{"timestamp": strconv.FormatInt(now.Add(-90*time.Second).UnixMilli(), 10)}
	f.strs["bull:emails:id"] = "12"

	cs, err := Count(context.Background(), f, []Queue{{System: "bullmq", Name: "emails", Prefix: "bull"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	c := cs[0]
	if c.Waiting != 4 || *c.Active != 1 || *c.Failed != 4 || *c.Delayed != 2 || *c.OldestAge != 90 || *c.Added != 12 {
		t.Fatalf("got %+v", c)
	}
	if c.Workers != nil {
		t.Fatal("BullMQ workers aren't known")
	}
}

func TestCountSidekiq(t *testing.T) {
	f := newFake()
	f.lists["queue:default"] = []string{
		`{"class":"Mail","enqueued_at":` + strconv.FormatInt(now.Add(-5*time.Second).Unix(), 10) + `.25}`,
		`{"class":"Mail","enqueued_at":` + strconv.FormatInt(now.Add(-60*time.Second).Unix(), 10) + `.5}`,
	}
	f.sets["processes"] = []string{"web-1:123"}
	f.hashes["web-1:123"] = map[string]string{"info": `{"queues":["default","default","mailers"]}`}
	f.hashes["web-1:123:work"] = map[string]string{"t1": `{"queue":"default","payload":"{}"}`}

	cs, _ := Count(context.Background(), f, []Queue{{System: "sidekiq", Name: "default"}}, now)
	c := cs[0]
	if c.Waiting != 2 || *c.Active != 1 || *c.Workers != 1 || *c.OldestAge != 59 {
		t.Fatalf("got %+v active=%d workers=%d age=%d", c, *c.Active, *c.Workers, *c.OldestAge)
	}
}

func TestSidekiq8MillisecondTimes(t *testing.T) {
	f := newFake()
	f.lists["queue:default"] = []string{`{"enqueued_at":` + strconv.FormatInt(now.Add(-30*time.Second).UnixMilli(), 10) + `}`}
	cs, _ := Count(context.Background(), f, []Queue{{System: "sidekiq", Name: "default"}}, now)
	if *cs[0].OldestAge != 30 {
		t.Fatalf("age %d", *cs[0].OldestAge)
	}
}

func TestCountRQ(t *testing.T) {
	f := newFake()
	f.lists["rq:queue:high"] = []string{"a", "b"} // a is the oldest
	f.hashes["rq:job:a"] = map[string]string{"enqueued_at": now.Add(-2 * time.Minute).UTC().Format("2006-01-02T15:04:05.000000Z")}
	f.zsets["rq:wip:high"] = 3
	f.zsets["rq:failed:high"] = 1
	f.sets["rq:workers"] = []string{"rq:worker:w1", "rq:worker:w2"}
	f.hashes["rq:worker:w1"] = map[string]string{"queues": "high,low"}
	f.hashes["rq:worker:w2"] = map[string]string{"queues": "low"}

	cs, _ := Count(context.Background(), f, []Queue{{System: "rq", Name: "high"}}, now)
	c := cs[0]
	if c.Waiting != 2 || *c.Active != 3 || *c.Failed != 1 || *c.Workers != 1 || *c.OldestAge != 120 {
		t.Fatalf("got %+v", c)
	}
}

func TestCountCeleryWithPriorities(t *testing.T) {
	f := newFake()
	f.lists["celery"] = []string{"1", "2"}
	f.lists["celery"+celerySep+"3"] = []string{"3"}
	cs, _ := Count(context.Background(), f, []Queue{{System: "celery", Name: "celery"}}, now)
	if cs[0].Waiting != 3 || cs[0].OldestAge != nil || cs[0].Active != nil {
		t.Fatalf("got %+v", cs[0])
	}
}

func TestMetricsOneResourcePerQueue(t *testing.T) {
	cs := []Counts{
		{Queue: Queue{System: "bullmq", Name: "emails"}, DB: 2, Waiting: 5, Active: ptr(1), Added: ptr(40)},
		{Queue: Queue{System: "celery", Name: "celery"}, Waiting: 3},
	}
	md := Metrics(cs, "localhost", 6379, now)
	if md.ResourceMetrics().Len() != 2 {
		t.Fatal("one resource per queue")
	}
	rm := md.ResourceMetrics().At(0)
	a := rm.Resource().Attributes()
	if v, _ := a.Get("jobqueue.name"); v.Str() != "emails" {
		t.Fatal("queue name")
	}
	if v, _ := a.Get("redis.db"); v.Str() != "2" {
		t.Fatal("database")
	}
	ms := rm.ScopeMetrics().At(0).Metrics()
	names := map[string]bool{}
	for i := 0; i < ms.Len(); i++ {
		names[ms.At(i).Name()] = true
	}
	if !names["zharp.jobqueue.waiting"] || !names["zharp.jobqueue.active"] || !names["zharp.jobqueue.added"] || names["zharp.jobqueue.failed"] {
		t.Fatalf("metrics: %v", names)
	}
	celery := md.ResourceMetrics().At(1).ScopeMetrics().At(0).Metrics()
	if celery.Len() != 1 {
		t.Fatal("celery only knows waiting")
	}
}

func TestParseKeyspace(t *testing.T) {
	got := parseKeyspace("# Keyspace\r\ndb0:keys=10,expires=0,avg_ttl=0\r\ndb3:keys=2,expires=0,avg_ttl=0\r\n")
	if len(got) != 2 || got[0] != 0 || got[1] != 3 {
		t.Fatalf("got %v", got)
	}
	if got := parseKeyspace("# Keyspace\r\n"); len(got) != 1 || got[0] != 0 {
		t.Fatalf("empty: %v", got)
	}
}

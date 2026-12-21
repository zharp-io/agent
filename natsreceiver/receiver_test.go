package natsreceiver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"
)

// Trimmed from a nats-server 2.10 with JetStream: /varz and
// /jsz?accounts=true&streams=true&consumers=true&config=true.
const varzJSON = `{
  "server_id": "NDJWE4SOUJOJT2TY5Y2YQEOAHGAK5VIGXTGKWJSFHVCII7ZWBQGZLOGI",
  "server_name": "nats-1",
  "version": "2.10.22",
  "proto": 1,
  "go": "go1.22.8",
  "host": "0.0.0.0",
  "port": 4222,
  "max_connections": 65536,
  "http_host": "0.0.0.0",
  "http_port": 8222,
  "jetstream": {"config": {"max_memory": 6100000000, "store_dir": "/tmp/nats/jetstream"}},
  "connections": 3,
  "in_msgs": 1200,
  "out_msgs": 1150,
  "slow_consumers": 2,
  "now": "2026-12-21T10:00:00.000000Z"
}`

const jszJSON = `{
  "server_id": "NDJWE4SOUJOJT2TY5Y2YQEOAHGAK5VIGXTGKWJSFHVCII7ZWBQGZLOGI",
  "now": "2026-12-21T10:00:00.000000Z",
  "config": {"max_memory": 6100000000, "store_dir": "/tmp/nats/jetstream"},
  "memory": 0, "storage": 4096, "accounts": 1, "streams": 2, "consumers": 3, "messages": 15, "bytes": 4096,
  "account_details": [{
    "name": "$G", "id": "$G", "memory": 0, "storage": 4096,
    "stream_detail": [
      {
        "name": "ORDERS",
        "created": "2026-12-20T09:00:00Z",
        "config": {"name": "ORDERS", "subjects": ["orders.*"], "retention": "workqueue", "storage": "file"},
        "state": {"messages": 10, "bytes": 3000, "first_seq": 41, "first_ts": "2026-12-21T09:58:00Z",
                  "last_seq": 50, "last_ts": "2026-12-21T09:59:59Z", "consumer_count": 2},
        "consumer_detail": [
          {
            "stream_name": "ORDERS", "name": "billing-worker", "created": "2026-12-20T09:00:01Z",
            "config": {"durable_name": "billing-worker", "ack_policy": "explicit", "max_ack_pending": 1000},
            "delivered": {"consumer_seq": 43, "stream_seq": 43, "last_active": "2026-12-21T09:59:58Z"},
            "ack_floor": {"consumer_seq": 40, "stream_seq": 40},
            "num_ack_pending": 3, "num_redelivered": 1, "num_waiting": 4, "num_pending": 7,
            "ts": "2026-12-21T10:00:00Z"
          },
          {
            "stream_name": "ORDERS", "name": "audit", "created": "2026-12-20T09:00:02Z",
            "config": {"durable_name": "audit", "deliver_subject": "audit.deliver", "ack_policy": "explicit"},
            "delivered": {"consumer_seq": 40, "stream_seq": 40},
            "ack_floor": {"consumer_seq": 40, "stream_seq": 40},
            "num_ack_pending": 0, "num_redelivered": 0, "num_waiting": 0, "num_pending": 10,
            "push_bound": true,
            "ts": "2026-12-21T10:00:00Z"
          }
        ]
      },
      {
        "name": "EVENTS",
        "created": "2026-12-20T09:00:00Z",
        "state": {"messages": 0, "bytes": 0, "first_seq": 6, "first_ts": "0001-01-01T00:00:00Z",
                  "last_seq": 5, "last_ts": "2026-12-21T09:00:00Z", "consumer_count": 1},
        "consumer_detail": [
          {
            "stream_name": "EVENTS", "name": "fanout",
            "config": {"durable_name": "fanout", "deliver_subject": "fanout.deliver"},
            "delivered": {"consumer_seq": 5, "stream_seq": 5},
            "num_ack_pending": 0, "num_redelivered": 0, "num_waiting": 0, "num_pending": 0
          }
        ]
      }
    ]
  }]
}`

func server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/varz":
			_, _ = w.Write([]byte(varzJSON))
		case "/jsz":
			q := r.URL.Query()
			if q.Get("consumers") != "true" || q.Get("accounts") != "true" || q.Get("streams") != "true" {
				t.Errorf("jsz asked without consumers: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(jszJSON))
		default:
			http.NotFound(w, r)
		}
	}))
}

type point struct {
	value int64
	kind  pmetric.MetricType
	mono  bool
}

// byResource indexes the output as resource key → metric name → point.
func byResource(md pmetric.Metrics) (map[string]map[string]point, map[string]pcommon.Map) {
	out := map[string]map[string]point{}
	attrs := map[string]pcommon.Map{}
	for i := 0; i < md.ResourceMetrics().Len(); i++ {
		rm := md.ResourceMetrics().At(i)
		a := rm.Resource().Attributes()
		key := "server"
		if s, ok := a.Get("nats.stream"); ok {
			key = s.Str()
			if c, ok := a.Get("nats.consumer"); ok {
				key += "/" + c.Str()
			}
		}
		attrs[key] = a
		out[key] = map[string]point{}
		ms := rm.ScopeMetrics().At(0).Metrics()
		for j := 0; j < ms.Len(); j++ {
			m := ms.At(j)
			p := point{kind: m.Type()}
			switch m.Type() {
			case pmetric.MetricTypeGauge:
				p.value = m.Gauge().DataPoints().At(0).IntValue()
			case pmetric.MetricTypeSum:
				p.value = m.Sum().DataPoints().At(0).IntValue()
				p.mono = m.Sum().IsMonotonic()
			}
			out[key][m.Name()] = p
		}
	}
	return out, attrs
}

func TestScrapeReadsServerStreamsAndConsumers(t *testing.T) {
	srv := server(t)
	defer srv.Close()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	md, err := Scrape(context.Background(), srv.Client(), srv.URL+"/", 500, now.Add(-time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	got, attrs := byResource(md)
	if len(got) != 6 {
		t.Fatalf("want server + 2 streams + 3 consumers, got %v", got)
	}

	if p := got["server"]["zharp.nats.slow_consumers"]; p.value != 2 || p.kind != pmetric.MetricTypeSum || !p.mono {
		t.Errorf("slow consumers: %+v", p)
	}
	a := attrs["server"]
	if v, _ := a.Get("nats.server_name"); v.Str() != "nats-1" {
		t.Error("server name")
	}
	if v, _ := a.Get("nats.version"); v.Str() != "2.10.22" {
		t.Error("version")
	}
	if v, _ := a.Get("server.address"); v.Str() != "127.0.0.1" {
		t.Errorf("address should be where the agent reaches it, got %q", v.Str())
	}
	if v, _ := a.Get("server.port"); v.Int() != 4222 {
		t.Error("client port")
	}

	orders := got["ORDERS"]
	if orders["zharp.nats.stream.messages"].value != 10 || orders["zharp.nats.stream.consumers"].value != 2 {
		t.Errorf("stream: %+v", orders)
	}
	if p := orders["zharp.nats.stream.last_seq"]; p.value != 50 || !p.mono {
		t.Errorf("last seq: %+v", p)
	}
	if v, _ := attrs["ORDERS"].Get("nats.account"); v.Str() != "$G" {
		t.Error("account")
	}

	pull := got["ORDERS/billing-worker"]
	for name, want := range map[string]int64{
		"zharp.nats.consumer.pending":     7,
		"zharp.nats.consumer.ack_pending": 3,
		"zharp.nats.consumer.waiting":     4,
		"zharp.nats.consumer.redelivered": 1,
		"zharp.nats.consumer.delivered":   43,
	} {
		if pull[name].value != want {
			t.Errorf("%s = %d, want %d", name, pull[name].value, want)
		}
	}
	if !pull["zharp.nats.consumer.delivered"].mono {
		t.Error("delivered is a counter")
	}
	if _, ok := pull["zharp.nats.consumer.oldest_age"]; ok {
		t.Error("7 of 10 pending: the oldest pending one isn't known")
	}

	push := got["ORDERS/audit"]
	if push["zharp.nats.consumer.waiting"].value != 1 {
		t.Error("a bound push consumer counts as one waiting worker")
	}
	if p := push["zharp.nats.consumer.oldest_age"]; p.value != 120 {
		t.Errorf("every message pending: oldest is the stream's first (120 s), got %+v", p)
	}

	idle := got["EVENTS/fanout"]
	if idle["zharp.nats.consumer.waiting"].value != 0 {
		t.Error("an unbound push consumer has nobody waiting")
	}
	if p, ok := idle["zharp.nats.consumer.oldest_age"]; !ok || p.value != 0 {
		t.Error("nothing pending: oldest age 0")
	}
}

func TestMaxConsumers(t *testing.T) {
	srv := server(t)
	defer srv.Close()
	md, err := Scrape(context.Background(), srv.Client(), srv.URL, 1, time.Now(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got, _ := byResource(md)
	n := 0
	for k := range got {
		if len(k) > 0 && (k == "ORDERS/billing-worker" || k == "ORDERS/audit" || k == "EVENTS/fanout") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("capped at 1 consumer, got %d", n)
	}
}

func TestMonitoringPortOff(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	if _, err := Scrape(context.Background(), srv.Client(), srv.URL, 10, time.Now(), time.Now()); err == nil {
		t.Fatal("a 404 is an error")
	}
}

func TestConfigValidate(t *testing.T) {
	cfg := NewFactory().CreateDefaultConfig().(*Config)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Endpoint = "localhost:8222"
	if cfg.Validate() == nil {
		t.Fatal("an endpoint without a scheme is refused")
	}
}

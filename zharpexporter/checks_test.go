package zharpexporter

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestParsePing(t *testing.T) {
	linux := "4 packets transmitted, 3 received, 25% packet loss, time 603ms\nrtt min/avg/max/mdev = 0.712/0.802/0.913/0.081 ms\n"
	s, ok := parsePing(linux)
	if !ok || s.sent != 4 || s.received != 3 || s.loss != 25 || s.avg != 0.802 || s.mdev != 0.081 {
		t.Fatalf("linux: %+v %v", s, ok)
	}
	mac := "4 packets transmitted, 4 packets received, 0.0% packet loss\nround-trip min/avg/max/stddev = 1.1/1.5/2.0/0.3 ms\n"
	if s, ok = parsePing(mac); !ok || s.received != 4 || s.max != 2.0 {
		t.Fatalf("mac: %+v", s)
	}
	win := "Packets: Sent = 4, Received = 2, Lost = 2 (50% loss),\nMinimum = 1ms, Maximum = 3ms, Average = 2ms\n"
	if s, ok = parsePing(win); !ok || s.loss != 50 || s.avg != 2 {
		t.Fatalf("windows: %+v", s)
	}
	if _, ok = parsePing("ping: unknown host"); ok {
		t.Fatal("garbage parsed")
	}
}

func TestPingArgs(t *testing.T) {
	got := pingArgs("linux", pingSpec{Host: "10.0.0.1", Count: 4, TTL: 64, IPVersion: "ipv4"}, 3*time.Second)
	want := []string{"-c", "4", "-W", "3", "-i", "0.2", "-t", "64", "-4", "10.0.0.1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if w := pingArgs("windows", pingSpec{Host: "h", Count: 2}, time.Second); !reflect.DeepEqual(w, []string{"-n", "2", "-w", "1000", "h"}) {
		t.Fatalf("windows %v", w)
	}
}

func TestPortOpenClosedAndBanner(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("220 hello\r\n"))
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	r := runPort(context.Background(), portSpec{Host: "127.0.0.1", Port: port, Protocol: "tcp", TLS: "never", Expect: "220"}, 2*time.Second)
	if r.Status != "UP" || r.Data["state"] != "open" {
		t.Fatalf("open: %+v", r)
	}
	r = runPort(context.Background(), portSpec{Host: "127.0.0.1", Port: port, Protocol: "tcp", TLS: "never", Expect: "SSH"}, 2*time.Second)
	if r.Status != "DOWN" {
		t.Fatalf("wrong banner should fail: %+v", r)
	}
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := l2.Addr().(*net.TCPAddr).Port
	l2.Close()
	r = runPort(context.Background(), portSpec{Host: "127.0.0.1", Port: closed, Protocol: "tcp", TLS: "never"}, time.Second)
	if r.Status != "DOWN" || r.Data["state"] != "refused" {
		t.Fatalf("closed: %+v", r)
	}
}

func TestRunnerFetchesRunsAndReports(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	var posted []checkResult
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "k" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/agent/checks":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"checks": []checkSpec{{ID: 5, Kind: "port", IntervalSec: 30, TimeoutMs: 1000, Port: &portSpec{Host: "127.0.0.1", Port: port, Protocol: "tcp", TLS: "never"}}},
				"tests":  []checkSpec{{ID: 0, TestID: "t-1", Kind: "port", TimeoutMs: 1000, Port: &portSpec{Host: "127.0.0.1", Port: port, Protocol: "tcp", TLS: "never"}}},
			}})
		case "/agent/check-results":
			var body struct{ Results []checkResult }
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			posted = append(posted, body.Results...)
			mu.Unlock()
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()

	c := newCheckRunner(&Config{APIKey: "k", Endpoint: srv.URL}, zap.NewNop(), "db-host")
	ctx := context.Background()
	c.poll(ctx)
	c.runDue(ctx)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.flush(ctx)
		mu.Lock()
		n := len(posted)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	var check, test bool
	for _, r := range posted {
		check = check || (r.ID == 5 && r.Status == "UP" && r.TestID == "")
		test = test || (r.TestID == "t-1" && r.Status == "UP")
	}
	if !check || !test {
		t.Fatalf("posted %+v", posted)
	}
	// Not due again until its interval passes.
	if at := c.nextRun[5]; time.Until(at) < 25*time.Second {
		t.Fatalf("next run too soon: %v", time.Until(at))
	}
}

func TestParseReplies(t *testing.T) {
	linux := "64 bytes from 10.0.4.21: icmp_seq=1 ttl=64 time=0.812 ms\n64 bytes from 10.0.4.21: icmp_seq=3 ttl=64 time=0.9 ms\n"
	got := parseReplies(linux, 3)
	if len(got) != 3 || got[0]["ms"] != 0.812 || got[0]["ttl"] != 64 || got[1]["lost"] != true || got[2]["seq"] != 3 {
		t.Fatalf("linux: %v", got)
	}
	win := "Reply from 1.1.1.1: bytes=32 time=12ms TTL=117\r\nRequest timed out.\r\nReply from 1.1.1.1: bytes=32 time<1ms TTL=117\r\n    Packets: Sent = 3, Received = 2, Lost = 1 (33% loss),\r\n"
	got = parseReplies(win, 3)
	if len(got) != 3 || got[0]["bytes"] != 32 || got[1]["lost"] != true || got[2]["ms"] != 1.0 {
		t.Fatalf("windows: %v", got)
	}
}

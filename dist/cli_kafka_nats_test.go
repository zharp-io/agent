package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAddKafka(t *testing.T) {
	receiver, block, _, env, err := parseAddArgs("kafka", nil)
	if err != nil {
		t.Fatal(err)
	}
	if receiver != "kafka_metrics" || len(env) != 0 {
		t.Fatalf("receiver %q env %v", receiver, env)
	}
	for _, want := range []string{
		`brokers: ["localhost:9092"]`,
		`cluster_alias: "localhost:9092"`,
		"kafka.cluster.alias:\n        enabled: true",
		"scrapers: [brokers, topics, consumers]",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("missing %q in\n%s", want, block)
		}
	}
	if strings.Contains(block, "auth:") || strings.Contains(block, "tls:") {
		t.Fatalf("PLAINTEXT needs no auth or TLS:\n%s", block)
	}

	content := buildConfigYAML([]string{"hostmetrics"}, nil, nil, false, "")
	if content, err = addReceiverToContent(content, receiver, block); err != nil {
		t.Fatal(err)
	}

	// A second cluster, by name, with SCRAM over TLS.
	r2, b2, _, env2, err := parseAddArgs("kafka", []string{"--name", "events", "--brokers", "10.0.0.7:9093, 10.0.0.8:9093",
		"--user", "zharp", "--password", "s3cret", "--mechanism", "scram-sha-512", "--tls"})
	if err != nil {
		t.Fatal(err)
	}
	if r2 != "kafka_metrics/events" || env2["KAFKA_PASSWORD_EVENTS"] != "s3cret" {
		t.Fatalf("receiver %q env %v", r2, env2)
	}
	for _, want := range []string{
		`brokers: ["10.0.0.7:9093", "10.0.0.8:9093"]`,
		`password: "${env:KAFKA_PASSWORD_EVENTS}"`,
		"mechanism: SCRAM-SHA-512",
		"tls:\n      insecure: false",
	} {
		if !strings.Contains(b2, want) {
			t.Errorf("missing %q in\n%s", want, b2)
		}
	}
	if strings.Contains(b2, "s3cret") {
		t.Fatal("the password must stay in the env file")
	}
	if content, _, err = addNamedDatabase(content, r2, b2); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`database: "kafka/events"`,
		"    metrics/kafka_events:\n      receivers: [kafka_metrics/events]",
		"exporters: [zharp/kafka_events]",
	} {
		if !strings.Contains(content, want) {
			t.Errorf("missing %q in\n%s", want, content)
		}
	}
	writeAndValidate(t, content)

	for _, args := range [][]string{
		{"--user", "u"},          // no password
		{"--password", "p"},      // no user
		{"--mechanism", "PLAIN"}, // mechanism without a login
		{"--user", "u", "--password", "p", "--mechanism", "GSSAPI"},
		{"--brokers", "localhost"}, // no port
		{"--name", "bad name"},
	} {
		if _, _, _, _, err := parseAddArgs("kafka", args); err == nil {
			t.Errorf("%v should be refused", args)
		}
	}
	if _, b, _, _, _ := parseAddArgs("kafka", []string{"--user", "u", "--password", "p"}); !strings.Contains(b, "mechanism: PLAIN") {
		t.Error("a login defaults to PLAIN")
	}

	if normalizeAddArg("Kafka") != "kafka" || databaseNameFlag("kafka", []string{"--name=Events"}) != "events" {
		t.Fatal("kafka as an add type")
	}
	if got := strings.TrimPrefix(addCommand("kafka:events"), "sudo "); got != "zharp-collector add kafka --brokers HOST:9092 --name events" {
		t.Fatalf("add command: %q", got)
	}
	if inventoryFor("kafka").Label != "Kafka" {
		t.Fatal("label")
	}
}

func TestAddNATS(t *testing.T) {
	receiver, block, _, _, err := parseAddArgs("nats", nil)
	if err != nil {
		t.Fatal(err)
	}
	if receiver != "zharp_nats" || !strings.Contains(block, "endpoint: http://localhost:8222") {
		t.Fatalf("%q\n%s", receiver, block)
	}
	content := buildConfigYAML([]string{"hostmetrics"}, nil, nil, false, "")
	if content, err = addReceiverToContent(content, receiver, block); err != nil {
		t.Fatal(err)
	}
	r2, b2, _, env, err := parseAddArgs("nats", []string{"--name", "edge", "--endpoint", "10.0.0.3:8222/"})
	if err != nil {
		t.Fatal(err)
	}
	if r2 != "zharp_nats/edge" || len(env) != 0 || !strings.Contains(b2, "endpoint: http://10.0.0.3:8222\n") {
		t.Fatalf("%q %v\n%s", r2, env, b2)
	}
	if content, _, err = addNamedDatabase(content, r2, b2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(content, `database: "nats/edge"`) || !strings.Contains(content, "receivers: [zharp_nats/edge]") {
		t.Fatalf("named NATS:\n%s", content)
	}
	writeAndValidate(t, content)

	if normalizeAddArg("nats-server") != "nats" || databaseNameFlag("nats", []string{"--name", "Edge"}) != "edge" {
		t.Fatal("nats as an add type")
	}
	if got := strings.TrimPrefix(addCommand("nats"), "sudo "); got != "zharp-collector add nats --endpoint http://HOST:8222" {
		t.Fatalf("add command: %q", got)
	}
}

func stubQueueProbes(t *testing.T, k kafkaState, n natsState) {
	t.Helper()
	kf, nf := kafkaProbeFn, natsProbeFn
	t.Cleanup(func() { kafkaProbeFn, natsProbeFn = kf, nf })
	kafkaProbeFn = func(string) kafkaState { return k }
	natsProbeFn = func(string, string) natsState { return n }
}

func inventoryOf(plan autoPlan, typ string) (InventoryItem, bool) {
	for _, it := range plan.inventory {
		if it.Type == typ {
			return it, true
		}
	}
	return InventoryItem{}, false
}

func hasReceiver(plan autoPlan, id string) bool {
	for _, r := range plan.metricsReceivers {
		if r == id {
			return true
		}
	}
	return false
}

func TestPlanAutomaticKafka(t *testing.T) {
	for state, want := range map[kafkaState]struct {
		status, detail string
		collect        bool
	}{
		kafkaOpen:       {invCollecting, "localhost:9092", true},
		kafkaNeedsLogin: {invNeedsSetup, "Needs a user and password", false},
		kafkaOther:      {invNeedsSetup, "Needs the broker address", false},
		kafkaDown:       {invNeedsSetup, "Needs the broker address", false},
	} {
		stubQueueProbes(t, state, natsDown)
		plan := planAutomatic([]ServiceOption{{Type: "kafka", Detected: true}})
		it, ok := inventoryOf(plan, "kafka")
		if !ok || it.Status != want.status || it.Detail != want.detail || it.Label != "Kafka" {
			t.Errorf("state %d: %+v", state, it)
		}
		if hasReceiver(plan, "kafka_metrics") != want.collect {
			t.Errorf("state %d: receiver added = %v", state, !want.collect)
		}
		if want.collect {
			content := buildConfigYAML(plan.metricsReceivers, plan.receiverBlocks, nil, false, "")
			writeAndValidate(t, content)
		}
	}
}

func TestPlanAutomaticNATS(t *testing.T) {
	stubQueueProbes(t, kafkaDown, natsMonitoring)
	plan := planAutomatic([]ServiceOption{{Type: "nats", Detected: true}})
	if it, _ := inventoryOf(plan, "nats"); it.Status != invCollecting || it.Detail != "localhost:8222" || !hasReceiver(plan, "zharp_nats") {
		t.Fatalf("monitoring on: %+v %v", it, plan.metricsReceivers)
	}
	writeAndValidate(t, buildConfigYAML(plan.metricsReceivers, plan.receiverBlocks, nil, false, ""))

	stubQueueProbes(t, kafkaDown, natsNoMonitor)
	plan = planAutomatic([]ServiceOption{{Type: "nats", Detected: true}})
	if it, _ := inventoryOf(plan, "nats"); it.Status != invNeedsSetup || it.Detail != "Monitoring port is off" || hasReceiver(plan, "zharp_nats") {
		t.Fatalf("monitoring off: %+v", it)
	}

	stubQueueProbes(t, kafkaDown, natsDown)
	plan = planAutomatic([]ServiceOption{{Type: "nats", Detected: true}})
	if _, ok := inventoryOf(plan, "nats"); ok {
		t.Fatal("not running: nothing to report")
	}
}

func TestUpdateAddsKafkaAndNATS(t *testing.T) {
	stubQueueProbes(t, kafkaOpen, natsMonitoring)
	content := buildConfigYAML([]string{"hostmetrics"}, nil, nil, false, "")
	res, err := mergeSources(content, nil, []ServiceOption{{Type: "kafka", Detected: true}, {Type: "nats", Detected: true}}, false)
	if err != nil {
		t.Fatal(err)
	}
	added := map[string]bool{}
	for _, it := range res.added {
		added[it.Type] = true
	}
	if !added["kafka"] || !added["nats"] {
		t.Fatalf("added: %+v", res.added)
	}
	writeAndValidate(t, res.config)

	// Run again: both are there and stay as they are.
	again, err := mergeSources(res.config, res.inventory, []ServiceOption{{Type: "kafka", Detected: true}, {Type: "nats", Detected: true}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if again.config != res.config || len(again.added) != 0 {
		t.Fatalf("second update changed things: %+v", again.added)
	}
	labels := strings.Join(receiverLabels(mustReceivers(t, res.config)), ", ")
	if !strings.Contains(labels, "Kafka") || !strings.Contains(labels, "NATS") {
		t.Fatalf("labels: %s", labels)
	}
}

func mustReceivers(t *testing.T, content string) []configReceiver {
	t.Helper()
	rs, err := configReceivers(content)
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func TestBackfillKnowsKafkaAndNATS(t *testing.T) {
	items := backfillInventory(nil, []configReceiver{{ID: "kafka_metrics"}, {ID: "zharp_nats/edge"}})
	types := map[string]string{}
	for _, it := range items {
		types[it.Type] = it.Label
	}
	if types["kafka"] != "Kafka" || types["nats:edge"] != "NATS (edge)" {
		t.Fatalf("%v", types)
	}
}

// fakeKafka answers the probe like a broker: every request gets a reply with its correlation id,
// except, when sasl is set, anything but ApiVersions closes the connection.
func fakeKafka(t *testing.T, sasl bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					head := make([]byte, 4)
					if _, err := io.ReadFull(c, head); err != nil {
						return
					}
					req := make([]byte, binary.BigEndian.Uint32(head))
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					apiKey := binary.BigEndian.Uint16(req[0:2])
					if sasl && apiKey != 18 {
						return
					}
					body := append(append([]byte{}, req[4:8]...), 0, 0, 0, 0, 0, 0) // correlation id + some payload
					_, _ = c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
				}
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestKafkaProbe(t *testing.T) {
	if got := kafkaProbe(fakeKafka(t, false)); got != kafkaOpen {
		t.Errorf("plaintext: %d", got)
	}
	if got := kafkaProbe(fakeKafka(t, true)); got != kafkaNeedsLogin {
		t.Errorf("sasl: %d", got)
	}
	// Something that isn't Kafka (here an HTTP server) on the port.
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	if got := kafkaProbe(strings.TrimPrefix(srv.URL, "http://")); got != kafkaOther {
		t.Errorf("not kafka: %d", got)
	}
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if got := kafkaProbe(addr); got != kafkaDown {
		t.Errorf("closed port: %d", got)
	}
}

func TestNATSProbe(t *testing.T) {
	mon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/varz" {
			_, _ = w.Write([]byte(`{"server_id":"NDJW","version":"2.10.22"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mon.Close()
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	closedAddr := closed.Addr().String()
	closed.Close()
	if got := natsProbe(strings.TrimPrefix(mon.URL, "http://"), closedAddr); got != natsMonitoring {
		t.Errorf("monitoring: %d", got)
	}

	client, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() {
		for {
			c, err := client.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("INFO {\"server_id\":\"NDJW\",\"version\":\"2.10.22\"}\r\n"))
			c.Close()
		}
	}()
	if got := natsProbe(closedAddr, client.Addr().String()); got != natsNoMonitor {
		t.Errorf("monitoring off: %d", got)
	}
	if got := natsProbe(closedAddr, closedAddr); got != natsDown {
		t.Errorf("down: %d", got)
	}
}

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Queues.
//
// RabbitMQ is read through its management API (port 15672) by the collector-contrib rabbitmq
// receiver, with a monitoring-tagged user: `zharp-collector add rabbitmq --password PASS`.
//
// Job queues kept in Redis (BullMQ, Sidekiq, Celery, RQ) need no setup of their own: every
// Redis receiver gets a zharp_jobqueues receiver beside it, with the same endpoint and
// password, in the same pipeline (so a named Redis's queues carry its name too). It finds the
// queues by their keys and reports nothing when there are none.

const jobQueuesReceiver = "zharp_jobqueues"

// rabbitmqReceiverBlock is the rabbitmq receiver for the management API at endpoint.
func rabbitmqReceiverBlock(id, endpoint, user, env string) string {
	return fmt.Sprintf(`
  %s:
    endpoint: %s
    username: %s
    password: "${env:%s}"
    collection_interval: 30s
`, id, endpoint, user, env)
}

type rabbitState int

const (
	rabbitDown       rabbitState = iota // nothing on the port
	rabbitNoPlugin                      // AMQP answers but the management API doesn't
	rabbitNeedsLogin                    // the management API is there and wants a user
)

// rabbitmqProbe asks the management API for /api/overview without a login: 401 means it's on.
// AMQP (5672) answering without it means the management plugin is off.
func rabbitmqProbe(mgmt, amqp string) rabbitState {
	c := http.Client{Timeout: 2 * time.Second}
	if resp, err := c.Get("http://" + mgmt + "/api/overview"); err == nil {
		resp.Body.Close()
		return rabbitNeedsLogin
	}
	if conn, err := net.DialTimeout("tcp", amqp, 2*time.Second); err == nil {
		conn.Close()
		return rabbitNoPlugin
	}
	return rabbitDown
}

// rabbitmqInventory is what the dashboard shows for a RabbitMQ found but not yet read.
func rabbitmqInventory(state rabbitState) (InventoryItem, bool) {
	switch state {
	case rabbitNeedsLogin:
		return InventoryItem{Type: "rabbitmq", Label: "RabbitMQ", Status: invNeedsSetup, Detail: "Needs a monitoring user"}, true
	case rabbitNoPlugin:
		return InventoryItem{Type: "rabbitmq", Label: "RabbitMQ", Status: invNeedsSetup, Detail: "Management plugin is off"}, true
	}
	return InventoryItem{}, false
}

// withJobQueues gives every Redis receiver a job-queue receiver beside it.
func withJobQueues(content string) (string, []string) {
	redises, pipelines := redisReceivers(content)
	var notes []string
	for _, r := range redises {
		_, name, _ := strings.Cut(r.id, "/")
		jq := jobQueuesReceiver
		if name != "" {
			jq += "/" + name
		}
		if strings.Contains(content, "\n  "+jq+":") {
			continue
		}
		block := fmt.Sprintf("\n  %s:\n    endpoint: %s\n", jq, r.endpoint)
		if r.username != "" {
			block += fmt.Sprintf("    username: %s\n", yamlScalar(r.username))
		}
		if r.password != "" {
			block += fmt.Sprintf("    password: %s\n", yamlScalar(r.password))
		}
		block += "    collection_interval: 30s\n"
		if !strings.Contains(content, "\nprocessors:") {
			return content, notes
		}
		content = strings.Replace(content, "\nprocessors:", block+"\nprocessors:", 1)
		for _, p := range pipelines[r.id] {
			content = addToPipeline(content, p, []string{jq})
		}
		label := "Job queues in Redis"
		if name != "" {
			label += " (" + name + ")"
		}
		notes = append(notes, label+": BullMQ, Sidekiq, Celery and RQ queues, every 30 seconds")
	}
	return content, notes
}

type redisReceiver struct{ id, endpoint, username, password string }

// redisReceivers reads the config's redis receivers and, per receiver, the pipelines it's in.
func redisReceivers(content string) ([]redisReceiver, map[string][]string) {
	var doc struct {
		Receivers map[string]map[string]any `yaml:"receivers"`
		Service   struct {
			Pipelines map[string]struct {
				Receivers []string `yaml:"receivers"`
			} `yaml:"pipelines"`
		} `yaml:"service"`
	}
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return nil, nil
	}
	var out []redisReceiver
	for id, body := range doc.Receivers {
		if base, _, _ := strings.Cut(id, "/"); base != "redis" {
			continue
		}
		str := func(k string) string {
			if v, ok := body[k].(string); ok {
				return v
			}
			return ""
		}
		ep := str("endpoint")
		if ep == "" {
			ep = "localhost:6379"
		}
		out = append(out, redisReceiver{id: id, endpoint: ep, username: str("username"), password: str("password")})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	in := map[string][]string{}
	names := make([]string, 0, len(doc.Service.Pipelines))
	for p := range doc.Service.Pipelines {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		for _, r := range doc.Service.Pipelines[p].Receivers {
			in[r] = append(in[r], p)
		}
	}
	return out, in
}

// yamlScalar quotes a value the way the receiver blocks do ("${env:REDIS_PASSWORD}").
func yamlScalar(v string) string {
	return fmt.Sprintf("%q", v)
}

// Kafka.
//
// Read by the collector-contrib kafka_metrics receiver: brokers, topics (newest and oldest offset
// per partition) and consumer groups (lag and committed offset per partition, members). A
// PLAINTEXT listener needs nothing; SASL (PLAIN / SCRAM) and TLS are flags of `add kafka`.
// cluster_alias is set to the first broker address so every point carries kafka.cluster.alias,
// which tells two clusters on one host apart and gives the dashboard the address.

const kafkaReceiver = "kafka_metrics"

// kafkaReceiverBlock is the kafka_metrics receiver for brokers; env is the password variable,
// used only with a user.
func kafkaReceiverBlock(id string, brokers []string, user, env, mechanism string, useTLS bool) string {
	quoted := make([]string, len(brokers))
	for i, b := range brokers {
		quoted[i] = fmt.Sprintf("%q", b)
	}
	block := fmt.Sprintf(`
  %s:
    brokers: [%s]
    cluster_alias: %q
    resource_attributes:
      kafka.cluster.alias:
        enabled: true
    scrapers: [brokers, topics, consumers]
    collection_interval: 30s
`, id, strings.Join(quoted, ", "), brokers[0])
	if user != "" {
		block += fmt.Sprintf(`    auth:
      sasl:
        username: %q
        password: "${env:%s}"
        mechanism: %s
`, user, env, mechanism)
	}
	if useTLS {
		block += "    tls:\n      insecure: false\n"
	}
	return block
}

type kafkaState int

const (
	kafkaDown       kafkaState = iota // nothing on the port
	kafkaOther                        // something answers, but not plain Kafka (TLS, another program)
	kafkaNeedsLogin                   // Kafka, and it wants SASL before anything else
	kafkaOpen                         // Kafka, readable without a login
)

// kafkaProbe asks addr for ApiVersions (v0), then Metadata (v4, no topics: Kafka 1.0 to 4.x). Both answered: a
// PLAINTEXT listener that needs no login. ApiVersions answered and Metadata refused (the broker
// closes the connection): a SASL listener. Nothing it understands: TLS or not Kafka.
func kafkaProbe(addr string) kafkaState {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return kafkaDown
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if !kafkaRoundTrip(conn, 18, 0, 1) { // ApiVersions v0
		return kafkaOther
	}
	// Metadata v4: an empty topics array (none, not all) and allow_auto_topic_creation false.
	if !kafkaRoundTrip(conn, 3, 4, 2, 0, 0, 0, 0, 0) {
		return kafkaNeedsLogin
	}
	return kafkaOpen
}

// kafkaRoundTrip sends one request with a v1 header (api key, version, correlation id, client id
// "zharp-probe") and body, and reads the reply's size and correlation id.
func kafkaRoundTrip(conn net.Conn, apiKey, version int16, corr int32, body ...byte) bool {
	const client = "zharp-probe"
	msg := make([]byte, 0, 32)
	msg = binary.BigEndian.AppendUint16(msg, uint16(apiKey))
	msg = binary.BigEndian.AppendUint16(msg, uint16(version))
	msg = binary.BigEndian.AppendUint32(msg, uint32(corr))
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(client)))
	msg = append(msg, client...)
	msg = append(msg, body...)
	frame := binary.BigEndian.AppendUint32(nil, uint32(len(msg)))
	if _, err := conn.Write(append(frame, msg...)); err != nil {
		return false
	}
	head := make([]byte, 8)
	if _, err := io.ReadFull(conn, head); err != nil {
		return false
	}
	size := binary.BigEndian.Uint32(head[:4])
	if size < 4 || size > 64<<20 || int32(binary.BigEndian.Uint32(head[4:])) != corr {
		return false
	}
	_, err := io.CopyN(io.Discard, conn, int64(size-4))
	return err == nil
}

// kafkaPlan is what an unattended install does with a Kafka it found: read it when localhost:9092
// is a PLAINTEXT listener, otherwise ask for the address (or a login) on the dashboard.
func kafkaPlan(state kafkaState) (receiver, block string, item InventoryItem) {
	item = InventoryItem{Type: "kafka", Label: "Kafka", Status: invNeedsSetup, Detail: "Needs the broker address"}
	switch state {
	case kafkaOpen:
		item.Status, item.Detail = invCollecting, "localhost:9092"
		return kafkaReceiver, kafkaReceiverBlock(kafkaReceiver, []string{"localhost:9092"}, "", "", "", false), item
	case kafkaNeedsLogin:
		item.Detail = "Needs a user and password"
	}
	return "", "", item
}

// NATS.
//
// JetStream streams and consumers are read by the zharp_nats receiver from the server's HTTP
// monitoring port, which has no login. It has to be turned on (`-m 8222` or `http_port: 8222`).

const natsReceiver = "zharp_nats"

func natsReceiverBlock(id, endpoint string) string {
	return fmt.Sprintf(`
  %s:
    endpoint: %s
    collection_interval: 30s
`, id, endpoint)
}

type natsState int

const (
	natsDown       natsState = iota // nothing on either port
	natsNoMonitor                   // the client port answers, the monitoring port doesn't
	natsMonitoring                  // /varz answers
)

// natsProbe reads /varz on the monitoring port; failing that, a NATS server greets every client
// connection with an INFO line.
func natsProbe(monitor, client string) natsState {
	c := http.Client{Timeout: 2 * time.Second}
	if resp, err := c.Get("http://" + monitor + "/varz"); err == nil {
		var v struct {
			ServerID string `json:"server_id"`
		}
		ok := resp.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v) == nil && v.ServerID != ""
		resp.Body.Close()
		if ok {
			return natsMonitoring
		}
	}
	conn, err := net.DialTimeout("tcp", client, 2*time.Second)
	if err != nil {
		return natsDown
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err == nil && strings.HasPrefix(line, "INFO ") {
		return natsNoMonitor
	}
	return natsDown
}

// natsPlan is what an unattended install does with a NATS server it found.
func natsPlan(state natsState) (receiver, block string, item InventoryItem, ok bool) {
	switch state {
	case natsMonitoring:
		return natsReceiver, natsReceiverBlock(natsReceiver, "http://localhost:8222"),
			InventoryItem{Type: "nats", Label: "NATS", Status: invCollecting, Detail: "localhost:8222"}, true
	case natsNoMonitor:
		return "", "", InventoryItem{Type: "nats", Label: "NATS", Status: invNeedsSetup, Detail: "Monitoring port is off"}, true
	}
	return "", "", InventoryItem{}, false
}

var (
	kafkaProbeFn = kafkaProbe
	natsProbeFn  = natsProbe
)

// parseKafkaArgs is `add kafka`.
func parseKafkaArgs(fs *flag.FlagSet, args []string) (receiver, block string, envVars map[string]string, err error) {
	envVars = map[string]string{}
	brokers := fs.String("brokers", "localhost:9092", "")
	user := fs.String("user", "", "")
	pass := fs.String("password", "", "")
	mechanism := fs.String("mechanism", "", "")
	useTLS := fs.Bool("tls", false, "")
	name := fs.String("name", "", "")
	if err = fs.Parse(args); err != nil {
		return
	}
	if err = checkDatabaseName(*name); err != nil {
		return
	}
	var list []string
	for _, b := range strings.Split(*brokers, ",") {
		b = strings.TrimSpace(b)
		if b == "" {
			continue
		}
		if _, _, e := net.SplitHostPort(b); e != nil {
			err = fmt.Errorf("--brokers takes HOST:PORT, comma-separated (got %q)", b)
			return
		}
		list = append(list, b)
	}
	if len(list) == 0 {
		err = fmt.Errorf("--brokers is required for kafka")
		return
	}
	if (*user == "") != (*pass == "") {
		err = fmt.Errorf("--user and --password go together for kafka")
		return
	}
	mech := strings.ToUpper(strings.TrimSpace(*mechanism))
	if *user == "" && mech != "" {
		err = fmt.Errorf("--mechanism needs --user and --password")
		return
	}
	if *user != "" {
		if mech == "" {
			mech = "PLAIN"
		}
		switch mech {
		case "PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-512":
		default:
			err = fmt.Errorf("--mechanism must be PLAIN, SCRAM-SHA-256 or SCRAM-SHA-512 (got %q)", *mechanism)
			return
		}
	}
	id, env := namedIDs(kafkaReceiver, "KAFKA_PASSWORD", *name)
	receiver = id
	block = kafkaReceiverBlock(id, list, *user, env, mech, *useTLS)
	if *pass != "" {
		envVars[env] = *pass
	}
	return
}

// parseNATSArgs is `add nats`.
func parseNATSArgs(fs *flag.FlagSet, args []string) (receiver, block string, err error) {
	endpoint := fs.String("endpoint", "http://localhost:8222", "")
	name := fs.String("name", "", "")
	if err = fs.Parse(args); err != nil {
		return
	}
	if err = checkDatabaseName(*name); err != nil {
		return
	}
	ep := strings.TrimRight(strings.TrimSpace(*endpoint), "/")
	if !strings.Contains(ep, "://") {
		ep = "http://" + ep
	}
	if u, e := url.Parse(ep); e != nil || u.Host == "" {
		err = fmt.Errorf("--endpoint must be the monitoring port, e.g. http://localhost:8222 (got %q)", *endpoint)
		return
	}
	id, _ := namedIDs(natsReceiver, "", *name)
	return id, natsReceiverBlock(id, ep), nil
}

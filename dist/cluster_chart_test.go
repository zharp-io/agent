package main

// The Helm chart's cluster collector (deploy/helm/zharp-agent/templates/cluster-*.yaml), rendered
// here without helm: text/template with the handful of Helm and Sprig functions those templates
// use, the way `helm template` runs them. The rendered collector config must pass the agent's
// own dry run, and must hold exactly the receivers, pipelines and database stamps that
// `zharp-collector add` writes on a server for the same databases and brokers, so Zharp shows
// the same rows either way.
//
// The plain manifest deploy/kubernetes/cluster/zharp-agent-cluster.yaml is the same templates
// rendered with deploy/kubernetes/cluster/values.yaml (deploy/kubernetes/render.sh, with helm).
// Without helm: go test -run TestClusterManifest -update-cluster-manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"text/template"

	"gopkg.in/yaml.v3"
)

var updateClusterManifest = flag.Bool("update-cluster-manifest", false, "rewrite deploy/kubernetes/cluster/zharp-agent-cluster.yaml from the chart")

const chartDir = "../deploy/helm/zharp-agent"

// chartRenderer renders the chart's templates like `helm template`.
type chartRenderer struct {
	tpl *template.Template
}

type helmFail struct{ msg string }

func (f helmFail) Error() string { return f.msg }

func newChartRenderer(t *testing.T) *chartRenderer {
	t.Helper()
	r := &chartRenderer{}
	root := template.New("chart").Option("missingkey=zero").Funcs(r.funcs())
	for _, name := range []string{"_helpers.tpl", "_cluster.tpl", "cluster-configmap.yaml", "cluster-deployment.yaml", "NOTES.txt"} {
		data, err := os.ReadFile(filepath.Join(chartDir, "templates", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := root.New("zharp-agent/templates/" + name).Parse(strings.ReplaceAll(string(data), "\r\n", "\n")); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	r.tpl = root
	return r
}

func (r *chartRenderer) funcs() template.FuncMap {
	str := func(v any) string {
		switch s := v.(type) {
		case nil:
			return ""
		case string:
			return s
		case float64:
			if s == float64(int64(s)) {
				return fmt.Sprint(int64(s))
			}
		}
		return fmt.Sprint(v)
	}
	empty := func(v any) bool {
		if v == nil {
			return true
		}
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.String, reflect.Slice, reflect.Map, reflect.Array:
			return rv.Len() == 0
		case reflect.Bool:
			return !rv.Bool()
		case reflect.Int, reflect.Int64:
			return rv.Int() == 0
		case reflect.Float64:
			return rv.Float() == 0
		}
		return false
	}
	list := func(v ...any) []any { return append([]any{}, v...) }
	toList := func(v any) []any {
		if v == nil {
			return nil
		}
		rv := reflect.ValueOf(v)
		out := make([]any, rv.Len())
		for i := range out {
			out[i] = rv.Index(i).Interface()
		}
		return out
	}
	indent := func(n int, s string) string {
		pad := strings.Repeat(" ", n)
		return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
	}
	return template.FuncMap{
		"include": func(name string, data any) (string, error) {
			var b bytes.Buffer
			err := r.tpl.ExecuteTemplate(&b, name, data)
			return strings.ReplaceAll(b.String(), "<no value>", ""), err
		},
		"fail": func(msg string) (string, error) { return "", helmFail{msg} },
		"default": func(d any, given ...any) any {
			if len(given) == 0 || empty(given[0]) {
				return d
			}
			return given[0]
		},
		"toString":  str,
		"lower":     strings.ToLower,
		"upper":     strings.ToUpper,
		"trim":      strings.TrimSpace,
		"trimAll":   func(cut, s string) string { return strings.Trim(s, cut) },
		"trimSuffix": func(suf, s string) string { return strings.TrimSuffix(s, suf) },
		"trunc": func(n int, s string) string {
			if len(s) > n {
				return s[:n]
			}
			return s
		},
		"replace":         func(old, new, s string) string { return strings.ReplaceAll(s, old, new) },
		"contains":        func(sub, s string) bool { return strings.Contains(s, sub) },
		"regexMatch":      func(re, s string) bool { return regexp.MustCompile(re).MatchString(s) },
		"regexReplaceAll": func(re, s, repl string) string { return regexp.MustCompile(re).ReplaceAllString(s, repl) },
		"quote": func(v ...any) string {
			var out []string
			for _, s := range v {
				if s != nil {
					out = append(out, fmt.Sprintf("%q", str(s)))
				}
			}
			return strings.Join(out, " ")
		},
		"dict": func(kv ...any) map[string]any {
			m := map[string]any{}
			for i := 0; i+1 < len(kv); i += 2 {
				m[str(kv[i])] = kv[i+1]
			}
			return m
		},
		"get": func(m map[string]any, k string) any {
			if v, ok := m[k]; ok {
				return v
			}
			return ""
		},
		"set":    func(m map[string]any, k string, v any) map[string]any { m[k] = v; return m },
		"hasKey": func(m map[string]any, k string) bool { _, ok := m[k]; return ok },
		"list":   list,
		"append": func(l any, v any) []any { return append(toList(l), v) },
		"concat": func(ls ...any) []any {
			var out []any
			for _, l := range ls {
				out = append(out, toList(l)...)
			}
			return out
		},
		"first": func(l any) any {
			if x := toList(l); len(x) > 0 {
				return x[0]
			}
			return nil
		},
		"has": func(needle any, haystack any) bool {
			for _, v := range toList(haystack) {
				if reflect.DeepEqual(v, needle) {
					return true
				}
			}
			return false
		},
		"join": func(sep string, l any) string {
			var out []string
			for _, v := range toList(l) {
				out = append(out, str(v))
			}
			return strings.Join(out, sep)
		},
		"splitList": func(sep, s string) []any {
			var out []any
			for _, p := range strings.Split(s, sep) {
				out = append(out, p)
			}
			return out
		},
		"kindIs": func(kind string, v any) bool {
			if v == nil {
				return kind == "invalid"
			}
			return reflect.ValueOf(v).Kind().String() == kind
		},
		"ternary": func(vt, vf any, cond bool) any {
			if cond {
				return vt
			}
			return vf
		},
		"toJson": func(v any) string { b, _ := json.Marshal(v); return string(b) },
		"toPrettyJson": func(v any) string {
			b, _ := json.MarshalIndent(v, "", "  ")
			return string(b)
		},
		"fromJson": func(s string) map[string]any {
			m := map[string]any{}
			if err := json.Unmarshal([]byte(s), &m); err != nil {
				m["Error"] = err.Error()
			}
			return m
		},
		"toYaml": func(v any) string {
			var b bytes.Buffer
			enc := yaml.NewEncoder(&b)
			enc.SetIndent(2)
			_ = enc.Encode(v)
			return strings.TrimSuffix(b.String(), "\n")
		},
		"indent":    indent,
		"nindent":   func(n int, s string) string { return "\n" + indent(n, s) },
		"sha256sum": func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) },
	}
}

// chartValues is the chart's values.yaml with overrides merged over it, as helm reads them
// (numbers as float64, through JSON).
func chartValues(t *testing.T, overrides ...string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(chartDir, "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		t.Fatal(err)
	}
	for _, o := range overrides {
		over := map[string]any{}
		if err := yaml.Unmarshal([]byte(o), &over); err != nil {
			t.Fatal(err)
		}
		mergeValues(values, over)
	}
	b, err := json.Marshal(values)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func mergeValues(dst, src map[string]any) {
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				mergeValues(dm, sm)
				continue
			}
		}
		dst[k] = v
	}
}

func (r *chartRenderer) render(values map[string]any, name string) (string, error) {
	chart := map[string]any{"Name": "zharp-agent", "Version": "0.2.0", "AppVersion": "1.14.0"}
	if data, err := os.ReadFile(filepath.Join(chartDir, "Chart.yaml")); err == nil {
		var c struct {
			Name       string `yaml:"name"`
			Version    string `yaml:"version"`
			AppVersion string `yaml:"appVersion"`
		}
		if yaml.Unmarshal(data, &c) == nil {
			chart = map[string]any{"Name": c.Name, "Version": c.Version, "AppVersion": c.AppVersion}
		}
	}
	top := map[string]any{
		"Values":   values,
		"Release":  map[string]any{"Name": "zharp-agent", "Namespace": "zharp-system", "Service": "Helm"},
		"Chart":    chart,
		"Template": map[string]any{"Name": "zharp-agent/templates/" + name, "BasePath": "zharp-agent/templates"},
	}
	var b bytes.Buffer
	err := r.tpl.ExecuteTemplate(&b, "zharp-agent/templates/"+name, top)
	var f helmFail
	if errors.As(err, &f) {
		return "", f
	}
	return strings.ReplaceAll(b.String(), "<no value>", ""), err
}

func mustRender(t *testing.T, r *chartRenderer, values map[string]any, name string) string {
	t.Helper()
	out, err := r.render(values, name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out
}

// One of each kind, a second (named) RabbitMQ, PostgreSQL, Redis and NATS.
const clusterExample = `
apiKey: zh_test
clusterName: prod-eu
cluster:
  databases:
    postgres:
      - host: postgres.db.svc
        port: 5432
        user: zharp_monitor
        database: app
        passwordSecret: {name: postgres-monitor, key: password}
      - name: Orders
        host: orders-db.db.svc
        database: orders
        passwordSecret: {name: orders-db-monitor}
    mysql:
      - host: mysql.db.svc
        passwordSecret: {name: mysql-monitor, key: pw}
    redis:
      - endpoint: redis.cache.svc:6379
        passwordSecret: {name: redis, key: redis-password}
      - name: sessions
        endpoint: sessions.cache.svc:6379
    mongodb:
      - endpoint: mongodb.db.svc:27017
        user: zharp_monitor
        passwordSecret: {name: mongodb-monitor, key: password}
  queues:
    rabbitmq:
      - endpoint: http://rabbitmq.queues.svc:15672
        user: zharp_monitor
        passwordSecret: {name: rabbitmq-monitor, key: password}
      - name: events
        endpoint: events-rabbitmq.queues.svc:15672
        user: zharp_monitor
        passwordSecret: {name: events-rabbitmq-monitor, key: password}
    kafka:
      - brokers: [kafka-0.kafka.queues.svc:9092, kafka-1.kafka.queues.svc:9092]
        sasl: {mechanism: scram-sha-512, user: zharp_monitor, passwordSecret: {name: kafka-monitor}}
        tls: true
    nats:
      - endpoint: http://nats.queues.svc:8222/
      - name: edge
        endpoint: nats-edge.queues.svc:8222
`

// serverEquivalent is what `zharp-collector add` writes on a server for clusterExample.
func serverEquivalent(t *testing.T) string {
	t.Helper()
	content := "receivers:\n\nprocessors:\n  batch:\n\nexporters:\n  zharp:\n    api_key: \"${env:ZHARP_API_KEY}\"\n    inventory_file: \"/etc/zharp-agent/inventory.json\"\n\nservice:\n  pipelines:\n"
	for _, add := range []struct {
		typ  string
		args []string
	}{
		{"pg", []string{"--host", "postgres.db.svc", "--port", "5432", "--user", "zharp_monitor", "--password", "x", "--db", "app"}},
		{"pg", []string{"--name", "Orders", "--host", "orders-db.db.svc", "--password", "x", "--db", "orders"}},
		{"mysql", []string{"--host", "mysql.db.svc", "--password", "x"}},
		{"redis", []string{"--endpoint", "redis.cache.svc:6379", "--password", "x"}},
		{"redis", []string{"--name", "sessions", "--endpoint", "sessions.cache.svc:6379"}},
		{"mongo", []string{"--endpoint", "mongodb.db.svc:27017", "--user", "zharp_monitor", "--password", "x"}},
		{"rabbitmq", []string{"--endpoint", "http://rabbitmq.queues.svc:15672", "--password", "x"}},
		{"rabbitmq", []string{"--name", "events", "--endpoint", "events-rabbitmq.queues.svc:15672", "--password", "x"}},
		{"kafka", []string{"--brokers", "kafka-0.kafka.queues.svc:9092,kafka-1.kafka.queues.svc:9092", "--user", "zharp_monitor", "--password", "x", "--mechanism", "scram-sha-512", "--tls"}},
		{"nats", []string{"--endpoint", "http://nats.queues.svc:8222/"}},
		{"nats", []string{"--name", "edge", "--endpoint", "nats-edge.queues.svc:8222"}},
	} {
		receiver, block, _, _, err := parseAddArgs(add.typ, add.args)
		if err != nil {
			t.Fatalf("add %s %v: %v", add.typ, add.args, err)
		}
		if databaseNameFlag(add.typ, add.args) != "" {
			content, _, err = addNamedDatabase(content, receiver, block)
		} else {
			content, err = addReceiverToContent(content, receiver, block)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	content, _ = withJobQueues(content)
	return content
}

type collectorConfig struct {
	Receivers map[string]any `yaml:"receivers"`
	Exporters map[string]struct {
		Database      string `yaml:"database"`
		InventoryFile string `yaml:"inventory_file"`
	} `yaml:"exporters"`
	Service struct {
		Pipelines map[string]struct {
			Receivers []string `yaml:"receivers"`
			Exporters []string `yaml:"exporters"`
		} `yaml:"pipelines"`
	} `yaml:"service"`
}

func parseCollectorConfig(t *testing.T, s string) collectorConfig {
	t.Helper()
	var c collectorConfig
	if err := yaml.Unmarshal([]byte(s), &c); err != nil {
		t.Fatalf("%v\n%s", err, s)
	}
	return c
}

// configMapData is the rendered ConfigMap's data.
func configMapData(t *testing.T, doc string) map[string]string {
	t.Helper()
	var cm struct {
		Kind string            `yaml:"kind"`
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal([]byte(doc), &cm); err != nil || cm.Kind != "ConfigMap" {
		t.Fatalf("not a ConfigMap (%v):\n%s", err, doc)
	}
	return cm.Data
}

func validateClusterConfig(t *testing.T, config string) {
	t.Helper()
	t.Setenv("MONGO_PASSWORD", "secret")
	t.Setenv("PG_PASSWORD_ORDERS", "secret")
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	validateConfig(t, path)
}

func TestClusterCollectorOffByDefault(t *testing.T) {
	r := newChartRenderer(t)
	values := chartValues(t, "apiKey: zh_test")
	for _, name := range []string{"cluster-configmap.yaml", "cluster-deployment.yaml"} {
		if out := strings.TrimSpace(mustRender(t, r, values, name)); out != "" {
			t.Errorf("%s renders with nothing listed:\n%s", name, out)
		}
	}
	if notes := mustRender(t, r, values, "NOTES.txt"); !strings.Contains(notes, "list them under cluster.databases") {
		t.Errorf("NOTES don't point at the cluster collector:\n%s", notes)
	}
	// enabled: false wins over a list.
	off := chartValues(t, clusterExample, "cluster: {enabled: false}")
	if out := strings.TrimSpace(mustRender(t, r, off, "cluster-deployment.yaml")); out != "" {
		t.Errorf("enabled: false still renders:\n%s", out)
	}
}

func TestClusterCollectorMatchesServerInstall(t *testing.T) {
	r := newChartRenderer(t)
	values := chartValues(t, clusterExample)
	data := configMapData(t, mustRender(t, r, values, "cluster-configmap.yaml"))
	config := data["config.yaml"]

	validateClusterConfig(t, config)

	got, want := parseCollectorConfig(t, config), parseCollectorConfig(t, serverEquivalent(t))

	// The same receivers with the same settings, word for word once parsed.
	if !reflect.DeepEqual(got.Receivers, want.Receivers) {
		for id := range want.Receivers {
			if !reflect.DeepEqual(got.Receivers[id], want.Receivers[id]) {
				t.Errorf("receiver %s:\n chart:  %#v\n server: %#v", id, got.Receivers[id], want.Receivers[id])
			}
		}
		for id := range got.Receivers {
			if _, ok := want.Receivers[id]; !ok {
				t.Errorf("receiver %s only in the chart", id)
			}
		}
	}

	// The same pipelines: the defaults in metrics, each named source in its own, to its own exporter.
	if len(got.Service.Pipelines) != len(want.Service.Pipelines) {
		t.Errorf("pipelines: chart %v, server %v", keys(got.Service.Pipelines), keys(want.Service.Pipelines))
	}
	for id, w := range want.Service.Pipelines {
		g, ok := got.Service.Pipelines[id]
		if !ok {
			t.Errorf("pipeline %s missing from the chart", id)
			continue
		}
		if !reflect.DeepEqual(sorted(g.Receivers), sorted(w.Receivers)) || !reflect.DeepEqual(g.Exporters, w.Exporters) {
			t.Errorf("pipeline %s:\n chart:  %v -> %v\n server: %v -> %v", id, g.Receivers, g.Exporters, w.Receivers, w.Exporters)
		}
	}
	for id, w := range want.Exporters {
		g := got.Exporters[id]
		if g.Database != w.Database || (g.InventoryFile != "") != (w.InventoryFile != "") {
			t.Errorf("exporter %s: chart database=%q inventory=%q, server database=%q inventory=%q", id, g.Database, g.InventoryFile, w.Database, w.InventoryFile)
		}
	}
	for _, stamp := range []string{"postgresql/orders", "redis/sessions", "rabbitmq/events", "nats/edge"} {
		if got.Exporters["zharp/"+strings.ReplaceAll(stamp, "/", "_")].Database != stamp {
			t.Errorf("no exporter stamping %s", stamp)
		}
	}

	// The heartbeat's inventory: every source collecting, named ones apart.
	var inv []InventoryItem
	if err := json.Unmarshal([]byte(data["inventory.json"]), &inv); err != nil {
		t.Fatalf("inventory.json: %v\n%s", err, data["inventory.json"])
	}
	var types []string
	for _, it := range inv {
		types = append(types, it.Type)
		if it.Status != invCollecting || it.Label == "" {
			t.Errorf("inventory item %+v", it)
		}
	}
	wantTypes := []string{"pg", "pg:orders", "mysql", "redis", "redis:sessions", "mongo", "rabbitmq", "rabbitmq:events", "kafka", "nats", "nats:edge"}
	if !reflect.DeepEqual(types, wantTypes) {
		t.Errorf("inventory types %v, want %v", types, wantTypes)
	}
	if inv[1].Label != inventoryFor("pg").Label+" (orders)" {
		t.Errorf("named label %q", inv[1].Label)
	}
	if strings.Contains(data["inventory.json"], "secret") {
		t.Error("inventory carries a secret")
	}
}

func TestClusterCollectorDeployment(t *testing.T) {
	r := newChartRenderer(t)
	values := chartValues(t, clusterExample)
	out := mustRender(t, r, values, "cluster-deployment.yaml")
	var d struct {
		Kind string `yaml:"kind"`
		Spec struct {
			Replicas int `yaml:"replicas"`
			Strategy struct {
				Type string `yaml:"type"`
			} `yaml:"strategy"`
			Selector struct {
				MatchLabels map[string]string `yaml:"matchLabels"`
			} `yaml:"selector"`
			Template struct {
				Metadata struct {
					Labels map[string]string `yaml:"labels"`
				} `yaml:"metadata"`
				Spec struct {
					Hostname    string `yaml:"hostname"`
					HostNetwork bool   `yaml:"hostNetwork"`
					Containers  []struct {
						Image string `yaml:"image"`
						Env   []struct {
							Name      string `yaml:"name"`
							Value     string `yaml:"value"`
							ValueFrom struct {
								SecretKeyRef struct {
									Name string `yaml:"name"`
									Key  string `yaml:"key"`
								} `yaml:"secretKeyRef"`
							} `yaml:"valueFrom"`
						} `yaml:"env"`
					} `yaml:"containers"`
					Volumes []map[string]any `yaml:"volumes"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(out), &d); err != nil || d.Kind != "Deployment" {
		t.Fatalf("not a Deployment (%v):\n%s", err, out)
	}
	if d.Spec.Replicas != 1 || d.Spec.Strategy.Type != "Recreate" {
		t.Errorf("replicas %d, strategy %s", d.Spec.Replicas, d.Spec.Strategy.Type)
	}
	pod := d.Spec.Template.Spec
	if pod.Hostname != "prod-eu-cluster" || pod.HostNetwork {
		t.Errorf("hostname %q hostNetwork %v", pod.Hostname, pod.HostNetwork)
	}
	if strings.Contains(out, "hostPath") {
		t.Error("the cluster collector mounts a host path")
	}
	// Not selected by the node agents' DaemonSet or their OTLP Service.
	if d.Spec.Selector.MatchLabels["app.kubernetes.io/name"] != "zharp-agent-cluster" || d.Spec.Template.Metadata.Labels["app.kubernetes.io/name"] != "zharp-agent-cluster" {
		t.Errorf("labels %v", d.Spec.Template.Metadata.Labels)
	}
	if img := pod.Containers[0].Image; img != "ghcr.io/zharp-io/agent:latest" {
		t.Errorf("image %s", img)
	}

	// Every password the config reads comes from a Secret, and nothing else is a password.
	env := map[string][2]string{}
	for _, e := range pod.Containers[0].Env {
		env[e.Name] = [2]string{e.ValueFrom.SecretKeyRef.Name, e.ValueFrom.SecretKeyRef.Key}
		if e.Name == "OTEL_RESOURCE_ATTRIBUTES" && e.Value != "host.name=prod-eu-cluster,k8s.cluster.name=prod-eu" {
			t.Errorf("resource attributes %q", e.Value)
		}
	}
	want := map[string][2]string{
		"ZHARP_API_KEY":            {"zharp-agent", "api-key"},
		"PG_PASSWORD":              {"postgres-monitor", "password"},
		"PG_PASSWORD_ORDERS":       {"orders-db-monitor", "password"},
		"MYSQL_PASSWORD":           {"mysql-monitor", "pw"},
		"REDIS_PASSWORD":           {"redis", "redis-password"},
		"MONGO_PASSWORD":           {"mongodb-monitor", "password"},
		"RABBITMQ_PASSWORD":        {"rabbitmq-monitor", "password"},
		"RABBITMQ_PASSWORD_EVENTS": {"events-rabbitmq-monitor", "password"},
		"KAFKA_PASSWORD":           {"kafka-monitor", "password"},
	}
	for name, ref := range want {
		if env[name] != ref {
			t.Errorf("env %s from %v, want %v", name, env[name], ref)
		}
	}
	config := configMapData(t, mustRender(t, r, values, "cluster-configmap.yaml"))["config.yaml"]
	for _, m := range regexp.MustCompile(`\$\{env:([A-Z0-9_]+)`).FindAllStringSubmatch(config, -1) {
		if _, ok := env[m[1]]; !ok && m[1] != "ZHARP_ACTIONS_PUBLIC_KEY" {
			t.Errorf("config reads ${env:%s}, which the Deployment doesn't set", m[1])
		}
	}
	if len(env) != len(want)+1 { // + OTEL_RESOURCE_ATTRIBUTES
		t.Errorf("env: %v", keys(env))
	}

	notes := mustRender(t, r, values, "NOTES.txt")
	if !strings.Contains(notes, `"prod-eu-cluster"`) || !strings.Contains(notes, `RabbitMQ "events": http://events-rabbitmq.queues.svc:15672`) {
		t.Errorf("NOTES:\n%s", notes)
	}
}

func TestClusterCollectorHostnameDefaults(t *testing.T) {
	r := newChartRenderer(t)
	for _, c := range []struct{ values, want string }{
		{"cluster: {queues: {nats: [{endpoint: 'nats:8222'}]}}", "zharp-agent-cluster"},
		{"clusterName: Prod_EU\ncluster: {queues: {nats: [{endpoint: 'nats:8222'}]}}", "prod-eu-cluster"},
		{"cluster: {hostname: Queues.Watcher, queues: {nats: [{endpoint: 'nats:8222'}]}}", "queues-watcher"},
	} {
		out := mustRender(t, r, chartValues(t, "apiKey: zh_test", c.values), "cluster-deployment.yaml")
		if !strings.Contains(out, "hostname: "+c.want+"\n") {
			t.Errorf("%s: want hostname %s in\n%s", c.values, c.want, out)
		}
	}
}

func TestClusterCollectorRefusesBadValues(t *testing.T) {
	r := newChartRenderer(t)
	for _, c := range []struct{ values, want string }{
		{"cluster: {queues: {rabbitmq: [{endpoint: a, passwordSecret: {name: s}}, {endpoint: b, passwordSecret: {name: s}}]}}", "cluster.queues.rabbitmq[1] needs a name"},
		{"cluster: {queues: {rabbitmq: [{endpoint: a, password: hunter2}]}}", "passwords come from a Secret"},
		{"cluster: {databases: {postgres: [{host: a}]}}", "cluster.databases.postgres[0].passwordSecret is required"},
		{"cluster: {databases: {postgres: [{passwordSecret: {name: s}}]}}", "cluster.databases.postgres[0].host is required"},
		{"cluster: {databases: {redis: [{name: 'a b', endpoint: x}]}}", "name must be 1-40 letters"},
		{"cluster: {databases: {redis: [{endpoint: x}, {name: c, endpoint: y}, {name: C, endpoint: z}]}}", `already named "c"`},
		{"cluster: {queues: {kafka: [{brokers: [kafka]}]}}", "HOST:PORT"},
		{"cluster: {queues: {kafka: [{brokers: ['k:9092'], sasl: {user: u}}]}}", "sasl needs user and passwordSecret"},
		{"cluster: {queues: {nats: [{endpoint: x, passwordSecret: {name: s}}]}}", "has no login"},
		{"cluster: {enabled: true}", "nothing is listed"},
		{"cluster: {queues: {nats: [{name: edge, endpoint: 'nats:8222'}]}}", "Leave one unnamed"},
	} {
		_, err := r.render(chartValues(t, "apiKey: zh_test", c.values), "cluster-configmap.yaml")
		var f helmFail
		if !errors.As(err, &f) || !strings.Contains(f.msg, c.want) {
			t.Errorf("%s: got %v, want a failure containing %q", c.values, err, c.want)
		}
	}
}

// The plain manifest is the chart rendered with its example values.
func TestClusterManifest(t *testing.T) {
	const dir = "../deploy/kubernetes/cluster"
	r := newChartRenderer(t)
	exampleValues, err := os.ReadFile(filepath.Join(dir, "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	values := chartValues(t, "existingSecret: zharp-agent", string(exampleValues))
	rendered := "---\n# Source: zharp-agent/templates/cluster-configmap.yaml\n" + mustRender(t, r, values, "cluster-configmap.yaml") +
		"\n---\n# Source: zharp-agent/templates/cluster-deployment.yaml\n" + mustRender(t, r, values, "cluster-deployment.yaml") + "\n"
	path := filepath.Join(dir, "zharp-agent-cluster.yaml")
	if *updateClusterManifest {
		header := "# The cluster collector, generated from deploy/helm/zharp-agent by deploy/kubernetes/render.sh with\n" +
			"# deploy/kubernetes/cluster/values.yaml: change that file and run render.sh, or edit this one directly.\n"
		if err := os.WriteFile(path, []byte(header+rendered), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	gotDocs, wantDocs := manifestDocs(t, string(data)), manifestDocs(t, rendered)
	if !reflect.DeepEqual(gotDocs, wantDocs) {
		t.Errorf("%s is out of date with the chart: run deploy/kubernetes/render.sh (or go test -run TestClusterManifest -update-cluster-manifest)", path)
	}
	for _, doc := range strings.Split(string(data), "\n---\n") {
		if strings.Contains(doc, "kind: ConfigMap") {
			validateClusterConfig(t, configMapData(t, doc)["config.yaml"])
		}
	}
}

// manifestDocs parses a multi-document manifest, leaving out the config checksum (helm and this
// renderer may space a template's output differently).
func manifestDocs(t *testing.T, s string) []any {
	t.Helper()
	var docs []any
	dec := yaml.NewDecoder(strings.NewReader(s))
	for {
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			break
		}
		if doc == nil {
			continue
		}
		if tpl, ok := dig(doc, "spec", "template", "metadata", "annotations").(map[string]any); ok {
			delete(tpl, "checksum/config")
		}
		docs = append(docs, doc)
	}
	return docs
}

func dig(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sorted(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return out
}

// deploy/docker/collector-config.yaml validates as shipped, and with its commented database and
// broker examples turned on.
func TestDockerConfigExamples(t *testing.T) {
	data, err := os.ReadFile("../deploy/docker/collector-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	content := strings.ReplaceAll(string(data), "\r\n", "\n")
	if runtime.GOOS != "linux" {
		// The host metrics read the host through root_path, which only Linux supports.
		content = regexp.MustCompile(`(?m)^ *root_path: /hostfs\n`).ReplaceAllString(content, "")
	} else {
		// The container mounts the host there; validating only needs a folder that exists.
		content = strings.ReplaceAll(content, "root_path: /hostfs", "root_path: /")
	}
	writeAndValidate(t, content)

	start := strings.Index(content, "  # Databases and queue brokers")
	end := strings.Index(content, "\nprocessors:")
	if start < 0 || end < start {
		t.Fatal("no database and broker examples in the Docker config")
	}
	setting := regexp.MustCompile(`(?m)^  # ((?:  )+\S.*|[a-z_/]+:.*)$`)
	examples := setting.ReplaceAllString(content[start:end], "  $1")
	on := content[:start] + examples + content[end:]
	const metrics = "    metrics:\n      receivers: [otlp]\n"
	if !strings.Contains(on, metrics) {
		t.Fatal("no metrics pipeline")
	}
	on = strings.Replace(on, metrics, "    metrics:\n      receivers: [otlp, rabbitmq, redis, zharp_jobqueues, kafka_metrics, zharp_nats, postgresql]\n", 1)
	for _, id := range []string{"\n  rabbitmq:", "\n  zharp_jobqueues:", "\n  kafka_metrics:", "\n  zharp_nats:", "\n  postgresql:"} {
		if !strings.Contains(on, id) {
			t.Fatalf("example %s not turned on:\n%s", id, examples)
		}
	}
	writeAndValidate(t, on)
}

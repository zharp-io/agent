package main

import (
	"os"
	"strings"
	"testing"

	yaml "go.yaml.in/yaml/v2"
)

// The database blocks must stay valid YAML that the collector reads: every receiver under
// receivers, the helper queries with their metric names.
func TestDatabaseExtrasAreValidConfig(t *testing.T) {
	path := t.TempDir() + "/config.yaml"
	if err := os.WriteFile(path, []byte(buildConfigYAML([]string{"hostmetrics"}, nil, nil, false, "")), 0o644); err != nil {
		t.Fatal(err)
	}
	pgR, pgB := postgresReceiversNamed("localhost", "5432", "zharp_monitor", "app", "")
	pgNR, pgNB := postgresReceiversNamed("10.0.0.5", "5433", "zharp_monitor", "orders", "Orders")
	myR, myB := mysqlReceivers("localhost", "3306", "zharp_monitor")
	for _, r := range [][2]string{{pgR, pgB}, {pgNR, pgNB}, {myR, myB}, {"mongodb", mongoReceiverBlock("mongodb", "localhost:27017", "zharp_monitor", "MONGO_PASSWORD")}} {
		if err := addReceiverToConfig(path, r[0], r[1]); err != nil {
			t.Fatal(err)
		}
	}
	data, _ := os.ReadFile(path)
	var parsed struct {
		Receivers map[string]map[string]any `yaml:"receivers"`
	}
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("config is not valid YAML: %v\n%s", err, data)
	}
	for _, id := range []string{"postgresql", "sqlquery/postgresql", "postgresql/orders", "sqlquery/postgresql_orders", "mysql", "sqlquery/mysql", "mongodb"} {
		if parsed.Receivers[id] == nil {
			t.Errorf("receiver %s missing", id)
		}
	}
	config := string(data)
	for _, want := range []string{
		"postgresql.server.info", "postgresql.queries.slow_running", "postgresql.locks.waiting", "postgresql.queries.slow_calls", "postgresql.deadlocks:",
		"mysql.server.info", "mysql.deadlocks", "mysql.db.size", "mysql.query.slow.count:",
		"mongodb.lock.deadlock.count:", "mongodb.lock.acquire.wait_count:", "server.port:",
		`password: "${env:PG_PASSWORD_ORDERS}"`,
	} {
		if !strings.Contains(config, want) {
			t.Errorf("config is missing %q", want)
		}
	}
	if pgR != "postgresql, sqlquery/postgresql" || pgNR != "postgresql/orders, sqlquery/postgresql_orders" {
		t.Errorf("receiver ids: %q %q", pgR, pgNR)
	}
	// The wizard's localhost MongoDB has no login lines.
	if strings.Contains(mongoReceiverBlock("mongodb", "localhost:27017", "", ""), "username") {
		t.Error("mongo block without a user still has a username")
	}
}

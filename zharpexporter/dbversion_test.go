package zharpexporter

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestMongoVersionStampedAfterLookup(t *testing.T) {
	var asked atomic.Int32
	m := &mongoVersions{entries: map[string]*mongoVersionEntry{}, ask: func(_ context.Context, endpoint string) (string, error) {
		asked.Add(1)
		if endpoint != "db.local:27018" {
			t.Errorf("asked %s", endpoint)
		}
		return "7.0.12", nil
	}}
	points := func() []metricPoint {
		return []metricPoint{
			{Name: "mongodb.connection.count", Attributes: map[string]any{"server.address": "db.local", "server.port": int64(27018)}},
			{Name: "redis.uptime", Attributes: map[string]any{"server.address": "db.local"}},
		}
	}
	first := points()
	m.stamp(first, time.Now())
	if _, ok := first[0].Attributes[mongoVersionAttribute]; ok {
		t.Fatal("stamped before the lookup answered")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		m.mu.Lock()
		done := m.entries["db.local:27018"].version != ""
		m.mu.Unlock()
		if done || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	second := points()
	m.stamp(second, time.Now())
	if second[0].Attributes[mongoVersionAttribute] != "7.0.12" {
		t.Errorf("version: %v", second[0].Attributes)
	}
	if _, ok := second[1].Attributes[mongoVersionAttribute]; ok {
		t.Error("stamped a non-MongoDB point")
	}
	if asked.Load() != 1 {
		t.Errorf("asked %d times within the hour", asked.Load())
	}
}

func TestMongoEndpointDefaultsPort(t *testing.T) {
	if got := mongoEndpoint(metricPoint{Name: "mongodb.uptime", Attributes: map[string]any{"server.address": "localhost"}}); got != "localhost:27017" {
		t.Errorf("got %q", got)
	}
	if got := mongoEndpoint(metricPoint{Name: "mongodb.uptime"}); got != "" {
		t.Errorf("got %q", got)
	}
}

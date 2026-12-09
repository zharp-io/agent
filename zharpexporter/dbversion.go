package zharpexporter

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// MongoDB's receiver doesn't report the server's version, so the Databases page had none. MongoDB
// answers buildInfo without a login, so the exporter asks each server it sees in the receiver's
// points (server.address and server.port, resource attributes) once an hour, in the background,
// and stamps the answer on that server's points as mongodb.version. A server that doesn't answer
// is left alone; nothing waits on it.

const (
	mongoVersionAttribute = "mongodb.version"
	mongoVersionEvery     = time.Hour
	mongoVersionTimeout   = 5 * time.Second
)

type mongoVersionEntry struct {
	version string
	at      time.Time
	asking  bool
}

type mongoVersions struct {
	mu      sync.Mutex
	entries map[string]*mongoVersionEntry
	ask     func(ctx context.Context, endpoint string) (string, error)
}

var mongoVersionCache = &mongoVersions{entries: map[string]*mongoVersionEntry{}, ask: mongoBuildInfo}

// mongoEndpoint is where a mongodb.* point came from, or "" for other points.
func mongoEndpoint(p metricPoint) string {
	if !strings.HasPrefix(p.Name, "mongodb.") {
		return ""
	}
	host, _ := p.Attributes["server.address"].(string)
	if host == "" {
		return ""
	}
	port := "27017"
	switch v := p.Attributes["server.port"].(type) {
	case int64:
		port = fmt.Sprint(v)
	case float64:
		port = fmt.Sprint(int64(v))
	case string:
		if v != "" {
			port = v
		}
	}
	return net.JoinHostPort(host, port)
}

// stamp adds the version it knows to each MongoDB point and starts a lookup for servers it
// doesn't (or last asked over an hour ago).
func (m *mongoVersions) stamp(points []metricPoint, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range points {
		endpoint := mongoEndpoint(points[i])
		if endpoint == "" {
			continue
		}
		e := m.entries[endpoint]
		if e == nil {
			e = &mongoVersionEntry{}
			m.entries[endpoint] = e
		}
		if !e.asking && (e.at.IsZero() || now.Sub(e.at) >= mongoVersionEvery) {
			e.asking = true
			go m.lookup(endpoint)
		}
		if e.version != "" {
			points[i].Attributes[mongoVersionAttribute] = e.version
		}
	}
}

func (m *mongoVersions) lookup(endpoint string) {
	ctx, cancel := context.WithTimeout(context.Background(), mongoVersionTimeout+time.Second)
	defer cancel()
	version, err := m.ask(ctx, endpoint)
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.entries[endpoint]
	e.asking = false
	e.at = time.Now()
	if err == nil && version != "" {
		e.version = version
	}
}

// mongoBuildInfo runs buildInfo (allowed before login) against one server, directly.
func mongoBuildInfo(ctx context.Context, endpoint string) (string, error) {
	client, err := mongo.Connect(options.Client().
		ApplyURI("mongodb://" + endpoint + "/?directConnection=true").
		SetConnectTimeout(mongoVersionTimeout).
		SetServerSelectionTimeout(mongoVersionTimeout))
	if err != nil {
		return "", err
	}
	defer client.Disconnect(context.Background())
	var info bson.M
	if err := client.Database("admin").RunCommand(ctx, bson.D{{Key: "buildInfo", Value: 1}}).Decode(&info); err != nil {
		return "", err
	}
	v, _ := info["version"].(string)
	if len(v) > 40 {
		v = v[:40]
	}
	return v, nil
}

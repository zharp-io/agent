package zharpexporter

import (
	"context"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "github.com/lib/pq"
	"github.com/redis/go-redis/v9"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// runDatabase connects, runs the health query and reads the server's own connection and
// replication figures, as Zharp's own database checks do. The figures are best effort: a
// read-only user that may not see them still gets an UP for a working query.
func runDatabase(ctx context.Context, s dbSpec, timeout time.Duration) checkResult {
	ctx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
	defer cancel()
	switch s.Engine {
	case "postgres":
		mode := s.SSLMode
		if mode == "" || mode == "prefer" || mode == "allow" {
			// lib/pq has no "prefer": TLS first, plain if the server doesn't offer it.
			r := sqlCheck(ctx, "postgres", postgresDSN(s, "require", timeout), s, postgresStats)
			if r.Status == "UP" || !strings.Contains(r.Message, "SSL is not enabled") {
				return r
			}
			mode = "disable"
		}
		return sqlCheck(ctx, "postgres", postgresDSN(s, mode, timeout), s, postgresStats)
	case "mysql":
		return sqlCheck(ctx, "mysql", mysqlDSN(s, timeout), s, mysqlStats)
	case "redis":
		return redisCheck(ctx, s, timeout)
	case "mongodb":
		return mongoCheck(ctx, s, timeout)
	}
	return down("Unknown database engine " + s.Engine)
}

func postgresDSN(s dbSpec, mode string, timeout time.Duration) string {
	q := url.Values{}
	q.Set("sslmode", mode)
	q.Set("connect_timeout", strconv.Itoa(int(timeout.Seconds())+1))
	port := s.Port
	if port == 0 {
		port = 5432
	}
	db := s.Database
	if db == "" {
		db = "postgres"
	}
	u := url.URL{Scheme: "postgres", Host: net.JoinHostPort(s.Host, strconv.Itoa(port)), Path: "/" + db, RawQuery: q.Encode()}
	if s.User != "" {
		u.User = url.UserPassword(s.User, s.Password)
	}
	return u.String()
}

func mysqlDSN(s dbSpec, timeout time.Duration) string {
	c := mysql.NewConfig()
	c.User, c.Passwd, c.Net, c.DBName = s.User, s.Password, "tcp", s.Database
	port := s.Port
	if port == 0 {
		port = 3306
	}
	c.Addr = net.JoinHostPort(s.Host, strconv.Itoa(port))
	c.Timeout, c.ReadTimeout = timeout, timeout
	switch s.SSLMode {
	case "require", "verify-ca", "verify-full":
		c.TLSConfig = "skip-verify"
		if s.SSLMode != "require" {
			c.TLSConfig = "true"
		}
	case "prefer", "":
		c.TLSConfig = "preferred"
	}
	return c.FormatDSN()
}

type statsFunc func(ctx context.Context, db *sql.DB, data map[string]any)

func sqlCheck(ctx context.Context, driver, dsn string, s dbSpec, stats statsFunc) checkResult {
	start := time.Now()
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return down(err.Error())
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		return down("Couldn't connect: " + err.Error())
	}
	query := s.Query
	if strings.TrimSpace(query) == "" {
		query = "SELECT 1"
	}
	qctx := ctx
	if s.QueryTimeoutMs > 0 {
		var cancel context.CancelFunc
		qctx, cancel = context.WithTimeout(ctx, time.Duration(s.QueryTimeoutMs)*time.Millisecond)
		defer cancel()
	}
	rows, err := db.QueryContext(qctx, query)
	if err != nil {
		return down("The health query failed: " + err.Error())
	}
	count := 0
	for rows.Next() {
		count++
	}
	rows.Close()
	latency := float64(time.Since(start).Microseconds()) / 1000
	data := map[string]any{"rowCount": count}
	stats(ctx, db, data)
	return up(latency, data)
}

func postgresStats(ctx context.Context, db *sql.DB, data map[string]any) {
	var version string
	if db.QueryRowContext(ctx, "SHOW server_version").Scan(&version) == nil {
		data["version"] = "PostgreSQL " + strings.Fields(version)[0]
	}
	var active, max int
	if db.QueryRowContext(ctx, "SELECT count(*) FROM pg_stat_activity").Scan(&active) == nil &&
		db.QueryRowContext(ctx, "SELECT setting::int FROM pg_settings WHERE name = 'max_connections'").Scan(&max) == nil {
		connections(data, active, max)
	}
	var lag sql.NullFloat64
	if db.QueryRowContext(ctx, "SELECT CASE WHEN pg_is_in_recovery() THEN EXTRACT(EPOCH FROM now() - pg_last_xact_replay_timestamp()) END").Scan(&lag) == nil && lag.Valid {
		data["replicationLag"] = lag.Float64
	}
	// Read-only: a standby, or writes switched off for every session.
	var ro bool
	if db.QueryRowContext(ctx, "SELECT pg_is_in_recovery() OR current_setting('default_transaction_read_only') = 'on'").Scan(&ro) == nil {
		data["readOnly"] = ro
	}
}

func mysqlStats(ctx context.Context, db *sql.DB, data map[string]any) {
	var version string
	if db.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version) == nil {
		data["version"] = "MySQL " + version
	}
	var name string
	var active, max int
	if db.QueryRowContext(ctx, "SHOW STATUS LIKE 'Threads_connected'").Scan(&name, &active) == nil &&
		db.QueryRowContext(ctx, "SELECT @@max_connections").Scan(&max) == nil {
		connections(data, active, max)
	}
	// A replica's lag, from whichever spelling the server knows.
	for _, q := range []string{"SHOW REPLICA STATUS", "SHOW SLAVE STATUS"} {
		row, err := firstRow(ctx, db, q)
		if err != nil || row == nil {
			continue
		}
		for _, k := range []string{"Seconds_Behind_Source", "Seconds_Behind_Master"} {
			if v, ok := row[k]; ok && v != "" {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					data["replicationLag"] = f
				}
			}
		}
		break
	}
	// Read-only: read_only or super_read_only (MariaDB has only the first).
	var ro int
	if db.QueryRowContext(ctx, "SELECT @@global.read_only OR @@global.super_read_only").Scan(&ro) == nil ||
		db.QueryRowContext(ctx, "SELECT @@global.read_only").Scan(&ro) == nil {
		data["readOnly"] = ro != 0
	}
}

func firstRow(ctx context.Context, db *sql.DB, q string) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	if !rows.Next() {
		return nil, nil
	}
	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for i, c := range cols {
		out[c] = string(vals[i])
	}
	return out, nil
}

func connections(data map[string]any, active, max int) {
	data["activeConnections"], data["maxConnections"] = active, max
	if max > 0 {
		data["connectionUsage"] = float64(active) / float64(max) * 100
	}
}

func redisCheck(ctx context.Context, s dbSpec, timeout time.Duration) checkResult {
	port := s.Port
	if port == 0 {
		port = 6379
	}
	opt := &redis.Options{
		Addr: net.JoinHostPort(s.Host, strconv.Itoa(port)), Username: s.User, Password: s.Password,
		DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout, MaxRetries: -1,
	}
	if s.SSLMode == "require" || s.SSLMode == "verify-ca" || s.SSLMode == "verify-full" {
		opt.TLSConfig = &tls.Config{ServerName: s.Host, InsecureSkipVerify: s.SSLMode == "require"}
	}
	client := redis.NewClient(opt)
	defer client.Close()
	start := time.Now()
	if err := client.Ping(ctx).Err(); err != nil {
		return down("Couldn't connect: " + err.Error())
	}
	data := map[string]any{}
	if q := strings.Fields(s.Query); len(q) > 0 && !strings.EqualFold(q[0], "PING") {
		args := make([]any, len(q))
		for i, a := range q {
			args[i] = a
		}
		if err := client.Do(ctx, args...).Err(); err != nil && err != redis.Nil {
			return down("The health command failed: " + err.Error())
		}
	}
	latency := float64(time.Since(start).Microseconds()) / 1000
	if info, err := client.Info(ctx, "server", "clients", "replication").Result(); err == nil {
		fields := infoFields(info)
		// A replica takes no writes.
		if role := strings.TrimSpace(fields["role"]); role != "" {
			data["readOnly"] = role == "slave" || role == "replica"
		}
		if v := fields["redis_version"]; v != "" {
			data["version"] = "Redis " + v
		}
		active, _ := strconv.Atoi(fields["connected_clients"])
		if max, err := client.ConfigGet(ctx, "maxclients").Result(); err == nil {
			if m, err := strconv.Atoi(max["maxclients"]); err == nil {
				connections(data, active, m)
			}
		}
	}
	return up(latency, data)
}

func infoFields(info string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(info, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
			out[k] = v
		}
	}
	return out
}

func mongoCheck(ctx context.Context, s dbSpec, timeout time.Duration) checkResult {
	if s.URL == "" {
		return down("No connection string")
	}
	start := time.Now()
	client, err := mongo.Connect(options.Client().ApplyURI(s.URL).SetConnectTimeout(timeout).SetServerSelectionTimeout(timeout))
	if err != nil {
		return down("Couldn't connect: " + err.Error())
	}
	defer client.Disconnect(context.Background())
	if err := client.Ping(ctx, nil); err != nil {
		return down("Couldn't connect: " + err.Error())
	}
	latency := float64(time.Since(start).Microseconds()) / 1000
	data := map[string]any{}
	var status bson.M
	if client.Database("admin").RunCommand(ctx, bson.D{{Key: "serverStatus", Value: 1}}).Decode(&status) == nil {
		if v, ok := status["version"].(string); ok {
			data["version"] = "MongoDB " + v
		}
		if c, ok := status["connections"].(bson.M); ok {
			cur, avail := toInt(c["current"]), toInt(c["available"])
			connections(data, cur, cur+avail)
		}
	}
	// Read-only: a replica set member that isn't the writable primary.
	var hello bson.M
	if client.Database("admin").RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&hello) == nil {
		_, inSet := hello["setName"]
		writable, _ := hello["isWritablePrimary"].(bool)
		data["readOnly"] = inSet && !writable
	}
	return up(latency, data)
}

func toInt(v any) int {
	switch n := v.(type) {
	case int32:
		return int(n)
	case int64:
		return int(n)
	case float64:
		return int(n)
	case int:
		return n
	}
	s := fmt.Sprint(v)
	i, _ := strconv.Atoi(s)
	return i
}

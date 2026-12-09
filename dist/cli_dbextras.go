package main

import (
	"fmt"
	"strings"
)

// What the agent reads from each database beyond its receiver's defaults, so the Databases page
// has the same picture for every engine: the version and the user the agent reads as, slow
// queries, lock waits and deadlocks, and the size.
//
//   - PostgreSQL: the postgresql receiver (deadlocks turned on) plus a small sqlquery receiver:
//     version and current_user; statements running longer than a second right now and backends
//     waiting on a lock (pg_stat_activity); and, when pg_stat_statements is installed, the running
//     total of calls of statements that take over a second on average (-1 when it isn't, so the
//     query never fails on a server without it). Everything needs only pg_monitor.
//   - MySQL / MariaDB: Slow_queries (the mysql receiver's mysql.query.slow.count, turned on), and in
//     the existing sqlquery receiver: version and CURRENT_USER(), InnoDB's lock_deadlocks counter and
//     the size of every table. All readable with PROCESS + SELECT.
//   - MongoDB: lock waits and deadlocks (optional receiver metrics, turned on) and the port as a
//     resource attribute, so the exporter can read the server's version (buildInfo).
//   - Redis: its receiver already stamps redis.version.

// postgresReceiversNamed is how every install path watches PostgreSQL: the receiver and its
// helper query, named like the receiver (`add postgres --name NAME`).
func postgresReceiversNamed(host, port, user, db, name string) (receivers, block string) {
	id, env := namedIDs("postgresql", "PG_PASSWORD", name)
	query := "sqlquery/postgresql"
	if name != "" {
		query = "sqlquery/postgresql_" + strings.ToLower(strings.TrimSpace(name))
	}
	if db == "" {
		db = "postgres"
	}
	block = fmt.Sprintf(`
  %[4]s:
    endpoint: %[1]s:%[2]s
    username: %[3]s
    password: "${env:%[5]s}"
    databases:
      - %[7]s
    collection_interval: 30s
    tls:
      insecure: true
    metrics:
      postgresql.deadlocks:
        enabled: true
  %[6]s:
    driver: postgres
    host: %[1]s
    port: %[2]s
    database: %[7]s
    username: %[3]s
    password: "${env:%[5]s}"
    additional_params:
      sslmode: disable
      connect_timeout: 10
    collection_interval: 30s
    queries:
%[8]s`, host, port, user, id, env, query, db, postgresQueries)
	return id + ", " + query, block
}

// postgresQueries are the helper receiver's queries (indented for the block above).
const postgresQueries = `      - sql: "SELECT current_setting('server_version') AS version, current_user AS db_user, 1 AS one"
        metrics:
          - metric_name: postgresql.server.info
            value_column: one
            attribute_columns: [version, db_user]
            data_type: gauge
            value_type: int
      - sql: "SELECT count(*) FILTER (WHERE state = 'active' AND query_start < now() - interval '1 second' AND pid <> pg_backend_pid()) AS slow, count(*) FILTER (WHERE wait_event_type = 'Lock') AS lock_waits FROM pg_stat_activity"
        metrics:
          - metric_name: postgresql.queries.slow_running
            value_column: slow
            data_type: gauge
            value_type: int
          - metric_name: postgresql.locks.waiting
            value_column: lock_waits
            data_type: gauge
            value_type: int
      - sql: "SELECT CASE WHEN to_regclass('pg_stat_statements') IS NULL THEN -1 ELSE (xpath('/row/n/text()', query_to_xml('SELECT coalesce(sum(calls), 0) AS n FROM pg_stat_statements WHERE mean_exec_time > 1000', false, true, '')))[1]::text::bigint END AS slow_calls"
        metrics:
          - metric_name: postgresql.queries.slow_calls
            value_column: slow_calls
            data_type: gauge
            value_type: int
`

// mysqlExtraQueries go into the MySQL helper receiver after max_connections (same indentation).
const mysqlExtraQueries = `      - sql: "SELECT VERSION() AS version, CURRENT_USER() AS db_user, 1 AS one"
        metrics:
          - metric_name: mysql.server.info
            value_column: one
            attribute_columns: [version, db_user]
            data_type: gauge
            value_type: int
      - sql: "SELECT COALESCE(SUM(COUNT), 0) AS deadlocks FROM information_schema.INNODB_METRICS WHERE NAME = 'lock_deadlocks'"
        metrics:
          - metric_name: mysql.deadlocks
            value_column: deadlocks
            data_type: gauge
            value_type: int
      - sql: "SELECT COALESCE(SUM(data_length + index_length), 0) AS size FROM information_schema.TABLES WHERE table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys')"
        metrics:
          - metric_name: mysql.db.size
            value_column: size
            data_type: gauge
            value_type: int
`

// mongoReceiverBlock is how every install path watches MongoDB. user "" leaves out the login
// (the setup wizard's localhost default).
func mongoReceiverBlock(id, endpoint, user, env string) string {
	login := ""
	if user != "" {
		login = fmt.Sprintf("    username: %s\n    password: \"${env:%s}\"\n", user, env)
	}
	return fmt.Sprintf(`
  %s:
    hosts:
      - endpoint: %s
%s    collection_interval: 30s
    tls:
      insecure: true
    resource_attributes:
      server.port:
        enabled: true
    metrics:
      mongodb.lock.acquire.wait_count:
        enabled: true
      mongodb.lock.deadlock.count:
        enabled: true
`, id, endpoint, login)
}

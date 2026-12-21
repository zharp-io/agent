{{/*
The cluster collector: one pod (a Deployment) that reads the databases and queue brokers listed
under cluster.databases and cluster.queues. A DaemonSet would read each of them once per node.

It writes the same receivers, pipelines and exporters as `zharp-collector add <engine>` does on a
server, so Zharp shows the same rows: the first entry of a kind is the engine's default receiver
("postgresql") in the metrics pipeline; every other entry has a name and gets its own receiver
("postgresql/orders"), pipeline and Zharp exporter that stamps zharp.database on what it sends.
dist/cluster_chart_test.go renders these templates and checks them against the agent's own.
*/}}

{{/* Whether the cluster collector runs: cluster.enabled true or false, or "auto" (on when anything is listed). */}}
{{- define "zharp-agent.cluster.enabled" -}}
{{- $c := .Values.cluster | default dict -}}
{{- $listed := false -}}
{{- range $group := list "databases" "queues" -}}
{{- range $kind, $entries := (get $c $group | default dict) -}}
{{- if $entries }}{{ $listed = true }}{{ end -}}
{{- end -}}
{{- end -}}
{{- $on := get $c "enabled" -}}
{{- if kindIs "bool" $on -}}
{{- if and $on (not $listed) -}}
{{- fail "cluster.enabled is true but nothing is listed under cluster.databases or cluster.queues." -}}
{{- end -}}
{{- if $on }}true{{ end -}}
{{- else if $listed -}}
true
{{- end -}}
{{- end }}

{{/* The server name the cluster collector reports as: one stable name, not the pod's. */}}
{{- define "zharp-agent.cluster.hostname" -}}
{{- $name := .Values.cluster.hostname | default (printf "%s-cluster" (.Values.clusterName | default (include "zharp-agent.fullname" .))) -}}
{{- $name = regexReplaceAll "[^a-z0-9-]+" (lower (toString $name)) "-" | trunc 63 | trimAll "-" -}}
{{- if not $name }}{{ fail "cluster.hostname must have letters or digits." }}{{ end -}}
{{- $name -}}
{{- end }}

{{- define "zharp-agent.cluster.fullname" -}}
{{- printf "%s-cluster" (include "zharp-agent.fullname" . | trunc 55 | trimSuffix "-") -}}
{{- end }}

{{- define "zharp-agent.cluster.selectorLabels" -}}
app.kubernetes.io/name: {{ include "zharp-agent.name" . }}-cluster
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: cluster-collector
{{- end }}

{{- define "zharp-agent.cluster.labels" -}}
{{ include "zharp-agent.cluster.selectorLabels" . }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end }}

{{/*
Every listed database and broker, as JSON {"sources": [...]}: its receiver ids, password
variable, zharp.database stamp, pipeline and exporter (empty for the unnamed default), and the
Secret its password comes from. Read with: include "zharp-agent.cluster.sources" . | fromJson
*/}}
{{- define "zharp-agent.cluster.sources" -}}
{{- $c := .Values.cluster | default dict -}}
{{- $kinds := list
  (dict "group" "databases" "key" "postgres" "type" "pg" "receiver" "postgresql" "env" "PG_PASSWORD" "stamp" "postgresql" "label" "PostgreSQL" "password" "required")
  (dict "group" "databases" "key" "mysql" "type" "mysql" "receiver" "mysql" "env" "MYSQL_PASSWORD" "stamp" "mysql" "label" "MySQL / MariaDB" "password" "required")
  (dict "group" "databases" "key" "redis" "type" "redis" "receiver" "redis" "env" "REDIS_PASSWORD" "stamp" "redis" "label" "Redis" "password" "optional")
  (dict "group" "databases" "key" "mongodb" "type" "mongo" "receiver" "mongodb" "env" "MONGO_PASSWORD" "stamp" "mongodb" "label" "MongoDB" "password" "optional")
  (dict "group" "queues" "key" "rabbitmq" "type" "rabbitmq" "receiver" "rabbitmq" "env" "RABBITMQ_PASSWORD" "stamp" "rabbitmq" "label" "RabbitMQ" "password" "required")
  (dict "group" "queues" "key" "kafka" "type" "kafka" "receiver" "kafka_metrics" "env" "KAFKA_PASSWORD" "stamp" "kafka" "label" "Kafka" "password" "sasl")
  (dict "group" "queues" "key" "nats" "type" "nats" "receiver" "zharp_nats" "env" "" "stamp" "nats" "label" "NATS" "password" "none")
-}}
{{- $out := list -}}
{{- $envs := list -}}
{{- range $k := $kinds -}}
{{- $where := printf "cluster.%s.%s" $k.group $k.key -}}
{{- $entries := get (get $c $k.group | default dict) $k.key | default list -}}
{{- if not (kindIs "slice" $entries) }}{{ fail (printf "%s must be a list." $where) }}{{ end -}}
{{- $names := list -}}
{{- range $i, $e := $entries -}}
{{- $at := printf "%s[%d]" $where $i -}}
{{- if not (kindIs "map" $e) }}{{ fail (printf "%s must be a map of settings." $at) }}{{ end -}}
{{- if hasKey $e "password" }}{{ fail (printf "%s: passwords come from a Secret, never from values. Set passwordSecret: {name: SECRET, key: KEY}." $at) }}{{ end -}}
{{- $name := lower (trim (toString (default "" (get $e "name")))) -}}
{{- if and (gt $i 0) (not $name) }}{{ fail (printf "%s needs a name: the first %s entry is the default one, every other entry is told apart by its name (1-40 letters, digits, '-' or '_')." $at $k.key) }}{{ end -}}
{{- if and $name (not (regexMatch "^[a-z0-9][a-z0-9_-]{0,39}$" $name)) }}{{ fail (printf "%s: name must be 1-40 letters, digits, '-' or '_' (got %q)." $at $name) }}{{ end -}}
{{- if has $name $names }}{{ fail (printf "%s: another %s entry is already named %q." $at $k.key $name) }}{{ end -}}
{{- $names = append $names $name -}}
{{- $id := $k.receiver -}}
{{- $env := $k.env -}}
{{- $stamp := "" -}}
{{- if $name -}}
{{- $id = printf "%s/%s" $k.receiver $name -}}
{{- if $env }}{{ $env = printf "%s_%s" $env (upper (replace "-" "_" $name)) }}{{ end -}}
{{- $stamp = printf "%s/%s" $k.stamp $name -}}
{{- end -}}
{{- $ids := list $id -}}
{{- $detail := "" -}}
{{- $s := dict "type" $k.type "key" $k.key "at" $at "id" $id "name" $name "stamp" $stamp "label" $k.label -}}
{{- /* The password: a Secret's key, in an environment variable the config reads as ${env:...}. */ -}}
{{- $secret := get $e "passwordSecret" -}}
{{- $user := toString (default "" (get $e "user")) -}}
{{- if eq $k.type "kafka" -}}
{{- $sasl := get $e "sasl" | default dict -}}
{{- $secret = get $sasl "passwordSecret" -}}
{{- $user = toString (default "" (get $sasl "user")) -}}
{{- if and $sasl (or (not $user) (not $secret)) }}{{ fail (printf "%s.sasl needs user and passwordSecret." $at) }}{{ end -}}
{{- $mech := upper (toString (default "PLAIN" (get $sasl "mechanism"))) -}}
{{- if not (has $mech (list "PLAIN" "SCRAM-SHA-256" "SCRAM-SHA-512")) }}{{ fail (printf "%s.sasl.mechanism must be PLAIN, SCRAM-SHA-256 or SCRAM-SHA-512 (got %q)." $at $mech) }}{{ end -}}
{{- $_ := set $s "mechanism" $mech -}}
{{- $_ := set $s "user" $user -}}
{{- $_ := set $s "tls" (eq (toString (default false (get $e "tls"))) "true") -}}
{{- $brokers := get $e "brokers" | default list -}}
{{- if kindIs "string" $brokers }}{{ $brokers = splitList "," $brokers }}{{ end -}}
{{- $list := list -}}
{{- range $b := $brokers -}}
{{- $b = trim (toString $b) -}}
{{- if $b -}}
{{- if not (regexMatch "^[^\\s,]+:[0-9]+$" $b) }}{{ fail (printf "%s.brokers takes HOST:PORT addresses (got %q)." $at $b) }}{{ end -}}
{{- $list = append $list $b -}}
{{- end -}}
{{- end -}}
{{- if not $list }}{{ fail (printf "%s.brokers is required: the brokers' HOST:PORT addresses." $at) }}{{ end -}}
{{- $_ := set $s "brokers" $list -}}
{{- $detail = join ", " $list -}}
{{- end -}}
{{- if and (eq $k.password "required") (not $secret) }}{{ fail (printf "%s.passwordSecret is required: {name: SECRET, key: KEY} of a Secret in this namespace holding the monitoring user's password." $at) }}{{ end -}}
{{- if and (eq $k.password "none") $secret }}{{ fail (printf "%s: %s's monitoring port has no login; leave passwordSecret out." $at $k.label) }}{{ end -}}
{{- if $secret -}}
{{- if not (kindIs "map" $secret) }}{{ fail (printf "%s.passwordSecret must be {name: SECRET, key: KEY}." $at) }}{{ end -}}
{{- $secretName := toString (default "" (get $secret "name")) -}}
{{- if not $secretName }}{{ fail (printf "%s.passwordSecret.name is required." $at) }}{{ end -}}
{{- if has $env $envs }}{{ fail (printf "%s: its name gives the same password variable (%s) as another %s entry; pick another name." $at $env $k.key) }}{{ end -}}
{{- $envs = append $envs $env -}}
{{- $_ := set $s "env" $env -}}
{{- $_ := set $s "secretName" $secretName -}}
{{- $_ := set $s "secretKey" (toString (default "password" (get $secret "key"))) -}}
{{- end -}}
{{- if or (eq $k.type "pg") (eq $k.type "mysql") -}}
{{- $host := trim (toString (default "" (get $e "host"))) -}}
{{- if not $host }}{{ fail (printf "%s.host is required: the database's address as the cluster sees it (a Service name, e.g. postgres.db.svc)." $at) }}{{ end -}}
{{- $port := toString (default (ternary 5432 3306 (eq $k.type "pg")) (get $e "port")) -}}
{{- if not (regexMatch "^[0-9]+$" $port) }}{{ fail (printf "%s.port must be a number (got %q)." $at $port) }}{{ end -}}
{{- $_ := set $s "host" $host -}}
{{- $_ := set $s "port" $port -}}
{{- $_ := set $s "user" ($user | default "zharp_monitor") -}}
{{- $detail = printf "%s:%s" $host $port -}}
{{- $query := printf "sqlquery/%s" $k.receiver -}}
{{- if $name }}{{ $query = printf "sqlquery/%s_%s" $k.receiver $name }}{{ end -}}
{{- $_ := set $s "query" $query -}}
{{- $ids = append $ids $query -}}
{{- if eq $k.type "pg" -}}
{{- $_ := set $s "database" (toString (default "postgres" (get $e "database"))) -}}
{{- $detail = printf "%s/%s" $detail $s.database -}}
{{- end -}}
{{- end -}}
{{- if or (eq $k.type "redis") (eq $k.type "mongo") -}}
{{- $ep := trim (toString (default "" (get $e "endpoint"))) -}}
{{- if not $ep }}{{ fail (printf "%s.endpoint is required: HOST:PORT as the cluster sees it (e.g. %s)." $at (ternary "redis.cache.svc:6379" "mongodb.db.svc:27017" (eq $k.type "redis"))) }}{{ end -}}
{{- $_ := set $s "endpoint" $ep -}}
{{- $detail = $ep -}}
{{- end -}}
{{- if eq $k.type "redis" -}}
{{- $jq := "zharp_jobqueues" -}}
{{- if $name }}{{ $jq = printf "zharp_jobqueues/%s" $name }}{{ end -}}
{{- $_ := set $s "jobqueues" $jq -}}
{{- $ids = append $ids $jq -}}
{{- end -}}
{{- if eq $k.type "mongo" -}}
{{- if and $user (not $secret) }}{{ fail (printf "%s: user needs passwordSecret." $at) }}{{ end -}}
{{- if and $secret (not $user) }}{{ $user = "zharp_monitor" }}{{ end -}}
{{- $_ := set $s "user" $user -}}
{{- end -}}
{{- if or (eq $k.type "rabbitmq") (eq $k.type "nats") -}}
{{- $ep := trimSuffix "/" (trim (toString (default "" (get $e "endpoint")))) -}}
{{- if not $ep }}{{ fail (printf "%s.endpoint is required: the %s (e.g. %s)." $at (ternary "management API" "monitoring port" (eq $k.type "rabbitmq")) (ternary "http://rabbitmq.queues.svc:15672" "http://nats.queues.svc:8222" (eq $k.type "rabbitmq"))) }}{{ end -}}
{{- if not (contains "://" $ep) }}{{ $ep = printf "http://%s" $ep }}{{ end -}}
{{- $_ := set $s "endpoint" $ep -}}
{{- $_ := set $s "user" ($user | default "zharp_monitor") -}}
{{- $detail = $ep -}}
{{- end -}}
{{- if $stamp -}}
{{- $pipeline := replace "/" "_" $stamp -}}
{{- $_ := set $s "pipeline" (printf "metrics/%s" $pipeline) -}}
{{- $_ := set $s "exporter" (printf "zharp/%s" $pipeline) -}}
{{- end -}}
{{- $_ := set $s "ids" $ids -}}
{{- $_ := set $s "detail" $detail -}}
{{- $out = append $out $s -}}
{{- end -}}
{{- end -}}
{{- toJson (dict "sources" $out) -}}
{{- end }}

{{/* One source's receivers, as `zharp-collector add` writes them (dist/cli_add.go, cli_dbextras.go, cli_queues.go). */}}
{{- define "zharp-agent.cluster.receivers" -}}
{{- $s := . -}}
{{- $password := "" -}}
{{- if $s.env }}{{ $password = printf "${env:%s}" $s.env }}{{ end -}}
{{- if eq $s.type "pg" -}}
{{ $s.id }}:
  endpoint: {{ printf "%s:%s" $s.host $s.port | quote }}
  username: {{ $s.user | quote }}
  password: {{ $password | quote }}
  databases:
    - {{ $s.database | quote }}
  collection_interval: 30s
  tls:
    insecure: true
  metrics:
    postgresql.deadlocks:
      enabled: true
{{ $s.query }}:
  driver: postgres
  host: {{ $s.host | quote }}
  port: {{ $s.port }}
  database: {{ $s.database | quote }}
  username: {{ $s.user | quote }}
  password: {{ $password | quote }}
  additional_params:
    sslmode: disable
    connect_timeout: 10
  collection_interval: 30s
  queries:
{{ include "zharp-agent.cluster.postgresQueries" . | indent 4 }}
{{- else if eq $s.type "mysql" -}}
{{ $s.id }}:
  endpoint: {{ printf "%s:%s" $s.host $s.port | quote }}
  username: {{ $s.user | quote }}
  password: {{ $password | quote }}
  collection_interval: 30s
  metrics:
    mysql.connection.errors:
      enabled: true
    mysql.max_used_connections:
      enabled: true
    mysql.query.slow.count:
      enabled: true
{{ $s.query }}:
  driver: mysql
  datasource: {{ printf "%s:%s@tcp(%s:%s)/" $s.user $password $s.host $s.port | quote }}
  collection_interval: 30s
  queries:
    - sql: "SELECT @@max_connections AS max_connections"
      metrics:
        - metric_name: mysql.connection.max
          value_column: max_connections
          data_type: gauge
          value_type: int
{{ include "zharp-agent.cluster.mysqlQueries" . | indent 4 }}
{{- else if eq $s.type "redis" -}}
{{ $s.id }}:
  endpoint: {{ $s.endpoint | quote }}
  {{- if $password }}
  password: {{ $password | quote }}
  {{- end }}
  collection_interval: 30s
# Job queues kept in this Redis (BullMQ, Sidekiq, Celery, RQ); nothing when there are none.
{{ $s.jobqueues }}:
  endpoint: {{ $s.endpoint | quote }}
  {{- if $password }}
  password: {{ $password | quote }}
  {{- end }}
  collection_interval: 30s
{{- else if eq $s.type "mongo" -}}
{{ $s.id }}:
  hosts:
    - endpoint: {{ $s.endpoint | quote }}
  {{- if $s.user }}
  username: {{ $s.user | quote }}
  password: {{ $password | quote }}
  {{- end }}
  collection_interval: 30s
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
{{- else if eq $s.type "rabbitmq" -}}
{{ $s.id }}:
  endpoint: {{ $s.endpoint | quote }}
  username: {{ $s.user | quote }}
  password: {{ $password | quote }}
  collection_interval: 30s
{{- else if eq $s.type "kafka" -}}
{{ $s.id }}:
  brokers: [{{ range $i, $b := $s.brokers }}{{ if $i }}, {{ end }}{{ $b | quote }}{{ end }}]
  cluster_alias: {{ first $s.brokers | quote }}
  resource_attributes:
    kafka.cluster.alias:
      enabled: true
  scrapers: [brokers, topics, consumers]
  collection_interval: 30s
  {{- if $password }}
  auth:
    sasl:
      username: {{ $s.user | quote }}
      password: {{ $password | quote }}
      mechanism: {{ $s.mechanism }}
  {{- end }}
  {{- if $s.tls }}
  tls:
    insecure: false
  {{- end }}
{{- else if eq $s.type "nats" -}}
{{ $s.id }}:
  endpoint: {{ $s.endpoint | quote }}
  collection_interval: 30s
{{- end -}}
{{- end }}

{{/* The PostgreSQL helper receiver's queries: dist/cli_dbextras.go postgresQueries, word for word. */}}
{{- define "zharp-agent.cluster.postgresQueries" -}}
- sql: "SELECT current_setting('server_version') AS version, current_user AS db_user, 1 AS one"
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
{{- end }}

{{/* The MySQL helper receiver's queries after max_connections: dist/cli_dbextras.go mysqlExtraQueries. */}}
{{- define "zharp-agent.cluster.mysqlQueries" -}}
- sql: "SELECT VERSION() AS version, CURRENT_USER() AS db_user, 1 AS one"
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
{{- end }}

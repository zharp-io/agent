# zharp-agent Helm chart

The Zharp agent for Kubernetes, in two parts:

- **Node agents** (a DaemonSet, one pod per node): every container's logs, kubelet and node
  metrics, what's using each node, and an OTLP endpoint for your applications' traces and logs.
- **The cluster collector** (a Deployment, one pod for the whole cluster, off until you list
  something): your databases and queue brokers. They live once per cluster, so they're read once;
  a DaemonSet would count every queue once per node.

```sh
kubectl create namespace zharp-system
kubectl -n zharp-system create secret generic zharp-agent --from-literal=api-key=YOUR_API_KEY
helm install zharp-agent ./deploy/helm/zharp-agent -n zharp-system \
  --set existingSecret=zharp-agent --set clusterName=prod-eu
```

Every node-agent setting is described in [values.yaml](values.yaml).

## Databases and queues: the cluster collector

List PostgreSQL, MySQL / MariaDB, Redis, MongoDB, RabbitMQ, Kafka and NATS under
`cluster.databases` and `cluster.queues`. The chart then adds one Deployment
(`<release>-cluster`) with a ConfigMap holding its collector config. It reads each database and
broker with the same receivers `zharp-collector add <engine>` sets up on a server, so Zharp shows
the same rows: queues, consumers and lag for brokers; connections, slow queries, locks and size
for databases; the BullMQ, Sidekiq, Celery and RQ queues kept in every Redis.

In Zharp it is one server, named by `cluster.hostname` (default `<clusterName>-cluster`, or
`<release>-cluster` without a `clusterName`). The pod's hostname is set to that name, so the
server stays the same whichever node the pod lands on and however often it restarts. Its
heartbeat lists everything it reads, each shown as collecting.

### Example: RabbitMQ and PostgreSQL

Create a monitoring user in each, and a Secret with its password in the agent's namespace.
Passwords only ever come from Secrets: the chart refuses a `password` in values.

```sh
# RabbitMQ: a user tagged monitoring, reading the vhosts to watch
rabbitmqctl add_user zharp_monitor 'S3cret'
rabbitmqctl set_user_tags zharp_monitor monitoring
rabbitmqctl set_permissions -p / zharp_monitor '' '' '.*'

# PostgreSQL: CREATE USER zharp_monitor WITH PASSWORD 'S3cret'; GRANT pg_monitor TO zharp_monitor;

kubectl -n zharp-system create secret generic rabbitmq-monitor --from-literal=password='S3cret'
kubectl -n zharp-system create secret generic postgres-monitor --from-literal=password='S3cret'
```

```yaml
# my-values.yaml
cluster:
  databases:
    postgres:
      - host: postgres.db.svc.cluster.local
        port: 5432
        user: zharp_monitor
        database: app
        passwordSecret: {name: postgres-monitor, key: password}
  queues:
    rabbitmq:
      - endpoint: http://rabbitmq.queues.svc.cluster.local:15672
        user: zharp_monitor
        passwordSecret: {name: rabbitmq-monitor, key: password}
      # A second broker of the same kind needs a name: Zharp tells them apart by it.
      - name: events
        endpoint: http://events-rabbitmq.queues.svc.cluster.local:15672
        user: zharp_monitor
        passwordSecret: {name: events-rabbitmq-monitor, key: password}
```

```sh
helm upgrade zharp-agent ./deploy/helm/zharp-agent -n zharp-system --reuse-values -f my-values.yaml
kubectl -n zharp-system logs deployment/zharp-agent-cluster
```

### Values

| Value | |
| --- | --- |
| `cluster.enabled` | `auto` (default): on when anything is listed. `true` or `false` to say so outright. |
| `cluster.hostname` | The server name in Zharp. Lower-cased to a DNS label. |
| `cluster.databases.postgres[]` | `host` (required), `port` (5432), `user` (zharp_monitor), `database` (postgres), `passwordSecret` (required). Needs `pg_monitor`. |
| `cluster.databases.mysql[]` | `host` (required), `port` (3306), `user` (zharp_monitor), `passwordSecret` (required). Needs `PROCESS, REPLICATION CLIENT, SELECT`. |
| `cluster.databases.redis[]` | `endpoint` HOST:PORT (required), `passwordSecret` (when Redis has one). Its job queues are read with it. |
| `cluster.databases.mongodb[]` | `endpoint` HOST:PORT (required), `user` and `passwordSecret` (both or neither). |
| `cluster.queues.rabbitmq[]` | `endpoint`, the management API (required; `http://` is added when left out), `user` (zharp_monitor), `passwordSecret` (required). |
| `cluster.queues.kafka[]` | `brokers` HOST:PORT list (required), `sasl: {mechanism, user, passwordSecret}` (PLAIN, SCRAM-SHA-256 or SCRAM-SHA-512; leave out for PLAINTEXT), `tls` (false). |
| `cluster.queues.nats[]` | `endpoint`, the monitoring port (`nats-server -m 8222`; required). No login. |
| `cluster.resources`, `nodeSelector`, `tolerations`, `affinity`, `podAnnotations`, `podLabels`, `extraEnv` | For the cluster collector's pod. |

Every entry may set `name`. The first entry of a kind is the engine's default (like the first
`zharp-collector add` on a server); every other entry needs a name of 1-40 letters, digits, `-`
or `_`. A named entry gets its own receiver (`rabbitmq/events`), pipeline and exporter, which
stamps `zharp.database=rabbitmq/events` on everything it sends. `passwordSecret` is
`{name: SECRET, key: KEY}`; `key` defaults to `password`. Addresses are as the pod sees them,
usually a Service's DNS name. At least one entry must be left unnamed: it reports in the
main pipeline, which also sends the heartbeat.

The pod runs as a non-root user with a read-only filesystem, no host paths, no host network and
no Kubernetes API token; it needs only network access to the databases and brokers.

### Without Helm

`deploy/kubernetes/cluster` is this chart rendered with an example (one RabbitMQ, one PostgreSQL)
in `deploy/kubernetes/cluster/values.yaml`. Apply the node agents first, then:

```sh
kubectl apply -k deploy/kubernetes/cluster
```

Change `values.yaml` there and run `deploy/kubernetes/render.sh`, or edit
`zharp-agent-cluster.yaml` directly.

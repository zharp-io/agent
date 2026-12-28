# Zharp Collector

The **Zharp Collector** is an OpenTelemetry-based agent that ships logs and metrics from your servers and applications to the [Zharp](https://zharp.io) monitoring platform. It is a purpose-built distribution of the [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/), pre-packaged with receivers for log files, host metrics, Docker, and databases (PostgreSQL, MySQL, Redis, MongoDB).

---

## What it collects

| Source | What it sends |
|---|---|
| Log files (nginx, Apache, app logs, etc.) | Tailed log lines with parsed level and timestamp |
| Host | CPU, memory, disk, network, load |
| Docker | Per-container CPU, memory, and network metrics |
| PostgreSQL | Connections, commits, rollbacks, query latency, cache hit ratio |
| MySQL / MariaDB | Connections, queries, InnoDB buffer pool, table I/O |
| Redis | Memory, connected clients, keyspace hits/misses, command stats |
| MongoDB | Connections, operations, document counts, replication lag |
| Any OTLP app | Traces and logs via gRPC `127.0.0.1:4317` or HTTP `127.0.0.1:4318`, forwarded to Zharp Application Monitoring as OTLP |

---

## Installation

### Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/zharp-io/agent/main/install.sh | sudo bash
```

The installer:
1. Downloads the correct binary for your OS and architecture
2. Scans for running services (nginx, PostgreSQL, Docker, etc.)
3. Asks for your API key — get one at [zharp.io/settings/api-keys](https://zharp.io/settings/api-keys)
4. Walks you through configuring each detected service
5. Writes the config to `/etc/zharp-collector/config.yaml`
6. Installs and starts the collector as a system service (systemd on Linux, launchd on macOS)

Data appears in your Zharp dashboard within a minute.

**Useful commands after install:**

```bash
# Linux
sudo systemctl status zharp-collector
sudo journalctl -fu zharp-collector
sudo systemctl restart zharp-collector

# macOS
sudo launchctl list io.zharp.collector
sudo tail -f /var/log/zharp-collector.log
```

---

### Windows

Open PowerShell **as Administrator** and run:

```powershell
irm https://raw.githubusercontent.com/zharp-io/agent/main/setup.ps1 | iex
```

The script does the same as the Linux installer — detects running services, asks for your API key, generates the config, and installs the collector as a Windows Service that starts automatically on boot.

**Useful commands after install:**

```powershell
Get-Service ZharpCollector
Restart-Service ZharpCollector
Stop-Service ZharpCollector
```

> **Git Bash users:** you can also run the Linux one-liner — it detects Windows and automatically launches the PowerShell setup.

---

### Docker

The collector tails logs from **every container on the host** automatically — no per-service configuration needed.

```bash
cd deploy/docker
cp .env.example .env
# Edit .env and paste your API key
docker compose up -d
```

Every container's stdout/stderr appears in Zharp within seconds. Host metrics and per-container stats are also collected automatically.

**Send OTLP from your app containers:**

```yaml
environment:
  OTEL_EXPORTER_OTLP_ENDPOINT: http://zharp-collector:4317
```

---

### Docker Swarm

Runs one collector per Swarm node (global service) so every node's logs and metrics are covered.

```bash
# Store the config as a Swarm config object (run once on manager)
docker config create zharp_collector_config deploy/swarm/collector-config.yaml

# Deploy
ZHARP_API_KEY=your_api_key docker stack deploy -c deploy/swarm/docker-stack.yml zharp
```

To update the config after a change:

```bash
docker config rm zharp_collector_config
docker config create zharp_collector_config deploy/swarm/collector-config.yaml
docker service update --force zharp_collector
```

---

### Kubernetes / EKS / GKE / AKS

Runs as a **DaemonSet** — one pod per node, control plane included — collecting every container's logs (`/var/log/pods`, multi-line stack traces joined), kubelet node/pod/container metrics and node metrics, and receiving OTLP from your apps (traces and logs go on to Zharp's OTLP ingest, `<endpoint>/otlp`, tagged with the pod). Everything is tagged with pod, namespace, node and workload, and named by the `zharp.io/service`, `zharp.io/env`, `zharp.io/version` and `zharp.io/source` pod annotations (`zharp.io/logs: "false"` opts a pod out; `zharp.io/logs-exclude` and `zharp.io/logs-mask` add per-pod rules).

**Helm**

```bash
helm install zharp-agent deploy/helm/zharp-agent \
  --namespace zharp-system --create-namespace \
  --set apiKey=YOUR_API_KEY --set environment=production --set clusterName=prod-eu
```

See `deploy/helm/zharp-agent/values.yaml` for `existingSecret`, `endpoint`, logs/metrics/traces switches, `rules` (exclude, mask, built-in masks), tolerations and resources.

**Plain manifests** (rendered from the chart by `deploy/kubernetes/render.sh`)

```bash
kubectl create namespace zharp-system
kubectl -n zharp-system create secret generic zharp-agent --from-literal=api-key=YOUR_API_KEY
kubectl apply -k https://github.com/zharp-io/agent//deploy/kubernetes
```

To let Zharp run actions on the cluster (Restart deployment, Scale to 0, Delete pod), apply `deploy/kubernetes/actions` instead: the same manifests with `ZHARP_ACTIONS=1` and the RBAC those actions need (the chart's `actions.enabled=true`).

**Verify**

```bash
kubectl -n zharp-system get pods -l app.kubernetes.io/name=zharp-agent -o wide
kubectl -n zharp-system logs -l app.kubernetes.io/name=zharp-agent --follow
```

**Send OTLP from your application pods** (the Service keeps traffic on the pod's own node):

```yaml
env:
  - name: OTEL_EXPORTER_OTLP_ENDPOINT
    value: "http://zharp-agent.zharp-system.svc:4318"
```

---

### ECS on EC2

Runs as a **DAEMON** service — one task per EC2 instance — with access to the host Docker socket and container logs.

**1. Place the config on each EC2 instance** (via launch template User Data):

```bash
#!/bin/bash
mkdir -p /etc/zharp-collector
# paste the contents of deploy/docker/collector-config.yaml
cat > /etc/zharp-collector/config.yaml << 'EOF'
...
EOF
```

**2. Store your API key in Secrets Manager**

```bash
aws secretsmanager create-secret \
  --name zharp/api-key \
  --secret-string 'your_api_key_here'
```

**3. Register and deploy**

Each instance also needs the agent's config at `/etc/zharp-collector/config.yaml` — see [deploy/ecs/README.md](deploy/ecs/README.md) for a user-data snippet.

Edit `deploy/ecs/ec2-daemon-task.json` — replace `REGION` and `ACCOUNT_ID` — then:

```bash
aws ecs register-task-definition \
  --cli-input-json file://deploy/ecs/ec2-daemon-task.json

aws ecs create-service \
  --cluster YOUR_CLUSTER \
  --service-name zharp-collector \
  --task-definition zharp-collector \
  --scheduling-strategy DAEMON
```

> **Fargate / Lambda / Render / Railway / Vercel** — these platforms don't expose the host filesystem so the agent cannot be installed. Collect logs from these environments through the **Integrations** section in your Zharp dashboard instead.

---

## Applications (OpenTelemetry)

Every install receives OpenTelemetry from applications on the same host, on **127.0.0.1:4317** (gRPC) and **127.0.0.1:4318** (HTTP). Point a Zharp SDK or any OpenTelemetry SDK at it — no API key is needed in the app:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318
OTEL_SERVICE_NAME=checkout-api
```

The collector forwards traces and logs unchanged, as OTLP, to Zharp's OTLP ingest (`<endpoint>/otlp`, `https://api.zharp.io/api/v1/otlp` on Zharp Cloud) with its own API key. It adds the host's `host.name` and `os.type` (never replacing what the app set), batches, gzips, and queues and retries while Zharp is unreachable. `service.name` picks the application in Zharp; a new one shows up as a discovered app.

The ports are bound to localhost because traces carry URLs, queries and error messages. The collector's own sources — log files, containers, the journal, metrics — are unaffected and still go to the Logs and Infrastructure pages.

**Turning it off:** install with `--no-otlp` (or `ZHARP_NO_OTLP=1`, also read by `setup.ps1`). That's noted at the top of the config so `update` doesn't add it back. On an existing install, remove the `otlp` receiver and the `traces/otlp` and `logs/otlp` pipelines from `config.yaml`, add the line ``## OTLP receiver left out (--no-otlp); `zharp-collector update` keeps it out.`` at the top, and restart the service.

The `zharp` exporter carries only the collector's own logs and metrics (to `/agent/*`); it no longer sends traces. The Helm chart, the Kubernetes manifests, the Docker and Swarm configs and the serverless `sidecar` all forward applications' OTLP the same way, through `otlp_http/zharp`.

**Updating from an older version:** `zharp-collector update` adds the receiver, the `otlp_http/zharp` exporter and the two pipelines. Any pipeline that still sends traces through the `zharp` exporter is removed (or, if it also exports elsewhere, just loses `zharp`), and a `zharp` logs pipeline that reads `otlp` loses that receiver — `traces/otlp` and `logs/otlp` take over. Changes beyond the old generated `traces` pipeline are listed in the summary. Kubernetes: `helm upgrade` (or re-apply the manifests); sidecars pick up the new config on their next start.

---

## Actions

Off until someone with root turns them on (`sudo zharp-collector actions enable`; on Windows in an elevated PowerShell) and an Admin allows them in Zharp. People can then restart a container or a service, block IPs and so on from Zharp, plus the custom actions in `/etc/zharp/actions.yaml` (`%ProgramData%\Zharp\actions.yaml` on Windows). The agent checks every request itself and keeps its own record in `/var/log/zharp/actions.log`.

### Letting one action run without asking

From 1.14.0. Normally a run Zharp suggests waits for an Owner or Admin. A server can let a few run without waiting. Both sides have to agree: this file lists them, and an Owner or Admin turns a rule on in Zharp.

```yaml
# /etc/zharp/actions.yaml
actions: []                      # custom actions, if you have any
unattended:
  - action: restart-container
    targets: ["checkout-worker"]
    max_per_hour: 1              # or max_per_day; with both, both hold
```

- **Which actions:** `restart-*`, `start-container`, `start-service` and `delete-pod`. This is fixed in the agent. Reboot, isolate, block IPs, stop, kill and scale to 0 always need a person, and so does a custom action with `approval: admins` or `second-person`, or one that takes values.
- **Targets** are exact names: a container, a service, `<namespace>/<name>` for Kubernetes, or `server` for a custom action that acts on the server. No wildcards.
- **Limits** are for the whole entry and counted by the agent, over the last 60 minutes or 24 hours. The count survives a restart. On Kubernetes each node's agent counts its own runs.
- **Mistakes:** an entry with an unknown field, no limit or no target is left out, and Zharp shows why. The others still count.
- **On Linux** the list counts only while root owns the file and nobody else can write to it (`sudo chown root:root`, `sudo chmod 644`).
- **Update first.** Agents before 1.14.0 refuse these runs. They also don't know `unattended:` and ignore the whole file while it is there, custom actions included.
- If the file is a plain list of actions (`- id: ...`), put that list under `actions:` before adding `unattended:`.

Each of these runs is in `actions.log` with the rule's id and who set it, whether it ran or was refused.

---

## Updating

One command updates the collector and picks up whatever the new version can detect, without touching what is already set up:

```bash
sudo zharp-collector update            # Linux / macOS (from 1.8.0)
zharp-collector update                 # Windows, in an elevated PowerShell
```

It downloads the latest release for your OS and architecture, swaps the binary in place, then has the **new** binary scan the server the way `install` does (services and databases, Docker containers, the systemd journal, PM2, nginx/Apache/syslog files) and add only what isn't configured yet:

- Nothing already configured is removed or changed — receivers, processors, exporters, log rules, secrets, the API key and the endpoint stay as they are; pipelines only gain new receivers.
- A database it finds but can't read without a password is listed as **needs setup**, with the `zharp-collector add …` command to finish it.
- Sources you skipped in the guided install stay skipped, and `--no-app-logs` (or `ZHARP_NO_APP_LOGS=1`) keeps application logs out. Installs made with `--no-app-logs` remember it.
- `config.yaml`, the secrets file and `inventory.json` are backed up to `<file>.bak-<timestamp>` before anything is written. The new config is validated by the collector itself; if it's rejected, the backups are put back. If the new binary can't load the existing config at all, the previous binary is put back too.
- The service is restarted only when the binary or the config changed. At the end you get a summary: `Updated 1.7.0 → 1.8.0`, what was added, what was already there and what still needs setup.

| Flag | |
|---|---|
| `--check` | Show the installed and latest versions and what an update would add; change nothing |
| `--version vX.Y.Z` | Install that release instead of the latest |
| `--no-app-logs` | Don't add Docker container, journal or PM2 logs |

Already on the latest version? `update` skips the download and still adds anything newly found — run it again after starting a new service.

**Servers on 1.7.0 or older** (no `update` command yet): re-run the installer. When `/etc/zharp-collector/config.yaml` exists it updates instead of installing — it replaces the binary, runs the same merge and restarts the service; no API key is needed and any `--api-key` given is not used:

```bash
curl -fsSL https://raw.githubusercontent.com/zharp-io/agent/main/install.sh | sudo bash
```

On Windows, `setup.ps1` does the same when `C:\ProgramData\zharp-collector\config.yaml` exists:

```powershell
irm https://raw.githubusercontent.com/zharp-io/agent/main/setup.ps1 | iex
```

---

## Database monitoring

Database receivers are configured automatically when you run `install.sh` or `setup.ps1` and select a database. To add one manually, edit `/etc/zharp-collector/config.yaml`:

### PostgreSQL

```yaml
receivers:
  postgresql:
    endpoint: localhost:5432
    username: zharp_monitor
    password: "${env:PG_PASSWORD}"
    databases:
      - myapp_db
    collection_interval: 30s
    tls:
      insecure: true
```

Required database user:

```sql
CREATE USER zharp_monitor WITH PASSWORD 'your_password';
GRANT pg_monitor TO zharp_monitor;
```

### MySQL / MariaDB

```yaml
receivers:
  mysql:
    endpoint: localhost:3306
    username: zharp_monitor
    password: "${env:MYSQL_PASSWORD}"
    collection_interval: 30s
```

Required database user:

```sql
CREATE USER 'zharp_monitor'@'localhost' IDENTIFIED BY 'your_password';
GRANT PROCESS, REPLICATION CLIENT, SELECT ON *.* TO 'zharp_monitor'@'localhost';
FLUSH PRIVILEGES;
```

### Redis

```yaml
receivers:
  redis:
    endpoint: localhost:6379
    password: "${env:REDIS_PASSWORD}"
    collection_interval: 30s
```

### MongoDB

```yaml
receivers:
  mongodb:
    hosts:
      - endpoint: localhost:27017
    username: zharp_monitor
    password: "${env:MONGO_PASSWORD}"
    collection_interval: 30s
    tls:
      insecure: true
```

Required MongoDB user:

```javascript
db.createUser({
  user: "zharp_monitor",
  pwd: "your_password",
  roles: [{ role: "clusterMonitor", db: "admin" }]
})
```

---

## Secrets

Never hard-code credentials in the config file. Reference them as environment variables:

```yaml
exporters:
  zharp:
    api_key: "${env:ZHARP_API_KEY}"
```

**Linux** — secrets live in `/etc/zharp-collector/env` (chmod 600, written by the installer):

```
ZHARP_API_KEY=zh_...
PG_PASSWORD=...
```

**macOS** — same file, referenced via the launchd plist `EnvironmentVariables`.

**Windows** — stored in the Windows Service registry key (`HKLM:\SYSTEM\CurrentControlSet\Services\ZharpCollector\Environment`), set automatically by `setup.ps1`.

After editing the config or secrets, restart the service:

```bash
# Linux
sudo systemctl restart zharp-collector

# macOS
sudo launchctl unload /Library/LaunchDaemons/io.zharp.collector.plist
sudo launchctl load -w /Library/LaunchDaemons/io.zharp.collector.plist

# Windows (PowerShell as Administrator)
Restart-Service ZharpCollector
```

---

## Health check

The collector exposes a health endpoint at `http://localhost:13133`:

```bash
curl http://localhost:13133
# {"status":"Server available","upSince":"...","uptime":"..."}
```

Use this for Docker health checks, Kubernetes readiness probes, or load balancer health checks.

---

## Building from source

Requirements: Go 1.22+

```bash
git clone https://github.com/zharp-io/agent.git
cd agent/dist
go build -o ../zharp-collector .
```

Cross-compile for Linux from any OS:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -ldflags="-s -w" -o ../zharp-collector-linux-amd64 .
```

---

## Support

- **Docs**: [zharp.io/docs](https://zharp.io/docs)
- **Issues**: [GitHub Issues](https://github.com/zharp-io/agent/issues)
- **Community**: [zharp.io/discord](https://zharp.io/discord)

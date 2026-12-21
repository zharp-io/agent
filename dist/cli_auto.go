package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

// autoPlan is what an unattended install sets up: everything it found that needs nothing
// from a person, and a note of everything that does.
type autoPlan struct {
	metricsReceivers []string
	receiverBlocks   []string
	logSources       []LogSource
	logReceivers     []LogReceiver // application logs: containers, journal, PM2
	envVars          map[string]string
	hasDocker        bool
	tracing          bool
	inventory        []InventoryItem
}

// planAutomatic turns what detectServices found into a working config without asking anything.
//
// The rule is the one Datadog's agent follows: collect whatever can be collected with the
// defaults, and leave anything that needs a secret for the dashboard to ask about. Log files are
// tailed where they exist, Docker is read from its socket, Redis is read when it answers without
// a password, and application traces are accepted on localhost. PostgreSQL, MySQL and MongoDB
// need a monitoring user, so they are reported as waiting rather than guessed at.
func planAutomatic(detected []ServiceOption) autoPlan {
	return planAutomaticWith(detected, true)
}

// planAutomaticWith is planAutomatic with application logs (containers, journal, PM2) on or off.
func planAutomaticWith(detected []ServiceOption, appLogs bool) autoPlan {
	p := autoPlan{
		metricsReceivers: []string{"hostmetrics"},
		envVars:          map[string]string{},
		tracing:          true,
		inventory: []InventoryItem{
			{Type: "host", Label: "Host metrics", Status: invCollecting, Detail: "CPU, memory, filesystems, network, load and uptime"},
			apmInventoryItem(),
		},
	}

	syslogFound, journal := false, false
	for _, s := range detected {
		if isAppLogType(s.Type) && !appLogs {
			continue
		}
		switch s.Type {
		case "nginx_log":
			p.addLogs(s.Type, "nginx logs", "nginx", existing(nginxLogPaths()...))
		case "apache_log":
			p.addLogs(s.Type, "Apache logs", "apache", existing(
				"/var/log/apache2/access.log", "/var/log/apache2/error.log",
				"/var/log/httpd/access_log", "/var/log/httpd/error_log"))
		case "syslog":
			// Added after the loop: which files depends on whether the journal is read.
			syslogFound = true
		case "docker_logs":
			p.logReceivers = append(p.logReceivers, dockerLogsReceiver())
			p.hasDocker = true
			p.inventory = append(p.inventory, InventoryItem{Type: s.Type, Label: "Docker container logs", Status: invCollecting, Detail: s.Detail})
		case "journald":
			journal = true
			p.logReceivers = append(p.logReceivers, journaldReceiver())
			p.inventory = append(p.inventory, InventoryItem{Type: s.Type, Label: "Service logs (journal)", Status: invCollecting, Detail: "systemd services; operating-system units left out"})
		case "pm2":
			o := planPM2(pm2DirsFn(), pm2CustomAppsFn())
			if len(o.granted) > 0 || len(o.apps) > 0 {
				p.logReceivers = append(p.logReceivers, pm2ReceiverWith(dirPaths(o.granted), o.apps))
			}
			p.inventory = append(p.inventory, pm2Inventory(o)...)
		case "iis_log":
			// IIS writes one folder per site under LogFiles; the glob picks up every one of them.
			p.addLogs(s.Type, "IIS logs", "iis", []string{`C:\inetpub\logs\LogFiles\**\*.log`})
		case "docker":
			p.metricsReceivers = append(p.metricsReceivers, dockerReceiverIDs)
			p.receiverBlocks = append(p.receiverBlocks, dockerReceiverBlocks())
			p.hasDocker = true
			p.inventory = append(p.inventory, InventoryItem{Type: s.Type, Label: "Docker", Status: invCollecting, Detail: "Container CPU, memory, network, state and restarts"})
		case "redis":
			switch redisProbe("localhost:6379") {
			case redisOpen:
				p.metricsReceivers = append(p.metricsReceivers, "redis")
				p.receiverBlocks = append(p.receiverBlocks, "\n  redis:\n    endpoint: localhost:6379\n    collection_interval: 30s\n")
				p.inventory = append(p.inventory, InventoryItem{Type: s.Type, Label: "Redis", Status: invCollecting, Detail: "localhost:6379"})
			case redisNeedsPassword:
				p.inventory = append(p.inventory, InventoryItem{Type: s.Type, Label: "Redis", Status: invNeedsSetup, Detail: "Password required on localhost:6379"})
			}
			// Not answering at all: installed but not running, so there is nothing to report.
		case "pg":
			p.inventory = append(p.inventory, InventoryItem{Type: s.Type, Label: "PostgreSQL", Status: invNeedsSetup, Detail: "Needs a read-only monitoring user"})
		case "mysql":
			p.inventory = append(p.inventory, InventoryItem{Type: s.Type, Label: "MySQL / MariaDB", Status: invNeedsSetup, Detail: "Needs a read-only monitoring user"})
		case "mongo":
			p.inventory = append(p.inventory, InventoryItem{Type: s.Type, Label: "MongoDB", Status: invNeedsSetup, Detail: "Needs a read-only monitoring user"})
		case "rabbitmq":
			// Reading queues needs a user tagged "monitoring"; the dashboard shows the steps.
			if it, ok := rabbitmqInventory(rabbitmqProbeFn("localhost:15672", "localhost:5672")); ok {
				p.inventory = append(p.inventory, it)
			}
		case "kafka":
			// A PLAINTEXT listener on 9092 is read as it is; SASL, TLS or another port wait for
			// `add kafka` with the address and login.
			id, block, it := kafkaPlan(kafkaProbeFn("localhost:9092"))
			if id != "" {
				p.metricsReceivers = append(p.metricsReceivers, id)
				p.receiverBlocks = append(p.receiverBlocks, block)
			}
			p.inventory = append(p.inventory, it)
		case "nats":
			// The monitoring port has no login: read it when it's on.
			if id, block, it, ok := natsPlan(natsProbeFn("localhost:8222", "localhost:4222")); ok {
				if id != "" {
					p.metricsReceivers = append(p.metricsReceivers, id)
					p.receiverBlocks = append(p.receiverBlocks, block)
				}
				p.inventory = append(p.inventory, it)
			}
		}
	}
	if syslogFound {
		p.addSystemLogs(journal)
	}
	return p
}

// addLogs tails the paths that exist. A web server found by its binary may log somewhere else,
// so with nothing at the default paths it is reported as waiting instead of tailing nothing.
func (p *autoPlan) addLogs(svcType, label, name string, paths []string) {
	if len(paths) == 0 {
		p.inventory = append(p.inventory, InventoryItem{Type: svcType, Label: label, Status: invNeedsSetup, Detail: "No log files at the default location"})
		return
	}
	p.logSources = append(p.logSources, LogSource{Name: name, Paths: paths})
	p.inventory = append(p.inventory, InventoryItem{Type: svcType, Label: label, Status: invCollecting, Detail: strings.Join(paths, ", ")})
}

func nginxLogPaths() []string {
	switch runtime.GOOS {
	case "windows":
		return []string{`C:\nginx\logs\access.log`, `C:\nginx\logs\error.log`}
	case "darwin":
		return []string{"/usr/local/var/log/nginx/access.log", "/usr/local/var/log/nginx/error.log",
			"/opt/homebrew/var/log/nginx/access.log", "/opt/homebrew/var/log/nginx/error.log"}
	default:
		return []string{"/var/log/nginx/access.log", "/var/log/nginx/error.log"}
	}
}

func existing(paths ...string) []string {
	var out []string
	for _, p := range paths {
		if fileExists(p) {
			out = append(out, p)
		}
	}
	return out
}

// mysqlReceivers is how every install path watches MySQL. The mysql receiver reads SHOW GLOBAL
// STATUS, which has the connections in use but not the limit — max_connections is a server
// variable — so a one-line query reports it alongside, and the dashboard can show usage as a
// percentage. connection.errors carries Connection_errors_max_connections, the count of
// connections refused because the limit was hit. The receiver names come back comma-separated,
// ready for the metrics pipeline.
func mysqlReceivers(host, port, user string) (receivers, block string) {
	return mysqlReceiversNamed(host, port, user, "")
}

// mysqlReceiversNamed is mysqlReceivers for a named database (`add mysql --name NAME`): both
// receivers and the password variable carry the name, so they sit beside the default ones.
func mysqlReceiversNamed(host, port, user, name string) (receivers, block string) {
	id, env := namedIDs("mysql", "MYSQL_PASSWORD", name)
	query := "sqlquery/mysql"
	if name != "" {
		query = "sqlquery/mysql_" + strings.ToLower(strings.TrimSpace(name))
	}
	block = fmt.Sprintf(`
  %[4]s:
    endpoint: %[1]s:%[2]s
    username: %[3]s
    password: "${env:%[5]s}"
    collection_interval: 30s
    metrics:
      mysql.connection.errors:
        enabled: true
      mysql.max_used_connections:
        enabled: true
      mysql.query.slow.count:
        enabled: true
  %[6]s:
    driver: mysql
    datasource: "%[3]s:${env:%[5]s}@tcp(%[1]s:%[2]s)/"
    collection_interval: 30s
    queries:
      - sql: "SELECT @@max_connections AS max_connections"
        metrics:
          - metric_name: mysql.connection.max
            value_column: max_connections
            data_type: gauge
            value_type: int
%[7]s`, host, port, user, id, env, query, mysqlExtraQueries)
	return id + ", " + query, block
}

// rabbitmqProbeFn is swapped in tests.
var rabbitmqProbeFn = rabbitmqProbe

type redisState int

const (
	redisDown redisState = iota
	redisOpen
	redisNeedsPassword
)

// redisProbe sends PING and reads the first reply line: +PONG means it answers without a
// password, -NOAUTH means it wants one. Anything else is treated as not running.
func redisProbe(addr string) redisState {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return redisDown
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return redisDown
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return redisDown
	}
	switch {
	case strings.HasPrefix(line, "+PONG"):
		return redisOpen
	case strings.HasPrefix(line, "-NOAUTH"), strings.Contains(line, "Authentication required"):
		return redisNeedsPassword
	}
	return redisDown
}

// withoutOTLP leaves the OTLP receiver out (--no-otlp).
func (p *autoPlan) withoutOTLP() {
	p.tracing = false
	var keep []InventoryItem
	for _, it := range p.inventory {
		if it.Type != "apm" {
			keep = append(keep, it)
		}
	}
	p.inventory = keep
}

// otlpDisabled is --no-otlp or ZHARP_NO_OTLP set to a true value.
func otlpDisabled(flagSet bool) bool {
	if flagSet {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZHARP_NO_OTLP"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

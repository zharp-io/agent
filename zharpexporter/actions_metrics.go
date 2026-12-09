package zharpexporter

// CPU and memory around an action ("97% → 9%" on the run in Zharp): read just before the action
// runs and again once it has settled, and sent with the result (signed with it). A restarted
// container is read from the Docker Engine API's stats; everything else from the host's own
// /proc/stat and /proc/meminfo. Best effort: a reading that fails is left out, never the run.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// How long after an action finishes the second reading is taken, so a restarted process is up
// and its start-up burst has mostly passed.
const defaultMetricsSettle = 10 * time.Second

// metricReading is CPU and memory as percentages: CPU of the whole host (0–100), memory of the
// container's limit or the host's total.
type metricReading struct {
	CPU    *float64 `json:"cpu"`
	Memory *float64 `json:"memory"`
}

func (m metricReading) empty() bool { return m.CPU == nil && m.Memory == nil }

// runMetrics is what goes with the result. After is nil when the action failed or the second
// reading couldn't be taken.
type runMetrics struct {
	Scope  string         `json:"scope"` // container | server
	Before metricReading  `json:"before"`
	After  *metricReading `json:"after"`
}

// metricsReader reads one scope: the container's name for "container", ignored for "server".
type metricsReader func(ctx context.Context, scope, name string) (metricReading, bool)

// metricsScope is what an action's effect is read on: the container a restart acted on, the
// host for the rest, nothing where CPU and memory say nothing (the firewall) or can't be read
// after (a reboot).
func metricsScope(def actionDef, p actionParams) (scope, name string) {
	switch def.ID {
	case "reboot-server", "block-ips", "unblock-ips", "isolate-server", "release-isolation":
		return "", ""
	case "restart-container":
		return "container", p.Name
	}
	return "server", ""
}

// readMetrics is the default reader: Docker for a container, /proc for the host.
func (a *actionRunner) readMetrics(ctx context.Context, scope, name string) (metricReading, bool) {
	var r metricReading
	switch scope {
	case "container":
		r = a.docker.stats(ctx, name)
	case "server":
		r = hostReading(ctx)
	}
	return r, !r.empty()
}

func pctPtr(v float64) *float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return nil
	}
	v = math.Round(v*10) / 10
	return &v
}

// stats is one reading of a container from GET /containers/<name>/stats?stream=false (Docker
// takes two samples a second apart for it, so the CPU delta is real).
func (d *dockerAPI) stats(ctx context.Context, name string) metricReading {
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	q := url.Values{}
	q.Set("stream", "false")
	body, _, err := d.call(sctx, http.MethodGet, containerPath(name, "stats"), q)
	if err != nil {
		return metricReading{}
	}
	return parseDockerStats(body)
}

// parseDockerStats turns Docker's stats JSON into percentages: CPU as a share of the whole host
// (the same as Zharp's container CPU), memory without the page cache, of the container's limit.
func parseDockerStats(body []byte) metricReading {
	var s struct {
		CPU struct {
			Usage struct {
				Total uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			System uint64 `json:"system_cpu_usage"`
		} `json:"cpu_stats"`
		PreCPU struct {
			Usage struct {
				Total uint64 `json:"total_usage"`
			} `json:"cpu_usage"`
			System uint64 `json:"system_cpu_usage"`
		} `json:"precpu_stats"`
		Memory struct {
			Usage uint64            `json:"usage"`
			Limit uint64            `json:"limit"`
			Stats map[string]uint64 `json:"stats"`
		} `json:"memory_stats"`
	}
	var r metricReading
	if json.Unmarshal(body, &s) != nil {
		return r
	}
	if s.CPU.System > s.PreCPU.System && s.CPU.Usage.Total >= s.PreCPU.Usage.Total && s.PreCPU.System > 0 {
		r.CPU = pctPtr(float64(s.CPU.Usage.Total-s.PreCPU.Usage.Total) / float64(s.CPU.System-s.PreCPU.System) * 100)
	}
	if s.Memory.Limit > 0 && s.Memory.Usage > 0 {
		used := s.Memory.Usage
		cache := s.Memory.Stats["inactive_file"] // cgroup v2
		if cache == 0 {
			cache = s.Memory.Stats["total_inactive_file"] // cgroup v1
		}
		if cache < used {
			used -= cache
		}
		r.Memory = pctPtr(float64(used) / float64(s.Memory.Limit) * 100)
	}
	return r
}

// procRoot is where the host's /proc is read (tests point it elsewhere).
var procRoot = "/proc"

// hostReading is the host's CPU over one second and its memory in use.
func hostReading(ctx context.Context) metricReading {
	var r metricReading
	if mem, err := os.ReadFile(procRoot + "/meminfo"); err == nil {
		if v, ok := memoryPercent(mem); ok {
			r.Memory = pctPtr(v)
		}
	}
	first, err := os.ReadFile(procRoot + "/stat")
	if err != nil {
		return r
	}
	select {
	case <-ctx.Done():
		return r
	case <-time.After(time.Second):
	}
	second, err := os.ReadFile(procRoot + "/stat")
	if err != nil {
		return r
	}
	if v, ok := cpuPercent(first, second); ok {
		r.CPU = pctPtr(v)
	}
	return r
}

// cpuTimes is the "cpu" line of /proc/stat: total jiffies and the idle ones (idle + iowait).
func cpuTimes(stat []byte) (total, idle uint64, err error) {
	sc := bufio.NewScanner(bytes.NewReader(stat))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		for i, v := range f[1:] {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return 0, 0, err
			}
			// guest and guest_nice are already counted in user and nice.
			if i >= 8 {
				break
			}
			total += n
			if i == 3 || i == 4 {
				idle += n
			}
		}
		return total, idle, nil
	}
	return 0, 0, errors.New("no cpu line")
}

// cpuPercent is how busy the host was between two reads of /proc/stat.
func cpuPercent(first, second []byte) (float64, bool) {
	t1, i1, err1 := cpuTimes(first)
	t2, i2, err2 := cpuTimes(second)
	if err1 != nil || err2 != nil || t2 <= t1 || i2 < i1 {
		return 0, false
	}
	dt, di := float64(t2-t1), float64(i2-i1)
	if di > dt {
		return 0, false
	}
	return (dt - di) / dt * 100, true
}

// memoryPercent is the share of memory in use from /proc/meminfo (MemTotal - MemAvailable).
func memoryPercent(meminfo []byte) (float64, bool) {
	var total, avail uint64
	var haveAvail bool
	sc := bufio.NewScanner(bytes.NewReader(meminfo))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = n
		case "MemAvailable:":
			avail, haveAvail = n, true
		}
	}
	if total == 0 || !haveAvail || avail > total {
		return 0, false
	}
	return float64(total-avail) / float64(total) * 100, true
}

package zharpexporter

// Checks the agent runs for Zharp from inside the customer's network ("My network (agent)" on a
// Ping, Port or Database monitor): hosts Zharp's own regions can't reach. Every pollEvery the
// agent asks POST /agent/checks what to run, runs each check on its own interval (and any test
// run from the New monitor form at once), and posts the results to POST /agent/check-results.
// Only the main exporter runs them: never a per-database instance or a serverless sidecar.
//
// The same poll carries actions (actions.go): the agent advertises what it can run in an
// "actions" block, the reply hands over "actionRuns", and each result goes to
// POST /agent/actions/result.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	pollEvery     = 10 * time.Second
	maxConcurrent = 8
)

type pingSpec struct {
	Host      string `json:"host"`
	Count     int    `json:"count"`
	TTL       int    `json:"ttl,omitempty"`
	Size      int    `json:"size,omitempty"`
	IPVersion string `json:"ipVersion,omitempty"`
}

type portSpec struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
	TLS        string `json:"tls"`
	Send       string `json:"send,omitempty"`
	Expect     string `json:"expect,omitempty"`
	ExpectData bool   `json:"expectData"`
	Retries    int    `json:"retries"`
}

type dbSpec struct {
	Engine         string `json:"engine"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	Database       string `json:"database,omitempty"`
	User           string `json:"user,omitempty"`
	Password       string `json:"password,omitempty"`
	URL            string `json:"url,omitempty"`
	Query          string `json:"query,omitempty"`
	SSLMode        string `json:"sslMode,omitempty"`
	QueryTimeoutMs int    `json:"queryTimeoutMs,omitempty"`
}

type checkSpec struct {
	ID          int64     `json:"id"`
	Kind        string    `json:"kind"`
	IntervalSec int       `json:"intervalSec"`
	TimeoutMs   int       `json:"timeoutMs"`
	TestID      string    `json:"testId,omitempty"`
	Ping        *pingSpec `json:"ping,omitempty"`
	Port        *portSpec `json:"port,omitempty"`
	DB          *dbSpec   `json:"db,omitempty"`
	// Command names one of this server's own commands (checks_command.go), never a command line.
	Command *commandSpec `json:"command,omitempty"`
}

type checkResult struct {
	ID        int64          `json:"id"`
	TestID    string         `json:"testId,omitempty"`
	Status    string         `json:"status"`
	LatencyMs float64        `json:"latencyMs"`
	Message   string         `json:"message,omitempty"`
	CheckedAt string         `json:"checkedAt"`
	Data      map[string]any `json:"data,omitempty"`
}

func (s checkSpec) timeout() time.Duration {
	if s.TimeoutMs <= 0 {
		return 10 * time.Second
	}
	t := time.Duration(s.TimeoutMs) * time.Millisecond
	if t > 60*time.Second {
		return 60 * time.Second
	}
	return t
}

// runCheck runs one check and says how it went.
func runCheck(ctx context.Context, s checkSpec) checkResult {
	start := time.Now()
	var r checkResult
	switch s.Kind {
	case "ping":
		if s.Ping == nil {
			r = down("No ping settings")
		} else {
			r = runPing(ctx, *s.Ping, s.timeout())
		}
	case "port":
		if s.Port == nil {
			r = down("No port settings")
		} else {
			r = runPort(ctx, *s.Port, s.timeout())
		}
	case "postgres", "mysql", "redis", "mongodb":
		if s.DB == nil {
			r = down("No database settings")
		} else {
			r = runDatabase(ctx, *s.DB, s.timeout())
		}
	case "command":
		if s.Command == nil {
			r = down("No command settings")
		} else {
			r = runCommandCheck(ctx, *s.Command, s.timeout())
		}
	default:
		r = down(fmt.Sprintf("This agent can't run %q checks; update it", s.Kind))
	}
	r.ID, r.TestID = s.ID, s.TestID
	r.CheckedAt = time.Now().UTC().Format(time.RFC3339)
	if r.LatencyMs == 0 {
		r.LatencyMs = float64(time.Since(start).Microseconds()) / 1000
	}
	return r
}

func up(latencyMs float64, data map[string]any) checkResult {
	return checkResult{Status: "UP", LatencyMs: latencyMs, Data: data}
}

func down(message string) checkResult { return checkResult{Status: "DOWN", Message: message} }

// checkRunner keeps the agent's list of checks and runs each when it is due.
type checkRunner struct {
	cfg      *Config
	logger   *zap.Logger
	hostname string
	client   *http.Client

	mu      sync.Mutex
	specs   map[int64]checkSpec
	nextRun map[int64]time.Time
	pending []checkResult
	slots   chan struct{}

	actions *actionRunner
	// Security posture for Zharp's Security · Servers tab (posture.go).
	posture *postureReporter
}

func newCheckRunner(cfg *Config, logger *zap.Logger, hostname string) *checkRunner {
	c := &checkRunner{
		cfg: cfg, logger: logger, hostname: hostname,
		client:  defaultHTTPClient(15 * time.Second),
		specs:   map[int64]checkSpec{},
		nextRun: map[int64]time.Time{},
		slots:   make(chan struct{}, maxConcurrent),
		actions: newActionRunner(cfg, logger, hostname),
		posture: newPostureReporter(logger, hostname),
	}
	c.actions.send = func(ctx context.Context, r actionResult) error {
		return c.post(ctx, "/agent/actions/result", r, nil, "action result")
	}
	return c
}

func (c *checkRunner) loop(ctx context.Context) {
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()
	for {
		c.poll(ctx)
		c.runDue(ctx)
		c.flush(ctx)
		c.actions.flush(ctx)
		// Windows Firewall blocks don't expire on their own (actions_winfw.go).
		c.actions.expireBlocks()
		c.posture.tick(ctx, c.post)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// poll fetches the checks (and test runs). A failed fetch keeps the last list.
func (c *checkRunner) poll(ctx context.Context) {
	var reply struct {
		Data struct {
			Checks     []checkSpec `json:"checks"`
			Tests      []checkSpec `json:"tests"`
			ActionRuns []actionRun `json:"actionRuns"`
			// Which server and workspace this agent is; signed runs must name the same.
			Agent *struct {
				ID          int64 `json:"id"`
				WorkspaceID int64 `json:"workspaceId"`
			} `json:"agent"`
			// Signing-key rotations, each signed by the key it replaces.
			KeyRotation []signedEnvelope `json:"keyRotation"`
		} `json:"data"`
	}
	body := map[string]any{"hostname": c.hostname, "actions": c.actions.block(), "checkCommands": localCommands.block()}
	if err := c.post(ctx, "/agent/checks", body, &reply, "checks"); err != nil {
		return
	}
	if a := reply.Data.Agent; a != nil {
		c.actions.setIdentity(a.ID, a.WorkspaceID)
	}
	if len(reply.Data.KeyRotation) > 0 {
		c.actions.applyRotations(reply.Data.KeyRotation)
	}
	// Runs Zharp handed over: each in its own goroutine, refused when they can't go ahead.
	c.actions.accept(ctx, reply.Data.ActionRuns)
	c.mu.Lock()
	seen := map[int64]bool{}
	for _, s := range reply.Data.Checks {
		seen[s.ID] = true
		c.specs[s.ID] = s
		if _, ok := c.nextRun[s.ID]; !ok {
			c.nextRun[s.ID] = time.Now()
		}
	}
	for id := range c.specs {
		if !seen[id] {
			delete(c.specs, id)
			delete(c.nextRun, id)
		}
	}
	c.mu.Unlock()
	// Test runs: at once, and their answers go back straight away.
	for _, t := range reply.Data.Tests {
		go func(t checkSpec) {
			r := runCheck(ctx, t)
			_ = c.post(ctx, "/agent/check-results", map[string]any{"hostname": c.hostname, "results": []checkResult{r}}, nil, "test result")
		}(t)
	}
}

func (c *checkRunner) runDue(ctx context.Context) {
	now := time.Now()
	c.mu.Lock()
	var due []checkSpec
	for id, at := range c.nextRun {
		if !now.Before(at) {
			s := c.specs[id]
			due = append(due, s)
			interval := time.Duration(s.IntervalSec) * time.Second
			if interval < 10*time.Second {
				interval = 10 * time.Second
			}
			c.nextRun[id] = now.Add(interval)
		}
	}
	c.mu.Unlock()
	for _, s := range due {
		select {
		case c.slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		go func(s checkSpec) {
			defer func() { <-c.slots }()
			r := runCheck(ctx, s)
			c.mu.Lock()
			c.pending = append(c.pending, r)
			c.mu.Unlock()
		}(s)
	}
}

func (c *checkRunner) flush(ctx context.Context) {
	c.mu.Lock()
	batch := c.pending
	c.pending = nil
	c.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	if err := c.post(ctx, "/agent/check-results", map[string]any{"hostname": c.hostname, "results": batch}, nil, "check results"); err != nil {
		// Kept for the next round, within reason: results older than that are stale anyway.
		c.mu.Lock()
		if len(c.pending) < 500 {
			c.pending = append(batch, c.pending...)
		}
		c.mu.Unlock()
	}
}

func (c *checkRunner) post(ctx context.Context, path string, payload any, into any, what string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := newRequest(ctx, c.cfg.baseURL()+path, bytes.NewReader(body), c.cfg.APIKey)
	if err != nil {
		return err
	}
	if into == nil {
		if err := send(c.client, req, gateFor(c.cfg.APIKey), c.logger, what); err != nil {
			c.logger.Debug(what+": not sent", zap.Error(err))
			return err
		}
		return nil
	}
	resp, err := c.client.Do(req)
	if err != nil {
		c.logger.Debug(what+": request failed", zap.Error(err))
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s: HTTP %d", what, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(into)
}

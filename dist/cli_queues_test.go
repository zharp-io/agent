package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeAndValidate(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	validateConfig(t, path)
}

func TestRedisGetsJobQueuesBesideIt(t *testing.T) {
	content := buildConfigYAML([]string{"hostmetrics", "redis"},
		[]string{"\n  redis:\n    endpoint: localhost:6379\n    password: \"${env:REDIS_PASSWORD}\"\n    collection_interval: 30s\n"}, nil, false, "")
	if !strings.Contains(content, "\n  zharp_jobqueues:\n    endpoint: localhost:6379\n    password: \"${env:REDIS_PASSWORD}\"\n") {
		t.Fatalf("job queues not added with Redis's endpoint and password:\n%s", content)
	}
	if !strings.Contains(content, "receivers: [redis, zharp_jobqueues]") {
		t.Fatalf("job queues not in Redis's pipeline:\n%s", content)
	}
	again, notes := withJobQueues(content)
	if again != content || notes != nil {
		t.Fatal("adding job queues twice changed the config")
	}
	writeAndValidate(t, content)
}

func TestNamedRedisJobQueuesShareItsPipeline(t *testing.T) {
	content := buildConfigYAML([]string{"hostmetrics"}, nil, nil, false, "")
	receiver, block, _, _, err := parseAddArgs("redis", []string{"--name", "cache", "--password", "x", "--endpoint", "10.0.0.5:6380"})
	if err != nil {
		t.Fatal(err)
	}
	if content, _, err = addNamedDatabase(content, receiver, block); err != nil {
		t.Fatal(err)
	}
	content, notes := withJobQueues(content)
	if len(notes) != 1 || !strings.Contains(notes[0], "(cache)") {
		t.Fatalf("notes: %v", notes)
	}
	if !strings.Contains(content, "receivers: [redis/cache, zharp_jobqueues/cache]") {
		t.Fatalf("named job queues not in the named pipeline (so not stamped with its name):\n%s", content)
	}
	if !strings.Contains(content, "  zharp_jobqueues/cache:\n    endpoint: 10.0.0.5:6380\n    password: \"${env:REDIS_PASSWORD_CACHE}\"") {
		t.Fatalf("named job queues block:\n%s", content)
	}
	writeAndValidate(t, content)
}

func TestUpdateAddsJobQueuesToAnExistingRedis(t *testing.T) {
	// A host set up before job queues: Redis is there, its queues aren't read.
	content := buildConfigYAML([]string{"hostmetrics"}, nil, nil, false, "")
	content, _ = addReceiverToContent(content, "redis", "\n  redis:\n    endpoint: localhost:6379\n    collection_interval: 30s\n")
	if strings.Contains(content, "zharp_jobqueues") {
		t.Fatal("setup: the old config shouldn't have job queues")
	}
	res, err := mergeSources(content, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.config, "\n  zharp_jobqueues:") {
		t.Fatalf("update didn't add job queues:\n%s", res.config)
	}
	found := false
	for _, m := range res.migrated {
		found = found || strings.Contains(m, "Job queues in Redis")
	}
	if !found {
		t.Fatalf("update didn't say what it added: %v", res.migrated)
	}
	writeAndValidate(t, res.config)
}

func TestAddRabbitMQ(t *testing.T) {
	receiver, block, _, env, err := parseAddArgs("rabbitmq", []string{"--password", "x"})
	if err != nil {
		t.Fatal(err)
	}
	if receiver != "rabbitmq" || env["RABBITMQ_PASSWORD"] != "x" {
		t.Fatalf("receiver %q env %v", receiver, env)
	}
	if strings.Contains(block, "x\"") || !strings.Contains(block, "${env:RABBITMQ_PASSWORD}") {
		t.Fatalf("the password must stay in the env file:\n%s", block)
	}
	if !strings.Contains(block, "endpoint: http://localhost:15672") || !strings.Contains(block, "username: zharp_monitor") {
		t.Fatalf("defaults:\n%s", block)
	}
	if _, _, _, _, err := parseAddArgs("rabbitmq", nil); err == nil {
		t.Fatal("a password is required")
	}

	content := buildConfigYAML([]string{"hostmetrics"}, nil, nil, false, "")
	content, err = addReceiverToContent(content, receiver, block)
	if err != nil {
		t.Fatal(err)
	}
	// A second broker on the host, by name, with an endpoint given without a scheme.
	r2, b2, _, _, err := parseAddArgs("rabbitmq", []string{"--name", "events", "--endpoint", "10.0.0.9:15672", "--password", "y"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b2, "endpoint: http://10.0.0.9:15672") || !strings.Contains(b2, "RABBITMQ_PASSWORD_EVENTS") {
		t.Fatalf("named block:\n%s", b2)
	}
	if content, _, err = addNamedDatabase(content, r2, b2); err != nil {
		t.Fatal(err)
	}
	writeAndValidate(t, content)

	if normalizeAddArg("RabbitMQ") != "rabbitmq" || databaseNameFlag("rabbitmq", []string{"--name", "Events"}) != "events" {
		t.Fatal("rabbitmq as an add type")
	}
	if got := strings.TrimPrefix(addCommand("rabbitmq:events"), "sudo "); got != "zharp-collector add rabbitmq --password PASSWORD --name events" {
		t.Fatalf("add command: %q", got)
	}
}

func TestPlanAutomaticAsksForARabbitMQUser(t *testing.T) {
	defer func(f func(string, string) rabbitState) { rabbitmqProbeFn = f }(rabbitmqProbeFn)
	for state, want := range map[rabbitState]string{
		rabbitNeedsLogin: "Needs a monitoring user",
		rabbitNoPlugin:   "Management plugin is off",
		rabbitDown:       "",
	} {
		rabbitmqProbeFn = func(string, string) rabbitState { return state }
		plan := planAutomatic([]ServiceOption{{Type: "rabbitmq", Detected: true}})
		got := ""
		for _, it := range plan.inventory {
			if it.Type == "rabbitmq" {
				if it.Status != invNeedsSetup {
					t.Fatalf("status %q", it.Status)
				}
				got = it.Detail
			}
		}
		if got != want {
			t.Errorf("state %d: detail %q, want %q", state, got, want)
		}
		for _, r := range plan.metricsReceivers {
			if strings.Contains(r, "rabbitmq") {
				t.Fatal("nothing that needs a password is guessed at")
			}
		}
	}
}

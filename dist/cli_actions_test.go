package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestBuildIsolateNft(t *testing.T) {
	got := buildIsolateNft([]string{"api.zharp.io"}, []string{"203.0.113.10", "2001:db8::10"}, []int{22, 2222})
	for _, want := range []string{
		"table inet zharp_isolate\ndelete table inet zharp_isolate\n",
		"type filter hook input priority -100; policy drop;",
		"type filter hook output priority -100; policy drop;",
		"type filter hook forward priority -100; policy drop;",
		"tcp dport { 22, 2222 } accept",
		"tcp sport { 22, 2222 } ct state established accept",
		"ip daddr { 203.0.113.10 } accept",
		"ip6 daddr { 2001:db8::10 } accept",
		"ip saddr { 203.0.113.10 } ct state established,related accept",
		"th dport 53 accept",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("isolate.nft lacks %q:\n%s", want, got)
		}
	}
	// No blanket "established" accept: an open session that isn't SSH or Zharp is cut.
	for _, line := range strings.Split(got, "\n") {
		if strings.TrimSpace(line) == "ct state established,related accept" {
			t.Fatalf("blanket established accept: %q", line)
		}
	}
	none := buildIsolateNft([]string{"api.zharp.io"}, nil, []int{22})
	if strings.Contains(none, "ip daddr {") || !strings.Contains(none, "couldn't be resolved") {
		t.Fatalf("no addresses:\n%s", none)
	}
}

func TestParseSSHPortsAndConfigHosts(t *testing.T) {
	if got := parseSSHPorts("#Port 2200\nPort 22\n  port 2222\nPort 22\nPort x\n"); !reflect.DeepEqual(got, []int{22, 2222}) {
		t.Fatalf("ports: %v", got)
	}
	cfg := "exporters:\n  zharp:\n    endpoint: \"https://zharp.example.com/api/v1\"\n  otlphttp/zharp:\n    endpoint: \"https://zharp.example.com/api/v1/otlp\"\nreceivers:\n  otlp:\n    endpoint: 127.0.0.1:4318\n  x: http://localhost:9000\n  y: \"${env:URL}\"\n"
	if got := configHosts(cfg); !reflect.DeepEqual(got, []string{"zharp.example.com", "zharp.example.com"}) {
		t.Fatalf("hosts: %v", got)
	}
}

func TestBuildSudoersNarrow(t *testing.T) {
	s := buildSudoers("/usr/sbin/nft", "/usr/local/bin/zharp-collector")
	var rules []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "zharp-collector ALL=") {
			rules = append(rules, l)
		}
	}
	want := []string{
		"zharp-collector ALL=(root) NOPASSWD: /usr/sbin/nft -f /etc/zharp/isolate.nft",
		"zharp-collector ALL=(root) NOPASSWD: /usr/sbin/nft delete table inet zharp_isolate",
		"zharp-collector ALL=(root) NOPASSWD: /usr/local/bin/zharp-collector actions root-block *",
		"zharp-collector ALL=(root) NOPASSWD: /usr/local/bin/zharp-collector actions root-run *",
		"zharp-collector ALL=(root) NOPASSWD: /usr/local/bin/zharp-collector actions root-service *",
		"zharp-collector ALL=(root) NOPASSWD: /usr/local/bin/zharp-collector actions root-reboot",
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules:\n%s", strings.Join(rules, "\n"))
	}
	for _, r := range rules {
		if strings.Contains(r, "nft") && strings.Contains(r, "*") && !strings.Contains(r, "zharp-collector actions") {
			t.Fatalf("wildcard nft rule: %s", r)
		}
	}
}

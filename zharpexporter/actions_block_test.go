package zharpexporter

import (
	"reflect"
	"testing"
)

func TestBlockHoursParam(t *testing.T) {
	p, err := validateParams(builtin("block-ips"), map[string]any{"ips": []any{"203.0.113.7"}})
	if err != nil || p.BlockHours != DefaultBlockHours {
		t.Fatalf("default hours: %v %d", err, p.BlockHours)
	}
	p, err = validateParams(builtin("block-ips"), map[string]any{"ips": []any{"203.0.113.7"}, "hours": float64(0)})
	if err != nil || p.BlockHours != 0 {
		t.Fatalf("until removed: %v %d", err, p.BlockHours)
	}
	for _, bad := range []any{float64(-1), float64(MaxBlockHours + 1), "x"} {
		if _, err := validateParams(builtin("block-ips"), map[string]any{"ips": []any{"203.0.113.7"}, "hours": bad}); err == nil {
			t.Fatalf("hours %v accepted", bad)
		}
	}
	argv, _ := buildArgv(builtin("block-ips"), actionParams{IPs: []string{"203.0.113.7"}, BlockHours: 24}, "/z", "/nft")
	if !reflect.DeepEqual(argv, []string{"sudo", "-n", "/z", "actions", "root-block", "--hours=24", "203.0.113.7"}) {
		t.Fatalf("argv %v", argv)
	}
	p, err = validateParams(builtin("unblock-ips"), map[string]any{"ips": "203.0.113.7"})
	if err != nil {
		t.Fatal(err)
	}
	argv, _ = buildArgv(builtin("unblock-ips"), p, "/z", "/nft")
	if !reflect.DeepEqual(argv, []string{"sudo", "-n", "/z", "actions", "root-block", "--remove", "203.0.113.7"}) {
		t.Fatalf("argv %v", argv)
	}
}

func TestRootBlockFlagsAndArgv(t *testing.T) {
	h, rm, rest, err := parseBlockFlags([]string{"--hours=6", "--remove", "1.2.3.4"})
	if err != nil || h != 6 || !rm || len(rest) != 1 {
		t.Fatalf("%d %v %v %v", h, rm, rest, err)
	}
	if _, _, _, err := parseBlockFlags([]string{"--hours=9999", "1.2.3.4"}); err == nil {
		t.Fatal("too many hours accepted")
	}
	if _, _, _, err := parseBlockFlags([]string{"--flush", "1.2.3.4"}); err == nil {
		t.Fatal("unknown flag accepted")
	}
	got := RootBlockArgv("nft", "deny", []string{"1.2.3.4", "5.6.7.8"}, "24h")
	want := []string{"nft", "add", "element", "inet", "zharp", "deny", "{", "1.2.3.4", "timeout", "24h,", "5.6.7.8", "timeout", "24h", "}"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	if got := RootBlockArgv("nft", "deny", []string{"1.2.3.4"}); !reflect.DeepEqual(got, []string{"nft", "add", "element", "inet", "zharp", "deny", "{", "1.2.3.4", "}"}) {
		t.Fatalf("%v", got)
	}
	els := parseSetElements("table inet zharp {\n set deny {\n elements = { 1.2.3.4 timeout 1d expires 23h, 198.51.100.0/24,\n 10.0.0.1-10.0.0.9 }\n }\n}")
	if !reflect.DeepEqual(els, []string{"1.2.3.4", "198.51.100.0/24"}) {
		t.Fatalf("%v", els)
	}
}

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	zharpexporter "github.com/zharp-io/agent/zharpexporter"
)

func TestCreateChecksFileNeverOverwrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checks.yaml")
	if err := createChecksFile(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != zharpexporter.ChecksYAMLExample {
		t.Fatalf("wrote %q", b)
	}
	if err := os.WriteFile(path, []byte("checks: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := createChecksFile(path, 0o644); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second create: %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "checks: []\n" {
		t.Fatalf("the customer's file was changed: %q", b)
	}
}

func TestEnsureChecksSampleKeepsAnExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "checks.yaml")
	t.Setenv("ZHARP_CHECKS_FILE", path)
	if err := os.WriteFile(path, []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if note := ensureChecksSample(); note != "" {
		t.Fatalf("note %q", note)
	}
	if b, _ := os.ReadFile(path); string(b) != "mine" {
		t.Fatalf("changed: %q", b)
	}
}

package main

// The command checks file (checks.yaml) for Custom monitors that run on this server. install and
// update put a commented example in place when there's none, so people find the file where the
// agent looks for it. An existing file is never touched.

import (
	"errors"
	"os"

	zharpexporter "github.com/zharp-io/agent/zharpexporter"
)

// ensureChecksSample writes the example checks.yaml if there's no file yet, and returns a line
// for the summary ("" when there's nothing to say).
func ensureChecksSample() string {
	path := zharpexporter.ChecksFile()
	if _, err := os.Lstat(path); err == nil {
		return ""
	} else if !errors.Is(err, os.ErrNotExist) {
		return "Command checks: couldn't look at " + path + ": " + err.Error()
	}
	if err := writeChecksSample(path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "" // made in the meantime: it's theirs
		}
		return "Command checks: couldn't write the example " + path + ": " + err.Error()
	}
	return "Command checks → " + path + " (an example, no checks yet)"
}

// createChecksFile makes the file only if it doesn't exist (O_EXCL), so a customer's file is
// never overwritten, not even by a race.
func createChecksFile(path string, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(zharpexporter.ChecksYAMLExample); err != nil {
		f.Close()
		os.Remove(path) //nolint:errcheck
		return err
	}
	return f.Close()
}

//go:build !darwin

package main

// The macOS `actions enable|disable|status` (cli_actions_darwin.go); cliActions only calls them
// on macOS.

func actionsEnableMac()  {}
func actionsDisableMac() {}
func actionsStatusMac()  {}

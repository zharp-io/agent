//go:build !windows

package main

// The Windows `actions enable|disable|status` (cli_actions_windows.go); cliActions only calls
// them on Windows.

func actionsEnableWindows()  {}
func actionsDisableWindows() {}
func actionsStatusWindows()  {}

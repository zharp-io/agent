//go:build windows

package zharpexporter

import (
	"os"
	"path/filepath"
)

// Where actions keep their files on Windows: %ProgramData%\Zharp, next to checks.yaml. Users can
// create files and folders under ProgramData, so the agent (LocalSystem) believes the marker,
// actions.yaml and actions-targets only when Administrators or SYSTEM own them and nobody else
// may write them (actionsFileTrusted). The state folder holds the server's private key and is
// closed to everyone but Administrators and SYSTEM (securePrivateDir).
var (
	ActionsDir         = filepath.Join(programData(), "Zharp")
	ActionsFile        = filepath.Join(ActionsDir, "actions.yaml")
	ActionsMarker      = filepath.Join(ActionsDir, "actions.enabled")
	ActionsTargetsFile = filepath.Join(ActionsDir, "actions-targets")

	// ActionsStateDir holds the key, the state, the blocked addresses and the local log.
	ActionsStateDir          = filepath.Join(ActionsDir, "state")
	DefaultActionsKeyFile    = filepath.Join(ActionsStateDir, "actions-key")
	DefaultActionsStateFile  = filepath.Join(ActionsStateDir, "actions-state.json")
	DefaultActionsLogFile    = filepath.Join(ActionsStateDir, "actions.log")
	DefaultActionsBlocksFile = filepath.Join(ActionsStateDir, "blocked-ips.json")
)

func programData() string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		return pd
	}
	return `C:\ProgramData`
}

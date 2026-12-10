//go:build !windows

package zharpexporter

// Where actions keep their files on Linux (and macOS, which doesn't run actions yet).
// `zharp-collector actions enable` puts them there: root-owned, readable by the agent's user.
const (
	ActionsDir    = "/etc/zharp"
	ActionsFile   = ActionsDir + "/actions.yaml"
	ActionsMarker = ActionsDir + "/actions.enabled"
	// ActionsTargetsFile optionally narrows which targets actions may touch (actions_verify.go).
	ActionsTargetsFile = ActionsDir + "/actions-targets"

	// ActionsStateDir is the collector's state folder, owned by the agent's user. In it
	// DefaultActionsKeyFile is this server's private key (actions_identity.go) and
	// DefaultActionsStateFile what the actions side remembers (actions_state.go);
	// DefaultActionsLogFile is the local actions log (actions_log.go).
	ActionsStateDir         = "/var/lib/zharp-collector"
	DefaultActionsKeyFile   = ActionsStateDir + "/actions-key"
	DefaultActionsStateFile = ActionsStateDir + "/actions-state.json"
	DefaultActionsLogFile   = "/var/log/zharp/actions.log"
	// DefaultActionsBlocksFile is only used on Windows: nft expires Linux blocks itself.
	DefaultActionsBlocksFile = ""
)

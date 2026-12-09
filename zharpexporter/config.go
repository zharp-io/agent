package zharpexporter

import (
	"errors"
	"strings"
	"time"
)

const defaultEndpoint = "https://api.zharp.io/api/v1"

// Config holds all configuration for the Zharp exporter.
type Config struct {
	// APIKey is the workspace API key shown in Zharp dashboard → Settings → API Keys.
	APIKey string `mapstructure:"api_key"`

	// Timeout for individual HTTP requests. Defaults to 10s.
	Timeout time.Duration `mapstructure:"timeout"`

	// BatchSize is the maximum log records per HTTP request. Defaults to 500.
	BatchSize int `mapstructure:"batch_size"`

	// Endpoint is the Zharp API to send to. Empty means Zharp Cloud; set it for self-hosted Zharp.
	Endpoint string `mapstructure:"endpoint"`

	// InventoryFile is what `zharp-collector install` found on this host. Its contents go out
	// with every heartbeat so the dashboard can show what is collected and what needs setup.
	InventoryFile string `mapstructure:"inventory_file"`

	// Kind tells Zharp how long this agent's host lives: empty for a server, "sidecar" for a
	// serverless task or instance, which Zharp stops listing once it's gone.
	Kind string `mapstructure:"kind"`

	// Database names the one database this exporter instance carries metrics for, as the id of
	// the receiver that reads it ("postgresql/orders"). `zharp-collector add <engine> --name`
	// gives each extra database of an engine its own pipeline ending in its own exporter, since
	// nothing in the receivers' own metrics tells two PostgreSQL servers on one host apart. It
	// is stamped on every point as DatabaseAttribute, and the instance sends no heartbeat —
	// the main exporter already does.
	Database string `mapstructure:"database"`

	// ActionsFile is where custom actions are read from. Empty means /etc/zharp/actions.yaml.
	// Root actions always come from /etc/zharp/actions.yaml whatever this says.
	ActionsFile string `mapstructure:"actions_file"`

	// ActionsPublicKey is the Ed25519 public key (raw 32 bytes, base64; several separated by
	// commas) that action requests must be signed with. Empty means the key built into this
	// agent (Zharp Cloud's). Set it only for self-hosted Zharp or local development: it replaces
	// the built-in key. See zharp-backend-data/docs/actions-approvals.md, "Signing".
	ActionsPublicKey string `mapstructure:"actions_public_key"`

	// ActionsStateFile and ActionsLogFile move the actions state (request ids seen, workspace,
	// rotated keys) and the local actions log. Empty means /var/lib/zharp-collector/actions-state.json
	// and /var/log/zharp/actions.log on Linux.
	ActionsStateFile string `mapstructure:"actions_state_file"`
	ActionsLogFile   string `mapstructure:"actions_log_file"`

	// ActionsKeyFile is where this server's own actions key pair is kept (the private key, mode
	// 0600). Empty means /var/lib/zharp-collector/actions-key on Linux. It signs every result.
	ActionsKeyFile string `mapstructure:"actions_key_file"`
}

// DatabaseAttribute is the attribute the backend reads to tell databases of one engine apart.
const DatabaseAttribute = "zharp.database"

// baseURL is the API every request goes to, without a trailing slash.
func (c *Config) baseURL() string {
	if e := strings.TrimRight(strings.TrimSpace(c.Endpoint), "/"); e != "" {
		return e
	}
	return defaultEndpoint
}

func (c *Config) Validate() error {
	if c.APIKey == "" {
		return errors.New("zharpexporter: api_key is required")
	}
	return nil
}

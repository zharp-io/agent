package zharpexporter

// This server's own key pair (actions-security-model.md, "Command channel").
//
// `actions enable` (and the agent itself, if the file is missing) makes an Ed25519 key pair. The
// private key stays in DefaultActionsKeyFile: mode 0600, owned by the agent's user, never sent
// anywhere and never logged. The public key goes to Zharp in the actions block of every poll;
// Zharp pins it the first time it sees it, and flags a different one ("This server's key
// changed") until an Owner or Admin accepts it.
//
// Every result the agent posts to /agent/actions/result carries `signed`: the result as JSON
// (base64), signed under resultContext with this key. Zharp checks it against the pinned key and
// reads the result from those bytes; once a key is pinned it refuses unsigned or badly signed
// results. So a stolen API key alone can't report a run as done, or report one for this server.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultActionsKeyFile is where the private key lives on Linux.
const DefaultActionsKeyFile = "/var/lib/zharp-collector/actions-key"

const (
	resultContext = "zharp-action-result-v1\n"
	keyFileHeader = "# Zharp actions key of this server. Private: never share or copy it. Deleting it makes a new one, which Zharp flags until an Owner or Admin accepts it.\n"
)

// agentKey is this server's key pair.
type agentKey struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	id   string
}

func (k *agentKey) publicB64() string { return base64.StdEncoding.EncodeToString(k.pub) }

// LoadOrCreateAgentKey reads the key file, or makes a new key pair and writes it (0600) when there
// is none. created says a new one was made. A file that exists but can't be read as a key is an
// error, not replaced: replacing it would change the server's key without anyone deciding to.
func LoadOrCreateAgentKey(path string) (key *agentKey, created bool, err error) {
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		k, perr := parseAgentKey(raw)
		if perr != nil {
			return nil, false, fmt.Errorf("%s: %v", path, perr)
		}
		// Anyone else able to read it would make it worthless: put the mode right.
		if fi, serr := os.Stat(path); serr == nil && fi.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(path, 0o600)
		}
		return k, false, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, false, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, false, err
	}
	content := keyFileHeader + base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, false, err
	}
	_, werr := f.WriteString(content)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = os.Remove(tmp)
		return nil, false, errors.Join(werr, cerr)
	}
	// Link, not rename: if another process made the key in the meantime, keep theirs.
	if err := os.Link(tmp, path); err != nil {
		_ = os.Remove(tmp)
		if errors.Is(err, os.ErrExist) {
			k, _, lerr := LoadOrCreateAgentKey(path)
			return k, false, lerr
		}
		// Filesystems without hard links: a plain rename.
		if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
			return nil, false, err
		}
		if err := os.Rename(tmp, path); err != nil {
			return nil, false, err
		}
	} else {
		_ = os.Remove(tmp)
	}
	return &agentKey{priv: priv, pub: pub, id: keyIDOf(pub)}, true, nil
}

func parseAgentKey(raw []byte) (*agentKey, error) {
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		seed, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("not a Zharp actions key")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		return &agentKey{priv: priv, pub: pub, id: keyIDOf(pub)}, nil
	}
	return nil, errors.New("empty")
}

// signedResultPayload is what the agent signs for each result: which run, which server, and the
// result itself. Zharp reads the result from these bytes.
type signedResultPayload struct {
	V           int          `json:"v"`
	Type        string       `json:"type"` // action-result
	RunID       int64        `json:"runId"`
	ServerID    int64        `json:"serverId"`
	WorkspaceID int64        `json:"workspaceId"`
	Hostname    string       `json:"hostname"`
	RequestID   string       `json:"requestId,omitempty"`
	SignedAt    string       `json:"signedAt"`
	Result      actionResult `json:"result"`
}

// signResult signs a result with this server's key.
func (k *agentKey) signResult(r actionResult, serverID, workspaceID int64, now time.Time) (*signedEnvelope, error) {
	inner := r
	inner.Signed = nil
	payload, err := json.Marshal(signedResultPayload{
		V: 1, Type: "action-result", RunID: r.RunID, ServerID: serverID, WorkspaceID: workspaceID,
		Hostname: r.Hostname, RequestID: r.requestID, SignedAt: stamp(now), Result: inner,
	})
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(k.priv, append([]byte(resultContext), payload...))
	return &signedEnvelope{
		Payload: base64.StdEncoding.EncodeToString(payload),
		Sig:     base64.StdEncoding.EncodeToString(sig),
		KeyID:   k.id,
	}, nil
}

// AgentKeyID makes the key pair if needed and says its id, for `actions enable` (never the key).
func AgentKeyID(path string) (string, bool, error) {
	k, created, err := LoadOrCreateAgentKey(path)
	if err != nil {
		return "", false, err
	}
	return k.id, created, nil
}

package zharpexporter

// Signed action requests (zharp-backend-data/docs/actions-security-model.md, "Signed requests";
// actions-approvals.md, "Signing").
//
// Zharp signs every run it hands the agent with Ed25519. The poll reply carries, per run,
// `signed: {payload, sig, keyId}`: payload is the canonical JSON of the request (base64), and sig
// covers runContext + those exact bytes. The agent verifies the bytes it was sent and reads the
// request from them, never from the unsigned fields next to it.
//
// The agent pins Zharp's public key: ZharpActionsPublicKeys, set at build time
// (-ldflags "-X github.com/zharp-io/agent/zharpexporter.ZharpActionsPublicKeys=<base64>"), or
// actions_public_key in the zharp exporter's config, which replaces it (self-hosted Zharp, local
// development). With no key at all every run is refused.
//
// Keys rotate through a key-rotation message signed by a key the agent already trusts
// (rotationContext). The new key is kept in the actions state file; the old one is trusted for
// retireAfterSec more (at most 7 days), then never again, even though it is still built in.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ZharpActionsPublicKeys is Zharp Cloud's action-signing public key (raw 32-byte Ed25519,
// base64; several separated by commas). It is public: only the matching private key, kept in the
// Zharp backend's environment (ZHARP_ACTIONS_SIGNING_KEY), can sign. Built in so every agent
// trusts Zharp Cloud; -ldflags -X can replace it, and actions_public_key in the config (a
// self-hosted Zharp, local development) takes its place. Later keys arrive as signed rotations.
var ZharpActionsPublicKeys = "gcACjBjItT38AdhxApUQ9HXyYcZiS6VdtT51jrkCL0E="

const (
	runContext      = "zharp-action-run-v1\n"
	rotationContext = "zharp-key-rotation-v1\n"

	// A signed request is run only within this long of Zharp signing it...
	maxSignedAge = 60 * time.Second
	// ...and may look this far in the future, for clocks that disagree a little.
	maxClockSkew = 30 * time.Second
	// The longest a rotated-out key stays trusted.
	maxRetire = 7 * 24 * time.Hour
)

// signedEnvelope is a signed message as Zharp sends it.
type signedEnvelope struct {
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
	KeyID   string `json:"keyId"`
}

// signedPerson is who asked or approved, as Zharp signed it.
type signedPerson struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Role string `json:"role"` // owner | admin | member | viewer | ai
}

type signedTarget struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

// signedRun is the request the agent checks and runs from.
type signedRun struct {
	V           int            `json:"v"`
	Type        string         `json:"type"`
	RequestID   string         `json:"requestId"`
	RunID       int64          `json:"runId"`
	Action      string         `json:"action"`
	Target      signedTarget   `json:"target"`
	Params      map[string]any `json:"params"`
	ServerID    int64          `json:"serverId"`
	Hostname    string         `json:"hostname"`
	WorkspaceID int64          `json:"workspaceId"`
	IssuedAt    string         `json:"issuedAt"`
	QueuedAt    string         `json:"queuedAt"`
	RequestedBy *signedPerson  `json:"requestedBy"`
	ApprovedBy  *signedPerson  `json:"approvedBy"`
	Approval    string         `json:"approval"`
	// Rule is set, with approval "rule" and no approver, when a rule started the run
	// (actions_unattended.go). Read on its own, strictly.
	Rule json.RawMessage `json:"rule,omitempty"`
}

// keyRotation is a key-rotation message's payload.
type keyRotation struct {
	V              int    `json:"v"`
	Type           string `json:"type"`
	PublicKey      string `json:"publicKey"`
	KeyID          string `json:"keyId"`
	PreviousKeyID  string `json:"previousKeyId"`
	IssuedAt       string `json:"issuedAt"`
	RetireAfterSec int64  `json:"retireAfterSec"`
}

// keyIDOf is the first 16 hex characters of SHA-256 over the raw public key (as Zharp computes it).
func keyIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// parsePublicKeys reads base64 raw Ed25519 keys separated by commas or spaces.
func parsePublicKeys(s string) (map[string]ed25519.PublicKey, error) {
	out := map[string]ed25519.PublicKey{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(f))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("an actions public key is not a base64 32-byte Ed25519 key")
		}
		pub := ed25519.PublicKey(raw)
		out[keyIDOf(pub)] = pub
	}
	return out, nil
}

// verifyEnvelope checks a signature against the trusted keys and returns the signed bytes.
func verifyEnvelope(keys map[string]ed25519.PublicKey, context string, env *signedEnvelope) ([]byte, error) {
	if env == nil || env.Payload == "" || env.Sig == "" {
		return nil, errors.New("the request isn't signed")
	}
	pub, ok := keys[env.KeyID]
	if !ok {
		return nil, fmt.Errorf("it is signed with a key this agent doesn't trust (key %s)", safeKeyID(env.KeyID))
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("the signed request is not valid base64")
	}
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("the signature is malformed")
	}
	if !ed25519.Verify(pub, append([]byte(context), payload...), sig) {
		return nil, errors.New("the signature doesn't match")
	}
	return payload, nil
}

// safeKeyID keeps a key id from the wire short and printable for messages and logs.
func safeKeyID(s string) string {
	if len(s) > 16 {
		s = s[:16]
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return "?"
		}
	}
	if s == "" {
		return "?"
	}
	return s
}

// parseSignedRun reads a verified payload.
func parseSignedRun(payload []byte) (signedRun, error) {
	var s signedRun
	if err := json.Unmarshal(payload, &s); err != nil {
		return s, errors.New("the signed request is not valid JSON")
	}
	if s.V != 1 || s.Type != "action-run" {
		return s, errors.New("the signed message is not an action request this agent understands")
	}
	if s.RequestID == "" || len(s.RequestID) > 100 {
		return s, errors.New("the signed request has no request id")
	}
	return s, nil
}

// trustedKeys is the pinned keys plus rotated-in ones, minus retired ones.
func (st *actionsState) trustedKeys(pinned map[string]ed25519.PublicKey, now time.Time) map[string]ed25519.PublicKey {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := map[string]ed25519.PublicKey{}
	for id, k := range pinned {
		out[id] = k
	}
	for _, k := range st.data.Keys {
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		pub := ed25519.PublicKey(raw)
		out[keyIDOf(pub)] = pub
	}
	for id, at := range st.data.Retired {
		if !now.Before(time.Unix(at, 0)) {
			delete(out, id)
		}
	}
	return out
}

// applyRotation takes in a key-rotation message signed by a trusted key. It returns whether
// anything changed; messages already applied, or signed by a key no longer trusted, change nothing.
func (st *actionsState) applyRotation(pinned map[string]ed25519.PublicKey, env signedEnvelope, now time.Time) (bool, error) {
	keys := st.trustedKeys(pinned, now)
	payload, err := verifyEnvelope(keys, rotationContext, &env)
	if err != nil {
		return false, err
	}
	var r keyRotation
	if err := json.Unmarshal(payload, &r); err != nil || r.V != 1 || r.Type != "key-rotation" {
		return false, errors.New("not a key-rotation message")
	}
	if r.PreviousKeyID != env.KeyID {
		return false, errors.New("a key rotation must be signed by the key it replaces")
	}
	raw, err := base64.StdEncoding.DecodeString(r.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return false, errors.New("the rotation's new key is malformed")
	}
	pub := ed25519.PublicKey(raw)
	if keyIDOf(pub) != r.KeyID {
		return false, errors.New("the rotation's key id doesn't match its key")
	}
	if r.KeyID == r.PreviousKeyID {
		return false, errors.New("a key can't replace itself")
	}
	issued, err := time.Parse(time.RFC3339Nano, r.IssuedAt)
	if err != nil {
		return false, errors.New("the rotation has no valid issuedAt")
	}
	retire := time.Duration(r.RetireAfterSec) * time.Second
	if retire < 0 {
		retire = 0
	}
	if retire > maxRetire {
		retire = maxRetire
	}
	retireAt := issued.Add(retire).Unix()

	st.mu.Lock()
	defer st.mu.Unlock()
	if _, retired := st.data.Retired[r.KeyID]; retired {
		return false, errors.New("the rotation's new key was retired before")
	}
	changed := false
	if !st.hasKeyLocked(r.KeyID) {
		st.data.Keys = append(st.data.Keys, storedKey{KeyID: r.KeyID, PublicKey: r.PublicKey, AddedAt: now.Unix()})
		changed = true
	}
	if at, ok := st.data.Retired[r.PreviousKeyID]; !ok || at > retireAt {
		st.data.Retired[r.PreviousKeyID] = retireAt
		changed = true
	}
	if changed {
		st.saveLocked()
	}
	return changed, nil
}

func (st *actionsState) hasKeyLocked(id string) bool {
	for _, k := range st.data.Keys {
		if k.KeyID == id {
			return true
		}
	}
	return false
}

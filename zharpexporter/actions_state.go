package zharpexporter

// What the actions side remembers across restarts, in one small JSON file
// (/var/lib/zharp-collector/actions-state.json, the collector's state directory; on Windows
// %ProgramData%\Zharp\state\actions-state.json):
//
//   seen        request ids run or refused in the last rememberRequestsFor, so a signed request
//               replayed after a restart is still refused (memory alone would reopen the window);
//   workspaces  the workspace each API key belongs to, learned the first time Zharp says so; a
//               poll that later claims another workspace for the same key is not believed;
//   keys        signing keys rotated in (actions_signing.go), and retired ones;
//   unattended  runs a rule started in the last day, counted against actions.yaml's limits
//               (actions_unattended.go).
//
// The file is written with a temporary file and a rename. If it can't be written the agent keeps
// going with what it has in memory and says so in its log.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.uber.org/zap"
)

// How long a request id is remembered. Comfortably longer than a request can stay fresh
// (maxSignedAge + maxClockSkew).
const rememberRequestsFor = 10 * time.Minute

// Most request ids kept: far more than ten minutes of runs on one server.
const maxSeenRequests = 5000

type storedKey struct {
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
	AddedAt   int64  `json:"addedAt"`
}

type stateData struct {
	Seen       map[string]int64 `json:"seen"`
	Workspaces map[string]int64 `json:"workspaces"`
	Keys       []storedKey      `json:"keys"`
	// Retired: key id → unix time from which it is no longer trusted.
	Retired map[string]int64 `json:"retired"`
	// Unattended are the runs counted against actions.yaml's `unattended` limits. CountsLostAt is
	// when a state file was found that couldn't be read (Unix milliseconds): runs before it are unknown.
	Unattended   []unattendedRun `json:"unattended,omitempty"`
	CountsLostAt int64           `json:"countsLostAt,omitempty"`
}

type actionsState struct {
	file   string
	logger *zap.Logger

	mu        sync.Mutex
	data      stateData
	warnedErr bool
}

func newActionsState(file string, logger *zap.Logger) *actionsState {
	st := &actionsState{file: file, logger: logger}
	st.data = stateData{Seen: map[string]int64{}, Workspaces: map[string]int64{}, Retired: map[string]int64{}}
	if file == "" {
		return st
	}
	raw, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		st.data.CountsLostAt = time.Now().UnixMilli()
	}
	if err == nil {
		var d stateData
		if json.Unmarshal(raw, &d) != nil {
			st.data.CountsLostAt = time.Now().UnixMilli()
		} else {
			if d.Seen != nil {
				st.data.Seen = d.Seen
			}
			if d.Workspaces != nil {
				st.data.Workspaces = d.Workspaces
			}
			if d.Retired != nil {
				st.data.Retired = d.Retired
			}
			st.data.Keys = d.Keys
			st.data.Unattended, st.data.CountsLostAt = d.Unattended, d.CountsLostAt
		}
	}
	return st
}

// markRequest records a request id. It returns false if the id was seen already (a replay).
func (st *actionsState) markRequest(id string, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	cutoff := now.Add(-rememberRequestsFor).Unix()
	for k, at := range st.data.Seen {
		if at < cutoff {
			delete(st.data.Seen, k)
		}
	}
	if _, dup := st.data.Seen[id]; dup {
		return false
	}
	if len(st.data.Seen) >= maxSeenRequests {
		// Too many to be real traffic: drop the oldest rather than grow without bound.
		var oldest string
		var at int64
		for k, t := range st.data.Seen {
			if oldest == "" || t < at {
				oldest, at = k, t
			}
		}
		delete(st.data.Seen, oldest)
	}
	st.data.Seen[id] = now.Unix()
	st.saveLocked()
	return true
}

// apiKeyFingerprint names an API key in the state file without storing the key.
func apiKeyFingerprint(apiKey string) string {
	sum := sha256.Sum256([]byte("zharp-actions-identity\n" + apiKey))
	return hex.EncodeToString(sum[:8])
}

// pinWorkspace remembers the workspace an API key belongs to the first time it's told, and
// returns the pinned one: a different answer later doesn't replace it.
func (st *actionsState) pinWorkspace(fp string, workspaceID int64) int64 {
	st.mu.Lock()
	defer st.mu.Unlock()
	if ws, ok := st.data.Workspaces[fp]; ok {
		return ws
	}
	st.data.Workspaces[fp] = workspaceID
	st.saveLocked()
	return workspaceID
}

func (st *actionsState) saveLocked() {
	if st.file == "" {
		return
	}
	_ = st.write(false)
}

// write saves the state; flush also waits until it is on the disk. The caller holds st.mu.
func (st *actionsState) write(flush bool) error {
	raw, err := json.Marshal(st.data)
	if err == nil {
		tmp := st.file + ".new"
		if err = os.MkdirAll(filepath.Dir(st.file), 0o750); err == nil {
			if err = writeStateFile(tmp, raw, flush); err == nil {
				err = os.Rename(tmp, st.file)
			}
		}
	}
	if err != nil && !st.warnedErr {
		st.warnedErr = true
		st.logger.Warn("actions: can't save the actions state file; request ids are remembered in memory only until it can", zap.String("file", st.file), zap.Error(err))
	} else if err == nil {
		st.warnedErr = false
	}
	return err
}

func writeStateFile(path string, raw []byte, flush bool) error {
	if !flush {
		return os.WriteFile(path, raw, 0o600)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

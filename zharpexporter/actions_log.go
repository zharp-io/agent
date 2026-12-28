package zharpexporter

// The server owner's own record of actions: /var/log/zharp/actions.log (on Windows
// %ProgramData%\Zharp\state\actions.log), one JSON line per event
// (received, accepted, refused, result; accepted only for runs a rule started), appended and never rewritten. It is kept even when Zharp is
// unreachable. When it passes actionsLogMax it is renamed to actions.log.1 (replacing the one
// before) and a new file starts, so it never holds more than about twice that.
//
// `zharp-collector actions enable` creates /var/log/zharp for the agent's user (on Windows the
// state folder, open to Administrators and SYSTEM only).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"go.uber.org/zap"
)

var actionsLogMax int64 = 10 << 20

// actionsLogEntry is one line. Only the fields that apply are set.
type actionsLogEntry struct {
	At          string         `json:"at"`
	Event       string         `json:"event"` // received | accepted | refused | result
	RunID       int64          `json:"runId"`
	RequestID   string         `json:"requestId,omitempty"`
	Action      string         `json:"action,omitempty"`
	Target      *signedTarget  `json:"target,omitempty"`
	Params      map[string]any `json:"params,omitempty"`
	RequestedBy *signedPerson  `json:"requestedBy,omitempty"`
	ApprovedBy  *signedPerson  `json:"approvedBy,omitempty"`
	Approval    string         `json:"approval,omitempty"`
	Rule        *signedRule    `json:"rule,omitempty"` // what let it start without a person
	KeyID       string         `json:"keyId,omitempty"`
	Status      string         `json:"status,omitempty"`
	ExitCode    *int           `json:"exitCode,omitempty"`
	Error       string         `json:"error,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	StartedAt   string         `json:"startedAt,omitempty"`
	FinishedAt  string         `json:"finishedAt,omitempty"`
	Output      string         `json:"output,omitempty"`
}

type actionsLog struct {
	file   string
	logger *zap.Logger

	mu     sync.Mutex
	warned bool
}

func newActionsLog(file string, logger *zap.Logger) *actionsLog {
	return &actionsLog{file: file, logger: logger}
}

func (l *actionsLog) write(e actionsLogEntry) {
	if l == nil || l.file == "" {
		return
	}
	if e.At == "" {
		e.At = stamp(time.Now())
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if fi, err := os.Stat(l.file); err == nil && fi.Size()+int64(len(line)) > actionsLogMax {
		_ = os.Rename(l.file, l.file+".1")
	}
	err = os.MkdirAll(filepath.Dir(l.file), 0o750)
	var f *os.File
	if err == nil {
		f, err = os.OpenFile(l.file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
	}
	if err == nil {
		_, err = f.Write(line)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil && !l.warned {
		l.warned = true
		l.logger.Warn("actions: can't write the local actions log (run `sudo zharp-collector actions enable` again to create its folder)", zap.String("file", l.file), zap.Error(err))
	} else if err == nil {
		l.warned = false
	}
}

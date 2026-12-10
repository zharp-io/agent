//go:build windows

package zharpexporter

// Windows services: the Restart / Stop / Start service built-ins and the list of services they
// can act on, through the Service Control Manager (no sc.exe, no PowerShell). The agent runs as
// LocalSystem, so it acts itself; the checks a root helper does on Linux (the name, the protected
// list, that the service exists and is reported) are done before it gets here (check).

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Service types that are per-user services (templates and their instances, such as
// CDPUserSvc_1a2b3c): they belong to a signed-in user's session, not to the server.
const serviceUserService = 0x40

// windowsServiceState puts a service's state in systemd's words, which Zharp shows: active,
// inactive, activating, deactivating; sub is Windows' own.
func windowsServiceState(state svc.State) (active, sub string) {
	switch state {
	case svc.Running:
		return "active", "running"
	case svc.StartPending:
		return "activating", "start-pending"
	case svc.ContinuePending:
		return "activating", "continue-pending"
	case svc.StopPending:
		return "deactivating", "stop-pending"
	case svc.PausePending:
		return "deactivating", "pause-pending"
	case svc.Paused:
		return "inactive", "paused"
	}
	return "inactive", "stopped"
}

// listWindowsServices is the server's services (not drivers, not per-user ones, not the protected
// ones), by name, with their display name. Listing needs no administrator rights.
func listWindowsServices() []serviceInfo {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil
	}
	defer windows.CloseServiceHandle(h) //nolint:errcheck
	var buf []byte
	var needed, count uint32
	for {
		var p *byte
		if len(buf) > 0 {
			p = &buf[0]
		}
		err = windows.EnumServicesStatusEx(h, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_WIN32, windows.SERVICE_STATE_ALL,
			p, uint32(len(buf)), &needed, &count, nil, nil)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.ERROR_MORE_DATA) || needed <= uint32(len(buf)) {
			return nil
		}
		buf = make([]byte, needed)
	}
	if count == 0 {
		return []serviceInfo{}
	}
	list := []serviceInfo{}
	for _, s := range unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), int(count)) {
		if s.ServiceStatusProcess.ServiceType&serviceUserService != 0 {
			continue
		}
		name := windows.UTF16PtrToString(s.ServiceName)
		if n, err := normalizeWindowsService(name); err != nil || n != name || protectedWindowsService(name, "restart") != "" {
			continue
		}
		desc := windows.UTF16PtrToString(s.DisplayName)
		if len(desc) > maxServiceDescLen {
			desc = strings.ToValidUTF8(desc[:maxServiceDescLen], "")
		}
		active, sub := windowsServiceState(svc.State(s.ServiceStatusProcess.CurrentState))
		list = append(list, serviceInfo{Name: name, Active: active, Sub: sub, Description: desc})
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	if len(list) > maxServices {
		list = list[:maxServices]
	}
	return list
}

// runWindowsService restarts, stops or starts a service and reports each step as it happens.
func (a *actionRunner) runWindowsService(ctx context.Context, def actionDef, p actionParams, res *actionResult,
	step func(time.Time, string), finish func(string, string) actionResult, timedOut func() actionResult) actionResult {
	verb := strings.TrimSuffix(def.ID, "-service")
	step(a.now(), map[string]string{"restart": "Restarting ", "stop": "Stopping ", "start": "Starting "}[verb]+p.Name)
	err := controlWindowsService(ctx, verb, p.Name, a.now, func(text string) { step(a.now(), text) })
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		step(a.now(), "Failed: "+err.Error())
		return finish("failed", err.Error())
	}
	zero := 0
	res.ExitCode = &zero
	return finish("succeeded", "")
}

// controlWindowsService does verb (restart, stop, start) and waits for the service to get there.
func controlWindowsService(ctx context.Context, verb, name string, now func() time.Time, step func(string)) error {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("can't reach the Service Control Manager: %w", err)
	}
	m := &mgr.Mgr{Handle: h}
	defer m.Disconnect() //nolint:errcheck
	name16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	sh, err := windows.OpenService(h, name16, windows.SERVICE_START|windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS|windows.SERVICE_ENUMERATE_DEPENDENTS)
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return fmt.Errorf("there is no service %s on this server", name)
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return fmt.Errorf("access to %s was denied (the agent has to run as LocalSystem)", name)
	case err != nil:
		return err
	}
	s := &mgr.Service{Name: name, Handle: sh}
	defer s.Close() //nolint:errcheck
	st, err := s.Query()
	if err != nil {
		return err
	}

	if verb == "stop" || verb == "restart" {
		if st.State == svc.Stopped {
			if verb == "stop" {
				step(name + " was already stopped")
				return nil
			}
		} else {
			began := now()
			_, err := s.Control(svc.Stop)
			switch {
			case errors.Is(err, windows.ERROR_DEPENDENT_SERVICES_RUNNING):
				deps, _ := s.ListDependentServices(svc.Active)
				return fmt.Errorf("services that need %s are running (%s): stop them first", name, strings.Join(deps, ", "))
			case errors.Is(err, windows.ERROR_INVALID_SERVICE_CONTROL):
				return fmt.Errorf("%s doesn't accept a stop right now (it is %s)", name, stateWord(st.State))
			case err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE):
				return err
			}
			if _, err := waitServiceState(ctx, s, svc.Stopped); err != nil {
				return err
			}
			step("Stopped after " + humanSecs(now().Sub(began)))
		}
	}

	if verb == "start" || verb == "restart" {
		if verb == "start" && st.State == svc.Running {
			step(name + " was already running")
			return nil
		}
		err := s.Start()
		switch {
		case errors.Is(err, windows.ERROR_SERVICE_DISABLED):
			return fmt.Errorf("%s is disabled: set its startup type to Manual or Automatic first", name)
		case err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING):
			return err
		}
		got, err := waitServiceState(ctx, s, svc.Running)
		if err != nil {
			return err
		}
		if got.State != svc.Running {
			code := got.Win32ExitCode
			if code == uint32(windows.ERROR_SERVICE_SPECIFIC_ERROR) {
				code = got.ServiceSpecificExitCode
			}
			return fmt.Errorf("%s stopped while starting (exit code %d)", name, code)
		}
		step("Started")
	}
	if st, err := s.Query(); err == nil {
		step("Now " + stateWord(st.State))
	}
	return nil
}

// waitServiceState polls until the service is in want. Waiting for Running also ends when it
// stops again (it failed to start); the state it ended in is returned.
func waitServiceState(ctx context.Context, s *mgr.Service, want svc.State) (svc.Status, error) {
	for {
		st, err := s.Query()
		if err != nil {
			return st, err
		}
		if st.State == want || (want == svc.Running && st.State == svc.Stopped) {
			return st, nil
		}
		select {
		case <-ctx.Done():
			return st, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func stateWord(s svc.State) string {
	_, sub := windowsServiceState(s)
	return strings.ReplaceAll(sub, "-", " ")
}

//go:build windows

package zharpexporter

// What actions need from Windows itself: who may have written a file, a folder only
// Administrators and SYSTEM can open, whether the agent runs elevated, Docker's named pipe, and
// process trees that end with the action (job objects). The Service Control Manager is in
// actions_scm_windows.go.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// checkRootOwned: the root helper is Linux-only; Windows' rule for the same files is
// checkActionsFileTrusted.
func checkRootOwned(path string) error { return checkChecksFileTrusted(path) }

// checkActionsFileTrusted: the same rule as checks.yaml. Administrators or SYSTEM own it and only
// they may write it: the agent runs what it says as LocalSystem.
func checkActionsFileTrusted(path string) error { return checkChecksFileTrusted(path) }

// runAsUser: custom actions run as LocalSystem on Windows (validateCustom refuses run_as).
func runAsUser(*exec.Cmd, *user.User) error {
	return errors.New("on Windows custom actions run as LocalSystem")
}

// processElevated: the agent runs with administrator rights (the service runs as LocalSystem).
func processElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// dialPipe connects to a named pipe (Docker's \\.\pipe\docker_engine).
func dialPipe(ctx context.Context, pipe string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, pipe)
}

// pipeExists looks the pipe up without connecting to it (os.Stat opens it, and fails while all
// of its instances are busy).
func pipeExists(pipe string) bool {
	name, err := windows.UTF16PtrFromString(pipe)
	if err != nil {
		return false
	}
	var data windows.Win32finddata
	h, err := windows.FindFirstFile(name, &data)
	if err != nil {
		return false
	}
	windows.FindClose(h) //nolint:errcheck
	return true
}

// runGroup runs the command in a job object of its own and, when its time is up, ends the whole
// job: a script's children don't outlive the action's timeout. The process starts suspended and
// is resumed once it is in the job, so nothing it starts can slip out first. Children still
// running when it finishes normally are left alone, as on Linux.
func runGroup(cmd *exec.Cmd) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		// No job object: the process alone is killed at the timeout.
		return cmd.Run()
	}
	defer windows.CloseHandle(job) //nolint:errcheck
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
	cmd.Cancel = func() error {
		if err := windows.TerminateJobObject(job, 1); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	if err := joinAndResume(job, uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return fmt.Errorf("start %s: %w", filepath.Base(cmd.Path), err)
	}
	return cmd.Wait()
}

// joinAndResume puts a suspended process in the job and resumes its thread.
func joinAndResume(job windows.Handle, pid uint32) error {
	p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return err
	}
	err = windows.AssignProcessToJobObject(job, p)
	windows.CloseHandle(p) //nolint:errcheck
	if err != nil {
		return err
	}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(snap) //nolint:errcheck
	te := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	resumed := false
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if te.OwnerProcessID != pid {
			continue
		}
		t, oerr := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, te.ThreadID)
		if oerr != nil {
			return oerr
		}
		_, rerr := windows.ResumeThread(t)
		windows.CloseHandle(t) //nolint:errcheck
		if rerr != nil {
			return rerr
		}
		resumed = true
	}
	if !resumed {
		return errors.New("its thread wasn't found to resume")
	}
	return nil
}

// securePrivateDir makes dir (the actions state folder: the server's private key, the state, the
// blocked addresses, the log) and closes it to everyone but Administrators and SYSTEM, with
// nothing inherited from ProgramData. Anything already in it that someone else could have
// written is not the agent's and is removed.
func securePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	var entries []windows.EXPLICIT_ACCESS
	for _, sid := range []*windows.SID{system, admins} {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		})
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		admins, nil, acl, nil); err != nil {
		return fmt.Errorf("set permissions on %s: %w", dir, err)
	}
	list, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range list {
		p := filepath.Join(dir, e.Name())
		if checkChecksFileTrusted(p) != nil {
			if err := os.RemoveAll(p); err != nil {
				return fmt.Errorf("%s isn't the agent's and can't be removed: %w", p, err)
			}
		}
	}
	return nil
}

// SecurePrivateDir is securePrivateDir for `zharp-collector actions enable`.
func SecurePrivateDir(dir string) error { return securePrivateDir(dir) }

// ActionsFileTrusted is checkActionsFileTrusted for `zharp-collector actions status`.
func ActionsFileTrusted(path string) error { return checkActionsFileTrusted(path) }

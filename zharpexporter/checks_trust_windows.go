//go:build windows

package zharpexporter

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Rights that let someone change the file's contents or who may change them (FILE_WRITE_DATA
// 0x2, FILE_APPEND_DATA 0x4).
const checksWriteRights = 0x2 | 0x4 | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL

// checkChecksFileTrusted: checks.yaml must be owned by Administrators or SYSTEM, and only they may
// write it (the agent runs what it lists, as LocalSystem).
func checkChecksFileTrusted(path string) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("%s: can't read who may change it: %v", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !adminOrSystem(owner) {
		return fmt.Errorf("%s must be owned by Administrators or SYSTEM", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%s: can't read who may change it: %v", path, err)
	}
	if dacl == nil {
		return fmt.Errorf("%s must not be writable by everyone", path)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("%s: can't read who may change it: %v", path, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if uint32(ace.Mask)&checksWriteRights == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !adminOrSystem(sid) {
			return fmt.Errorf("%s must be writable only by Administrators and SYSTEM (%s can change it)", path, sid.String())
		}
	}
	return nil
}

func adminOrSystem(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalSystemSid)
}

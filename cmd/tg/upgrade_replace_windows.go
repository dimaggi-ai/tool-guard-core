//go:build windows

package main

import (
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

// upgradeOwnedByCurrentUser reports whether path is owned by the user
// running tg: its owner SID is the process token's user, or a group in the
// token that this process may set as the owner of files it creates. The
// second case covers an elevated session, whose new files are owned by
// BUILTIN\Administrators rather than by the user. It answers false when it
// cannot tell, and for a file owned by any other user or group.
func upgradeOwnedByCurrentUser(path string, _ fs.FileInfo) bool {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	token := windows.GetCurrentProcessToken()
	tu, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	var groups []windows.SIDAndAttributes
	if tg, err := token.GetTokenGroups(); err == nil {
		groups = tg.AllGroups()
	}
	return upgradeOwnerIsToken(owner, tu.User.Sid, groups)
}

// upgradeOwnerIsToken reports whether owner is user, or one of groups that
// the token may assign as a file owner: the group carries SE_GROUP_OWNER, is
// enabled, and is not deny-only. In a filtered (not elevated) administrator
// token BUILTIN\Administrators is deny-only, so files owned by that group are
// accepted only from an elevated token. Groups every token holds, such as
// Everyone or Users, lack SE_GROUP_OWNER and never match.
func upgradeOwnerIsToken(owner, user *windows.SID, groups []windows.SIDAndAttributes) bool {
	if owner == nil {
		return false
	}
	if user != nil && owner.Equals(user) {
		return true
	}
	const need = windows.SE_GROUP_ENABLED | windows.SE_GROUP_OWNER
	for _, g := range groups {
		if g.Sid == nil || g.Attributes&need != need || g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0 {
			continue
		}
		if owner.Equals(g.Sid) {
			return true
		}
	}
	return false
}

// replaceExecutable replaces target with staged on Windows. Windows does not
// let a running .exe be overwritten or deleted, but it does let it be
// renamed. So the old file moves aside to target.old, the staged file takes
// its name, and target.old is removed when nothing runs it any more (now, or
// at the next upgrade). If the second rename fails, the old file is moved
// back. This is the method github.com/minio/selfupdate uses, without its
// signature and patch features, which tg upgrade does not need.
func replaceExecutable(staged, target string) error {
	old := target + ".old"
	// A previous upgrade may have left target.old behind; it is not running
	// any more unless that old process still is, in which case this fails
	// and the rename below reports it.
	_ = os.Remove(old)
	if err := os.Rename(target, old); err != nil {
		return fmt.Errorf("move the old file aside to %s: %w", old, err)
	}
	if err := os.Rename(staged, target); err != nil {
		if rerr := os.Rename(old, target); rerr != nil {
			return fmt.Errorf("install the new file: %w; restoring the old file also failed: %v (it is at %s)", err, rerr, old)
		}
		return fmt.Errorf("install the new file: %w", err)
	}
	// Removing fails while the old tg.exe is still running (it is: this
	// process). The file is removed by the next upgrade.
	_ = os.Remove(old)
	return nil
}

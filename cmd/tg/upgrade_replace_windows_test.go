//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func mustSID(t *testing.T, s string) *windows.SID {
	t.Helper()
	sid, err := windows.StringToSid(s)
	if err != nil {
		t.Fatalf("StringToSid(%q): %v", s, err)
	}
	return sid
}

func TestUpgradeOwnerIsTokenGroups(t *testing.T) {
	user := mustSID(t, "S-1-5-21-1000000000-2000000000-3000000000-1001")
	other := mustSID(t, "S-1-5-21-1000000000-2000000000-3000000000-1002")
	admins := mustSID(t, "S-1-5-32-544")
	users := mustSID(t, "S-1-5-32-545")
	everyone := mustSID(t, "S-1-1-0")
	const (
		enabled  = windows.SE_GROUP_ENABLED | windows.SE_GROUP_ENABLED_BY_DEFAULT | windows.SE_GROUP_MANDATORY
		owner    = windows.SE_GROUP_OWNER
		denyOnly = windows.SE_GROUP_USE_FOR_DENY_ONLY
	)
	elevated := []windows.SIDAndAttributes{
		{Sid: everyone, Attributes: enabled},
		{Sid: admins, Attributes: enabled | owner},
		{Sid: users, Attributes: enabled},
	}
	filtered := []windows.SIDAndAttributes{
		{Sid: everyone, Attributes: enabled},
		{Sid: admins, Attributes: denyOnly},
		{Sid: users, Attributes: enabled},
	}
	disabledOwner := []windows.SIDAndAttributes{
		{Sid: admins, Attributes: owner},
	}
	cases := []struct {
		name   string
		owner  *windows.SID
		groups []windows.SIDAndAttributes
		want   bool
	}{
		{"token user, no groups", user, nil, true},
		{"token user, elevated", user, elevated, true},
		{"administrators from an elevated token", admins, elevated, true},
		{"administrators from a filtered token (deny-only)", admins, filtered, false},
		{"administrators deny-only even with the owner flag", admins, []windows.SIDAndAttributes{{Sid: admins, Attributes: enabled | owner | denyOnly}}, false},
		{"administrators owner group not enabled", admins, disabledOwner, false},
		{"everyone is enabled but cannot own files", everyone, elevated, false},
		{"users is enabled but cannot own files", users, elevated, false},
		{"another user", other, elevated, false},
		{"another user, filtered token", other, filtered, false},
		{"nil owner", nil, elevated, false},
	}
	for _, c := range cases {
		if got := upgradeOwnerIsToken(c.owner, user, c.groups); got != c.want {
			t.Errorf("%s: upgradeOwnerIsToken = %v, want %v", c.name, got, c.want)
		}
	}
}

// A file this process creates is owned by the token user, or by
// Administrators when the process is elevated; either way it is ours.
func TestUpgradeOwnedByCurrentUserNewFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".tg-upgrade-own")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if !upgradeOwnedByCurrentUser(p, info) {
		sd, _ := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		var o string
		if sd != nil {
			if sid, _, err := sd.Owner(); err == nil && sid != nil {
				o = sid.String()
			}
		}
		t.Fatalf("new file %s (owner %s) not treated as owned by the current user", p, o)
	}
}

// A system file is owned by TrustedInstaller (or SYSTEM), never by the
// running user or a group the token may assign as owner.
func TestUpgradeOwnedByCurrentUserSystemFile(t *testing.T) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		t.Skip("SystemRoot not set")
	}
	p := filepath.Join(root, "System32", "kernel32.dll")
	info, err := os.Lstat(p)
	if err != nil {
		t.Skipf("no %s: %v", p, err)
	}
	if upgradeOwnedByCurrentUser(p, info) {
		t.Fatalf("%s treated as owned by the current user", p)
	}
}

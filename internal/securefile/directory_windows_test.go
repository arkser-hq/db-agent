package securefile

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWorkspaceWindowsDACLIsProtected(t *testing.T) {
	dir, err := MkdirTemp(t.TempDir(), ".restore-work-")
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || checkDACL(sd) != nil {
		t.Fatal("workspace did not receive a protected System/Administrators DACL")
	}
}

func TestEnsurePrivateDirWindowsDACLIsProtected(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "archived")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatalf("re-checking protected directory failed: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || checkDACL(sd) != nil {
		t.Fatal("archived directory did not receive a protected System/Administrators DACL")
	}
}

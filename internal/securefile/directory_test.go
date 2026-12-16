package securefile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPrivateWorkspaceCanHoldOnlyExplicitlyProtectedOutput(t *testing.T) {
	dir, err := MkdirTemp(t.TempDir(), ".restore-work-")
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatal("private workspace was not a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0700 {
		t.Fatal("workspace permissions were public")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal("empty private workspace couldn't be cleaned up")
	}
}

func TestEnsurePrivateDirCreatesVerifiesAndRejectsUnsafePaths(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "archived")

	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatalf("create private dir failed: %v", err)
	}
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatalf("re-checking private dir failed: %v", err)
	}

	file := filepath.Join(base, "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(file); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("expected ErrUnsafe for regular file, got %v", err)
	}

	if runtime.GOOS != "windows" {
		public := filepath.Join(base, "public")
		if err := os.Mkdir(public, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(public, 0755); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateDir(public); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("expected ErrUnsafe for world-accessible dir, got %v", err)
		}

		link := filepath.Join(base, "link")
		if err := os.Symlink(dir, link); err != nil {
			t.Fatal(err)
		}
		if err := EnsurePrivateDir(link); !errors.Is(err, ErrUnsafe) {
			t.Fatalf("expected ErrUnsafe for symlink dir, got %v", err)
		}
	}
}

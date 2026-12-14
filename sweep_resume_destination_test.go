package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResumeDestinationParent(t *testing.T) {
	dir := t.TempDir()
	src, other := filepath.Join(dir, "source"), filepath.Join(dir, "other")
	nested, checkpoint := filepath.Join(src, ".checkpoints-1"), filepath.Join(other, "deep")
	for _, p := range []string{src, other, nested, checkpoint} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	// A saved folder can be named anything. Forbidding writes under another
	// saved run must not depend on either its basename or the source's identity.
	if err := os.WriteFile(filepath.Join(other, sweepCoverageName), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(src)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// Unlike a symlink, a mapped share/bind mount of a descendant may have
	// no visible source ancestor in its path. Exercise the identity fallback
	// without needing mount privileges on the test host.
	srcID, err := root.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	nestedID, err := os.Stat(nested)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkResumeDirectoryTree(t.Context(), root, []os.FileInfo{srcID}, nestedID); err == nil {
		t.Fatal("accepted a second view of a source subdirectory")
	}
	for _, p := range []string{src, nested, other, checkpoint, "relative", filepath.Join(dir, "missing")} {
		if got, err := openResumeParent(t.Context(), root, p); err == nil {
			got.Close()
			t.Fatalf("accepted unsafe or missing output parent %q", p)
		}
	}
	f, err := openResumeParent(t.Context(), root, "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.Stat(dir)
	if err != nil || !os.SameFile(info, expected) {
		t.Fatalf("wrong default parent: %s, %v", f.Name(), err)
	}
	t.Run("alias", func(t *testing.T) {
		alias := filepath.Join(dir, "alias")
		if err := os.Symlink(nested, alias); err != nil {
			t.Skipf("directory symlink unavailable: %v", err)
		}
		if got, err := openResumeParent(t.Context(), root, alias); err == nil {
			got.Close()
			t.Fatal("accepted a symlink into the original run")
		}
	})
}

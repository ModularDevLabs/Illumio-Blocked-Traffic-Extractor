package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestSweepLockCrashRecovery(t *testing.T) {
	if name := os.Getenv("SWEEP_LOCK_TEST_CHILD"); name != "" {
		root, err := os.OpenRoot(name)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		release, err := acquireSweepLock(root)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		fmt.Println("LOCKED")
		time.Sleep(time.Minute)
		return
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSweepLockCrashRecovery$")
	cmd.Env = append(os.Environ(), "SWEEP_LOCK_TEST_CHILD="+root.Name())
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	scan := bufio.NewScanner(out)
	ready := scan.Scan() && scan.Text() == "LOCKED"
	release, err := acquireSweepLock(root)
	if release != nil {
		release()
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if !ready || !errors.Is(err, errSweepLocked) || ctx.Err() != nil {
		t.Fatalf("expected non-blocking contention: helper %q, err %v, timeout %v", scan.Text(), err, ctx.Err())
	}
	release, err = acquireSweepLock(root)
	if err != nil {
		t.Fatal("failed to recover the lock after a crash:", err)
	}
	release()
	release, err = acquireSweepLock(root)
	if err != nil {
		t.Fatal("failed to reopen after normal release:", err)
	}
	release()
}

func TestSweepLockRejectsUnexpectedFiles(t *testing.T) {
	for _, kind := range []string{"occupied", "symlink", "hardlink"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "target")
			name := filepath.Join(dir, sweepLockName)
			if err := os.WriteFile(target, nil, 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "occupied":
				if err := os.WriteFile(name, []byte("unrelated"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("target", name); err != nil {
					t.Skip(err)
				}
			case "hardlink":
				if err := os.Link(target, name); err != nil {
					t.Skip(err)
				}
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			if release, err := acquireSweepLock(root); err == nil {
				release()
				t.Fatalf("accepted %s", kind)
			}
			got, err := os.ReadFile(name)
			if err != nil || (kind == "occupied" && string(got) != "unrelated") || (kind != "occupied" && len(got) != 0) {
				t.Fatalf("changed unrelated file: %q %v", got, err)
			}
		})
	}
}

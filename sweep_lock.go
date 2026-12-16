package main

import (
	"errors"
	"fmt"
	"os"
	"sync"
)

const sweepLockName = ".sweep-lock"

var errSweepLocked = errors.New("another sweep is writing to this folder; stop that sweep and wait for it to finish saving before resuming")

// The OS owns the lock while the handle is open, even across manifest
// replacements. Never remove the empty file: unlinking it could let a second
// writer lock a different file under the same name. A crash releases the lock.
func acquireSweepLock(root *os.Root) (func(), error) {
	before, err := root.Lstat(sweepLockName)
	flags := os.O_RDWR
	switch {
	case errors.Is(err, os.ErrNotExist):
		flags |= os.O_CREATE | os.O_EXCL
	case err != nil:
		return nil, err
	case !before.Mode().IsRegular() || before.Size() != 0:
		return nil, errors.New("unexpected file at the sweep lock location")
	}
	file, err := root.OpenFile(sweepLockName, flags, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errSweepLocked
		}
		return nil, fmt.Errorf("open sweep lock: %w", err)
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != 0 || (before != nil && !os.SameFile(before, info)) {
		file.Close()
		return nil, errors.New("sweep lock changed while opening the folder")
	}
	unlock, err := lockSweepFile(file, info)
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("lock sweep folder: %w", err)
	}
	release := sync.OnceFunc(func() {
		unlock()
		file.Close()
	})
	if current, err := root.Lstat(sweepLockName); err != nil || !os.SameFile(current, info) {
		release()
		return nil, errors.New("sweep lock changed during acquisition")
	}
	return release, nil
}

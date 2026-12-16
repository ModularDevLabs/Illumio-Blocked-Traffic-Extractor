package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

func lockSweepFile(file *os.File, _ os.FileInfo) (func(), error) {
	handle := windows.Handle(file.Fd())
	var st windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &st); err != nil {
		return nil, err
	}
	if st.NumberOfLinks != 1 {
		return nil, errors.New("expected a private sweep lock file without hard links")
	}
	var offset windows.Overlapped
	if err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &offset); err != nil {
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, errSweepLocked
		}
		return nil, err
	}
	return func() { _ = windows.UnlockFileEx(handle, 0, 1, 0, &offset) }, nil
}

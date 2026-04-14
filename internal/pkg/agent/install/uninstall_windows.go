// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build windows

package install

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileRenameInfo mirrors FILE_RENAME_INFO from the Win32 API.
// On 64-bit Windows the layout is:
//
//	Flags[4] (ReplaceIfExists/Flags union) + implicit pad[4] +
//	RootDirectory[8] + FileNameLength[4] + FileName[n*2]
//
// The Go compiler inserts 4 bytes of implicit padding between Flags (uint32)
// and RootDirectory (uintptr) to satisfy pointer alignment, matching the
// Windows layout exactly on 64-bit.
type fileRenameInfo struct {
	Flags          uint32    // 0 = don't replace if destination exists
	RootDirectory  uintptr   // NULL = rename within the same file (stream rename)
	FileNameLength uint32    // length of FileName in bytes (no null terminator)
	FileName       [7]uint16 // ":delete" in UTF-16LE (7 code units)
}

// fileDispositionInfo mirrors FILE_DISPOSITION_INFO from the Win32 API.
type fileDispositionInfo struct {
	DeleteFile uint8 // BOOLEAN: 1 = mark file for deletion on close
}

const (
	// fileRenameInfoClass is the FILE_INFO_BY_HANDLE_CLASS value for FILE_RENAME_INFO.
	fileRenameInfoClass = 3

	// fileDispositionInfoClass is the FILE_INFO_BY_HANDLE_CLASS value for
	// FILE_DISPOSITION_INFO. This uses the old FileDispositionInformation code
	// path, which does NOT perform the FILE_DISPOSITION_FORCE_IMAGE_SECTION_CHECK
	// that Go 1.25's os.RemoveAll triggers via FileDispositionInformationEx
	// (class 64). Using class 4 allows marking running executables for deletion.
	fileDispositionInfoClass = 4

	// adsStreamName is the NTFS alternate data stream name we rename the primary
	// data stream to before marking the file for deletion. Renaming the stream
	// severs the link between the directory entry and the running image content.
	adsStreamName = ":delete"
)

var setFileInformationByHandle = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetFileInformationByHandle")

// isBlockingOnExe reports whether err is an ERROR_ACCESS_DENIED failure caused
// by a running executable preventing deletion. This is the specific error
// Windows returns when os.RemoveAll encounters a file that is mapped as an
// image section (i.e. a running .exe).
func isBlockingOnExe(err error) bool {
	if err == nil {
		return false
	}
	path, errno := getPathFromError(err)
	if path == "" {
		return false
	}
	return errno == syscall.ERROR_ACCESS_DENIED
}

// isRetryableError reports whether err is a transient Windows error that may
// resolve if the operation is retried. Both ERROR_ACCESS_DENIED (running exe)
// and ERROR_SHARING_VIOLATION (file held open by another process) are
// considered retryable.
func isRetryableError(err error) bool {
	if err == nil {
		return false
	}
	path, errno := getPathFromError(err)
	if path == "" {
		return false
	}
	return errno == syscall.ERROR_ACCESS_DENIED || errno == windows.ERROR_SHARING_VIOLATION
}

// removeBlockingExe is called by RemovePath when os.RemoveAll is blocked by a
// running executable. It applies the "ADS trick" to delete the blocking file.
func removeBlockingExe(blockingErr error) error {
	blockedPath, _ := getPathFromError(blockingErr)
	if blockedPath == "" {
		return fmt.Errorf("could not determine blocked path from error: %w", blockingErr)
	}

	if err := deleteRunningExe(blockedPath); err != nil {
		return fmt.Errorf("failed to delete running executable %q: %w", blockedPath, err)
	}
	return nil
}

// deleteRunningExe applies the "ADS trick" to delete a running executable
// without requiring a reboot:
//
//  1. Open the file with DELETE access. The Windows image loader opens
//     executables with FILE_SHARE_DELETE, so this succeeds even while the
//     process is running.
//  2. Rename the primary data stream from "" to ":delete" (an alternate data
//     stream) via SetFileInformationByHandle with FileRenameInfo (class 3).
//     This severs the directory entry from the exe content and prevents new
//     readers from accessing the image.
//  3. Mark the file for deletion via SetFileInformationByHandle with
//     FileDispositionInfo (class 4). Class 4 uses the old
//     FileDispositionInformation code path, which does NOT check for image
//     section mappings. Class 64 (FileDispositionInformationEx), used by
//     os.RemoveAll in Go 1.25+, DOES check and fails with ERROR_ACCESS_DENIED.
//  4. Close the handle. Since the loader closes its file handle after creating
//     the image section object, closing ours removes the last file handle and
//     the directory entry is removed immediately.
func deleteRunningExe(path string) error {
	handle, err := openWithDeleteAccess(path)
	if err != nil {
		return fmt.Errorf("open with DELETE access: %w", err)
	}
	defer windows.CloseHandle(handle) //nolint:errcheck // best-effort close; file deletion takes effect regardless

	if err := renameToADS(handle); err != nil {
		return fmt.Errorf("rename to ADS: %w", err)
	}
	if err := markDeleteOnClose(handle); err != nil {
		return fmt.Errorf("mark delete-on-close: %w", err)
	}
	return nil
}

// openWithDeleteAccess opens the file at path with DELETE access and full
// share flags. The Windows image loader opens executables with
// FILE_SHARE_DELETE, so this succeeds even while the process is running.
func openWithDeleteAccess(path string) (windows.Handle, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	handle, err := windows.CreateFile(
		pathPtr,
		windows.DELETE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return handle, nil
}

// renameToADS renames the primary data stream of the open file to the
// adsStreamName alternate data stream via SetFileInformationByHandle with
// FileRenameInfo (class 3). This severs the directory entry from the running
// image content so that new readers cannot access the executable by name.
func renameToADS(handle windows.Handle) error {
	name, err := windows.UTF16FromString(adsStreamName)
	if err != nil {
		return err
	}
	// UTF16FromString appends a null terminator; strip it for FileNameLength.
	nameSlice := name[:len(name)-1]
	info := fileRenameInfo{
		Flags:          0,
		RootDirectory:  0,
		FileNameLength: uint32(len(nameSlice) * 2), //nolint:gosec // this is 2x the length of a constant string
	}
	copy(info.FileName[:], nameSlice)

	r1, _, e := setFileInformationByHandle.Call(
		uintptr(handle),
		uintptr(fileRenameInfoClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		return e
	}
	return nil
}

// markDeleteOnClose marks the open file handle for deletion when the last
// handle is closed. It uses FileDispositionInfo (class 4), which takes the old
// FileDispositionInformation code path and does NOT check for image section
// mappings. This is safe to use on running executables, unlike class 64
// (FileDispositionInformationEx) used by os.RemoveAll in Go 1.25+.
func markDeleteOnClose(handle windows.Handle) error {
	info := fileDispositionInfo{DeleteFile: 1}
	r1, _, e := setFileInformationByHandle.Call(
		uintptr(handle),
		uintptr(fileDispositionInfoClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		return e
	}
	return nil
}

// getPathFromError extracts the file path and underlying syscall.Errno from a
// *fs.PathError. Returns empty string and 0 if blockingErr is not a
// *fs.PathError wrapping a syscall.Errno.
func getPathFromError(blockingErr error) (string, syscall.Errno) {
	var perr *fs.PathError
	if errors.As(blockingErr, &perr) {
		var errno syscall.Errno
		if errors.As(perr.Err, &errno) {
			return perr.Path, errno
		}
	}
	return "", 0
}

// killNoneChildProcess provides a way of killing a process that is not started as a child of this process.
//
// On Windows when running in unprivileged mode the internal way that golang uses DuplicateHandle to perform the kill
// only works when the process is a child of this process.
func killNoneChildProcess(proc *os.Process) error {
	h, e := syscall.OpenProcess(syscall.PROCESS_TERMINATE, false, uint32(proc.Pid)) //nolint:gosec // G115 Conversion from int to uint32 is safe here.
	if e != nil {
		return os.NewSyscallError("OpenProcess", e)
	}
	defer func() {
		_ = syscall.CloseHandle(h)
	}()
	e = syscall.TerminateProcess(h, 1)
	return os.NewSyscallError("TerminateProcess", e)
}

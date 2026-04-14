// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

//go:build windows

package install

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	cp "github.com/otiai10/copy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startBlockingExe copies the testblocking binary into destDir and starts it.
// Returns the exec.Cmd and the path to the running exe.
func startBlockingExe(t *testing.T, destDir string) (*exec.Cmd, string) {
	t.Helper()

	const (
		pkgName    = "testblocking"
		binaryName = pkgName + ".exe"
	)

	destpath, err := filepath.Abs(filepath.Join(destDir, binaryName))
	require.NoError(t, err)

	srcPath, err := filepath.Abs(filepath.Join(pkgName, binaryName))
	require.NoError(t, err)

	err = cp.Copy(srcPath, destpath, cp.Options{Sync: true})
	require.NoError(t, err)

	cmd := exec.CommandContext(t.Context(), destpath)
	err = cmd.Start()
	require.NoError(t, err)

	t.Cleanup(func() {
		// The process is killed automatically by CommandContext when the test
		// context ends, so Kill may return "Access is denied" and Wait may
		// return a non-zero exit code. We just need to reap the process.
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	return cmd, destpath
}

// TestRemovePath verifies the full end-to-end: RemovePath successfully removes
// a directory containing a running executable.
func TestRemovePath(t *testing.T) {
	rootPath := filepath.Join(t.TempDir(), "target")
	// Simulate the real layout: exe nested inside the versioned/components dirs.
	componentsDir := filepath.Join(rootPath, "data", "elastic-agent-8.15.0", "components")
	require.NoError(t, os.MkdirAll(componentsDir, 0o755))

	startBlockingExe(t, componentsDir)

	err := RemovePath(rootPath)
	assert.NoError(t, err)
}

// TestDeleteRunningExe verifies that deleteRunningExe removes a running
// executable from its directory immediately using the ADS trick.
func TestDeleteRunningExe(t *testing.T) {
	destDir := filepath.Join(t.TempDir(), "target")
	require.NoError(t, os.Mkdir(destDir, 0o755))

	_, exePath := startBlockingExe(t, destDir)

	// Verify the exe cannot be deleted directly while running.
	err := os.Remove(exePath)
	require.Error(t, err, "os.Remove should fail on a running exe")

	// Apply the ADS trick.
	err = deleteRunningExe(exePath)
	require.NoError(t, err, "deleteRunningExe should succeed on a running exe")

	// After the ADS trick the file enters DELETE_PENDING state. It remains
	// accessible by path (os.Stat returns nil) but is invisible to directory
	// enumeration (NtQueryDirectoryFile skips DELETE_PENDING entries). This
	// means os.RemoveAll on the parent directory succeeds without seeing the
	// file, and the file is physically removed once all handles are released.
	err = os.RemoveAll(destDir)
	assert.NoError(t, err, "RemoveAll should succeed after deleteRunningExe")
}

// TestRemoveAllDeletesEverythingExceptBlockingExe verifies that os.RemoveAll
// deletes all files it can and only fails on the running exe.
func TestRemoveAllDeletesEverythingExceptBlockingExe(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "target")
	require.NoError(t, os.Mkdir(destDir, 0o755))

	// Create some additional files alongside the exe.
	require.NoError(t, os.WriteFile(filepath.Join(destDir, "config.yml"), []byte("test"), 0o644))
	subDir := filepath.Join(destDir, "subdir")
	require.NoError(t, os.Mkdir(subDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(subDir, "data.txt"), []byte("test"), 0o644))

	_, exePath := startBlockingExe(t, destDir)

	// RemoveAll should fail on the exe but delete everything else.
	err := os.RemoveAll(destDir)
	require.Error(t, err, "RemoveAll should fail due to running exe")

	// The exe should still exist.
	_, err = os.Stat(exePath)
	assert.NoError(t, err, "exe should still exist")

	// Other files should be gone.
	_, err = os.Stat(filepath.Join(destDir, "config.yml"))
	assert.ErrorIs(t, err, fs.ErrNotExist, "config.yml should be deleted")

	_, err = os.Stat(filepath.Join(subDir, "data.txt"))
	assert.ErrorIs(t, err, fs.ErrNotExist, "data.txt should be deleted")
}

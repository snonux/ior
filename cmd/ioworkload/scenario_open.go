package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

// openBasic opens a file with O_RDWR|O_CREAT, then closes it.
func openBasic() error {
	dir, cleanup, err := makeTempDir("open-basic")
	if err != nil {
		return err
	}
	defer cleanup()

	path := filepath.Join(dir, "testfile.txt")
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT, 0o644)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	return syscall.Close(fd)
}

// openDirfdPaths exercises forms that require userspace dirfd attribution: a
// relative openat pathname plus AT_EMPTY_PATH statx and utimensat calls, in
// that order, all against the same directory descriptor.
func openDirfdPaths() error {
	dir, cleanup, err := makeTempDir("open-dirfd-paths")
	if err != nil {
		return err
	}
	defer cleanup()

	dirFD, err := openDirfdBase(filepath.Join(dir, "dirfd-base"))
	if err != nil {
		return err
	}
	defer syscall.Close(dirFD)

	fd, err := syscall.Openat(dirFD, "relative-openat.txt", syscall.O_RDWR|syscall.O_CREAT, 0o644)
	if err != nil {
		return fmt.Errorf("relative openat: %w", err)
	}
	if err := syscall.Close(fd); err != nil {
		return fmt.Errorf("close relative openat file: %w", err)
	}

	if err := statxEmptyPath(dirFD); err != nil {
		return err
	}
	return utimensatEmptyPath(dirFD)
}

// openDirfdBase creates the base directory and opens it as an O_DIRECTORY
// descriptor for the dirfd-relative calls.
func openDirfdBase(base string) (int, error) {
	if err := os.Mkdir(base, 0o755); err != nil {
		return -1, fmt.Errorf("mkdir dirfd base: %w", err)
	}
	dirFD, err := syscall.Open(base, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return -1, fmt.Errorf("open dirfd base: %w", err)
	}
	return dirFD, nil
}

// statxEmptyPath calls statx(dirFD, "", AT_EMPTY_PATH) so the stat target is
// the descriptor itself and ior must attribute the path from the dirfd.
func statxEmptyPath(dirFD int) error {
	empty := []byte{0}
	var statx [256]byte
	_, _, errno := syscall.Syscall6(
		sysStatx,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(&empty[0])),
		atEmptyPath,
		statxBasicMask,
		uintptr(unsafe.Pointer(&statx[0])),
		0,
	)
	runtime.KeepAlive(empty)
	runtime.KeepAlive(statx)
	if errno != 0 {
		return fmt.Errorf("statx AT_EMPTY_PATH: %w", errno)
	}
	return nil
}

// utimensatEmptyPath calls utimensat(dirFD, "", times, AT_EMPTY_PATH), the
// descriptor-targeted form of utimensat.
func utimensatEmptyPath(dirFD int) error {
	empty := []byte{0}
	times := [2]syscall.Timespec{
		{Sec: 1_000_000_000},
		{Sec: 1_000_000_000},
	}
	_, _, errno := syscall.Syscall6(
		syscall.SYS_UTIMENSAT,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(&empty[0])),
		uintptr(unsafe.Pointer(&times[0])),
		atEmptyPath,
		0,
		0,
	)
	runtime.KeepAlive(empty)
	runtime.KeepAlive(times)
	if errno != 0 {
		return fmt.Errorf("utimensat AT_EMPTY_PATH: %w", errno)
	}
	return nil
}

// openCreat creates a file via raw SYS_CREAT.
// Go's syscall.Creat wraps Open which delegates to openat on amd64,
// so we use the raw syscall to actually exercise the creat tracepoint.
func openCreat() error {
	dir, cleanup, err := makeTempDir("open-creat")
	if err != nil {
		return err
	}
	defer cleanup()

	path := filepath.Join(dir, "creatfile.txt")
	pathBytes, err := syscall.BytePtrFromString(path)
	if err != nil {
		return fmt.Errorf("path bytes: %w", err)
	}
	fd, _, errno := syscall.Syscall(syscall.SYS_CREAT, uintptr(unsafe.Pointer(pathBytes)), 0o644, 0)
	runtime.KeepAlive(pathBytes)
	if errno != 0 {
		return fmt.Errorf("creat: %w", errno)
	}
	return syscall.Close(int(fd))
}

// openEnoent attempts to open a nonexistent file path. The openat syscall
// returns ENOENT, but ior should still capture the enter_openat tracepoint
// because the filename is read on entry before the syscall executes.
func openEnoent() error {
	dir, cleanup, err := makeTempDir("open-enoent")
	if err != nil {
		return err
	}
	defer cleanup()

	path := filepath.Join(dir, "nonexistent", "enoentfile.txt")
	for i := 0; i < 5; i++ {
		_, err = syscall.Open(path, syscall.O_RDONLY, 0)
		if err == nil {
			return fmt.Errorf("expected ENOENT, but open succeeded")
		}
	}
	return nil
}

// openRdonlyWrite opens a file O_RDONLY, then attempts to write to it.
// The write fails with EBADF, but ior should capture both the openat
// tracepoint and the write tracepoint.
func openRdonlyWrite() error {
	dir, cleanup, err := makeTempDir("open-rdonly-write")
	if err != nil {
		return err
	}
	defer cleanup()

	path := filepath.Join(dir, "rdonlyfile.txt")
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT, 0o644)
	if err != nil {
		return fmt.Errorf("create file: %w", err)
	}
	syscall.Close(fd)

	fd, err = syscall.Open(path, syscall.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open rdonly: %w", err)
	}
	defer syscall.Close(fd)

	_, err = syscall.Write(fd, []byte("should fail"))
	if err == nil {
		return fmt.Errorf("expected write to rdonly fd to fail")
	}
	return nil
}

// openPidFilter spawns a child process that performs file I/O. Since ior
// filters by the workload PID, the child's I/O should NOT appear in results.
// The parent also performs its own open so the test can verify positive and
// negative expectations simultaneously.
func openPidFilter() error {
	dir, cleanup, err := makeTempDir("open-pid-filter")
	if err != nil {
		return err
	}
	defer cleanup()

	// Parent opens a file (should be captured by ior).
	parentPath := filepath.Join(dir, "parentfile.txt")
	fd, err := syscall.Open(parentPath, syscall.O_RDWR|syscall.O_CREAT, 0o644)
	if err != nil {
		return fmt.Errorf("parent open: %w", err)
	}
	syscall.Close(fd)

	// Spawn a child process that creates a file with a distinctive name.
	childPath := filepath.Join(dir, "childfile.txt")
	cmd := exec.Command("touch", childPath)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("child touch: %w", err)
	}
	return nil
}

// openHow mirrors the kernel's struct open_how (uapi/linux/openat2.h):
// the resolve-time configuration that openat2(2) takes by pointer instead of
// a plain flags int. flags carries the O_* open flags, mode the creation mode
// (only meaningful with O_CREAT/O_TMPFILE), and resolve the RESOLVE_* bits.
type openHow struct {
	Flags   uint64
	Mode    uint64
	Resolve uint64
}

// sysOpenat2 is the openat2(2) syscall number on amd64.
const sysOpenat2 = 437

// openOpenat2 opens a file via the raw openat2(2) syscall. Go's syscall package
// has no openat2 wrapper and routes Open/Openat through openat, so we must issue
// the raw syscall to actually exercise the openat2 tracepoint. The path lives at
// args[1] (after dirfd at args[0]); the open flags/mode live INSIDE the open_how
// struct pointed to by args[2], not as a plain int argument. ior reads the path
// directly and copies the first u64 of open_how as the descriptor flags word.
func openOpenat2() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dir, cleanup, err := makeTempDir("open-openat2")
	if err != nil {
		return err
	}
	defer cleanup()

	path := filepath.Join(dir, "openat2file.txt")
	pathBytes, err := syscall.BytePtrFromString(path)
	if err != nil {
		return fmt.Errorf("path bytes: %w", err)
	}

	how := openHow{Flags: uint64(syscall.O_RDWR | syscall.O_CREAT), Mode: 0o644}
	// Use a runtime int variable so the negative AT_FDCWD survives the uintptr
	// conversion: converting the negative constant directly overflows uintptr.
	dirfd := _AT_FDCWD
	fd, _, errno := syscall.Syscall6(
		sysOpenat2,
		uintptr(dirfd),
		uintptr(unsafe.Pointer(pathBytes)),
		uintptr(unsafe.Pointer(&how)),
		unsafe.Sizeof(how),
		0, 0,
	)
	runtime.KeepAlive(pathBytes)
	runtime.KeepAlive(&how)
	if errno != 0 {
		return fmt.Errorf("openat2: %w", errno)
	}
	return syscall.Close(int(fd))
}

// _AT_FDCWD is the special dirfd value meaning "relative to the current working
// directory"; openat2 with an absolute path ignores it but still requires it.
const _AT_FDCWD int = -100

// openByHandleAt creates a file, resolves its handle via name_to_handle_at,
// then opens it via open_by_handle_at. Requires root (CAP_DAC_READ_SEARCH).
//
// ior names the open_by_handle_at row after the pathname of the
// name_to_handle_at that returned the same handle bytes (task k03), so nothing
// here is load-bearing for TestOpenByHandleAt any more: not the thread the two
// calls run on, and not the descriptor numbers this function frees, which the
// deferred cleanup (os.RemoveAll) reopens before ior gets to the exit record.
// The thread is locked only to keep the scenario's syscalls on one tid in the
// trace. The scenarios in scenario_handle.go pin the cases that used to depend
// on those accidents.
func openByHandleAt() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dir, cleanup, err := makeTempDir("open-by-handle-at")
	if err != nil {
		return err
	}
	defer cleanup()

	path := filepath.Join(dir, "handlefile.txt")
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT, 0o644)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	if err := syscall.Close(fd); err != nil {
		return fmt.Errorf("close: %w", err)
	}

	handle, mountFD, err := nameToHandleAt(dir, "handlefile.txt")
	if err != nil {
		return fmt.Errorf("name_to_handle_at: %w", err)
	}
	defer syscall.Close(mountFD)

	fd2, err := openByHandleAtSyscall(mountFD, handle, syscall.O_RDONLY)
	if err != nil {
		return fmt.Errorf("open_by_handle_at: %w", err)
	}
	return syscall.Close(fd2)
}

// openByHandleAtFailures makes open_by_handle_at fail in three ways, five
// times each so a single dropped event cannot fail the test: EBADF (a valid
// handle with mount_fd -1, which the kernel rejects before its permission
// check), ESTALE (the handle of a file unlinked before it is opened), and
// EBADF again for a handle that is not the thread's latest
// (openByHandleAtEbadfOlderHandle). ior names each failed row after the
// pathname its handle was taken of. Requires root (CAP_DAC_READ_SEARCH) for
// the name_to_handle_at/open_by_handle_at pair to get as far as ESTALE.
func openByHandleAtFailures() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dir, cleanup, err := makeTempDir("open-by-handle-at-fail")
	if err != nil {
		return err
	}
	defer cleanup()

	for i := 0; i < 5; i++ {
		if err := openByHandleAtEbadf(dir); err != nil {
			return err
		}
		if err := openByHandleAtEstale(dir, i); err != nil {
			return err
		}
		if err := openByHandleAtEbadfOlderHandle(dir); err != nil {
			return err
		}
	}
	return nil
}

// openByHandleAtEbadf takes the handle of handle-ebadf.txt and opens it with
// mount_fd -1, which must fail with EBADF.
func openByHandleAtEbadf(dir string) error {
	if err := createEmptyFile(filepath.Join(dir, "handle-ebadf.txt")); err != nil {
		return err
	}
	handle, mountFD, err := nameToHandleAt(dir, "handle-ebadf.txt")
	if err != nil {
		return fmt.Errorf("name_to_handle_at: %w", err)
	}
	defer syscall.Close(mountFD)
	return expectOpenByHandleAtErrno(-1, handle, syscall.EBADF)
}

// openByHandleAtEstale takes the handle of a fresh file, unlinks the file and
// opens the handle, which must fail with ESTALE. Every round uses a new name
// so the handle never refers to a file that exists again.
func openByHandleAtEstale(dir string, round int) error {
	name := fmt.Sprintf("handle-estale-%d.txt", round)
	path := filepath.Join(dir, name)
	if err := createEmptyFile(path); err != nil {
		return err
	}
	handle, mountFD, err := nameToHandleAt(dir, name)
	if err != nil {
		return fmt.Errorf("name_to_handle_at: %w", err)
	}
	defer syscall.Close(mountFD)
	if err := syscall.Unlink(path); err != nil {
		return fmt.Errorf("unlink: %w", err)
	}
	return expectOpenByHandleAtErrno(mountFD, handle, syscall.ESTALE)
}

// expectOpenByHandleAtErrno calls open_by_handle_at and reports an error unless
// it failed with want (a successful call's fd is closed first).
func expectOpenByHandleAtErrno(mountFD int, handle []byte, want syscall.Errno) error {
	fd, err := openByHandleAtSyscall(mountFD, handle, syscall.O_RDONLY)
	if err == nil {
		_ = syscall.Close(fd)
		return fmt.Errorf("open_by_handle_at succeeded, want %v", want)
	}
	if !errors.Is(err, want) {
		return fmt.Errorf("open_by_handle_at: %w, want %v", err, want)
	}
	return nil
}

// fileHandle matches the kernel's struct file_handle layout.
type fileHandle struct {
	Size uint32
	Type int32
	// Handle bytes follow immediately after.
}

const (
	sysNameToHandleAt = 303
	sysOpenByHandleAt = 304
)

// nameToHandleAt calls name_to_handle_at(2) and returns the file handle
// and the directory fd. The caller can pass this dirFD as the mount_fd
// argument to open_by_handle_at since any fd on the same filesystem works.
func nameToHandleAt(dirPath, name string) ([]byte, int, error) {
	dirFD, err := syscall.Open(dirPath, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("open dir: %w", err)
	}

	nameBytes, err := syscall.BytePtrFromString(name)
	if err != nil {
		syscall.Close(dirFD)
		return nil, 0, fmt.Errorf("name bytes: %w", err)
	}

	// Start with a buffer large enough for most handles.
	buf := make([]byte, unsafe.Sizeof(fileHandle{})+128)
	fh := (*fileHandle)(unsafe.Pointer(&buf[0]))
	fh.Size = uint32(len(buf) - int(unsafe.Sizeof(fileHandle{})))

	var mountID int32
	_, _, errno := syscall.Syscall6(
		sysNameToHandleAt,
		uintptr(dirFD),
		uintptr(unsafe.Pointer(nameBytes)),
		uintptr(unsafe.Pointer(fh)),
		uintptr(unsafe.Pointer(&mountID)),
		0, 0,
	)
	if errno != 0 {
		syscall.Close(dirFD)
		return nil, 0, fmt.Errorf("syscall: %w", errno)
	}

	handleLen := int(unsafe.Sizeof(fileHandle{})) + int(fh.Size)
	handle := make([]byte, handleLen)
	copy(handle, buf[:handleLen])

	return handle, dirFD, nil
}

// openByHandleAtSyscall calls open_by_handle_at(2).
func openByHandleAtSyscall(mountFD int, handle []byte, flags int) (int, error) {
	fd, _, errno := syscall.Syscall(
		sysOpenByHandleAt,
		uintptr(mountFD),
		uintptr(unsafe.Pointer(&handle[0])),
		uintptr(flags),
	)
	if errno != 0 {
		return 0, fmt.Errorf("syscall: %w", errno)
	}
	return int(fd), nil
}

// openDurationGap performs two openat syscalls for the same path and flags,
// separated by a deliberate sleep. Integration tests use this to assert that
// durationToPrev captures inter-syscall gaps for the same event key.
func openDurationGap() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dir, cleanup, err := makeTempDir("open-duration-gap")
	if err != nil {
		return err
	}
	defer cleanup()

	path := filepath.Join(dir, "gap-shared.txt")

	// Repeat the same open/sleep/open pattern to make the gap observation robust
	// under high test parallelism where individual events can occasionally drop.
	for i := 0; i < 5; i++ {
		fd1, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT, 0o644)
		if err != nil {
			return fmt.Errorf("open first: %w", err)
		}
		if err := syscall.Close(fd1); err != nil {
			return fmt.Errorf("close first: %w", err)
		}

		time.Sleep(800 * time.Millisecond)

		fd2, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT, 0o644)
		if err != nil {
			return fmt.Errorf("open second: %w", err)
		}
		if err := syscall.Close(fd2); err != nil {
			return fmt.Errorf("close second: %w", err)
		}
	}
	return nil
}

// openFlagsFilter gives the -open-flags filter files to tell apart: one opened
// for writing with O_CREAT|O_CLOEXEC, one read back without O_CLOEXEC, an open
// that fails on O_EXCL, and a creat(2), which has no flags argument at all.
func openFlagsFilter() error {
	dir, cleanup, err := makeTempDir("open-flags-filter")
	if err != nil {
		return err
	}
	defer cleanup()

	written := filepath.Join(dir, "flags-written.txt")
	fd, err := syscall.Open(written, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_CLOEXEC, 0o644)
	if err != nil {
		return fmt.Errorf("open for writing: %w", err)
	}
	if _, err := syscall.Write(fd, []byte("flags")); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := syscall.Close(fd); err != nil {
		return fmt.Errorf("close written: %w", err)
	}

	readable := filepath.Join(dir, "flags-read.txt")
	if err := os.Symlink(written, readable); err != nil {
		return fmt.Errorf("symlink: %w", err)
	}
	fd, err = syscall.Open(readable, syscall.O_RDONLY, 0)
	if err != nil {
		return fmt.Errorf("open for reading: %w", err)
	}
	if _, err := syscall.Read(fd, make([]byte, 16)); err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if err := syscall.Close(fd); err != nil {
		return fmt.Errorf("close read: %w", err)
	}

	exclusive := filepath.Join(dir, "flags-exclusive.txt")
	if err := os.Symlink(written, exclusive); err != nil {
		return fmt.Errorf("symlink: %w", err)
	}
	if _, err := syscall.Open(exclusive, syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL, 0o644); !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("exclusive open: got %v, want EEXIST", err)
	}

	created, err := syscall.BytePtrFromString(filepath.Join(dir, "flags-creat.txt"))
	if err != nil {
		return fmt.Errorf("path bytes: %w", err)
	}
	rawFD, _, errno := syscall.Syscall(syscall.SYS_CREAT, uintptr(unsafe.Pointer(created)), 0o644, 0)
	runtime.KeepAlive(created)
	if errno != 0 {
		return fmt.Errorf("creat: %w", errno)
	}
	return syscall.Close(int(rawFD))
}

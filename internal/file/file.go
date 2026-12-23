package file

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"git.buetow.org/ior/internal/types"
)

// File is the common interface for file-like syscall payload representations.
//
// Implementations may represent a live file descriptor-backed handle (FdFile),
// partial path metadata, or a descriptor-free anonymous memory mapping.
//
// Semantics:
//   - Name returns the best single-path identifier for the event. For
//     rename-like events this is the "new" path; for pathname-only events it is
//     the observed pathname.
//   - Flags returns open flags when known, otherwise unknownFlag.
//   - FD returns the tracked file descriptor when one exists, otherwise -1.
//   - String returns a human-readable representation suitable for TUI/CSV use
//     and should remain informative even when Name or FD are unavailable.
type File interface {
	String() string
	Name() string
	Flags() Flags
	FD() int32
}

// StringAppender is the optional allocation-free companion of File.String,
// implemented by every File in this package. The -plain output renders one
// CSV row per syscall into a reused byte buffer; building each file column
// with String() would allocate a string per row only to copy it into that
// buffer.
//
// AppendString appends exactly String()'s text to dst and returns the
// extended slice. When text is non-nil, every traced path component (a
// name, an old/new name) is passed through it - the -escape rewriting of
// attacker-controlled bytes - while the fixed decoration around the paths
// ("%(fd,flags)", "old:", "pathname:") is appended verbatim. That equals
// text(String()) for any per-rune escaper, because the decoration is plain
// printable ASCII that such an escaper leaves alone.
type StringAppender interface {
	AppendString(dst []byte, text func(string) string) []byte
}

// appendText appends s to dst, passing it through text first when non-nil.
func appendText(dst []byte, s string, text func(string) string) []byte {
	if text != nil {
		s = text(s)
	}
	return append(dst, s...)
}

// FdFile represents a file descriptor-backed file reference.
//
// The kernel splits what a descriptor knows into two layers, and FdFile
// mirrors the split (task nr2): the status word lives in the open file
// description, which every duplicate of the descriptor (dup, dup2, dup3,
// F_DUPFD, and the copy a fork inherits) shares through desc. The word holds
// the access mode and O_APPEND/O_NONBLOCK/... and, as open() reported them
// until F_GETFL replaces the word with the kernel's, the open-only flags
// O_CREAT/O_TRUNC/.... FD_CLOEXEC belongs to the descriptor alone and stays
// in the FdFile. Name and number are per descriptor too: the number
// is the table slot, and the name is what that slot was opened (or last
// resolved) as. See fdfile_desc.go for the sharing operations.
type FdFile struct {
	fd int32
	// ident says which file the descriptor stands for (fdfile_ident.go), 0
	// when unknown. It sits in what was padding after fd, so the per-row
	// files keep their size.
	ident uint32
	name  string
	desc  *openFileDesc
	// boundNs is when the fd table bound the number to this file, on the
	// clock of the record timestamps (BoundAt in fdfile_ident.go), 0 when
	// unknown. The word is paid for by own, below, which used to be a
	// separate field of the allocation: an FdFile is still 48 bytes
	// (TestFdFileKeepsItsSize), which matters because every emitted row
	// allocates one (Detach).
	boundNs          uint64
	closeOnExecKnown bool
	closeOnExec      bool
	// fromProcFS marks a descriptor whose name ior cannot vouch for. It is
	// what /proc/<pid>/fd/<fd> showed when ior looked (NewFdWithPid,
	// NewFdWithProcName), or procfs could not answer for it: a later look
	// at the number, not the name a traced call gave the file. A name built
	// from such a link carries the mark too, and so does a pathname below a
	// directory ior has no name for, which no look at procfs was involved
	// in (MarkNameFromProcFS; the field keeps the name of its first use).
	// Dup and Detach copy it with the name.
	fromProcFS bool
	// own is the open file description of an FdFile that owns one: desc
	// points at it (newFdFile, Detach), so a descriptor is one allocation. A
	// duplicate's desc points into its source instead (Dup) and keeps that
	// object alive, which is harmless: it is small. A duplicate's own is an
	// unused copy. Its four bytes share a word with the three flags above.
	own openFileDesc
}

// NewFd constructs an FdFile from explicit descriptor metadata.
func NewFd(fd int32, name string, flags int32) *FdFile {
	f := newFdFile(fd, name)
	f.SetFlags(flags)
	return f
}

// NewFdWithPid resolves descriptor metadata from /proc/<pid>/fd.
func NewFdWithPid(fd int32, pid uint32) *FdFile {
	name, err := os.Readlink(procFdPath(procDir(pid), "/fd/", fd))
	if err != nil {
		return NewUnresolvedFd(fd)
	}
	return NewFdWithProcName(fd, pid, name)
}

// NewFdWithProcName is NewFdWithPid for a caller that has already read the
// /proc/<pid>/fd/<fd> link itself: name is that link text and is used as is,
// so the name the caller inspected is the name the row carries (a second
// readlink could see a different file if the descriptor was closed and reused
// in between). Only the flags still come from /proc/<pid>/fdinfo/<fd>.
func NewFdWithProcName(fd int32, pid uint32, name string) *FdFile {
	f, _, _ := newFdFromProc(fd, procDir(pid), name)
	return f
}

// procDir is the procfs directory of the process pid.
func procDir(pid uint32) string {
	return "/proc/" + strconv.FormatUint(uint64(pid), 10)
}

// procFdPath is the path of descriptor fd in the "/fd/" or "/fdinfo/" part of
// the process directory dir.
func procFdPath(dir, part string, fd int32) string {
	return dir + part + strconv.FormatInt(int64(fd), 10)
}

// newFdFromProc builds the FdFile of a procfs answer for descriptor fd of the
// process whose procfs directory is dir: the link text name, marked as read
// from procfs, with the flags of <dir>/fdinfo/<fd>, or unknown flags when
// that cannot be read or has no flags line. It returns the fdinfo content as
// well, and whether it could be read: the file holds more than the flags
// (NewFdWithPidIdent takes the inode number from it).
func newFdFromProc(fd int32, dir, name string) (*FdFile, []byte, bool) {
	f := newFdFile(fd, name)
	f.fromProcFS = true
	data, err := os.ReadFile(procFdPath(dir, "/fdinfo/", fd))
	if err != nil {
		f.SetFlags(-1)
		return f, nil, false
	}
	if flags, err := parseFlagsFromFdInfo(data); err != nil {
		f.SetFlags(-1)
	} else {
		f.SetFlags(int32(flags))
	}
	return f, data, true
}

// NewUnresolvedFd is the descriptor procfs could not answer for: no name and
// unknown flags. It is also what a caller makes of an answer it cannot
// believe (procFdFile in internal/eventloop_handle.go: a link text that the
// call which returned the descriptor can never have produced).
func NewUnresolvedFd(fd int32) *FdFile {
	f := newFdFile(fd, "")
	f.SetFlags(-1)
	f.fromProcFS = true
	return f
}

func parseFlagsFromFdInfo(data []byte) (Flags, error) {
	value, ok := fdInfoField(data, "flags:")
	if !ok {
		return unknownFlag, fmt.Errorf("flags field not found in fdinfo")
	}
	fields := strings.Fields(value)
	if len(fields) == 0 {
		return unknownFlag, fmt.Errorf("malformed flags line in fdinfo: %q", "flags:"+value)
	}
	flags, err := strconv.ParseUint(fields[0], 8, 32)
	return Flags(flags), err
}

// fdInfoField returns what follows key on the first line of an fdinfo file
// that starts with it.
func fdInfoField(data []byte, key string) (string, bool) {
	for line := range bytes.Lines(data) {
		if value, ok := bytes.CutPrefix(line, []byte(key)); ok {
			return string(bytes.TrimSuffix(value, []byte("\n"))), true
		}
	}
	return "", false
}

// NameFromProcFS reports whether ior cannot vouch for the name: it was read
// from /proc/<pid>/fd rather than learned from a traced call. Such a name
// describes whatever the number was when the event loop got to look, which
// is a newer file once the task closed and reused the number; it is good
// enough for the row it was read for, but must not be passed on as the
// identity of the file (the handle names of internal/eventloop_handle.go
// refuse it). It is also true of a name that was built from such a link, by
// joining a pathname to it or by naming another descriptor after it, and of
// one that is unvouched for without any look at procfs: the bare pathname
// of a descriptor opened below a directory ior could not name
// (MarkNameFromProcFS). The method is named after the first and usual case.
func (f *FdFile) NameFromProcFS() bool {
	return f.fromProcFS
}

// MarkNameFromProcFS records that ior cannot vouch for the name f was built
// with. Either it derives from a /proc/<pid>/fd link - it is such a link
// under another descriptor number, or a pathname joined to one
// (resolveDirfdPath, fsmountFdFile and the open exit handlers in
// internal/eventloop_exit.go) - or it is a pathname whose directory ior
// could not name at all (unvouchedBarePathname there). The constructors
// that read procfs themselves set the mark; this is for a name the caller
// put together. There is no way to take the mark off again: the name of an
// FdFile never changes.
func (f *FdFile) MarkNameFromProcFS() {
	f.fromProcFS = true
}

// Name returns the file's path, or the empty string when it was never
// resolved (e.g. a name whose sys_enter read faulted and never recovered).
func (f *FdFile) Name() string {
	return f.name
}

// String renders the file for the plain-mode CSV row: the name followed by
// "%(fd,flags)". A file without a name renders as "E:name", or as
// "E:ino:<n>" when ior knows which file it was but not what it is called
// (appendUnnamed in fdfile_ident.go).
func (f *FdFile) String() string {
	// The scratch buffer stays on the stack, so String costs only the string copy.
	var scratch [128]byte
	return string(f.AppendString(scratch[:0], nil))
}

// AppendString implements StringAppender.
func (f *FdFile) AppendString(dst []byte, text func(string) string) []byte {
	if len(f.name) == 0 {
		dst = f.appendUnnamed(dst)
	} else {
		dst = appendText(dst, f.name, text)
	}
	dst = append(dst, "%("...)
	dst = strconv.AppendInt(dst, int64(f.fd), 10)
	dst = append(dst, ',')
	dst = f.Flags().AppendTo(dst)
	return append(dst, ')')
}

// Flags returns the file's open-flags word.
func (f *FdFile) Flags() Flags {
	// Keep a partially known word unknown. Returning O_CLOEXEC alone when the
	// status word is unavailable would make its zero access-mode bits look like
	// an authoritative O_RDONLY. The separately remembered descriptor bit is
	// folded in when F_GETFL later supplies the status word.
	status := f.status()
	if status == unknownFlag {
		return unknownFlag
	}
	// FD_CLOEXEC is this descriptor's own state, the status word is the
	// shared open file description's: the row shows the pair as one word. An
	// unknown FD_CLOEXEC keeps the historical clear representation.
	if f.closeOnExecKnown && f.closeOnExec {
		return status | syscall.O_CLOEXEC
	}
	return status
}

// CloseOnExec reports the descriptor's FD_CLOEXEC state: set is the flag's
// value and known says whether that value was ever observed. The state is
// tracked apart from the status-flag word because it belongs to the
// descriptor, not the open file description, and can be learned (F_GETFD,
// F_SETFD, ioctl FIOCLEX/FIONCLEX, dup3, F_DUPFD_CLOEXEC, close_range
// CLOSE_RANGE_CLOEXEC) while the status word is still unknown. Callers
// deciding whether the descriptor survives execve(2) must treat !known as
// "may have been closed".
func (f *FdFile) CloseOnExec() (set, known bool) {
	return f.closeOnExec, f.closeOnExecKnown
}

// FD returns the descriptor number the metadata was recorded for.
func (f *FdFile) FD() int32 {
	return f.fd
}

// SetFlags replaces a complete combined flag word outright: the status part
// goes into the open file description (so every duplicate sees it), the
// O_CLOEXEC bit into this descriptor. Use SetStatusFlags for F_GETFL and
// MergeFlags for partial updates.
func (f *FdFile) SetFlags(flags int32) {
	if Flags(flags) == unknownFlag {
		f.description().status = unknownFlag
		f.closeOnExecKnown = false
		f.closeOnExec = false
		return
	}
	f.description().status = Flags(flags &^ syscall.O_CLOEXEC)
	f.closeOnExecKnown = true
	f.closeOnExec = flags&syscall.O_CLOEXEC != 0
}

// SetStatusFlags replaces the status word reported by F_GETFL, in the shared
// open file description, while retaining this descriptor's separately learned
// FD_CLOEXEC state (the kernel's word cannot carry it). While that descriptor
// bit is still unknown, Flags keeps the historical clear representation; a
// later F_GETFD will make it authoritative.
func (f *FdFile) SetStatusFlags(flags int32) {
	f.description().status = Flags(flags &^ syscall.O_CLOEXEC)
}

// AddFlags ORs the given bits into the flag word: the O_CLOEXEC bit into this
// descriptor, every other bit into the shared open file description.
func (f *FdFile) AddFlags(flags int32) {
	if flags&syscall.O_CLOEXEC != 0 {
		f.closeOnExecKnown = true
		f.closeOnExec = true
	}
	desc := f.description()
	if desc.status == unknownFlag {
		return
	}
	desc.status = Flags(int32(desc.status) | flags&^syscall.O_CLOEXEC)
}

// MergeFlags replaces only the bits selected by mask with the corresponding
// bits of flags and leaves every other bit of the current flag word intact.
//
// This is the update shape fcntl(2) F_SETFL has: it changes the settable
// status flags only, while the access mode (O_RDONLY/O_WRONLY/O_RDWR) and the
// open-only flags (O_CREAT, O_TRUNC, ...) keep the values open(2) was called
// with (the kernel itself forgets the open-only ones, which F_GETFL then drops
// from the word, see SetStatusFlags). Callers
// typically pass the full word they got from F_GETFL, so a plain SetFlags of
// arg&mask would mask the access mode away and make a read-write descriptor
// report as read-only for the rest of its life.
//
// The mask's O_CLOEXEC bit updates this descriptor only (F_SETFD); every other
// selected bit is a status bit and changes the open file description, so a
// F_SETFL through one descriptor is seen through all its duplicates, as in the
// kernel.
//
// Status flags that are not known at all are left unknown: with no base word
// there is nothing to merge into, and materialising one from the masked bits
// alone would assert an access mode (O_RDONLY is the zero value) that was never
// observed. Descriptor-level O_CLOEXEC knowledge is still retained separately
// and is folded in when SetStatusFlags supplies that base word.
func (f *FdFile) MergeFlags(mask, flags int32) {
	if mask&syscall.O_CLOEXEC != 0 {
		f.closeOnExecKnown = true
		f.closeOnExec = flags&syscall.O_CLOEXEC != 0
	}
	desc := f.description()
	if desc.status == unknownFlag {
		return
	}
	statusMask := mask &^ syscall.O_CLOEXEC
	desc.status = Flags((int32(desc.status) &^ statusMask) | (flags & statusMask))
}

type oldnameNewnameFile struct {
	Oldname, Newname string
}

// NewOldnameNewname creates a file representation for rename-like syscalls.
func NewOldnameNewname(oldname, newname []byte) oldnameNewnameFile {
	return oldnameNewnameFile{types.StringValue(oldname), types.StringValue(newname)}
}

// NewOldnameNewnameStrings is NewOldnameNewname for names that are already Go
// strings.
func NewOldnameNewnameStrings(oldname, newname string) oldnameNewnameFile {
	return oldnameNewnameFile{oldname, newname}
}

func (f oldnameNewnameFile) Name() string {
	return f.Newname
}

func (f oldnameNewnameFile) Flags() Flags {
	return unknownFlag
}

func (f oldnameNewnameFile) FD() int32 {
	return -1
}

func (f oldnameNewnameFile) String() string {
	// The scratch buffer stays on the stack, so String costs only the string copy.
	var scratch [128]byte
	return string(f.AppendString(scratch[:0], nil))
}

// AppendString implements StringAppender.
func (f oldnameNewnameFile) AppendString(dst []byte, text func(string) string) []byte {
	dst = append(dst, "old:"...)
	dst = appendText(dst, f.Oldname, text)
	dst = append(dst, " ->new:"...)
	dst = appendText(dst, f.Newname, text)
	dst = append(dst, "%("...)
	dst = f.Flags().AppendTo(dst)
	return append(dst, ')')
}

type pathnameFile struct {
	Pathname string
}

// NewPathnameString creates a path-only file representation of a name that is
// already a Go string.
func NewPathnameString(pathname string) pathnameFile {
	return pathnameFile{pathname}
}

// NewPathname creates a path-only file representation.
func NewPathname(pathname []byte) pathnameFile {
	return pathnameFile{types.StringValue(pathname)}
}

func (f pathnameFile) Name() string {
	return f.Pathname
}

func (f pathnameFile) Flags() Flags {
	return unknownFlag
}

func (f pathnameFile) FD() int32 {
	return -1
}

func (f pathnameFile) String() string {
	// The scratch buffer stays on the stack, so String costs only the string copy.
	var scratch [128]byte
	return string(f.AppendString(scratch[:0], nil))
}

// AppendString implements StringAppender.
func (f pathnameFile) AppendString(dst []byte, text func(string) string) []byte {
	dst = append(dst, "pathname:"...)
	dst = appendText(dst, f.Pathname, text)
	dst = append(dst, "%("...)
	dst = f.Flags().AppendTo(dst)
	return append(dst, ')')
}

type anonymousMappingFile struct{}

// NewAnonymousMapping creates the file representation for an mmap mapping
// whose MAP_ANONYMOUS flag makes the descriptor argument irrelevant.
func NewAnonymousMapping() anonymousMappingFile {
	return anonymousMappingFile{}
}

func (anonymousMappingFile) Name() string {
	return "anon"
}

func (anonymousMappingFile) Flags() Flags {
	return unknownFlag
}

func (anonymousMappingFile) FD() int32 {
	return -1
}

func (anonymousMappingFile) String() string {
	return "anon"
}

// AppendString implements StringAppender.
func (anonymousMappingFile) AppendString(dst []byte, _ func(string) string) []byte {
	return append(dst, "anon"...)
}

// registeredRingFile names an io_uring instance addressed through the task's
// registered-ring table rather than the file descriptor table.
//
// io_uring_enter(IORING_ENTER_REGISTERED_RING), io_uring_register with
// IORING_REGISTER_USE_REGISTERED_RING and a ring created with
// IORING_SETUP_REGISTERED_FD_ONLY all pass or return a small index into that
// table (io_uring_register_ring_fd() in liburing; typically 0). The number
// looks like a descriptor but names no entry of the fd table: resolving it
// there attributes the call to whatever file happens to sit at that fd
// (stdin for index 0).
//
// Which ring the index stands for is known when ior saw the thread register
// it (task js2, internal/eventloop_ringfds.go): ring is then a snapshot of the
// ring's descriptor taken at that moment, and the file reports that ring -
// its name, flags and descriptor number. Without it (ring nil) the index is
// all that is known, and the row is labelled with it.
//
// The descriptor number needs care. A registered ring stays usable after its
// descriptor is closed (the table holds its own reference to the file), and
// the task may then be handed the number again for another file. closed says
// that ior saw the number given up or rebound since the registration: the
// name still is the ring's, the number is not, and FD reports -1.
type registeredRingFile struct {
	index  int32
	closed bool
	ring   *FdFile
}

// NewRegisteredRing creates the file representation for an io_uring ring that
// is addressed by its registered-ring index instead of a file descriptor, and
// of which nothing but the index is known.
func NewRegisteredRing(index int32) registeredRingFile {
	return registeredRingFile{index: index}
}

// NewRegisteredRingOf is NewRegisteredRing for an index whose ring is known:
// ring is the snapshot of the ring's descriptor taken when the thread
// registered it. It must not change afterwards (use Detach), because every
// row of the index shares it. closed says that the descriptor number has
// been given up or rebound since. A nil ring is NewRegisteredRing.
func NewRegisteredRingOf(index int32, ring *FdFile, closed bool) registeredRingFile {
	if ring == nil {
		return NewRegisteredRing(index)
	}
	return registeredRingFile{index: index, closed: closed, ring: ring}
}

// Name returns the ring's name when the ring is known, so that the row is
// counted and filtered with the rows that address the same ring by its
// descriptor, and the "io_uring:reg[<index>]" label otherwise.
func (f registeredRingFile) Name() string {
	if f.ring != nil {
		return f.ring.Name()
	}
	return string(f.appendLabel(nil))
}

// Flags returns the flags of the ring's descriptor, unknown without a ring.
func (f registeredRingFile) Flags() Flags {
	if f.ring != nil {
		return f.ring.Flags()
	}
	return unknownFlag
}

// FD reports the descriptor the ring was registered from while that number
// still is the ring's as far as ior knows, and -1 otherwise: the index is not
// a descriptor, and callers that key state on FD() must not mistake it for
// one.
func (f registeredRingFile) FD() int32 {
	if f.ring == nil || f.closed {
		return -1
	}
	return f.ring.FD()
}

func (f registeredRingFile) String() string {
	var scratch [128]byte
	return string(f.AppendString(scratch[:0], nil))
}

// appendLabel appends "io_uring:reg[<index>]".
func (f registeredRingFile) appendLabel(dst []byte) []byte {
	dst = append(dst, "io_uring:reg["...)
	dst = strconv.AppendInt(dst, int64(f.index), 10)
	return append(dst, ']')
}

// AppendString implements StringAppender, rendering "io_uring:reg[<index>]"
// and, for a known ring, "=<name>%(<fd>,<flags>)" behind it: the index the
// call passed, then the ring the way a row that addresses it by descriptor
// shows it. The name is what procfs or a traced call said, so it goes
// through text like every other name.
func (f registeredRingFile) AppendString(dst []byte, text func(string) string) []byte {
	dst = f.appendLabel(dst)
	if f.ring == nil {
		return dst
	}
	dst = append(dst, '=')
	dst = appendText(dst, f.ring.Name(), text)
	dst = append(dst, "%("...)
	dst = strconv.AppendInt(dst, int64(f.FD()), 10)
	dst = append(dst, ',')
	dst = f.ring.Flags().AppendTo(dst)
	return append(dst, ')')
}

// --- compile-time interface satisfaction assertions ---
//
// *FdFile is the primary public implementation of File used throughout the
// codebase. The assertion causes a build error if FdFile drifts out of sync
// with the File interface contract.

var _ File = (*FdFile)(nil)
var _ File = anonymousMappingFile{}
var _ File = registeredRingFile{}

var _ StringAppender = (*FdFile)(nil)
var _ StringAppender = oldnameNewnameFile{}
var _ StringAppender = pathnameFile{}
var _ StringAppender = anonymousMappingFile{}
var _ StringAppender = registeredRingFile{}

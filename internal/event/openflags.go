package event

import (
	"syscall"

	"git.buetow.org/ior/internal/file"
	"git.buetow.org/ior/internal/types"

	"golang.org/x/sys/unix"
)

// OpenFlags returns the open flags the pair is filtered by: those of its file
// or, when the file has none, those the call asked for. The latter is what
// keeps a failed open selectable: it has no descriptor, so its file is a bare
// pathname. Pairs with neither report file.UnknownFlags (unlike Flags, whose
// zero for a fileless pair reads as O_RDONLY).
func (e *Pair) OpenFlags() file.Flags {
	if e.File != nil {
		if flags := e.File.Flags(); flags != file.UnknownFlags {
			return flags
		}
	}
	switch ev := e.EnterEv.(type) {
	case *types.OpenEvent:
		return RequestedOpenFlags(ev)
	case *types.OpenByHandleAtEvent:
		return file.Flags(ev.Flags)
	case *types.PathEvent:
		if ev.GetTraceId() == types.SYS_ENTER_CREAT {
			return CreatFlags
		}
	}
	return file.UnknownFlags
}

// CreatFlags are the flags creat(2) implies.
const CreatFlags = file.Flags(syscall.O_CREAT | syscall.O_WRONLY | syscall.O_TRUNC)

// RequestedOpenFlags returns the open flags an open-like call was made with.
// open_tree has a flag word of its own and always yields an O_PATH descriptor.
func RequestedOpenFlags(openEv *types.OpenEvent) file.Flags {
	switch openEv.GetTraceId() {
	case types.SYS_ENTER_OPEN_TREE, types.SYS_ENTER_OPEN_TREE_ATTR:
		flags := file.Flags(unix.O_PATH)
		if openEv.Flags&int32(unix.OPEN_TREE_CLOEXEC) != 0 {
			flags |= syscall.O_CLOEXEC
		}
		return flags
	default:
		return file.Flags(openEv.Flags)
	}
}

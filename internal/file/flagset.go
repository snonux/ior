package file

import (
	"fmt"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// UnknownFlags is the flags word of a file whose open flags are not known. It
// renders as O_NONE and its Set is empty.
const UnknownFlags = Flags(-1)

// FlagSet is a set of open(2) flag names, exactly the names Flags.String
// prints. It is a set of names rather than of raw bits because several names
// are not a single bit: O_RDONLY is the absence of access-mode bits, O_SYNC
// contains O_DSYNC and O_TMPFILE contains O_DIRECTORY. Bit 0 is O_RDONLY, bit
// i+1 is flagsToHuman[i].
type FlagSet uint32

const rdonlySet FlagSet = 1

const rdonlyName = "O_RDONLY"

// isReadOnly reports whether the word's access mode is O_RDONLY. An O_PATH
// descriptor has no usable access mode, so its zero bits do not count.
func (f Flags) isReadOnly() bool {
	return int(f)&syscall.O_ACCMODE == syscall.O_RDONLY && int(f)&unix.O_PATH == 0
}

// Set returns the names String prints for f; it is empty for UnknownFlags.
func (f Flags) Set() FlagSet {
	if f == unknownFlag {
		return 0
	}
	var set FlagSet
	if f.isReadOnly() {
		set |= rdonlySet
	}
	for i, toHuman := range flagsToHuman {
		if int(f)&toHuman.mask == toHuman.value {
			set |= 1 << (i + 1)
		}
	}
	return set
}

// Satisfiable reports whether one flags word can carry every name in s. It is
// false for exclusive names, such as two access modes, or O_SYNC and O_DSYNC.
func (s FlagSet) Satisfiable() bool {
	word := 0
	for i, toHuman := range flagsToHuman {
		if s&(1<<(i+1)) != 0 {
			word |= toHuman.value
		}
	}
	return Flags(word).Set()&s == s
}

// Names lists the names in s in the order Flags.String prints them.
func (s FlagSet) Names() []string {
	var names []string
	if s&rdonlySet != 0 {
		names = append(names, rdonlyName)
	}
	for i, toHuman := range flagsToHuman {
		if s&(1<<(i+1)) != 0 {
			names = append(names, toHuman.name)
		}
	}
	return names
}

// ParseFlagName returns the one-element set for an open(2) flag name. Case
// and the O_ prefix are optional, and O_NDELAY is accepted for O_NONBLOCK.
func ParseFlagName(name string) (FlagSet, error) {
	canonical := strings.ToUpper(strings.TrimSpace(name))
	if !strings.HasPrefix(canonical, "O_") {
		canonical = "O_" + canonical
	}
	switch canonical {
	case rdonlyName:
		return rdonlySet, nil
	case "O_NDELAY":
		canonical = "O_NONBLOCK"
	}
	for i, toHuman := range flagsToHuman {
		if toHuman.name == canonical {
			return 1 << (i + 1), nil
		}
	}
	return 0, fmt.Errorf("unknown open flag %q", name)
}

// FlagNames lists every name ParseFlagName knows in canonical form.
func FlagNames() []string {
	return (FlagSet(1)<<(len(flagsToHuman)+1) - 1).Names()
}

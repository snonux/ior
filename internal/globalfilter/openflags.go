package globalfilter

import (
	"fmt"
	"strings"

	"git.buetow.org/ior/internal/file"
)

// FlagsFilter constrains the open flags of a candidate's file: every name in
// Require must be set and none in Exclude. Names mean what the output prints,
// so O_RDONLY selects read-only files and O_DSYNC does not select O_SYNC ones.
// The empty filter matches everything; any other rejects a candidate whose
// flags are unknown, even one that only excludes, because nothing says the
// excluded flag was absent.
type FlagsFilter struct {
	Require file.FlagSet
	Exclude file.FlagSet
}

// ParseFlagsFilter parses a list of open(2) flag names separated by commas,
// pipes or blanks, e.g. "O_WRONLY|O_CREAT" or "creat,!cloexec"; "!" excludes
// a flag. Blank input is no constraint (nil). Unknown names and combinations
// no file can have are errors, since they would only yield an empty trace.
func ParseFlagsFilter(input string) (*FlagsFilter, error) {
	var out FlagsFilter
	for _, token := range strings.FieldsFunc(input, isFlagSeparator) {
		name, exclude := strings.CutPrefix(token, "!")
		set, err := file.ParseFlagName(name)
		if err != nil {
			return nil, err
		}
		if exclude {
			out.Exclude |= set
		} else {
			out.Require |= set
		}
	}
	if !out.isActive() {
		return nil, nil
	}
	if both := out.Require & out.Exclude; both != 0 {
		return nil, fmt.Errorf("open flag %s is both required and excluded", strings.Join(both.Names(), ","))
	}
	if !out.Require.Satisfiable() {
		return nil, fmt.Errorf("open flags %s cannot be set together", strings.Join(out.Require.Names(), ","))
	}
	return &out, nil
}

func isFlagSeparator(r rune) bool {
	return strings.ContainsRune(",| \t", r)
}

// String renders the filter in the form ParseFlagsFilter reads.
func (f *FlagsFilter) String() string {
	if f == nil {
		return ""
	}
	tokens := f.Require.Names()
	for _, name := range f.Exclude.Names() {
		tokens = append(tokens, "!"+name)
	}
	return strings.Join(tokens, ",")
}

func (f *FlagsFilter) isActive() bool {
	return f != nil && f.Require|f.Exclude != 0
}

func (f *FlagsFilter) matches(flags file.Flags) bool {
	if !f.isActive() {
		return true
	}
	if flags == file.UnknownFlags {
		return false
	}
	set := flags.Set()
	return set&f.Require == f.Require && set&f.Exclude == 0
}

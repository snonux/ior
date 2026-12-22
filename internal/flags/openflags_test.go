package flags

import (
	"strings"
	"testing"

	"git.buetow.org/ior/internal/globalfilter"
)

func TestBuildTraceFilterOpenFlags(t *testing.T) {
	want, err := globalfilter.ParseFlagsFilter("O_WRONLY,!O_CLOEXEC")
	if err != nil {
		t.Fatal(err)
	}
	filter := BuildTraceFilter(Config{OpenFlagsFilter: want})
	if filter.OpenFlags == nil || *filter.OpenFlags != *want {
		t.Fatalf("OpenFlags = %v, want %v", filter.OpenFlags, want)
	}
	if filter.OpenFlags == want {
		t.Fatal("the filter shares the config's pointer")
	}
}

func TestParseOpenFlags(t *testing.T) {
	cfg, err := parseForTest(t, "-open-flags", "wronly,creat")
	if err != nil || cfg.OpenFlagsFilter.String() != "O_WRONLY,O_CREAT" {
		t.Fatalf("OpenFlagsFilter = %v, %v", cfg.OpenFlagsFilter, err)
	}
	if _, err := parseForTest(t, "-open-flags", "O_CRAET"); err == nil || !strings.Contains(err.Error(), "O_CRAET") {
		t.Fatalf("typo error = %v, want it named", err)
	}
}

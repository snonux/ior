package main

import (
	"fmt"
	"os"
	"runtime"

	"git.buetow.org/ior/internal"
	"git.buetow.org/ior/internal/flags"
	"git.buetow.org/ior/internal/tui"
)

// main is the entry point for the application. It checks if the OS is Linux,
// parses command-line flags, and runs the internal logic of the application.
// All error output goes to stderr so redirected stdout stays machine-readable
// (e.g. -plain writes its CSV rows to stdout).
func main() {
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "Unsupported OS")
		os.Exit(2)
	}

	// `ior collapsed <file.ior.zst>` derives flamegraph.pl-ready collapsed
	// stacks from a recording. It is dispatched before global flag parsing so
	// the main flag surface stays untouched.
	if len(os.Args) > 1 && os.Args[1] == "collapsed" {
		if err := internal.RunCollapsedConverter(os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "collapsed: %v\n", err)
			os.Exit(2)
		}
		return
	}

	// Parse command-line flags; Parse returns the Config directly so there is no
	// global singleton to read from after this point.
	cfg, err := flags.Parse()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to parse flags: %v\n", err)
		os.Exit(2)
	}

	// Handle -version: print the banner plus version and exit.
	if cfg.ShowVersion {
		flags.PrintVersion()
		return
	}

	// Hand the concrete TUI runner functions to the core internal package.
	// This is the only place that imports both internal and internal/tui, which
	// breaks the cycle: internal no longer imports internal/tui.
	tuiRunners := internal.TUIRunners{
		Trace:          tui.RunWithTraceStarterConfig,
		TestFlames:     tui.RunTestFlamesWithTraceStarterConfig,
		TestLiveFlames: tui.RunTestFlamesWithTraceStarterConfig, // same runner; starter differs (static vs live)
	}

	// Run the internal logic of the application.
	if err := internal.Run(cfg, tuiRunners); err != nil {
		fmt.Fprintf(os.Stderr, "Failed to run: %v\n", err)
		os.Exit(2)
	}
}

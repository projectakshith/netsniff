package main

import (
	"flag"
	"fmt"
	"io"

	"github.com/projectakshith/netsniff/internal/har"

	"github.com/projectakshith/netsniff/internal/report"
)

func runCompare(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, "usage: netsniff compare <before.json> <after.json>")
		return exitClean
	}
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: netsniff compare <before.json> <after.json>")
		return exitUsage
	}
	if err := report.CompareFiles(stdout, args[0], args[1]); err != nil {
		fmt.Fprintf(stderr, "netsniff compare: %v\n", err)
		return exitFailed
	}
	return exitClean
}

func runHAR(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("har", flag.ContinueOnError)
	flags.SetOutput(stderr)
	details := flags.Bool("details", false, "include original har session fields, which may contain credentials")
	flags.Usage = func() {
		fmt.Fprintln(flags.Output(), "usage: netsniff har [-details] <capture.har|directory>")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return exitClean
		}
		return exitUsage
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return exitUsage
	}
	if err := har.AnalyzePath(stdout, flags.Arg(0), *details); err != nil {
		fmt.Fprintf(stderr, "netsniff har: %v\n", err)
		return exitFailed
	}
	return exitClean
}

package main

import (
	"fmt"
	"io"
	"os"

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
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		fmt.Fprintln(stdout, "usage: netsniff har <capture.har>")
		return exitClean
	}
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: netsniff har <capture.har>")
		return exitUsage
	}
	file, err := os.Open(args[0])
	if err == nil {
		defer file.Close()
		err = har.Analyze(stdout, file)
	}
	if err != nil {
		fmt.Fprintf(stderr, "netsniff har: %v\n", err)
		return exitFailed
	}
	return exitClean
}

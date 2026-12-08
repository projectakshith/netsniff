package enumerate

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Subfinder uses an installed Subfinder CLI as a passive discovery source.
type Subfinder struct {
	executable string
}

func (s Subfinder) Names(ctx context.Context, domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	executable := s.executable
	if executable == "" {
		executable = "subfinder"
	}
	cmd := exec.CommandContext(ctx, executable, "-silent", "-duc", "-d", domain,
		"-es", "crtsh,certspotter")
	var out boundedNames
	cmd.Stdout = &out
	err := cmd.Run()
	output := out.buffer.String()
	if err != nil && !strings.HasSuffix(output, "\n") {
		lastLine := strings.LastIndexByte(output, '\n')
		output = output[:lastLine+1]
	}
	var names []string
	if output = strings.TrimSpace(output); output != "" {
		names = strings.Split(output, "\n")
	}
	if ctx.Err() != nil {
		return names, fmt.Errorf("subfinder: %w", ctx.Err())
	}
	if err != nil {
		return names, fmt.Errorf("subfinder: %w", err)
	}
	return names, nil
}

type boundedNames struct {
	buffer bytes.Buffer
}

func (b *boundedNames) Write(p []byte) (int, error) {
	const maxOutput = 1 << 20
	remaining := maxOutput - b.buffer.Len()
	if len(p) <= remaining {
		return b.buffer.Write(p)
	}
	n, _ := b.buffer.Write(p[:remaining])
	return n, fmt.Errorf("output exceeded %d bytes", maxOutput)
}

package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

type scanStage int

const (
	httpStage scanStage = iota
	dnsStage
	subdomainStage
	stageCount
)

var stageNames = [stageCount]string{"HTTP & TLS", "DNS", "Subdomains"}

type scanProgress struct {
	mu       sync.Mutex
	out      io.Writer
	terminal bool
	colour   bool
	started  time.Time
	active   [stageCount]time.Time
	fetched  int
	total    int
	stop     chan struct{}
	done     chan struct{}
}

func isTerminal(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok || os.Getenv("TERM") == "dumb" {
		return false
	}
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func newScanProgress(out io.Writer, target string, terminal bool) *scanProgress {
	p := &scanProgress{out: out, terminal: terminal, colour: terminal && os.Getenv("NO_COLOR") == "", started: time.Now()}
	const tagline = "Every response tells a story."
	const width = len(tagline)
	border := strings.Repeat("─", width+4)
	title := fmt.Sprintf("%-*s", width, "NETSNIFF")
	if p.colour {
		title = "\x1b[1;36m" + title + "\x1b[0m"
	}
	fmt.Fprintf(out, "\n  ╭%s╮\n  │  %s  │\n  │  %s  │\n  ╰%s╯\n  Target  %s\n\n",
		border, title, tagline, border, target)
	if terminal {
		p.stop = make(chan struct{})
		p.done = make(chan struct{})
		go p.animate()
	}
	return p
}

func (p *scanProgress) animate() {
	defer close(p.done)
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	frames := []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")
	frame := 0
	for {
		select {
		case <-p.stop:
			return
		case <-ticker.C:
			p.mu.Lock()
			p.draw(frames[frame])
			p.mu.Unlock()
			frame = (frame + 1) % len(frames)
		}
	}
}

func (p *scanProgress) draw(frame rune) {
	var active []string
	for stage, started := range p.active {
		if started.IsZero() {
			continue
		}
		name := stageNames[stage]
		if scanStage(stage) == httpStage && p.total > 0 {
			name = fmt.Sprintf("%s %d/%d", name, p.fetched, p.total)
		}
		active = append(active, name)
	}
	if len(active) > 0 {
		fmt.Fprintf(p.out, "\r\x1b[2K  %c  %s   %s", frame, strings.Join(active, " · "), time.Since(p.started).Round(time.Second))
	}
}

func (p *scanProgress) start(stage scanStage) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.active[stage] = time.Now()
	if !p.terminal {
		fmt.Fprintf(p.out, "  RUN   %s\n", stageNames[stage])
	}
}

func (p *scanProgress) endpoints(completed, total int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fetched, p.total = completed, total
}

func (p *scanProgress) finish(stage scanStage, status, detail string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	elapsed := time.Since(p.active[stage]).Round(time.Millisecond)
	p.active[stage] = time.Time{}
	if p.terminal {
		fmt.Fprint(p.out, "\r\x1b[2K")
	}
	label := fmt.Sprintf("%-5s", status)
	if p.colour {
		switch status {
		case "OK":
			label = "\x1b[32m" + label + "\x1b[0m"
		case "WARN":
			label = "\x1b[33m" + label + "\x1b[0m"
		case "FAIL":
			label = "\x1b[31m" + label + "\x1b[0m"
		}
	}
	fmt.Fprintf(p.out, "  %s %-12s %s  (%s)\n", label, stageNames[stage], detail, elapsed)
}

func (p *scanProgress) close() {
	if p == nil {
		return
	}
	if p.terminal {
		close(p.stop)
		<-p.done
	}
	fmt.Fprintln(p.out)
}

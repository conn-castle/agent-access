package cli

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// Matches ANSI CSI and OSC escape sequences.
	ansiRe = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))`)
	// Matches http(s) URLs in terminal text (excluding whitespace and control chars).
	urlRe = regexp.MustCompile(`https?://[^\s\x00-\x1f\x7f<>'"` + "`" + `]+`)
)

// URLScanner strips ANSI escapes from streaming PTY chunks and extracts
// deduplicated http(s) URLs.
type URLScanner struct {
	mu      sync.Mutex
	partial string
	seen    map[string]struct{}
}

func NewURLScanner() *URLScanner {
	return &URLScanner{
		seen: make(map[string]struct{}),
	}
}

// Feed ingests a raw PTY output chunk and returns any newly discovered URLs.
func (s *URLScanner) Feed(chunk []byte) []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	combined := s.partial + string(chunk)
	clean := ansiRe.ReplaceAllString(combined, "")
	clean = strings.ReplaceAll(clean, "\r\n", "\n")
	clean = strings.ReplaceAll(clean, "\r", "\n")

	lines := strings.Split(clean, "\n")
	// Keep trailing partial line so URLs split across chunk boundaries complete
	// cleanly, while also scanning complete lines immediately.
	s.partial = lines[len(lines)-1]
	if len(s.partial) > 4096 {
		s.partial = s.partial[len(s.partial)-4096:]
	}

	var found []string
	for _, line := range lines[:len(lines)-1] {
		found = append(found, s.extractLocked(line)...)
	}
	// Also scan partial line if it ends with whitespace (URL already finished on a prompt line).
	if len(s.partial) > 0 && (strings.HasSuffix(s.partial, " ") || strings.HasSuffix(s.partial, "\t")) {
		found = append(found, s.extractLocked(s.partial)...)
	}
	return found
}

// Flush scans any buffered partial line when the PTY stream closes.
func (s *URLScanner) Flush() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.partial == "" {
		return nil
	}
	clean := ansiRe.ReplaceAllString(s.partial, "")
	found := s.extractLocked(clean)
	s.partial = ""
	return found
}

// MarkSeen records a URL captured by the browser shim so terminal scanning does
// not emit a duplicate for the exact same URL.
func (s *URLScanner) MarkSeen(rawURL string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.seen[rawURL]; dup {
		return false
	}
	s.seen[rawURL] = struct{}{}
	return true
}

func (s *URLScanner) extractLocked(text string) []string {
	matches := urlRe.FindAllString(text, -1)
	var out []string
	for _, m := range matches {
		cleaned := trimTrailingPunctuation(m)
		parsed, err := url.Parse(cleaned)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			continue
		}
		if _, dup := s.seen[cleaned]; dup {
			continue
		}
		s.seen[cleaned] = struct{}{}
		out = append(out, cleaned)
	}
	return out
}

func trimTrailingPunctuation(s string) string {
	for len(s) > 0 {
		last := s[len(s)-1]
		switch last {
		case '.', ',', ';', ':', '!', '>', '\'', '"':
			s = s[:len(s)-1]
		case ')':
			if strings.Count(s, "(") < strings.Count(s, ")") {
				s = s[:len(s)-1]
				continue
			}
			return s
		case ']':
			if strings.Count(s, "[") < strings.Count(s, "]") {
				s = s[:len(s)-1]
				continue
			}
			return s
		default:
			return s
		}
	}
	return s
}

// URLShim provides temporary BROWSER / open / xdg-open scripts that intercept
// browser launches from login CLIs and append captured URLs to a private file.
type URLShim struct {
	Dir         string
	BrowserPath string
	logPath     string
	urls        chan string
	stopCh      chan struct{}
	doneCh      chan struct{}
	closeOnce   sync.Once
	dropped     atomic.Int64
}

func NewURLShim() (*URLShim, error) {
	dir, err := os.MkdirTemp("", "agent-access-shim-*")
	if err != nil {
		return nil, fmt.Errorf("create shim dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("chmod shim dir: %w", err)
	}
	logPath := filepath.Join(dir, "urls.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("create url log: %w", err)
	}
	_ = f.Close()

	quotedLog := "'" + strings.ReplaceAll(logPath, "'", "'\\''") + "'"
	script := fmt.Sprintf(`#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    http://*|https://*)
      printf '%%s\n' "$arg" >> %s
      ;;
  esac
done
exit 0
`, quotedLog)

	for _, name := range []string{"browser", "open", "xdg-open"} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(script), 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("write shim %s: %w", name, err)
		}
	}

	shim := &URLShim{
		Dir:         dir,
		BrowserPath: filepath.Join(dir, "browser"),
		logPath:     logPath,
		urls:        make(chan string, 256),
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
	}
	go shim.readLoop()
	return shim, nil
}

func (u *URLShim) readLoop() {
	defer close(u.doneCh)
	defer close(u.urls)

	const maxPendingShimURLs = 4096
	var offset int64
	var partial string
	var pending []string

	enqueue := func(line string) {
		parsed, err := url.Parse(line)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return
		}
		if len(pending) == 0 {
			select {
			case u.urls <- line:
				return
			default:
			}
		}
		if len(pending) >= maxPendingShimURLs {
			u.dropped.Add(1)
			return
		}
		pending = append(pending, line)
	}

	drain := func(flushPartial bool) {
		f, err := os.Open(u.logPath)
		if err != nil {
			return
		}
		defer f.Close()
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return
		}
		chunk, err := io.ReadAll(f)
		if err == nil && len(chunk) > 0 {
			offset += int64(len(chunk))
			combined := partial + string(chunk)
			lines := strings.Split(combined, "\n")
			partial = lines[len(lines)-1]
			for _, raw := range lines[:len(lines)-1] {
				if line := strings.TrimSpace(raw); line != "" {
					enqueue(line)
				}
			}
		}
		if flushPartial {
			if line := strings.TrimSpace(partial); line != "" {
				enqueue(line)
			}
			partial = ""
		}
	}

	flushPendingOnStop := func() {
		if len(pending) == 0 {
			return
		}
		deadline := time.NewTimer(100 * time.Millisecond)
		defer deadline.Stop()
		for len(pending) > 0 {
			select {
			case u.urls <- pending[0]:
				pending = pending[1:]
			case <-deadline.C:
				u.dropped.Add(int64(len(pending)))
				return
			}
		}
	}

	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if len(pending) > 0 {
			select {
			case <-u.stopCh:
				drain(true)
				flushPendingOnStop()
				return
			case u.urls <- pending[0]:
				pending = pending[1:]
			case <-ticker.C:
				drain(false)
			}
			continue
		}
		select {
		case <-u.stopCh:
			drain(true)
			flushPendingOnStop()
			return
		case <-ticker.C:
			drain(false)
		}
	}
}

func (u *URLShim) URLs() <-chan string { return u.urls }

// Dropped reports the number of captured shim URLs dropped due to channel/buffer overflow.
func (u *URLShim) Dropped() int64 { return u.dropped.Load() }

// Env merges BROWSER and PATH overrides into baseEnv.
func (u *URLShim) Env(baseEnv []string) []string {
	out := make([]string, 0, len(baseEnv)+2)
	pathUpdated := false
	browserUpdated := false
	for _, kv := range baseEnv {
		switch {
		case strings.HasPrefix(kv, "PATH="):
			out = append(out, "PATH="+u.Dir+string(os.PathListSeparator)+strings.TrimPrefix(kv, "PATH="))
			pathUpdated = true
		case strings.HasPrefix(kv, "BROWSER="):
			out = append(out, "BROWSER="+u.BrowserPath)
			browserUpdated = true
		default:
			out = append(out, kv)
		}
	}
	if !pathUpdated {
		out = append(out, "PATH="+u.Dir)
	}
	if !browserUpdated {
		out = append(out, "BROWSER="+u.BrowserPath)
	}
	return out
}

func (u *URLShim) Close() {
	u.closeOnce.Do(func() {
		close(u.stopCh)
		<-u.doneCh
		_ = os.RemoveAll(u.Dir)
	})
}

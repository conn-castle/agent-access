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
	// Matches OSC-8 hyperlinks: ESC ] 8 ; params ; URI (BEL | ST).
	osc8Re = regexp.MustCompile(`\x1b\]8;[^;\x07\x1b]*;([^\x07\x1b]+)(?:\x07|\x1b\\)`)
	// Matches ANSI CSI, OSC, DCS/APC/PM/SOS, charset designations, and 2-byte ESC sequences.
	ansiRe = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[()*+][0-9A-Za-z]|[@-Z\\-_78=>])`)
	// Matches http(s) URLs in terminal text (excluding whitespace and control chars).
	urlRe = regexp.MustCompile(`https?://[^\s\x00-\x1f\x7f<>'"` + "`" + `]+`)
	// Matches valid URL continuation characters on wrapped terminal lines.
	urlContRe = regexp.MustCompile(`^[^\s\x00-\x1f\x7f<>'"` + "`" + `]+$`)
)

// URLScanner strips ANSI escapes from streaming PTY chunks, extracts OSC-8
// hyperlinks, reassembles long URLs wrapped across terminal columns, and emits
// deduplicated http(s) URLs.
type URLScanner struct {
	mu               sync.Mutex
	rawPending       string
	partial          string
	pendingWrap      string
	pendingIndent    string
	pendingLastWidth int
	pendingCols      int
	cols             int
	seen             map[string]struct{}
}

func NewURLScanner() *URLScanner {
	return &URLScanner{
		cols: 80,
		seen: make(map[string]struct{}),
	}
}

// SetCols updates the current PTY column width used to detect hard-wrapped URLs.
func (s *URLScanner) SetCols(cols int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cols > 0 {
		s.cols = cols
	}
}

// HasPendingWrap reports whether a right-margin URL line is awaiting either a
// continuation line or an idle flush.
func (s *URLScanner) HasPendingWrap() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pendingWrap != ""
}

// FlushPendingWrap emits any held right-margin line once PTY output goes idle.
func (s *URLScanner) FlushPendingWrap() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pendingWrap == "" {
		return nil
	}
	line := s.pendingWrap
	s.clearPendingWrapLocked()
	return s.extractLocked(line)
}

func (s *URLScanner) clearPendingWrapLocked() {
	s.pendingWrap = ""
	s.pendingIndent = ""
	s.pendingLastWidth = 0
	s.pendingCols = 0
}

// splitIncompleteEscape separates any incomplete trailing ESC sequence so split
// ANSI/OSC chunks reassemble cleanly on the next Feed call.
func splitIncompleteEscape(raw string) (complete, incomplete string) {
	idx := strings.LastIndexByte(raw, 0x1b)
	if idx < 0 {
		return raw, ""
	}
	tail := raw[idx:]
	if len(tail) == 1 {
		return raw[:idx], tail
	}
	switch tail[1] {
	case '[':
		// CSI terminates at a byte in 0x40..0x7E.
		for i := 2; i < len(tail); i++ {
			if tail[i] >= 0x40 && tail[i] <= 0x7e {
				return raw, ""
			}
		}
		return raw[:idx], tail
	case ']':
		// OSC terminates at BEL (0x07) or ST (ESC \).
		if strings.ContainsRune(tail[2:], '\x07') || strings.Contains(tail[2:], "\x1b\\") {
			return raw, ""
		}
		// Cap runaway unterminated OSC so memory stays bounded.
		if len(tail) > 8192 {
			return raw, ""
		}
		return raw[:idx], tail
	case 'P', 'X', '^', '_':
		if strings.Contains(tail[2:], "\x1b\\") || len(tail) > 8192 {
			return raw, ""
		}
		return raw[:idx], tail
	case '(', ')', '*', '+':
		if len(tail) >= 3 {
			return raw, ""
		}
		return raw[:idx], tail
	default:
		return raw, ""
	}
}

func leadingIndent(line string) string {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i]
}

func lineEndsWithURL(line string) bool {
	if line == "" || strings.HasSuffix(line, " ") || strings.HasSuffix(line, "\t") {
		return false
	}
	locs := urlRe.FindAllStringIndex(line, -1)
	if len(locs) == 0 {
		return false
	}
	return locs[len(locs)-1][1] == len(line)
}

func lineReachesWrapMargin(line string, cols int, hasQuery bool) bool {
	if line == "" || strings.HasSuffix(line, " ") || strings.HasSuffix(line, "\t") || cols < 40 {
		return false
	}
	width := len([]rune(line))
	if width >= cols {
		return true
	}
	if hasQuery && width >= cols-4 {
		return true
	}
	return false
}

func shouldHoldForWrap(line string, cols int) bool {
	if !lineEndsWithURL(line) {
		return false
	}
	return lineReachesWrapMargin(line, cols, strings.Contains(line, "?"))
}

func wrapContinuationFragment(prevIndent string, prevLastWidth int, nextLine string, cols int) (string, bool) {
	if nextLine == "" {
		return "", false
	}
	nextIndent := leadingIndent(nextLine)

	var candidate string
	if nextIndent == "" {
		candidate = nextLine
	} else if prevIndent != "" && nextIndent == prevIndent {
		candidate = nextLine[len(nextIndent):]
	} else {
		return "", false
	}
	if candidate == "" || strings.HasPrefix(candidate, "http://") || strings.HasPrefix(candidate, "https://") {
		return "", false
	}
	// Wrapped URL continuation lines have no embedded spaces (single token).
	if !urlContRe.MatchString(candidate) {
		return "", false
	}
	if cols >= 40 && prevLastWidth >= cols {
		return candidate, true
	}
	// Narrower wrap: only join unambiguous query continuation starting with '&'.
	if strings.HasPrefix(candidate, "&") && strings.Contains(candidate, "=") {
		return candidate, true
	}
	return "", false
}

// Feed ingests a raw PTY output chunk and returns any newly discovered URLs.
func (s *URLScanner) Feed(chunk []byte) []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	rawCombined := s.rawPending + string(chunk)
	completeRaw, incompleteEsc := splitIncompleteEscape(rawCombined)
	s.rawPending = incompleteEsc

	var found []string
	// Extract OSC-8 hyperlink URIs before stripping ANSI sequences.
	for _, m := range osc8Re.FindAllStringSubmatch(completeRaw, -1) {
		if len(m) >= 2 {
			found = append(found, s.extractLocked(m[1])...)
		}
	}

	cleanChunk := ansiRe.ReplaceAllString(completeRaw, "")
	combined := s.partial + cleanChunk
	combined = strings.ReplaceAll(combined, "\r\n", "\n")
	combined = strings.ReplaceAll(combined, "\r", "\n")

	lines := strings.Split(combined, "\n")
	// Keep trailing partial line so URLs split across chunk boundaries complete
	// cleanly, while also scanning complete lines immediately.
	s.partial = lines[len(lines)-1]
	if len(s.partial) > 4096 {
		s.partial = s.partial[len(s.partial)-4096:]
	}

	for _, line := range lines[:len(lines)-1] {
		if s.pendingWrap != "" {
			if frag, ok := wrapContinuationFragment(s.pendingIndent, s.pendingLastWidth, line, s.pendingCols); ok {
				s.pendingWrap += frag
				s.pendingLastWidth = len([]rune(line))
				if !lineReachesWrapMargin(line, s.pendingCols, strings.Contains(s.pendingWrap, "?")) {
					found = append(found, s.extractLocked(s.pendingWrap)...)
					s.clearPendingWrapLocked()
				}
				continue
			}
			// Not a continuation: emit the held line first.
			found = append(found, s.extractLocked(s.pendingWrap)...)
			s.clearPendingWrapLocked()
		}

		if shouldHoldForWrap(line, s.cols) {
			s.pendingWrap = line
			s.pendingIndent = leadingIndent(line)
			s.pendingLastWidth = len([]rune(line))
			s.pendingCols = s.cols
			continue
		}
		found = append(found, s.extractLocked(line)...)
	}

	// If a trailing partial line already started and is clearly NOT a continuation
	// of pendingWrap (e.g., prompt text with a space), flush pendingWrap now.
	if s.pendingWrap != "" && len(s.partial) > 0 && (strings.HasSuffix(s.partial, " ") || strings.HasSuffix(s.partial, "\t")) {
		if _, ok := wrapContinuationFragment(s.pendingIndent, s.pendingLastWidth, s.partial, s.pendingCols); !ok {
			found = append(found, s.extractLocked(s.pendingWrap)...)
			s.clearPendingWrapLocked()
		}
	}

	// Also scan partial line if it ends with whitespace (URL already finished on a prompt line).
	if len(s.partial) > 0 && (strings.HasSuffix(s.partial, " ") || strings.HasSuffix(s.partial, "\t")) {
		found = append(found, s.extractLocked(s.partial)...)
	}
	return found
}

// Flush scans any buffered partial or held wrapped lines when the PTY stream closes.
func (s *URLScanner) Flush() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	var found []string
	if s.rawPending != "" {
		for _, m := range osc8Re.FindAllStringSubmatch(s.rawPending, -1) {
			if len(m) >= 2 {
				found = append(found, s.extractLocked(m[1])...)
			}
		}
		s.partial += ansiRe.ReplaceAllString(s.rawPending, "")
		s.rawPending = ""
	}
	if s.pendingWrap != "" {
		if s.partial != "" {
			if frag, ok := wrapContinuationFragment(s.pendingIndent, s.pendingLastWidth, s.partial, s.pendingCols); ok {
				s.pendingWrap += frag
				s.partial = ""
			}
		}
		found = append(found, s.extractLocked(s.pendingWrap)...)
		s.clearPendingWrapLocked()
	}
	if s.partial != "" {
		clean := ansiRe.ReplaceAllString(s.partial, "")
		found = append(found, s.extractLocked(clean)...)
		s.partial = ""
	}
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
    [Hh][Tt][Tt][Pp]://*|[Hh][Tt][Tt][Pp][Ss]://*)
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
		chunk, err := io.ReadAll(io.LimitReader(f, 1024*1024))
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

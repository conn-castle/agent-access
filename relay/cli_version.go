package relay

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/conn-castle/agent-access/internal/semver"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

const (
	HeaderCLIVersion       = "X-Agent-Access-CLI-Version"
	HeaderLatestCLIVersion = "X-Agent-Access-Latest-CLI"
	HeaderMinCLIVersion    = "X-Agent-Access-Min-CLI"

	DefaultCLIReleasesLatestURL = "https://github.com/conn-castle/agent-access/releases/latest"
	defaultCLIVersionCacheTTL   = 5 * time.Minute
	defaultCLIVersionErrorTTL   = 30 * time.Second
)

type cliVersionInfo struct {
	Revision string `json:"revision,omitempty"`
	Sealed   bool   `json:"sealed"`
	Latest   string `json:"latest,omitempty"`
	Min      string `json:"min,omitempty"`
}

type cliVersionTracker struct {
	explicitLatest string
	minVersion     string
	minParsed      *semver.Version
	latestURL      string
	cacheTTL       time.Duration
	httpClient     *http.Client
	clock          Clock

	mu           sync.Mutex
	cachedLatest string
	nextRefresh  time.Time
}

func newCLIVersionTracker(cfg Config, clock Clock) *cliVersionTracker {
	ttl := cfg.CLIVersionCacheTTL
	if ttl <= 0 {
		ttl = defaultCLIVersionCacheTTL
	}
	t := &cliVersionTracker{
		latestURL: strings.TrimSpace(cfg.CLIReleasesLatestURL),
		cacheTTL:  ttl,
		clock:     clock,
		httpClient: &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if v, err := semver.Parse(cfg.LatestCLIVersion); err == nil {
		t.explicitLatest = v.String()
	}
	if v, err := semver.Parse(cfg.MinCLIVersion); err == nil {
		t.minVersion = v.String()
		t.minParsed = &v
	}
	return t
}

func (t *cliVersionTracker) withMinFloor(candidate string) string {
	if candidate == "" {
		return t.minVersion
	}
	if t.minParsed != nil {
		if cv, err := semver.Parse(candidate); err == nil && cv.Compare(*t.minParsed) < 0 {
			return t.minVersion
		}
	}
	return candidate
}

func (t *cliVersionTracker) latest(ctx context.Context) string {
	if t == nil {
		return ""
	}
	if t.explicitLatest != "" {
		return t.withMinFloor(t.explicitLatest)
	}
	if t.latestURL == "" {
		return t.minVersion
	}

	now := t.clock.Now()
	t.mu.Lock()
	if now.Before(t.nextRefresh) {
		cached := t.cachedLatest
		t.mu.Unlock()
		return t.withMinFloor(cached)
	}
	stale := t.cachedLatest
	t.mu.Unlock()

	resolved, ok := t.fetchLatestTag(ctx)

	t.mu.Lock()
	defer t.mu.Unlock()
	if ok {
		t.cachedLatest = resolved
		t.nextRefresh = t.clock.Now().Add(t.cacheTTL)
		return t.withMinFloor(resolved)
	}
	t.nextRefresh = t.clock.Now().Add(defaultCLIVersionErrorTTL)
	return t.withMinFloor(stale)
}

func (t *cliVersionTracker) fetchLatestTag(ctx context.Context) (string, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodHead, t.latestURL, nil)
	if err != nil {
		return "", false
	}
	resp, err := t.httpClient.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		return "", false
	}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		return "", false
	}
	u, err := url.Parse(loc)
	if err != nil {
		return "", false
	}
	const marker = "/releases/tag/"
	idx := strings.Index(u.Path, marker)
	if idx < 0 {
		return "", false
	}
	tag := strings.Trim(u.Path[idx+len(marker):], "/")
	if slash := strings.Index(tag, "/"); slash >= 0 {
		tag = tag[:slash]
	}
	v, err := semver.Parse(tag)
	if err != nil {
		return "", false
	}
	return v.String(), true
}

func (t *cliVersionTracker) acceptsLegacyRequest(header string) bool {
	v, err := semver.Parse(header)
	return err == nil && v.Major == 0 && v.Minor == 1 && v.Patch <= 4 && !t.isBelowMin(header)
}

func (t *cliVersionTracker) isBelowMin(clientVersionHeader string) bool {
	if t == nil || t.minParsed == nil {
		return false
	}
	raw := strings.TrimSpace(clientVersionHeader)
	if raw == "" {
		return false
	}
	v, err := semver.Parse(raw)
	if err != nil {
		// Non-release builds (e.g. "dev") are not blocked by min version enforcement.
		return false
	}
	return v.Compare(*t.minParsed) < 0
}

func (s *Server) handleCLIVersion(w http.ResponseWriter, r *http.Request) {
	info := cliVersionInfo{
		Revision: s.cfg.ReleaseRevision,
		Sealed:   true,
		Latest:   s.cliVersions.latest(r.Context()),
		Min:      s.cliVersions.minVersion,
	}
	if info.Latest != "" {
		w.Header().Set(HeaderLatestCLIVersion, info.Latest)
	}
	if info.Min != "" {
		w.Header().Set(HeaderMinCLIVersion, info.Min)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(info)
}

func (s *Server) cliVersionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientVer := strings.TrimSpace(r.Header.Get(HeaderCLIVersion))
		if clientVer == "" || r.URL.Path == "/healthz" || r.URL.Path == "/v1/cli/version" {
			next.ServeHTTP(w, r)
			return
		}
		if s.cliVersions.minVersion != "" {
			w.Header().Set(HeaderMinCLIVersion, s.cliVersions.minVersion)
		}
		if s.cliVersions.isBelowMin(clientVer) {
			latest := s.cliVersions.latest(r.Context())
			if latest != "" {
				w.Header().Set(HeaderLatestCLIVersion, latest)
			}
			target := latest
			if target == "" {
				target = s.cliVersions.minVersion
			}
			s.writeError(w, http.StatusUpgradeRequired, pb.ErrorCode_ERROR_CODE_INVALID_REQUEST,
				fmt.Sprintf("CLI version %s is no longer supported; upgrade to %s", clientVer, target))
			return
		}
		next.ServeHTTP(w, r)
	})
}

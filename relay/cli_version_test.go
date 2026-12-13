package relay

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

func TestCLIVersionEndpointResolvesAndCachesRedirect(t *testing.T) {
	var hits atomic.Int32
	var targetTag atomic.Value
	targetTag.Store("v0.1.1")

	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodHead {
			t.Errorf("expected HEAD, got %s", r.Method)
		}
		w.Header().Set("Location", "https://github.com/conn-castle/agent-access/releases/tag/"+targetTag.Load().(string))
		w.WriteHeader(http.StatusFound)
	}))
	defer gh.Close()

	clk := newFakeClock(time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC))
	cfg := DefaultConfig()
	cfg.CLIReleasesLatestURL = gh.URL + "/releases/latest"
	cfg.CLIVersionCacheTTL = 5 * time.Minute
	cfg.MinCLIVersion = "0.1.0"
	srv := NewServer(NewMemoryStore(), clk, nil, nil, cfg)

	req := httptest.NewRequest(http.MethodGet, "/v1/cli/version", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var got cliVersionInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if got.Latest != "0.1.1" || got.Min != "0.1.0" {
		t.Fatalf("got %+v, want latest=0.1.1 min=0.1.0", got)
	}
	if rec.Header().Get(HeaderLatestCLIVersion) != "0.1.1" || rec.Header().Get(HeaderMinCLIVersion) != "0.1.0" {
		t.Fatalf("unexpected headers: latest=%q min=%q", rec.Header().Get(HeaderLatestCLIVersion), rec.Header().Get(HeaderMinCLIVersion))
	}

	// Second call inside cache TTL does not hit upstream again.
	targetTag.Store("v0.2.0")
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/v1/cli/version", nil))
	if hits.Load() != 1 {
		t.Fatalf("upstream hits = %d, want 1 (cached)", hits.Load())
	}

	// After cache TTL expires, latest refreshes to v0.2.0.
	clk.Advance(6 * time.Minute)
	rec3 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/v1/cli/version", nil))
	if hits.Load() != 2 {
		t.Fatalf("upstream hits = %d, want 2 after TTL", hits.Load())
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if got.Latest != "0.2.0" {
		t.Fatalf("got latest=%q, want 0.2.0", got.Latest)
	}
}

func TestCLIVersionMinFloorAnd426Enforcement(t *testing.T) {
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://github.com/conn-castle/agent-access/releases/tag/v0.1.5")
		w.WriteHeader(http.StatusFound)
	}))
	defer gh.Close()

	cfg := DefaultConfig()
	cfg.CLIReleasesLatestURL = gh.URL + "/releases/latest"
	cfg.MinCLIVersion = "0.2.0"
	srv := NewServer(NewMemoryStore(), newFakeClock(time.Now()), nil, nil, cfg)

	// /v1/cli/version floors latest to MinCLIVersion when upstream lags.
	vrec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(vrec, httptest.NewRequest(http.MethodGet, "/v1/cli/version", nil))
	var info cliVersionInfo
	if err := json.Unmarshal(vrec.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode json: %v", err)
	}
	if info.Latest != "0.2.0" || info.Min != "0.2.0" {
		t.Fatalf("got %+v, want latest=0.2.0 min=0.2.0", info)
	}

	// Old CLI version is rejected with 426 Upgrade Required.
	oldReq := httptest.NewRequest(http.MethodPost, "/v1/requests", nil)
	oldReq.Header.Set(HeaderCLIVersion, "0.1.0")
	oldRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(oldRec, oldReq)
	if oldRec.Code != http.StatusUpgradeRequired {
		t.Fatalf("old CLI status = %d, want 426", oldRec.Code)
	}
	if oldRec.Header().Get(HeaderMinCLIVersion) != "0.2.0" || oldRec.Header().Get(HeaderLatestCLIVersion) != "0.2.0" {
		t.Fatalf("missing upgrade headers: min=%q latest=%q", oldRec.Header().Get(HeaderMinCLIVersion), oldRec.Header().Get(HeaderLatestCLIVersion))
	}
	var errResp pb.ErrorResponse
	if err := protocol.UnmarshalStrict(oldRec.Body.Bytes(), &errResp, protocol.ValidateErrorResponse); err != nil {
		t.Fatalf("unmarshal 426 ErrorResponse: %v", err)
	}

	// Current CLI version, dev builds, missing header (Apple app), and /healthz pass version middleware.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		ver    string
		wantNo int
	}{
		{"current", http.MethodPost, "/v1/requests", "0.2.0", http.StatusUpgradeRequired},
		{"dev", http.MethodPost, "/v1/requests", "dev", http.StatusUpgradeRequired},
		{"no-header", http.MethodPost, "/v1/requests", "", http.StatusUpgradeRequired},
		{"healthz", http.MethodGet, "/healthz", "0.1.0", http.StatusUpgradeRequired},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.ver != "" {
			req.Header.Set(HeaderCLIVersion, tc.ver)
		}
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code == tc.wantNo {
			t.Fatalf("%s unexpectedly got status 426", tc.name)
		}
	}
}

package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/conn-castle/agent-access/internal/semver"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

func buildTestTarGz(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gzw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gzw)
	if err := tw.WriteHeader(&tar.Header{
		Name: name,
		Mode: 0o755,
		Size: int64(len(content)),
	}); err != nil {
		t.Fatalf("tar write header: %v", err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatalf("tar write content: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func saveUpdateHooks(t *testing.T) {
	t.Helper()
	origVer := Version
	origBase := releaseDownloadBaseURL
	origExe := executablePathFn
	origGOOS := runtimeGOOS
	origGOARCH := runtimeGOARCH
	origCodeSign := verifyDarwinCodeSignFn
	origBrew := brewUpgradeFormulaFn
	origProbe := probeBinaryVersionFn
	origReexec := reexecSelfFn
	t.Cleanup(func() {
		Version = origVer
		releaseDownloadBaseURL = origBase
		executablePathFn = origExe
		runtimeGOOS = origGOOS
		runtimeGOARCH = origGOARCH
		verifyDarwinCodeSignFn = origCodeSign
		brewUpgradeFormulaFn = origBrew
		probeBinaryVersionFn = origProbe
		reexecSelfFn = origReexec
	})
}

func TestStandaloneSelfUpdateVerifiesChecksumAndReexecs(t *testing.T) {
	saveUpdateHooks(t)
	t.Setenv(EnvConfigDir, t.TempDir())
	t.Setenv(EnvNoAutoUpdate, "")
	t.Setenv(envAutoUpdateAttempted, "")

	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "agent-access")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho 0.1.0\n"), 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	newScript := []byte("#!/bin/sh\necho 0.1.1\n")
	archive := buildTestTarGz(t, "agent-access", newScript)
	sum := sha256.Sum256(archive)
	assetName := "agent-access_0.1.1_darwin_arm64.tar.gz"
	checksums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0.1.1/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		case "/v0.1.1/" + assetName:
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer relSrv.Close()

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cli/version" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"latest":"0.1.1","min":"0.1.0"}`))
	}))
	defer relaySrv.Close()

	Version = "0.1.0"
	releaseDownloadBaseURL = relSrv.URL
	link := filepath.Join(binDir, "stable")
	if err := os.Symlink(binPath, link); err != nil {
		t.Fatal(err)
	}
	executablePathFn = func() (string, error) { return darwinLaunchPath(link) }
	runtimeGOOS = "darwin"
	runtimeGOARCH = "arm64"
	verifyDarwinCodeSignFn = func(context.Context, string) error { return nil }
	var reexecPath string
	reexecSelfFn = func(p string) error {
		reexecPath = p
		return nil
	}

	var stderr bytes.Buffer
	if err := ensureCLIUpToDate(context.Background(), relaySrv.URL, &stderr); err != nil {
		t.Fatalf("ensureCLIUpToDate failed: %v", err)
	}
	if reexecPath != link {
		t.Fatalf("reexecPath = %q, want %q", reexecPath, link)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr output: %q", stderr.String())
	}
	gotContent, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatalf("read updated binary: %v", err)
	}
	if !bytes.Equal(gotContent, newScript) {
		t.Fatalf("binary was not replaced atomically: got %q", string(gotContent))
	}
}

func TestStandaloneSelfUpdateRejectsChecksumMismatch(t *testing.T) {
	saveUpdateHooks(t)
	t.Setenv(EnvConfigDir, t.TempDir())
	t.Setenv(EnvNoAutoUpdate, "")
	t.Setenv(envAutoUpdateAttempted, "")

	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "agent-access")
	origContent := []byte("#!/bin/sh\necho 0.1.0\n")
	if err := os.WriteFile(binPath, origContent, 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	archive := buildTestTarGz(t, "agent-access", []byte("#!/bin/sh\necho 0.2.0\n"))
	assetName := "agent-access_0.2.0_linux_amd64.tar.gz"
	badChecksums := fmt.Sprintf("%s  %s\n", strings.Repeat("0", 64), assetName)

	relSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0.2.0/checksums.txt":
			_, _ = w.Write([]byte(badChecksums))
		case "/v0.2.0/" + assetName:
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer relSrv.Close()

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"latest":"0.2.0","min":"0.2.0"}`))
	}))
	defer relaySrv.Close()

	Version = "0.1.0"
	releaseDownloadBaseURL = relSrv.URL
	executablePathFn = func() (string, error) { return binPath, nil }
	runtimeGOOS = "linux"
	runtimeGOARCH = "amd64"
	reexecCalled := false
	reexecSelfFn = func(string) error { reexecCalled = true; return nil }

	err := ensureCLIUpToDate(context.Background(), relaySrv.URL, &bytes.Buffer{})
	var cliErr *CLIError
	if !errors.As(err, &cliErr) || cliErr.Code != ErrCodeUpgradeRequired || cliErr.ExitCode != ExitUpgradeRequired {
		t.Fatalf("expected upgrade-required CLIError, got %v", err)
	}
	if reexecCalled {
		t.Fatalf("reexec should not be called on checksum mismatch")
	}
	after, _ := os.ReadFile(binPath)
	if !bytes.Equal(after, origContent) {
		t.Fatalf("original binary was modified after checksum failure")
	}
}

func TestLinuxHomebrewUpgrade(t *testing.T) {
	prefix := t.TempDir()
	bin := filepath.Join(prefix, "bin")
	if err := os.Mkdir(bin, 0755); err != nil {
		t.Fatal(err)
	}
	brew := filepath.Join(bin, "brew")
	if err := os.WriteFile(brew, []byte("#!/bin/sh\necho \"$@\" >> \"$0.log\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	linked, ok := homebrewLinkedBinaryPath(filepath.Join(prefix, "Cellar/agent-access/1.0.0/bin/agent-access"))
	if !ok || linked != filepath.Join(bin, "agent-access") {
		t.Fatalf("unexpected link %q", linked)
	}
	if err := runBrewUpgradeFormula(t.Context(), brew); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(brew + ".log"); err != nil || string(got) != "update\nupgrade --formula conn-castle/tap/agent-access\n" {
		t.Fatalf("unexpected brew commands %q: %v", got, err)
	}
}

func TestHomebrewFormulaUpgradeUsesLinkedBinPath(t *testing.T) {
	saveUpdateHooks(t)
	t.Setenv(EnvConfigDir, t.TempDir())
	t.Setenv(EnvNoAutoUpdate, "")
	t.Setenv(envAutoUpdateAttempted, "")

	Version = "0.1.0"
	runtimeGOOS = "darwin"
	runtimeGOARCH = "arm64"
	prefix := t.TempDir()
	executablePathFn = func() (string, error) {
		return filepath.Join(prefix, "Cellar/agent-access/0.1.0/bin/agent-access"), nil
	}
	brewCalled := false
	brewUpgradeFormulaFn = func(_ context.Context, brewPath string) error {
		// SSH and agent launches may not have brew on PATH.
		if brewPath != filepath.Join(prefix, "bin/brew") {
			t.Fatalf("expected the prefix's own brew, got %q", brewPath)
		}
		brewCalled = true
		return nil
	}
	var signatures int
	verifyDarwinCodeSignFn = func(_ context.Context, path string) error {
		if path != filepath.Join(prefix, "bin/agent-access") {
			t.Fatalf("unexpected signature target %q", path)
		}
		signatures++
		return nil
	}
	probeCalls := 0
	probeBinaryVersionFn = func(_ context.Context, p string) (semver.Version, error) {
		if p != filepath.Join(prefix, "bin/agent-access") {
			t.Fatalf("expected linked brew bin path, got %q", p)
		}
		probeCalls++
		if probeCalls == 1 {
			return semver.Version{Major: 0, Minor: 1, Patch: 0}, nil
		}
		return semver.Version{Major: 0, Minor: 1, Patch: 1}, nil
	}
	var reexecPath string
	reexecSelfFn = func(p string) error {
		reexecPath = p
		return nil
	}

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"latest":"0.1.1"}`))
	}))
	defer relaySrv.Close()

	if err := ensureCLIUpToDate(context.Background(), relaySrv.URL, &bytes.Buffer{}); err != nil {
		t.Fatalf("ensureCLIUpToDate failed: %v", err)
	}
	if signatures != 2 {
		t.Fatalf("expected signed link before and after upgrade, got %d checks", signatures)
	}
	if !brewCalled {
		t.Fatalf("expected brewUpgradeFormulaFn to be called")
	}
	if reexecPath != filepath.Join(prefix, "bin/agent-access") {
		t.Fatalf("reexecPath = %q, want linked binary", reexecPath)
	}
}

func TestReactive426TriggersUpgradeAndOptionalUpdateFailsOpen(t *testing.T) {
	saveUpdateHooks(t)
	t.Setenv(EnvConfigDir, t.TempDir())
	t.Setenv(EnvNoAutoUpdate, "")
	t.Setenv(envAutoUpdateAttempted, "")

	// Optional update failure warns to stderr and returns nil.
	Version = "0.1.0"
	runtimeGOOS = "darwin"
	prefix := t.TempDir()
	executablePathFn = func() (string, error) {
		return filepath.Join(prefix, "Cellar/agent-access/0.1.0/bin/agent-access"), nil
	}
	probeBinaryVersionFn = func(context.Context, string) (semver.Version, error) {
		return semver.Version{Major: 0, Minor: 1, Patch: 0}, nil
	}
	verifyDarwinCodeSignFn = func(context.Context, string) error { return nil }
	brewUpgradeFormulaFn = func(context.Context, string) error { return errors.New("tap lagging") }

	relaySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"latest":"0.1.1","min":"0.1.0"}`))
	}))
	defer relaySrv.Close()

	var stderr bytes.Buffer
	if err := ensureCLIUpToDate(context.Background(), relaySrv.URL, &stderr); err != nil {
		t.Fatalf("optional update failure should not fail command: %v", err)
	}
	if !strings.Contains(stderr.String(), "warning: auto-update to v0.1.1 failed") {
		t.Fatalf("expected stderr warning, got %q", stderr.String())
	}

	// Reactive 426 from relay maps to upgradeRequiredError and triggers mandatory upgrade.
	errBody, _ := proto.Marshal(&pb.ErrorResponse{
		Code:    pb.ErrorCode_ERROR_CODE_INVALID_REQUEST,
		Message: "CLI version 0.1.0 is no longer supported; upgrade to 0.2.0",
	})
	hdr := http.Header{}
	hdr.Set(HeaderMinCLIVersion, "0.2.0")
	hdr.Set(HeaderLatestCLIVersion, "0.2.0")
	mapped := mapHTTPError(http.StatusUpgradeRequired, hdr, errBody)
	err := handleUpgradeRequiredError(context.Background(), mapped, &bytes.Buffer{})
	var cliErr *CLIError
	if !errors.As(err, &cliErr) || cliErr.Code != ErrCodeUpgradeRequired || cliErr.ExitCode != ExitUpgradeRequired {
		t.Fatalf("expected upgrade-required CLIError on failed 426 upgrade, got %v", err)
	}
}

func TestAutoUpdateGuards(t *testing.T) {
	saveUpdateHooks(t)
	Version = "dev"
	if !isAutoUpdateDisabled() {
		t.Fatalf("dev builds must skip auto-update")
	}

	Version = "0.1.0"
	t.Setenv(EnvNoAutoUpdate, "1")
	if !isAutoUpdateDisabled() {
		t.Fatalf("AGENT_ACCESS_NO_AUTO_UPDATE=1 must disable auto-update")
	}

	t.Setenv(EnvNoAutoUpdate, "")
	t.Setenv(envAutoUpdateAttempted, "1")
	if !isAutoUpdateDisabled() {
		t.Fatalf("AGENT_ACCESS_AUTO_UPDATE_ATTEMPTED=1 must prevent re-exec loops")
	}

	t.Setenv(envAutoUpdateAttempted, "")
	if isAutoUpdateDisabled() {
		t.Fatalf("release semver with no opt-out should enable auto-update")
	}

	// Verify protocol ErrorResponse import stays exercised cleanly.
	if err := protocol.ValidateErrorResponse(&pb.ErrorResponse{
		Code:    pb.ErrorCode_ERROR_CODE_INVALID_REQUEST,
		Message: "upgrade required",
	}); err != nil {
		t.Fatalf("validate error response: %v", err)
	}
}

func TestDetachedHelperUsesStableLinkAcrossKegs(t *testing.T) {
	saveUpdateHooks(t)
	runtimeGOOS = "darwin"
	prefix := t.TempDir()
	link := filepath.Join(prefix, "bin", "agent-access")
	if err := os.MkdirAll(filepath.Dir(link), 0755); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"0.2.0", "0.2.1", "0.2.0"} {
		keg := filepath.Join(prefix, "Cellar", "agent-access", version, "bin", "agent-access")
		if err := os.MkdirAll(filepath.Dir(keg), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keg, []byte("#!/bin/sh\nprintf '%s' \"$0\" > \"$3\"\n"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(keg, link+".tmp"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(link+".tmp", link); err != nil {
			t.Fatal(err)
		}
		executablePathFn = func() (string, error) { return keg, nil }
		output := filepath.Join(t.TempDir(), "result")
		if err := SpawnDetachedHelper(output); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			got, _ := os.ReadFile(output)
			if string(got) == link {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("helper launched via %q, want %q", got, link)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestTamperedHomebrewUpgradeNeverRuns(t *testing.T) {
	saveUpdateHooks(t)
	t.Setenv(EnvConfigDir, t.TempDir())
	runtimeGOOS = "darwin"
	prefix := t.TempDir()
	executablePathFn = func() (string, error) {
		return filepath.Join(prefix, "Cellar/agent-access/0.1.4/bin/agent-access"), nil
	}
	upgraded := false
	brewUpgradeFormulaFn = func(context.Context, string) error { upgraded = true; return nil }
	verifyDarwinCodeSignFn = func(context.Context, string) error {
		if upgraded {
			return errors.New("tampered signature")
		}
		return nil
	}
	probeBinaryVersionFn = func(context.Context, string) (semver.Version, error) {
		if upgraded {
			t.Fatal("ran tampered binary for version probe")
		}
		return semver.Version{Minor: 1, Patch: 4}, nil
	}
	reexecSelfFn = func(string) error { t.Fatal("re-executed tampered binary"); return nil }
	err := applyUpgradeOrHandleError(t.Context(), semver.Version{Minor: 2}, true, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "tampered signature") {
		t.Fatalf("expected mandatory failure, got %v", err)
	}
}

func TestDetachedHelperRejectsSwitchedLink(t *testing.T) {
	saveUpdateHooks(t)
	runtimeGOOS = "darwin"
	prefix := t.TempDir()
	keg := filepath.Join(prefix, "Cellar/agent-access/0.2.0/bin/agent-access")
	for _, path := range []string{keg, filepath.Join(prefix, "bin/agent-access")} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	executablePathFn = func() (string, error) { return keg, nil }
	if err := SpawnDetachedHelper("test"); err == nil || !strings.Contains(err.Error(), "changed versions") {
		t.Fatalf("unexpected helper result %v", err)
	}
}

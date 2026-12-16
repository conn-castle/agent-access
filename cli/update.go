package cli

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/conn-castle/agent-access/internal/semver"
)

const (
	EnvNoAutoUpdate        = "AGENT_ACCESS_NO_AUTO_UPDATE"
	envAutoUpdateAttempted = "AGENT_ACCESS_AUTO_UPDATE_ATTEMPTED"

	HeaderCLIVersion       = "X-Agent-Access-CLI-Version"
	HeaderLatestCLIVersion = "X-Agent-Access-Latest-CLI"
	HeaderMinCLIVersion    = "X-Agent-Access-Min-CLI"

	defaultReleaseDownloadBaseURL = "https://github.com/conn-castle/agent-access/releases/download"
	expectedAppleTeamID           = "DQCZX59J6D"
	maxChecksumsBytes             = 1 * 1024 * 1024
	maxReleaseArchiveBytes        = 50 * 1024 * 1024
	versionCheckTimeout           = 3 * time.Second
	updateDownloadTimeout         = 60 * time.Second
)

// CLIVersionInfo is returned by GET /v1/cli/version on the relay.
type CLIVersionInfo struct {
	Latest string `json:"latest"`
	Min    string `json:"min"`
}

type upgradeRequiredError struct {
	MinVersion    string
	LatestVersion string
	Message       string
}

func (e *upgradeRequiredError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "CLI upgrade required"
}

// Package-private hooks overridden in tests so self-update tests run 100% offline.
var (
	releaseDownloadBaseURL = defaultReleaseDownloadBaseURL
	updateHTTPClient       = &http.Client{
		Timeout: updateDownloadTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return validateDownloadURL(req.URL.String())
		},
	}
	executablePathFn       = os.Executable
	runtimeGOOS            = runtime.GOOS
	runtimeGOARCH          = runtime.GOARCH
	verifyDarwinCodeSignFn = verifyDarwinCodeSign
	brewUpgradeFormulaFn   = runBrewUpgradeFormula
	probeBinaryVersionFn   = probeBinaryVersion
	reexecSelfFn           = reexecSelf
)

// Capture the original keg before a concurrent Homebrew version switch.
func init() {
	if runtime.GOOS == "darwin" {
		path, err := os.Executable()
		if err == nil {
			path, err = darwinLaunchPath(path)
		}
		executablePathFn = func() (string, error) { return path, err }
	}
}

func darwinLaunchPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if _, brew := homebrewLinkedBinaryPath(resolved); brew {
		return resolved, nil
	}
	return path, nil
}

func isAutoUpdateDisabled() bool {
	if _, err := semver.Parse(Version); err != nil {
		return true
	}
	v := strings.TrimSpace(strings.ToLower(os.Getenv(EnvNoAutoUpdate)))
	if v == "1" || v == "true" || v == "yes" {
		return true
	}
	if strings.TrimSpace(os.Getenv(envAutoUpdateAttempted)) == "1" {
		return true
	}
	return false
}

func containsHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

func peekRelayFlag(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "--relay" || a == "-relay" {
			if i+1 < len(args) {
				return strings.TrimSpace(args[i+1])
			}
		}
		if rest, ok := strings.CutPrefix(a, "--relay="); ok {
			return strings.TrimSpace(rest)
		}
		if rest, ok := strings.CutPrefix(a, "-relay="); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func (c *Client) FetchCLIVersion(ctx context.Context) (*CLIVersionInfo, error) {
	if _, err := validateRelayBaseURL(c.baseURL); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, versionCheckTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+"/v1/cli/version", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(HeaderCLIVersion, Version)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("version check returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return nil, err
	}
	var info CLIVersionInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, err
	}
	if info.Latest == "" {
		info.Latest = strings.TrimSpace(resp.Header.Get(HeaderLatestCLIVersion))
	}
	if info.Min == "" {
		info.Min = strings.TrimSpace(resp.Header.Get(HeaderMinCLIVersion))
	}
	return &info, nil
}

// ensureCLIUpToDate checks the relay for a newer or minimum-required CLI version
// before executing a command. If an update succeeds, this process replaces itself
// via syscall.Exec with the updated binary and does not return.
func ensureCLIUpToDate(ctx context.Context, relayURL string, stderr io.Writer) error {
	if isAutoUpdateDisabled() {
		return nil
	}
	current, err := semver.Parse(Version)
	if err != nil {
		return nil
	}
	client, err := NewClient(relayURL, "")
	if err != nil {
		return nil
	}
	info, err := client.FetchCLIVersion(ctx)
	if err != nil {
		// Fail open on pre-flight version check so normal relay errors surface cleanly.
		return nil
	}
	target, required := resolveUpgradeTarget(current, info.Latest, info.Min)
	if target == nil {
		return nil
	}
	return applyUpgradeOrHandleError(ctx, *target, required, stderr)
}

// handleUpgradeRequiredError attempts a synchronous upgrade after receiving HTTP 426.
func handleUpgradeRequiredError(ctx context.Context, err error, stderr io.Writer) error {
	var upgErr *upgradeRequiredError
	if !errors.As(err, &upgErr) {
		return err
	}
	current, parseErr := semver.Parse(Version)
	targetStr := upgErr.LatestVersion
	if targetStr == "" {
		targetStr = upgErr.MinVersion
	}
	if parseErr != nil || isAutoUpdateDisabled() {
		return upgradeRequiredCLIError(targetStr, upgErr.Error())
	}
	target, _ := resolveUpgradeTarget(current, upgErr.LatestVersion, upgErr.MinVersion)
	if target == nil {
		return upgradeRequiredCLIError(targetStr, upgErr.Error())
	}
	return applyUpgradeOrHandleError(ctx, *target, true, stderr)
}

func resolveUpgradeTarget(current semver.Version, latestRaw, minRaw string) (target *semver.Version, required bool) {
	var minV, latestV semver.Version
	var hasMin, hasLatest bool
	if v, err := semver.Parse(minRaw); err == nil {
		minV = v
		hasMin = true
	}
	if v, err := semver.Parse(latestRaw); err == nil {
		latestV = v
		hasLatest = true
	}
	if hasMin && current.Compare(minV) < 0 {
		required = true
	}
	var best semver.Version
	hasBest := false
	if hasLatest {
		best = latestV
		hasBest = true
	}
	if hasMin && (!hasBest || minV.Compare(best) > 0) {
		best = minV
		hasBest = true
	}
	if !hasBest || current.Compare(best) >= 0 {
		return nil, false
	}
	return &best, required
}

func upgradeRequiredCLIError(targetVersion, detail string) *CLIError {
	hint := "run `brew upgrade --formula conn-castle/tap/agent-access` or download the latest release from https://github.com/conn-castle/agent-access/releases/latest"
	if targetVersion != "" {
		return &CLIError{
			Code:     ErrCodeUpgradeRequired,
			ExitCode: ExitUpgradeRequired,
			Message:  fmt.Sprintf("upgrade to v%s required (%s); %s", targetVersion, detail, hint),
		}
	}
	return &CLIError{
		Code:     ErrCodeUpgradeRequired,
		ExitCode: ExitUpgradeRequired,
		Message:  fmt.Sprintf("%s; %s", detail, hint),
	}
}

func applyUpgradeOrHandleError(ctx context.Context, target semver.Version, required bool, stderr io.Writer) error {
	exePath, err := performSelfUpdate(ctx, target)
	if err != nil {
		if required {
			return upgradeRequiredCLIError(target.String(), err.Error())
		}
		if stderr != nil {
			fmt.Fprintf(stderr, "warning: auto-update to v%s failed (%v); continuing with v%s\n", target.String(), err, Version)
		}
		return nil
	}
	if err := reexecSelfFn(exePath); err != nil {
		if required {
			return upgradeRequiredCLIError(target.String(), fmt.Sprintf("re-exec updated CLI: %v", err))
		}
		if stderr != nil {
			fmt.Fprintf(stderr, "warning: updated to v%s, but re-exec failed (%v); continuing with v%s\n", target.String(), err, Version)
		}
	}
	return nil
}

func acquireUpdateLock() (func(), error) {
	dir, err := ConfigDir()
	if err != nil {
		return func() {}, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return func() {}, nil
	}
	lockPath := filepath.Join(dir, "update.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return func() {}, nil
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return func() {}, nil
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// Homebrew owns the versioned keg. Always probe and restart via its stable link.
func homebrewLinkedBinaryPath(realPath string) (string, bool) {
	prefix, keg, ok := strings.Cut(realPath, "/Cellar/agent-access/")
	if !ok || prefix == "" || !strings.HasSuffix(keg, "/bin/agent-access") {
		return "", false
	}
	return filepath.Join(prefix, "bin", "agent-access"), true
}

func performSelfUpdate(ctx context.Context, target semver.Version) (string, error) {
	unlock, _ := acquireUpdateLock()
	defer unlock()

	exePath, err := executablePathFn()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	realPath, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		realPath = exePath
	}

	if linkedBin, isBrew := homebrewLinkedBinaryPath(realPath); isBrew {
		if onDisk, err := probeLinkedVersion(ctx, linkedBin); err == nil && onDisk.Compare(target) >= 0 {
			return linkedBin, nil
		}
		if err := brewUpgradeFormulaFn(ctx, filepath.Join(filepath.Dir(linkedBin), "brew")); err != nil {
			return "", err
		}
		onDisk, err := probeLinkedVersion(ctx, linkedBin)
		if err != nil {
			return "", fmt.Errorf("verify Homebrew upgrade: %w", err)
		}
		if onDisk.Compare(target) < 0 {
			return "", fmt.Errorf("Homebrew formula still at v%s (expected >= v%s)", onDisk.String(), target.String())
		}
		return linkedBin, nil
	}

	// Another concurrent agent may have already upgraded the binary while we waited on update.lock.
	if onDisk, err := probeBinaryVersionFn(ctx, exePath); err == nil && onDisk.Compare(target) >= 0 {
		return exePath, nil
	}

	if err := updateStandaloneBinary(ctx, realPath, target); err != nil {
		return "", err
	}
	return exePath, nil
}

func probeLinkedVersion(ctx context.Context, link string) (semver.Version, error) {
	if runtimeGOOS == "darwin" {
		if err := verifyDarwinCodeSignFn(ctx, link); err != nil {
			return semver.Version{}, err
		}
	}
	return probeBinaryVersionFn(ctx, link)
}

func runBrewUpgradeFormula(ctx context.Context, brewPath string) error {
	env := append(os.Environ(), "HOMEBREW_NO_ENV_HINTS=1")

	updCtx, cancelUpd := context.WithTimeout(ctx, 45*time.Second)
	defer cancelUpd()
	upd := exec.CommandContext(updCtx, brewPath, "update")
	upd.Env = env
	if out, err := upd.CombinedOutput(); err != nil {
		return fmt.Errorf("brew update failed: %w (%s)", err, summarizeCommandOutput(out))
	}

	upgCtx, cancelUpg := context.WithTimeout(ctx, 60*time.Second)
	defer cancelUpg()
	upg := exec.CommandContext(upgCtx, brewPath, "upgrade", "--formula", "conn-castle/tap/agent-access")
	upg.Env = env
	if out, err := upg.CombinedOutput(); err != nil {
		return fmt.Errorf("brew upgrade failed: %w (%s)", err, summarizeCommandOutput(out))
	}
	return nil
}

func summarizeCommandOutput(out []byte) string {
	s := strings.TrimSpace(string(out))
	if len(s) > 200 {
		s = s[len(s)-200:]
	}
	return strings.ReplaceAll(s, "\n", " ")
}

func validateDownloadURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("release download URL must use https://")
	default:
		return fmt.Errorf("unsupported release download URL scheme %q", u.Scheme)
	}
}

func downloadBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if err := validateDownloadURL(rawURL); err != nil {
		return nil, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, updateDownloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := updateHTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s returned HTTP %d", rawURL, resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("download %s exceeded maximum size (%d bytes)", rawURL, maxBytes)
	}
	return data, nil
}

func parseChecksumForAsset(checksums []byte, assetName string) ([]byte, error) {
	sc := bufio.NewScanner(bytes.NewReader(checksums))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name == assetName {
			digest, err := hex.DecodeString(fields[0])
			if err != nil || len(digest) != sha256.Size {
				return nil, fmt.Errorf("invalid sha256 checksum for %s", assetName)
			}
			return digest, nil
		}
	}
	return nil, fmt.Errorf("checksum entry not found for %s", assetName)
}

func extractBinaryFromTarGz(archive []byte, dstPath string) error {
	gzr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return fmt.Errorf("open gzip archive: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar archive: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) != "agent-access" {
			continue
		}
		if hdr.Size <= 0 || hdr.Size > maxReleaseArchiveBytes {
			return fmt.Errorf("unexpected binary size %d in archive", hdr.Size)
		}
		f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(f, io.LimitReader(tr, maxReleaseArchiveBytes+1))
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		if n > maxReleaseArchiveBytes {
			return fmt.Errorf("extracted binary exceeded max size")
		}
		if err := os.Chmod(dstPath, 0o755); err != nil {
			return err
		}
		return nil
	}
	return errors.New("agent-access binary not found in release archive")
}

func updateStandaloneBinary(ctx context.Context, realPath string, target semver.Version) error {
	dir := filepath.Dir(realPath)
	// Verify directory is writable before downloading anything.
	probe, err := os.CreateTemp(dir, ".agent-access-update-*")
	if err != nil {
		return fmt.Errorf("binary directory %s is not writable (install to ~/.local/bin/agent-access for auto-updates): %w", dir, err)
	}
	tmpPath := probe.Name()
	_ = probe.Close()
	defer os.Remove(tmpPath)

	assetName := fmt.Sprintf("agent-access_%s_%s_%s.tar.gz", target.String(), runtimeGOOS, runtimeGOARCH)
	base := strings.TrimRight(releaseDownloadBaseURL, "/") + "/v" + target.String()

	checksumBytes, err := downloadBytes(ctx, base+"/checksums.txt", maxChecksumsBytes)
	if err != nil {
		return fmt.Errorf("fetch checksums: %w", err)
	}
	expectedSum, err := parseChecksumForAsset(checksumBytes, assetName)
	if err != nil {
		return err
	}

	archiveBytes, err := downloadBytes(ctx, base+"/"+assetName, maxReleaseArchiveBytes)
	if err != nil {
		return fmt.Errorf("fetch release archive: %w", err)
	}
	actualSum := sha256.Sum256(archiveBytes)
	if subtle.ConstantTimeCompare(actualSum[:], expectedSum) != 1 {
		return fmt.Errorf("sha256 mismatch for %s", assetName)
	}

	if err := extractBinaryFromTarGz(archiveBytes, tmpPath); err != nil {
		return err
	}
	if runtimeGOOS == "darwin" {
		if err := verifyDarwinCodeSignFn(ctx, tmpPath); err != nil {
			return err
		}
	}

	gotVer, err := probeBinaryVersionFn(ctx, tmpPath)
	if err != nil {
		return fmt.Errorf("verify extracted binary version: %w", err)
	}
	if gotVer.Compare(target) != 0 {
		return fmt.Errorf("extracted binary reported v%s, expected v%s", gotVer.String(), target.String())
	}

	if err := os.Rename(tmpPath, realPath); err != nil {
		return fmt.Errorf("replace binary at %s: %w", realPath, err)
	}
	return nil
}

const codesign = "/usr/bin/codesign"

func verifyDarwinCodeSign(ctx context.Context, binPath string) error {
	verifyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	check := exec.CommandContext(verifyCtx, codesign, "--verify", "--strict", "--check-notarization", "-R", "-", binPath)
	check.Stdin = strings.NewReader(fmt.Sprintf(`identifier "agent-access" and anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = %q`, expectedAppleTeamID))
	if out, err := check.CombinedOutput(); err != nil {
		return fmt.Errorf("verify CLI signature and notarization: %w (%s)", err, summarizeCommandOutput(out))
	}
	return nil
}

func probeBinaryVersion(ctx context.Context, binPath string) (semver.Version, error) {
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(probeCtx, binPath, "version").Output()
	if err != nil {
		return semver.Version{}, err
	}
	return semver.Parse(strings.TrimSpace(string(out)))
}

func reexecSelf(exePath string) error {
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, envAutoUpdateAttempted+"=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, envAutoUpdateAttempted+"=1")
	return syscall.Exec(exePath, os.Args, env)
}

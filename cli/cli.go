package cli

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/conn-castle/agent-access/internal/e2ee"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	qrcode "github.com/skip2/go-qrcode"
)

// Version is set at release build time via ldflags (-X github.com/conn-castle/agent-access/cli.Version=...).
var Version = "dev"

// Run executes the agent-access CLI and returns a process exit code.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printRootHelp(stdout)
		return 0
	}
	if args[0] == "version" || args[0] == "--version" || args[0] == "-v" {
		fmt.Fprintln(stdout, Version)
		return 0
	}

	var err error
	switch args[0] {
	case "init":
		err = runInit(ctx, args[1:], stdout, stderr)
	case "request":
		err = runRequest(ctx, args[1:], stdout, stderr)
	case "wait":
		err = runWait(ctx, args[1:], stdout, stderr)
	case "cancel":
		err = runCancel(ctx, args[1:], stdout, stderr)
	case "_helper":
		err = runHiddenHelper(ctx, args[1:])
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printRootHelp(stderr)
		return ExitInvalidArguments
	}
	if err != nil && args[0] != "_helper" {
		err = handleUpgradeRequiredError(ctx, err, stderr)
	}

	if err == nil {
		return 0
	}
	var cliErr *CLIError
	if errors.As(err, &cliErr) {
		fmt.Fprintln(stderr, cliErr.Error())
		return cliErr.ExitCode
	}
	fmt.Fprintln(stderr, err.Error())
	return 1
}

func printRootHelp(w io.Writer) {
	fmt.Fprint(w, `agent-access — hosted cross-device authentication relay for AI agents

Usage:
  agent-access <command> [flags]

Commands:
  init      Pair this host with your Agent Access Apple app
  request   Submit a durable auth request and immediately return its request ID
  wait      Wait (bounded) for a request to complete (use --timeout 0 to check status)
  cancel    Cancel an active auth request
  version   Print the CLI version

Run "agent-access <command> --help" for command-specific flags.
`)
}

func defaultHostName() string {
	h, err := os.Hostname()
	if err != nil || strings.TrimSpace(h) == "" {
		return "unknown-host"
	}
	return h
}

func defaultRelayURL() string {
	if v := strings.TrimSpace(os.Getenv(EnvRelayURL)); v != "" {
		return v
	}
	return DefaultRelayURL
}

func runInit(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if !containsHelpFlag(args) {
		relayTarget := peekRelayFlag(args)
		if relayTarget == "" {
			relayTarget = defaultRelayURL()
		}
		if err := ensureCLIUpToDate(ctx, relayTarget, stderr); err != nil {
			return err
		}
	}

	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	relayURL := fs.String("relay", defaultRelayURL(), "relay base URL")
	hostName := fs.String("name", defaultHostName(), "display name for this host")
	pollInterval := fs.Duration("poll-interval", 1*time.Second, "pairing poll interval")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: agent-access init [--relay <url>] [--name <host-name>]\n\nPair this host with your Agent Access Apple app.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: err.Error()}
	}
	if *pollInterval <= 0 {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: "--poll-interval must be > 0"}
	}

	pairSess, err := e2ee.StartHostPairing(strings.TrimSpace(*hostName))
	if err != nil {
		return err
	}
	client, err := NewClient(*relayURL, "")
	if err != nil {
		return err
	}
	initResp, err := client.InitPairing(ctx, &pb.PairingInitRequest{
		LookupId:         pairSess.LookupID,
		HostEphemeralPub: pairSess.PublicKey,
		PubMac:           pairSess.PubMAC,
		HostName:         pairSess.HostName,
	})
	if err != nil {
		return err
	}

	fmt.Fprintf(stdout, "Pair %q with Agent Access:\n\n", pairSess.HostName)
	fmt.Fprintln(stdout, "  1. Open Agent Access on your Mac, iPhone, or iPad")
	fmt.Fprintln(stdout, "  2. Go to Devices -> Add Host")
	fmt.Fprintf(stdout, "  3. Scan the QR code, or enter this code:\n\n")
	fmt.Fprintf(stdout, "     Code: %s\n\n", pairSess.Code)
	if qr, err := qrcode.New(pairSess.QRURI, qrcode.Medium); err != nil {
		fmt.Fprintf(stderr, "warning: unable to render QR code: %v\n", err)
	} else {
		fmt.Fprintln(stdout, qr.ToSmallString(false))
	}
	if initResp.ExpiresAt > 0 {
		expLocal := time.Unix(initResp.ExpiresAt, 0).Local().Format(time.Kitchen)
		fmt.Fprintf(stdout, "Waiting for approval until %s... (Ctrl-C to cancel)\n", expLocal)
	} else {
		fmt.Fprintln(stdout, "Waiting for approval... (Ctrl-C to cancel)")
	}

	ticker := time.NewTicker(*pollInterval)
	defer ticker.Stop()
	var expiresAt time.Time
	if initResp.ExpiresAt > 0 {
		expiresAt = time.Unix(initResp.ExpiresAt, 0)
	}
	transientOffline := false
	for {
		if !expiresAt.IsZero() && !time.Now().Before(expiresAt) {
			return fmt.Errorf("pairing code expired; run 'agent-access init' again: %w", protocol.ErrExpired)
		}
		pollResp, err := client.PollPairing(ctx, pairSess.LookupID, initResp.PollToken)
		if err != nil {
			var cliErr *CLIError
			if errors.As(err, &cliErr) && cliErr.Code == ErrCodeServiceUnreachable {
				if !transientOffline {
					transientOffline = true
					fmt.Fprintln(stderr, "Connection to relay interrupted; retrying...")
				}
			} else if errors.Is(err, protocol.ErrExpired) {
				return fmt.Errorf("pairing code expired; run 'agent-access init' again: %w", protocol.ErrExpired)
			} else {
				return err
			}
		} else {
			if transientOffline {
				transientOffline = false
				fmt.Fprintln(stderr, "Reconnected to relay; still waiting for approval...")
			}
			if pollResp.Approved {
				secret, err := pairSess.OpenPairingSecret(pollResp.HostId, pollResp.HpkeEnc, pollResp.HpkeCiphertext)
				if err != nil {
					return fmt.Errorf("verify pairing approval: %w", err)
				}
				cfg := &HostConfig{
					RelayURL:      strings.TrimRight(*relayURL, "/"),
					HostID:        secret.HostId,
					HostName:      pairSess.HostName,
					HostKeyBase64: base64.StdEncoding.EncodeToString(secret.HostKey),
					HostToken:     secret.HostToken,
					UserID:        secret.UserId,
				}
				if err := SaveConfig(cfg); err != nil {
					return err
				}
				fmt.Fprintf(stdout, "Paired %q successfully (host_id=%s). Agents on this host can now request authentication.\n", cfg.HostName, cfg.HostID)
				return nil
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func detectProject(cwd string) *pb.Project {
	cmd := exec.Command("git", "rev-parse", "--show-toplevel")
	cmd.Dir = cwd
	if out, err := cmd.Output(); err == nil {
		top := strings.TrimSpace(string(out))
		if top != "" {
			return &pb.Project{
				Kind: &pb.Project_GitRepo{
					GitRepo: &pb.GitRepo{Name: filepath.Base(top)},
				},
			}
		}
	}
	return &pb.Project{
		Kind: &pb.Project_Directory{
			Directory: &pb.Directory{Path: cwd},
		},
	}
}

func parseTTLFlag(raw string) (*uint32, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if secs, err := strconv.ParseUint(raw, 10, 32); err == nil {
		if secs == 0 {
			return nil, errors.New("--ttl must be >= 1s")
		}
		v := uint32(secs)
		return &v, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid --ttl %q: %w", raw, err)
	}
	if d < time.Second {
		return nil, errors.New("--ttl must be >= 1s")
	}
	secs := d / time.Second
	if secs > math.MaxUint32 {
		return nil, fmt.Errorf("--ttl must be <= %ds", uint64(math.MaxUint32))
	}
	v := uint32(secs)
	return &v, nil
}

func newRequestID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "req_" + hex.EncodeToString(buf[:]), nil
}

func runRequest(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if !containsHelpFlag(args) {
		if cfg, err := LoadConfig(); err == nil {
			if err := ensureCLIUpToDate(ctx, cfg.RelayURL, stderr); err != nil {
				return err
			}
		}
	}

	// Split at "--" so flags belonging to the login command are never parsed by flag.FlagSet.
	var flagArgs, cmdArgs []string
	foundSep := false
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			cmdArgs = args[i+1:]
			foundSep = true
			break
		}
	}
	if !foundSep {
		flagArgs = args
	}

	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	fs.SetOutput(stderr)
	reason := fs.String("reason", "", "why authentication is needed and how it will be used (required, 1..500 chars)")
	account := fs.String("account", "", "expected account or profile (optional, 1..120 chars)")
	harness := fs.String("harness", "", "requesting agent harness (optional; requires --model)")
	model := fs.String("model", "", "requesting agent model (optional; requires --harness)")
	reasoning := fs.String("reasoning", "", "requesting agent reasoning level (optional; requires --harness and --model)")
	ttlStr := fs.String("ttl", "", "known provider code/link expiration (e.g. 15m or 900)")
	jsonOut := fs.Bool("json", false, "output JSON")
	noHelper := fs.Bool("no-helper", false, "do not spawn detached helper (testing only)")

	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: agent-access request --reason <text> [flags] -- <command...>\n\nSubmit a durable auth request and immediately return its request ID.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: err.Error()}
	}
	if !foundSep || len(cmdArgs) == 0 || strings.TrimSpace(cmdArgs[0]) == "" {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: "login command is required after `--`"}
	}
	if strings.TrimSpace(*reason) == "" || utf8.RuneCountInString(*reason) > protocol.MaxReasonRunes {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: fmt.Sprintf("--reason is required and must be 1..%d characters", protocol.MaxReasonRunes)}
	}
	if *account != "" && (strings.TrimSpace(*account) == "" || utf8.RuneCountInString(*account) > protocol.MaxAccountRunes) {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: fmt.Sprintf("--account must be 1..%d characters when set", protocol.MaxAccountRunes)}
	}

	hasHarness := strings.TrimSpace(*harness) != ""
	hasModel := strings.TrimSpace(*model) != ""
	hasReasoning := strings.TrimSpace(*reasoning) != ""
	if hasHarness != hasModel {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: "--harness and --model must be provided together"}
	}
	if hasReasoning && !hasHarness {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: "--reasoning requires --harness and --model"}
	}

	ttlVal, err := parseTTLFlag(*ttlStr)
	if err != nil {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: err.Error()}
	}
	if _, _, err := resolveHostWSKeepaliveConfig(); err != nil {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: err.Error()}
	}

	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	hostKey, err := cfg.HostKey()
	if err != nil {
		return err
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("getwd: %w", err)
	}
	var requester *pb.Requester
	if hasHarness {
		agent := &pb.AgentCaller{
			Harness: strings.TrimSpace(*harness),
			Model:   strings.TrimSpace(*model),
		}
		if hasReasoning {
			r := strings.TrimSpace(*reasoning)
			agent.Reasoning = &r
		}
		requester = &pb.Requester{Kind: &pb.Requester_Agent{Agent: agent}}
	} else {
		requester = &pb.Requester{Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}}}
	}

	payload := &pb.RequestPayload{
		Command:    cmdArgs,
		Reason:     *reason,
		Project:    detectProject(cwd),
		Requester:  requester,
		TtlSeconds: ttlVal,
		HostName:   cfg.HostName,
	}
	if *account != "" {
		acc := *account
		payload.Account = &acc
	}
	if fp := localMachineFingerprint(); fp != "" {
		payload.MachineId = &fp
	}

	reqID, err := newRequestID()
	if err != nil {
		return err
	}
	env, err := e2ee.SealRequestPayload(hostKey, reqID, cfg.HostID, payload)
	if err != nil {
		return err
	}

	client, err := NewClient(cfg.RelayURL, cfg.HostToken)
	if err != nil {
		return err
	}
	rec, err := client.CreateRequest(ctx, &pb.CreateRequestRequest{
		Id:      reqID,
		Payload: env,
	})
	if err != nil {
		return err
	}

	if !*noHelper {
		if err := SpawnDetachedHelper(rec.Id); err != nil {
			// Best-effort cancel so we don't strand an unservable request.
			_, _ = client.CancelRequest(context.Background(), rec.Id)
			return err
		}
	}

	if *jsonOut {
		return writeJSON(stdout, map[string]any{
			"id":    rec.Id,
			"state": protocol.FormatRequestState(rec.State),
		})
	}
	fmt.Fprintln(stdout, rec.Id)
	return nil
}

func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positional = append(positional, a)
		}
	}
	return append(flags, positional...)
}

func runWait(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("wait", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", 60*time.Second, "maximum time to wait (0 checks current state immediately)")
	jsonOut := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: agent-access wait [--timeout <duration>] [--json] <request-id>\n\nWait boundedly for a request to reach a terminal state without cancelling on timeout.\nExit code is 0 whenever a valid request state is returned.\nA denied request prints \"denied (reason=<text>)\" (\"deny_reason\" with --json) when the human gave a reason.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(reorderFlags(args, map[string]bool{"timeout": true})); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: err.Error()}
	}
	if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: "request ID is required"}
	}
	reqID := strings.TrimSpace(fs.Arg(0))
	if *timeout < 0 {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: "--timeout must be >= 0"}
	}

	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	client, err := NewClient(cfg.RelayURL, cfg.HostToken)
	if err != nil {
		return err
	}

	if *timeout == 0 {
		rec, err := client.GetRequest(ctx, reqID, 0)
		if err != nil {
			if errors.Is(err, protocol.ErrExpired) {
				return printRequestState(stdout, cfg, &pb.AuthRequestRecord{
					Id:    reqID,
					State: pb.RequestState_REQUEST_STATE_EXPIRED,
				}, *jsonOut)
			}
			return err
		}
		return printRequestState(stdout, cfg, rec, *jsonOut)
	}

	deadline := time.Now().Add(*timeout)
	var lastRec *pb.AuthRequestRecord
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			if lastRec != nil {
				return printRequestState(stdout, cfg, lastRec, *jsonOut)
			}
			rec, err := client.GetRequest(ctx, reqID, 0)
			if err != nil {
				if errors.Is(err, protocol.ErrExpired) {
					return printRequestState(stdout, cfg, &pb.AuthRequestRecord{
						Id:    reqID,
						State: pb.RequestState_REQUEST_STATE_EXPIRED,
					}, *jsonOut)
				}
				return err
			}
			return printRequestState(stdout, cfg, rec, *jsonOut)
		}

		if remaining < time.Second {
			if lastRec == nil {
				rec, err := client.GetRequest(ctx, reqID, 0)
				if err != nil {
					if errors.Is(err, protocol.ErrExpired) {
						return printRequestState(stdout, cfg, &pb.AuthRequestRecord{
							Id:    reqID,
							State: pb.RequestState_REQUEST_STATE_EXPIRED,
						}, *jsonOut)
					}
					var cliErr *CLIError
					if errors.As(err, &cliErr) && cliErr.Code == ErrCodeServiceUnreachable {
						if rem := time.Until(deadline); rem > 0 {
							select {
							case <-ctx.Done():
								return ctx.Err()
							case <-time.After(rem):
							}
							continue
						}
					}
					return err
				}
				lastRec = rec
				if protocol.IsTerminalState(rec.State) {
					return printRequestState(stdout, cfg, rec, *jsonOut)
				}
			}
			rem := time.Until(deadline)
			if rem <= 0 {
				return printRequestState(stdout, cfg, lastRec, *jsonOut)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(rem):
			}
			rec, err := client.GetRequest(ctx, reqID, 0)
			if err != nil {
				if errors.Is(err, protocol.ErrExpired) {
					return printRequestState(stdout, cfg, &pb.AuthRequestRecord{
						Id:    reqID,
						State: pb.RequestState_REQUEST_STATE_EXPIRED,
					}, *jsonOut)
				}
				if ctx.Err() == nil && lastRec != nil {
					var cliErr *CLIError
					if errors.As(err, &cliErr) && cliErr.Code == ErrCodeServiceUnreachable {
						return printRequestState(stdout, cfg, lastRec, *jsonOut)
					}
				}
				return err
			}
			return printRequestState(stdout, cfg, rec, *jsonOut)
		}

		waitSec := int(remaining / time.Second)
		if waitSec > 30 {
			waitSec = 30
		}
		if waitSec < 1 {
			waitSec = 1
		}

		callCtx, cancel := context.WithDeadline(ctx, deadline)
		rec, err := client.GetRequest(callCtx, reqID, waitSec)
		cancel()
		if err != nil {
			if errors.Is(err, protocol.ErrExpired) {
				return printRequestState(stdout, cfg, &pb.AuthRequestRecord{
					Id:    reqID,
					State: pb.RequestState_REQUEST_STATE_EXPIRED,
				}, *jsonOut)
			}
			var cliErr *CLIError
			if errors.As(err, &cliErr) && cliErr.Code == ErrCodeServiceUnreachable {
				// Transient network loss during wait does not cancel the request.
				sleep := time.Second
				if rem := time.Until(deadline); rem < sleep {
					sleep = rem
				}
				if sleep > 0 {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(sleep):
					}
					continue
				}
				if lastRec != nil {
					return printRequestState(stdout, cfg, lastRec, *jsonOut)
				}
				return err
			}
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				if lastRec != nil {
					return printRequestState(stdout, cfg, lastRec, *jsonOut)
				}
				rec, fallbackErr := client.GetRequest(ctx, reqID, 0)
				if fallbackErr != nil {
					if errors.Is(fallbackErr, protocol.ErrExpired) {
						return printRequestState(stdout, cfg, &pb.AuthRequestRecord{
							Id:    reqID,
							State: pb.RequestState_REQUEST_STATE_EXPIRED,
						}, *jsonOut)
					}
					return fallbackErr
				}
				return printRequestState(stdout, cfg, rec, *jsonOut)
			}
			return err
		}
		lastRec = rec
		if protocol.IsTerminalState(rec.State) {
			return printRequestState(stdout, cfg, rec, *jsonOut)
		}
	}
}

// printRequestState prints the request state. A denied request carrying an
// encrypted deny reason is decrypted with the paired host key; a reason that
// cannot be decrypted or validated is an error rather than being silently dropped.
func printRequestState(w io.Writer, cfg *HostConfig, rec *pb.AuthRequestRecord, jsonOut bool) error {
	state := protocol.FormatRequestState(rec.State)
	var denyReason string
	if rec.DenyReason != nil {
		reason, err := openDenyReason(cfg, rec)
		if err != nil {
			return fmt.Errorf("request %s was denied, but its deny reason could not be read: %w; ask the human for the reason, or run `agent-access init` if this host's pairing changed", rec.Id, err)
		}
		denyReason = reason
	}
	if jsonOut {
		obj := map[string]any{
			"id":    rec.Id,
			"state": state,
		}
		if rec.State == pb.RequestState_REQUEST_STATE_SNOOZED && rec.SnoozeUntil != nil {
			obj["resume_at"] = time.Unix(*rec.SnoozeUntil, 0).UTC().Format(time.RFC3339)
		}
		if denyReason != "" {
			obj["deny_reason"] = denyReason
		}
		return writeJSON(w, obj)
	}
	switch {
	case rec.State == pb.RequestState_REQUEST_STATE_SNOOZED && rec.SnoozeUntil != nil:
		fmt.Fprintf(w, "%s (resume_at=%s)\n", state, time.Unix(*rec.SnoozeUntil, 0).UTC().Format(time.RFC3339))
	case denyReason != "":
		fmt.Fprintf(w, "%s (reason=%s)\n", state, denyReason)
	default:
		fmt.Fprintln(w, state)
	}
	return nil
}

func openDenyReason(cfg *HostConfig, rec *pb.AuthRequestRecord) (string, error) {
	hostKey, err := cfg.HostKey()
	if err != nil {
		return "", err
	}
	payload, err := e2ee.OpenDenyReason(hostKey, rec.Id, cfg.HostID, rec.DenyReason)
	if err != nil {
		return "", err
	}
	return payload.Reason, nil
}

func runCancel(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("cancel", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: agent-access cancel [--json] <request-id>\n\nCancel an active auth request.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(reorderFlags(args, nil)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: err.Error()}
	}
	if fs.NArg() != 1 || strings.TrimSpace(fs.Arg(0)) == "" {
		return &CLIError{Code: ErrCodeInvalidArguments, ExitCode: ExitInvalidArguments, Message: "request ID is required"}
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	client, err := NewClient(cfg.RelayURL, cfg.HostToken)
	if err != nil {
		return err
	}
	reqID := strings.TrimSpace(fs.Arg(0))
	rec, err := client.CancelRequest(ctx, reqID)
	if err != nil {
		if errors.Is(err, errConflict) || errors.Is(err, protocol.ErrExpired) {
			cur, getErr := client.GetRequest(ctx, reqID, 0)
			if getErr != nil {
				if errors.Is(getErr, protocol.ErrExpired) {
					return printRequestState(stdout, cfg, &pb.AuthRequestRecord{
						Id:    reqID,
						State: pb.RequestState_REQUEST_STATE_EXPIRED,
					}, *jsonOut)
				}
				return getErr
			}
			if protocol.IsTerminalState(cur.State) {
				return printRequestState(stdout, cfg, cur, *jsonOut)
			}
		}
		return err
	}
	return printRequestState(stdout, cfg, rec, *jsonOut)
}

func runHiddenHelper(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("_helper", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	reqID := fs.String("request-id", "", "request ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	trimmedID := strings.TrimSpace(*reqID)
	if trimmedID == "" {
		return errors.New("--request-id is required")
	}
	cfg, err := LoadConfig()
	if err != nil {
		logHelperEvent(trimmedID, "load_config_failed", err)
		return err
	}
	if err := RunHelper(ctx, cfg, trimmedID); err != nil {
		logHelperEvent(trimmedID, "run_helper_failed", err)
		return err
	}
	return nil
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	return enc.Encode(v)
}

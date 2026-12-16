package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/conn-castle/agent-access/protocol"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

var errConflict = errors.New("conflict")

const (
	ErrCodeNotPaired            = "not-paired"
	ErrCodeServiceUnreachable   = "service-unreachable"
	ErrCodeSubscriptionInactive = "subscription-inactive"
	ErrCodeNotFound             = "not-found"
	ErrCodeUpgradeRequired      = "upgrade-required"
	ErrCodeInvalidArguments     = "invalid-arguments"

	ExitNotPaired            = 2
	ExitServiceUnreachable   = 3
	ExitSubscriptionInactive = 4
	ExitNotFound             = 5
	ExitUpgradeRequired      = 6
	ExitInvalidArguments     = 64
)

// CLIError represents a stable, machine-readable CLI error code.
type CLIError struct {
	Code     string
	ExitCode int
	Message  string
	Cause    error
}

func (e *CLIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return e.Code
}

func (e *CLIError) Unwrap() error { return e.Cause }

// Client speaks the Protobuf HTTP + WebSocket wire contract with the relay.
type Client struct {
	baseURL    string
	hostToken  string
	httpClient *http.Client
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func validateRelayBaseURL(rawURL string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", &CLIError{
			Code:     ErrCodeInvalidArguments,
			ExitCode: ExitInvalidArguments,
			Message:  fmt.Sprintf("invalid relay URL %q: %v", rawURL, err),
			Cause:    err,
		}
	}
	host := u.Hostname()
	if host == "" {
		return "", &CLIError{
			Code:     ErrCodeInvalidArguments,
			ExitCode: ExitInvalidArguments,
			Message:  fmt.Sprintf("invalid relay URL %q: host is required", rawURL),
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return trimmed, nil
	case "http":
		if !isLoopbackHost(host) {
			return "", &CLIError{
				Code:     ErrCodeInvalidArguments,
				ExitCode: ExitInvalidArguments,
				Message:  fmt.Sprintf("relay URL %q must use https:// for non-loopback hosts", rawURL),
			}
		}
		return trimmed, nil
	default:
		return "", &CLIError{
			Code:     ErrCodeInvalidArguments,
			ExitCode: ExitInvalidArguments,
			Message:  fmt.Sprintf("unsupported relay URL scheme %q (expected https://)", u.Scheme),
		}
	}
}

func validateWSBaseURL(rawURL string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", &CLIError{
			Code:     ErrCodeInvalidArguments,
			ExitCode: ExitInvalidArguments,
			Message:  fmt.Sprintf("invalid WebSocket URL %q: %v", rawURL, err),
			Cause:    err,
		}
	}
	host := u.Hostname()
	if host == "" {
		return "", &CLIError{
			Code:     ErrCodeInvalidArguments,
			ExitCode: ExitInvalidArguments,
			Message:  fmt.Sprintf("invalid WebSocket URL %q: host is required", rawURL),
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "wss":
		return trimmed, nil
	case "ws":
		if !isLoopbackHost(host) {
			return "", &CLIError{
				Code:     ErrCodeInvalidArguments,
				ExitCode: ExitInvalidArguments,
				Message:  fmt.Sprintf("WebSocket URL %q must use wss:// for non-loopback hosts", rawURL),
			}
		}
		return trimmed, nil
	default:
		return "", &CLIError{
			Code:     ErrCodeInvalidArguments,
			ExitCode: ExitInvalidArguments,
			Message:  fmt.Sprintf("unsupported WebSocket URL scheme %q (expected wss://)", u.Scheme),
		}
	}
}

// ResolveWebSocketBaseURL derives the WebSocket endpoint from AGENT_ACCESS_WS_URL
// or the configured HTTP relay URL:
//   - AGENT_ACCESS_WS_URL explicit override (if set)
//   - Loopback HTTP URLs share the same host:port with ws:// (or wss://)
//   - Production default https://api.agent-access.dev maps to wss://ws.agent-access.dev
//   - Any other https:// URL swaps scheme to wss://
func ResolveWebSocketBaseURL(httpBaseURL string) (string, error) {
	if override := strings.TrimSpace(os.Getenv(EnvWSURL)); override != "" {
		return validateWSBaseURL(override)
	}
	normalized, err := validateRelayBaseURL(httpBaseURL)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return "", err
	}
	if isLoopbackHost(u.Hostname()) {
		if strings.EqualFold(u.Scheme, "https") {
			u.Scheme = "wss"
		} else {
			u.Scheme = "ws"
		}
		return strings.TrimRight(u.String(), "/"), nil
	}
	if strings.EqualFold(u.Hostname(), "api.agent-access.dev") {
		return DefaultWSURL, nil
	}
	u.Scheme = "wss"
	return strings.TrimRight(u.String(), "/"), nil
}

func NewClient(baseURL, hostToken string) (*Client, error) {
	normalized, err := validateRelayBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	return &Client{
		baseURL:   normalized,
		hostToken: hostToken,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *Client) doProto(ctx context.Context, method, path string, extraHeaders map[string]string, reqMsg, respMsg proto.Message) error {
	if _, err := validateRelayBaseURL(c.baseURL); err != nil {
		return err
	}
	var body io.Reader
	if reqMsg != nil {
		raw, err := proto.Marshal(reqMsg)
		if err != nil {
			return fmt.Errorf("marshal %T: %w", reqMsg, err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	if reqMsg != nil {
		req.Header.Set("Content-Type", protocol.ContentTypeProtobuf)
	}
	if c.hostToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.hostToken)
	}
	req.Header.Set(HeaderCLIVersion, Version)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			return err
		}
		return &CLIError{
			Code:     ErrCodeServiceUnreachable,
			ExitCode: ExitServiceUnreachable,
			Message:  "unable to reach hosted relay",
			Cause:    err,
		}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			return err
		}
		return &CLIError{
			Code:     ErrCodeServiceUnreachable,
			ExitCode: ExitServiceUnreachable,
			Message:  "failed reading relay response",
			Cause:    err,
		}
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("relay returned unexpected redirect (%d)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return mapHTTPError(resp.StatusCode, resp.Header, respBytes)
	}
	if respMsg != nil {
		if err := protocol.UnmarshalStrict(respBytes, respMsg, nil); err != nil {
			return fmt.Errorf("decode relay response: %w", err)
		}
	}
	return nil
}

func mapHTTPError(status int, headers http.Header, body []byte) error {
	var errResp pb.ErrorResponse
	if err := protocol.UnmarshalStrict(body, &errResp, protocol.ValidateErrorResponse); err != nil {
		errResp = pb.ErrorResponse{}
	}
	msg := errResp.Message
	if msg == "" {
		msg = http.StatusText(status)
	}

	switch {
	case status == http.StatusUpgradeRequired:
		return &upgradeRequiredError{
			MinVersion:    strings.TrimSpace(headers.Get(HeaderMinCLIVersion)),
			LatestVersion: strings.TrimSpace(headers.Get(HeaderLatestCLIVersion)),
			Message:       msg,
		}
	case errResp.Code == pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE || status == http.StatusPaymentRequired:
		return &CLIError{
			Code:     ErrCodeSubscriptionInactive,
			ExitCode: ExitSubscriptionInactive,
			Message:  msg + "; open Agent Access on your Apple device to start your free trial or renew",
		}
	case errResp.Code == pb.ErrorCode_ERROR_CODE_UNAUTHORIZED || status == http.StatusUnauthorized:
		return &CLIError{Code: ErrCodeNotPaired, ExitCode: ExitNotPaired, Message: "host pairing invalid or revoked; run `agent-access init`"}
	case errResp.Code == pb.ErrorCode_ERROR_CODE_NOT_FOUND || status == http.StatusNotFound:
		return &CLIError{Code: ErrCodeNotFound, ExitCode: ExitNotFound, Message: msg}
	case errResp.Code == pb.ErrorCode_ERROR_CODE_EXPIRED || status == http.StatusGone:
		return fmt.Errorf("relay error (%d): %s: %w", status, msg, protocol.ErrExpired)
	case errResp.Code == pb.ErrorCode_ERROR_CODE_CONFLICT || status == http.StatusConflict:
		return fmt.Errorf("relay error (%d): %s: %w", status, msg, errConflict)
	case status >= 500:
		return &CLIError{Code: ErrCodeServiceUnreachable, ExitCode: ExitServiceUnreachable, Message: msg}
	default:
		return fmt.Errorf("relay error (%d): %s", status, msg)
	}
}

func (c *Client) InitPairing(ctx context.Context, req *pb.PairingInitRequest) (*pb.PairingInitResponse, error) {
	var resp pb.PairingInitResponse
	if err := c.doProto(ctx, http.MethodPost, "/v1/pairings", nil, req, &resp); err != nil {
		return nil, err
	}
	if err := protocol.ValidatePairingInitResponse(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) PollPairing(ctx context.Context, lookupID, pollToken string) (*pb.PairingPollResponse, error) {
	var resp pb.PairingPollResponse
	headers := map[string]string{"X-Pairing-Poll-Token": pollToken}
	if err := c.doProto(ctx, http.MethodGet, "/v1/pairings/"+url.PathEscape(lookupID)+"/status", headers, nil, &resp); err != nil {
		return nil, err
	}
	if err := protocol.ValidatePairingPollResponse(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// validateRequestRecord validates a relay AuthRequestRecord response and
// rejects a record for any request other than the one asked for, so the relay
// cannot substitute another request's state or encrypted deny reason.
func validateRequestRecord(rec *pb.AuthRequestRecord, reqID string) error {
	err := protocol.ValidateAuthRequestRecord(rec)
	if err != nil && !errors.Is(err, protocol.ErrDenyReasonEnvelope) {
		return err
	}
	if rec.Id != reqID {
		return fmt.Errorf("relay returned request %q, expected %q", rec.Id, reqID)
	}
	if err != nil {
		// The record is a valid denial for this request; only its reason is malformed.
		return denyReasonUnreadableError(reqID, err)
	}
	return nil
}

// denyReasonUnreadableError keeps the denied state visible when the encrypted
// deny reason cannot be validated or decrypted.
func denyReasonUnreadableError(reqID string, err error) error {
	return fmt.Errorf("request %s was denied, but its deny reason could not be read: %w; ask the human for the reason, or run `agent-access init` if this host's pairing changed", reqID, err)
}

func (c *Client) CreateRequest(ctx context.Context, req *pb.CreateRequestRequest) (*pb.AuthRequestRecord, error) {
	var resp pb.AuthRequestRecord
	if err := c.doProto(ctx, http.MethodPost, "/v1/requests", nil, req, &resp); err != nil {
		return nil, err
	}
	if err := validateRequestRecord(&resp, req.Id); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) GetRequest(ctx context.Context, reqID string) (*pb.AuthRequestRecord, error) {
	path := "/v1/requests/" + url.PathEscape(reqID)
	var resp pb.AuthRequestRecord
	if err := c.doProto(ctx, http.MethodGet, path, nil, nil, &resp); err != nil {
		return nil, err
	}
	if err := validateRequestRecord(&resp, reqID); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) CancelRequest(ctx context.Context, reqID string) (*pb.AuthRequestRecord, error) {
	var resp pb.AuthRequestRecord
	if err := c.doProto(ctx, http.MethodPost, "/v1/requests/"+url.PathEscape(reqID)+"/cancel", nil, nil, &resp); err != nil {
		return nil, err
	}
	if err := validateRequestRecord(&resp, reqID); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) PutSessionBlob(ctx context.Context, reqID string, attempt uint32, dir pb.FrameDirection, seq uint64, rawWireFrame []byte) error {
	if _, err := validateRelayBaseURL(c.baseURL); err != nil {
		return err
	}
	if len(rawWireFrame) == 0 || len(rawWireFrame) > protocol.MaxBlobBytes {
		return fmt.Errorf("blob payload size %d exceeds limit %d", len(rawWireFrame), protocol.MaxBlobBytes)
	}
	dirStr, err := protocol.FormatFrameDirection(dir)
	if err != nil {
		return err
	}
	path := fmt.Sprintf("/v1/sessions/%s/blobs/%d/%s/%d", url.PathEscape(reqID), attempt, dirStr, seq)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+path, bytes.NewReader(rawWireFrame))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", protocol.ContentTypeProtobuf)
	if c.hostToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.hostToken)
	}
	req.Header.Set(HeaderCLIVersion, Version)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			return err
		}
		return &CLIError{
			Code:     ErrCodeServiceUnreachable,
			ExitCode: ExitServiceUnreachable,
			Message:  "unable to reach hosted relay",
			Cause:    err,
		}
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("relay returned unexpected redirect (%d)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return mapHTTPError(resp.StatusCode, resp.Header, respBytes)
	}
	return nil
}

func (c *Client) GetSessionBlob(ctx context.Context, reqID string, attempt uint32, dir pb.FrameDirection, seq uint64) (*pb.WireFrame, error) {
	if _, err := validateRelayBaseURL(c.baseURL); err != nil {
		return nil, err
	}
	dirStr, err := protocol.FormatFrameDirection(dir)
	if err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/v1/sessions/%s/blobs/%d/%s/%d", url.PathEscape(reqID), attempt, dirStr, seq)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if c.hostToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.hostToken)
	}
	req.Header.Set(HeaderCLIVersion, Version)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			return nil, err
		}
		return nil, &CLIError{
			Code:     ErrCodeServiceUnreachable,
			ExitCode: ExitServiceUnreachable,
			Message:  "unable to reach hosted relay",
			Cause:    err,
		}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, protocol.MaxBlobBytes+1))
	if err != nil {
		if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
			return nil, err
		}
		return nil, &CLIError{
			Code:     ErrCodeServiceUnreachable,
			ExitCode: ExitServiceUnreachable,
			Message:  "failed reading relay blob response",
			Cause:    err,
		}
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("relay returned unexpected redirect (%d)", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		return nil, mapHTTPError(resp.StatusCode, resp.Header, respBytes)
	}
	if len(respBytes) > protocol.MaxBlobBytes {
		return nil, fmt.Errorf("blob response exceeds max size %d", protocol.MaxBlobBytes)
	}

	var wf pb.WireFrame
	if err := protocol.UnmarshalStrict(respBytes, &wf, protocol.ValidateWireFrame); err != nil {
		return nil, fmt.Errorf("decode blob WireFrame: %w", err)
	}
	if wf.RequestId != reqID || wf.Attempt != attempt || wf.Direction != dir || wf.Envelope.Seq != seq || wf.TerminalOutcome != pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED {
		return nil, errors.New("blob WireFrame metadata mismatch")
	}
	return &wf, nil
}

func (c *Client) DialHostSession(ctx context.Context, reqID string) (*websocket.Conn, error) {
	if !protocol.IsValidRequestID(reqID) {
		return nil, fmt.Errorf("invalid request_id %q", reqID)
	}
	wsBase, err := ResolveWebSocketBaseURL(c.baseURL)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(wsBase)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("role", "host")
	q.Set("request_id", reqID)
	u.RawQuery = q.Encode()
	if u.Path == "" {
		u.Path = "/"
	}

	dialCtx, cancelDial := context.WithTimeout(ctx, 15*time.Second)
	defer cancelDial()

	conn, resp, err := websocket.Dial(dialCtx, u.String(), &websocket.DialOptions{
		HTTPClient: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		HTTPHeader: http.Header{
			"Authorization":  []string{"Bearer " + c.hostToken},
			HeaderCLIVersion: []string{Version},
		},
	})
	if err != nil {
		if resp != nil {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			switch resp.StatusCode {
			case http.StatusGone:
				return nil, fmt.Errorf("websocket upgrade rejected (%d): %w", resp.StatusCode, protocol.ErrExpired)
			case http.StatusUnauthorized:
				return nil, &CLIError{Code: ErrCodeNotPaired, ExitCode: ExitNotPaired, Message: "host pairing invalid or revoked; run `agent-access init`"}
			case http.StatusNotFound:
				return nil, &CLIError{Code: ErrCodeNotFound, ExitCode: ExitNotFound, Message: "request not found"}
			}
		}
		return nil, err
	}
	conn.SetReadLimit(protocol.MaxWebSocketFrameBytes)
	return conn, nil
}

func writeSocketFrame(ctx context.Context, conn *websocket.Conn, frame *pb.RelaySocketFrame) error {
	encoded, err := protocol.EncodeRelaySocketFrame(frame)
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, encoded)
}

func isGatewayJSONPayload(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '{'
}

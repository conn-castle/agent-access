package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
)

const maxLoopbackBody = 2 * 1024 * 1024 // 2 MiB.

func parseStrictPort(portStr string) (uint32, error) {
	if portStr == "" || len(portStr) > 5 || portStr[0] == '0' {
		return 0, fmt.Errorf("invalid port %q", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", portStr)
		}
	}
	parsed, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || parsed == 0 || parsed > 65535 {
		return 0, fmt.Errorf("invalid port %q", portStr)
	}
	return uint32(parsed), nil
}

// parseLoopbackAuthority strictly validates an HTTP Host header as a loopback
// authority (`127.0.0.1[:port]`, `[::1][:port]`, or `localhost[:port]`),
// returning the normalized host ("127.0.0.1", "::1", or "localhost") and
// effective port (defaulting to 80 when omitted).
func parseLoopbackAuthority(hostHeader string) (string, uint32, error) {
	if hostHeader == "" {
		return "", 0, errors.New("host_header is required")
	}
	if strings.ContainsAny(hostHeader, " \t\r\n/\\?#@") {
		return "", 0, fmt.Errorf("invalid loopback authority %q", hostHeader)
	}
	if strings.HasPrefix(hostHeader, "[") {
		if hostHeader == "[::1]" {
			return "::1", 80, nil
		}
		if strings.HasPrefix(hostHeader, "[::1]:") {
			port, err := parseStrictPort(hostHeader[len("[::1]:"):])
			if err != nil {
				return "", 0, fmt.Errorf("invalid loopback authority %q: %w", hostHeader, err)
			}
			return "::1", port, nil
		}
		return "", 0, fmt.Errorf("non-loopback or malformed IPv6 authority %q", hostHeader)
	}
	if strings.Contains(hostHeader, ":") {
		host, portStr, err := net.SplitHostPort(hostHeader)
		if err != nil {
			return "", 0, fmt.Errorf("invalid loopback authority %q: %w", hostHeader, err)
		}
		port, err := parseStrictPort(portStr)
		if err != nil {
			return "", 0, fmt.Errorf("invalid loopback authority %q: %w", hostHeader, err)
		}
		hLower := strings.ToLower(host)
		if hLower != "127.0.0.1" && hLower != "localhost" {
			return "", 0, fmt.Errorf("non-loopback authority %q", hostHeader)
		}
		return hLower, port, nil
	}
	hLower := strings.ToLower(hostHeader)
	if hLower != "127.0.0.1" && hLower != "localhost" {
		return "", 0, fmt.Errorf("non-loopback authority %q", hostHeader)
	}
	return hLower, 80, nil
}

// ReplayLoopbackHTTP replays a forwarded loopback OAuth callback to the
// requesting host's local callback server (127.0.0.1 or ::1), preserving the
// original Host header and never following redirects.
func ReplayLoopbackHTTP(ctx context.Context, req *pb.LoopbackHTTPRequest) *pb.LoopbackHTTPResponse {
	return replayLoopbackHTTPWithDialHosts(ctx, req, nil)
}

func replayLoopbackHTTPWithDialHosts(ctx context.Context, req *pb.LoopbackHTTPRequest, dialHosts []string) *pb.LoopbackHTTPResponse {
	if req == nil {
		return &pb.LoopbackHTTPResponse{ErrorMessage: "loopback request is required"}
	}
	resp := &pb.LoopbackHTTPResponse{
		CorrelationId: req.CorrelationId,
	}
	if req.Port == 0 || req.Port > 65535 {
		resp.ErrorMessage = fmt.Sprintf("invalid loopback port %d", req.Port)
		return resp
	}
	if !strings.HasPrefix(req.PathAndQuery, "/") {
		resp.ErrorMessage = "invalid loopback path"
		return resp
	}
	authHost, authPort, err := parseLoopbackAuthority(req.HostHeader)
	if err != nil {
		resp.ErrorMessage = fmt.Sprintf("invalid loopback host_header: %v", err)
		return resp
	}
	if authPort != req.Port {
		resp.ErrorMessage = fmt.Sprintf("loopback host_header port %d does not match request port %d", authPort, req.Port)
		return resp
	}

	portStr := strconv.FormatUint(uint64(req.Port), 10)
	var targets []string
	if len(dialHosts) > 0 {
		for _, h := range dialHosts {
			if h != "127.0.0.1" && h != "::1" {
				resp.ErrorMessage = fmt.Sprintf("unsupported loopback dial host %q", h)
				return resp
			}
			targets = append(targets, net.JoinHostPort(h, portStr))
		}
	} else {
		switch authHost {
		case "127.0.0.1":
			targets = []string{net.JoinHostPort("127.0.0.1", portStr)}
		case "::1":
			targets = []string{net.JoinHostPort("::1", portStr)}
		case "localhost":
			targets = []string{
				net.JoinHostPort("127.0.0.1", portStr),
				net.JoinHostPort("::1", portStr),
			}
		default:
			resp.ErrorMessage = fmt.Sprintf("unsupported loopback host %q", authHost)
			return resp
		}
	}

	var lastErr error
	for i, target := range targets {
		httpResp, err := doLoopbackOnce(ctx, target, req)
		if err != nil {
			lastErr = err
			var opErr *net.OpError
			if i == 0 && len(targets) > 1 && ctx.Err() == nil && errors.As(err, &opErr) && opErr.Op == "dial" {
				continue
			}
			break
		}
		return httpResp
	}
	resp.ErrorMessage = fmt.Sprintf("loopback replay failed on port %d: %v", req.Port, lastErr)
	return resp
}

var loopbackHopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"proxy-connection":    {},
	"te":                  {},
	"trailer":             {},
	"transfer-encoding":   {},
	"upgrade":             {},
}

func isLoopbackHopByHop(name string) bool {
	_, ok := loopbackHopByHopHeaders[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

func collectConnectionTokens(headers []*pb.HTTPHeader) map[string]struct{} {
	var extra map[string]struct{}
	for _, h := range headers {
		if h == nil || !strings.EqualFold(h.Name, "Connection") {
			continue
		}
		for _, tok := range strings.Split(h.Value, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t != "" {
				if extra == nil {
					extra = make(map[string]struct{})
				}
				extra[t] = struct{}{}
			}
		}
	}
	return extra
}

func doLoopbackOnce(ctx context.Context, targetAddr string, req *pb.LoopbackHTTPRequest) (*pb.LoopbackHTTPResponse, error) {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		// Strictly dial the chosen loopback IP literal; never resolve DNS or
		// connect outside loopback.
		DialContext: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dialCtx, "tcp", targetAddr)
		},
		DisableCompression: true,
		DisableKeepAlives:  true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	rawURL := fmt.Sprintf("http://%s%s", targetAddr, req.PathAndQuery)
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, rawURL, bytes.NewReader(req.Body))
	if err != nil {
		return nil, err
	}
	// Preserve original Host header faithfully (e.g. localhost:1455 or 127.0.0.1:1455).
	httpReq.Host = req.HostHeader
	connTokens := collectConnectionTokens(req.Headers)
	for _, h := range req.Headers {
		if h == nil {
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(h.Name))
		if lower == "" || lower == "host" || lower == "content-length" || isLoopbackHopByHop(lower) {
			continue
		}
		if _, skip := connTokens[lower]; skip {
			continue
		}
		httpReq.Header.Add(h.Name, h.Value)
	}

	httpResp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxLoopbackBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxLoopbackBody {
		return nil, fmt.Errorf("loopback response body exceeds %d bytes", maxLoopbackBody)
	}
	out := &pb.LoopbackHTTPResponse{
		CorrelationId: req.CorrelationId,
		StatusCode:    uint32(httpResp.StatusCode),
		Body:          body,
	}
	var respConnTokens map[string]struct{}
	for _, v := range httpResp.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				if respConnTokens == nil {
					respConnTokens = make(map[string]struct{})
				}
				respConnTokens[t] = struct{}{}
			}
		}
	}
	for k, vals := range httpResp.Header {
		lower := strings.ToLower(strings.TrimSpace(k))
		if isLoopbackHopByHop(lower) {
			continue
		}
		if _, skip := respConnTokens[lower]; skip {
			continue
		}
		for _, v := range vals {
			out.Headers = append(out.Headers, &pb.HTTPHeader{Name: k, Value: v})
		}
	}
	return out, nil
}

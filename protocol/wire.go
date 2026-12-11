package protocol

import (
	"errors"

	"github.com/coder/websocket"
)

const (
	// ContentTypeProtobuf is the canonical HTTP Content-Type for Protobuf payloads.
	ContentTypeProtobuf = "application/x-protobuf"

	// HostNonceHeader carries the host's 32-byte base64url session nonce on WebSocket attach.
	HostNonceHeader = "X-Host-Nonce"

	// SessionNonceSize is the required byte length for host_nonce and app_nonce.
	SessionNonceSize = 32

	// Custom WebSocket close codes so the host helper distinguishes recoverable
	// attempt aborts from terminal request endings without relay frame forging.
	CloseCodeAttemptAborted  websocket.StatusCode = 4001
	CloseCodeRequestTerminal websocket.StatusCode = 4002
	CloseCodeReplaced        websocket.StatusCode = 4003
)

// ErrExpired indicates that a request has expired.
var ErrExpired = errors.New("request expired")

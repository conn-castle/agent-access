package protocol

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

const (
	// ContentTypeProtobuf is the canonical HTTP Content-Type for Protobuf payloads.
	ContentTypeProtobuf = "application/x-protobuf"

	// SessionNonceSize is the required byte length for host_nonce and app_nonce.
	SessionNonceSize = 32

	// MaxInlineWireFrameBytes is the maximum raw serialized WireFrame size sent
	// inline over WebSocket. Larger non-CommandExited frames use the S3 blob
	// side-channel and send a WireFrameBlobRef over WebSocket.
	MaxInlineWireFrameBytes = 20 * 1024

	// MaxWebSocketFrameBytes is the AWS API Gateway WebSocket single-frame cap (32 KiB).
	MaxWebSocketFrameBytes = 32 * 1024

	// MaxBlobBytes is the hard cap on a single S3 E2EE blob payload (2.5 MiB).
	MaxBlobBytes = 2560 * 1024
)

// ErrExpired indicates that a request has expired.
var ErrExpired = errors.New("request expired")

// IsValidRequestID reports whether id matches ^req_[0-9a-f]{32}$.
func IsValidRequestID(id string) bool {
	if len(id) != 36 || !strings.HasPrefix(id, "req_") {
		return false
	}
	for i := 4; i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidateRequestID validates that id matches ^req_[0-9a-f]{32}$.
func ValidateRequestID(name, id string) error {
	if !IsValidRequestID(id) {
		return fmt.Errorf("%s must match req_<32 lowercase hex chars>", name)
	}
	return nil
}

// FormatFrameDirection returns the canonical wire/path string for a FrameDirection.
func FormatFrameDirection(dir pb.FrameDirection) (string, error) {
	switch dir {
	case pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP:
		return "host_to_app", nil
	case pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST:
		return "app_to_host", nil
	default:
		return "", fmt.Errorf("invalid frame direction %v", dir)
	}
}

// ParseFrameDirection parses a canonical frame direction string.
func ParseFrameDirection(s string) (pb.FrameDirection, error) {
	switch s {
	case "host_to_app":
		return pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, nil
	case "app_to_host":
		return pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST, nil
	default:
		return pb.FrameDirection_FRAME_DIRECTION_UNSPECIFIED, fmt.Errorf("invalid frame direction %q", s)
	}
}

// EncodeRelaySocketFrame validates, marshals, and standard-Base64-encodes a
// RelaySocketFrame into a UTF-8 WebSocket text payload, enforcing the 32 KiB cap.
func EncodeRelaySocketFrame(f *pb.RelaySocketFrame) ([]byte, error) {
	if err := ValidateRelaySocketFrame(f); err != nil {
		return nil, err
	}
	raw, err := proto.Marshal(f)
	if err != nil {
		return nil, fmt.Errorf("marshal relay socket frame: %w", err)
	}
	encodedLen := base64.StdEncoding.EncodedLen(len(raw))
	if encodedLen > MaxWebSocketFrameBytes {
		return nil, fmt.Errorf("encoded relay socket frame exceeds %d bytes (%d bytes)", MaxWebSocketFrameBytes, encodedLen)
	}
	out := make([]byte, encodedLen)
	base64.StdEncoding.Encode(out, raw)
	return out, nil
}

// DecodeRelaySocketFrame standard-Base64-decodes and strictly validates a
// RelaySocketFrame received from a WebSocket text frame.
func DecodeRelaySocketFrame(data []byte) (*pb.RelaySocketFrame, error) {
	if len(data) == 0 {
		return nil, errors.New("empty relay socket frame")
	}
	if len(data) > MaxWebSocketFrameBytes {
		return nil, fmt.Errorf("relay socket frame exceeds %d bytes (%d bytes)", MaxWebSocketFrameBytes, len(data))
	}
	for _, b := range data {
		if b == '\r' || b == '\n' {
			return nil, errors.New("decode base64 relay socket frame: unexpected newline")
		}
	}
	raw := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
	n, err := base64.StdEncoding.Strict().Decode(raw, data)
	if err != nil {
		return nil, fmt.Errorf("decode base64 relay socket frame: %w", err)
	}
	var frame pb.RelaySocketFrame
	if err := UnmarshalStrict(raw[:n], &frame, ValidateRelaySocketFrame); err != nil {
		return nil, err
	}
	return &frame, nil
}

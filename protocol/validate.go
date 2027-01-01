package protocol

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"strings"
	"unicode/utf8"

	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	EnvelopeVersionV1    = 1
	AESGCMTagSize        = 16
	KeySize              = 32
	MaxReasonRunes       = 500
	MaxAccountRunes      = 120
	MaxLoopbackListeners = 32
)

// UnmarshalStrict unmarshals a Protobuf wire payload, rejects group wire types
// and duplicate or conflicting oneof arms in wire bytes, discards unknown
// optional fields for standard Protobuf forward compatibility, and runs
// validate (which rejects missing required fields, unknown enum values, and
// required oneofs with no known arm set).
func UnmarshalStrict[T proto.Message](data []byte, msg T, validate func(T) error) error {
	if err := validateWireOneofs(data, msg.ProtoReflect().Descriptor()); err != nil {
		return err
	}
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, msg); err != nil {
		return fmt.Errorf("decode protobuf: %w", err)
	}
	if validate != nil {
		if err := validate(msg); err != nil {
			return err
		}
	}
	return nil
}

type wireOneofState struct {
	seenOneofs map[int]struct{}
	children   map[protoreflect.FieldNumber]*wireOneofState
}

func validateWireOneofs(data []byte, md protoreflect.MessageDescriptor) error {
	return validateWireOneofsWithState(data, md, &wireOneofState{})
}

func validateWireOneofsWithState(data []byte, md protoreflect.MessageDescriptor, st *wireOneofState) error {
	b := data
	for len(b) > 0 {
		num, typ, tagLen := protowire.ConsumeTag(b)
		if tagLen < 0 {
			return fmt.Errorf("decode protobuf: %w", protowire.ParseError(tagLen))
		}
		b = b[tagLen:]
		if typ == protowire.StartGroupType || typ == protowire.EndGroupType {
			return fmt.Errorf("decode protobuf: group wire type %d is not permitted", typ)
		}
		valLen := protowire.ConsumeFieldValue(num, typ, b)
		if valLen < 0 {
			return fmt.Errorf("decode protobuf: %w", protowire.ParseError(valLen))
		}
		valBytes := b[:valLen]
		b = b[valLen:]

		// Released requests omit field 2 (proto3 seq=0). Never mistake a
		// sequenced session frame for a request by discarding its varint.
		if md.FullName() == "agentaccess.v1.SealedEnvelope" && num == 2 && typ != protowire.BytesType {
			return errors.New("invalid request envelope salt wire type")
		}
		fd := md.Fields().ByNumber(num)
		if fd == nil {
			continue // Ignore unknown optional fields; required oneofs still fail validation if unset.
		}
		if od := fd.ContainingOneof(); od != nil && !od.IsSynthetic() {
			if st.seenOneofs == nil {
				st.seenOneofs = make(map[int]struct{})
			}
			if _, exists := st.seenOneofs[od.Index()]; exists {
				return fmt.Errorf("duplicate or conflicting oneof %s in %s", od.FullName(), md.FullName())
			}
			st.seenOneofs[od.Index()] = struct{}{}
		}
		if typ == protowire.BytesType && fd.Message() != nil {
			subBytes, n := protowire.ConsumeBytes(valBytes)
			if n < 0 {
				return fmt.Errorf("decode protobuf: %w", protowire.ParseError(n))
			}
			var childState *wireOneofState
			if fd.IsList() || fd.IsMap() {
				childState = &wireOneofState{}
			} else {
				if st.children == nil {
					st.children = make(map[protoreflect.FieldNumber]*wireOneofState)
				}
				childState = st.children[num]
				if childState == nil {
					childState = &wireOneofState{}
					st.children[num] = childState
				}
			}
			if err := validateWireOneofsWithState(subBytes, fd.Message(), childState); err != nil {
				return err
			}
		}
	}
	return nil
}

func requireNonEmpty(name, val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%s is required", name)
	}
	return nil
}

// ValidateEncryptedEnvelope validates a sequenced live-session AES-256-GCM envelope.
func ValidateEncryptedEnvelope(env *pb.EncryptedEnvelope) error {
	if env == nil {
		return errors.New("envelope is required")
	}
	if env.Version != EnvelopeVersionV1 {
		return fmt.Errorf("unsupported envelope version %d", env.Version)
	}
	if env.Seq == 0 {
		return errors.New("envelope seq must be >= 1")
	}
	if len(env.Ciphertext) < AESGCMTagSize {
		return errors.New("envelope ciphertext is too short")
	}
	return nil
}

// ValidateSealedEnvelope validates a standalone salted AES-256-GCM envelope.
func ValidateSealedEnvelope(env *pb.SealedEnvelope) error {
	if env == nil {
		return errors.New("envelope is required")
	}
	if env.Version != EnvelopeVersionV1 {
		return fmt.Errorf("unsupported envelope version %d", env.Version)
	}
	if len(env.Salt) != KeySize {
		return fmt.Errorf("envelope salt must be %d bytes", KeySize)
	}
	if len(env.Ciphertext) < AESGCMTagSize {
		return errors.New("envelope ciphertext is too short")
	}
	return nil
}

// ValidateRequestEnvelope accepts the released seq=0 encoding only for requests.
// New standalone payloads, including deny reasons, always require a salt.
func ValidateRequestEnvelope(env *pb.SealedEnvelope) error {
	if env != nil && env.Salt == nil && env.Version == EnvelopeVersionV1 && len(env.Ciphertext) >= AESGCMTagSize {
		return nil
	}
	return ValidateSealedEnvelope(env)
}

// ValidateRequestPayload validates a decrypted E2EE RequestPayload.
func ValidateRequestPayload(p *pb.RequestPayload) error {
	if p == nil {
		return errors.New("request payload is required")
	}
	if len(p.Command) == 0 {
		return errors.New("command must contain at least one argument")
	}
	if err := requireNonEmpty("command[0]", p.Command[0]); err != nil {
		return err
	}
	if err := validateReason(p.Reason); err != nil {
		return err
	}
	if p.Project == nil {
		return errors.New("project is required")
	}
	switch k := p.Project.Kind.(type) {
	case *pb.Project_GitRepo:
		if k.GitRepo == nil {
			return errors.New("project.git_repo is required")
		}
		if err := requireNonEmpty("project.git_repo.name", k.GitRepo.Name); err != nil {
			return err
		}
	case *pb.Project_Directory:
		if k.Directory == nil {
			return errors.New("project.directory is required")
		}
		if err := requireNonEmpty("project.directory.path", k.Directory.Path); err != nil {
			return err
		}
	default:
		return errors.New("project kind is required")
	}
	if p.Account != nil {
		if err := requireNonEmpty("account", *p.Account); err != nil {
			return err
		}
		if n := utf8.RuneCountInString(*p.Account); n > MaxAccountRunes {
			return fmt.Errorf("account exceeds %d characters (got %d)", MaxAccountRunes, n)
		}
	}
	if p.Requester == nil {
		return errors.New("requester is required")
	}
	switch r := p.Requester.Kind.(type) {
	case *pb.Requester_Agent:
		if r.Agent == nil {
			return errors.New("requester.agent is required")
		}
		if err := requireNonEmpty("requester.agent.harness", r.Agent.Harness); err != nil {
			return err
		}
		if err := requireNonEmpty("requester.agent.model", r.Agent.Model); err != nil {
			return err
		}
		if r.Agent.Reasoning != nil {
			if err := requireNonEmpty("requester.agent.reasoning", *r.Agent.Reasoning); err != nil {
				return err
			}
		}
	case *pb.Requester_Unidentified:
		if r.Unidentified == nil {
			return errors.New("requester.unidentified is required")
		}
	default:
		return errors.New("requester kind is required")
	}
	if p.TtlSeconds != nil && *p.TtlSeconds == 0 {
		return errors.New("ttl_seconds must be >= 1 when present")
	}
	if err := requireNonEmpty("host_name", p.HostName); err != nil {
		return err
	}
	if p.MachineId != nil && !isLowerHex64(*p.MachineId) {
		return errors.New("machine_id must be 64 lowercase hex characters when present")
	}
	return nil
}

// ValidateDenyReasonPayload validates a decrypted E2EE DenyReasonPayload.
func ValidateDenyReasonPayload(p *pb.DenyReasonPayload) error {
	if p == nil {
		return errors.New("deny reason payload is required")
	}
	return validateReason(p.Reason)
}

func validateReason(reason string) error {
	if err := requireNonEmpty("reason", reason); err != nil {
		return err
	}
	if n := utf8.RuneCountInString(reason); n > MaxReasonRunes {
		return fmt.Errorf("reason exceeds %d characters (got %d)", MaxReasonRunes, n)
	}
	return nil
}

// ValidatePairingSecretPayload validates decrypted HPKE pairing credentials.
func ValidatePairingSecretPayload(p *pb.PairingSecretPayload) error {
	if p == nil {
		return errors.New("pairing secret payload is required")
	}
	if err := requireNonEmpty("host_id", p.HostId); err != nil {
		return err
	}
	if len(p.HostKey) != KeySize {
		return fmt.Errorf("host_key must be %d bytes, got %d", KeySize, len(p.HostKey))
	}
	if err := requireNonEmpty("host_token", p.HostToken); err != nil {
		return err
	}
	if err := requireNonEmpty("user_id", p.UserId); err != nil {
		return err
	}
	return nil
}

// ValidatePairingInitRequest validates host pairing initiation.
func ValidatePairingInitRequest(r *pb.PairingInitRequest) error {
	if r == nil {
		return errors.New("pairing init request is required")
	}
	if err := requireNonEmpty("lookup_id", r.LookupId); err != nil {
		return err
	}
	if len(r.HostEphemeralPub) != KeySize {
		return fmt.Errorf("host_ephemeral_pub must be %d bytes", KeySize)
	}
	if len(r.PubMac) != KeySize {
		return fmt.Errorf("pub_mac must be %d bytes", KeySize)
	}
	if err := requireNonEmpty("host_name", r.HostName); err != nil {
		return err
	}
	return nil
}

// ValidatePairingApproveRequest validates app pairing approval.
func ValidatePairingApproveRequest(r *pb.PairingApproveRequest) error {
	if r == nil {
		return errors.New("pairing approve request is required")
	}
	if err := requireNonEmpty("host_id", r.HostId); err != nil {
		return err
	}
	if len(r.HpkeEnc) != KeySize {
		return fmt.Errorf("hpke_enc must be %d bytes", KeySize)
	}
	if len(r.HpkeCiphertext) < AESGCMTagSize {
		return errors.New("hpke_ciphertext is too short")
	}
	if err := requireNonEmpty("host_name", r.HostName); err != nil {
		return err
	}
	if len(r.HostTokenHash) != KeySize {
		return fmt.Errorf("host_token_hash must be %d bytes", KeySize)
	}
	return nil
}

// ValidateWireFrame validates a WebSocket WireFrame header and envelope.
func ValidateWireFrame(f *pb.WireFrame) error {
	if f == nil {
		return errors.New("wire frame is required")
	}
	if err := ValidateRequestID("request_id", f.RequestId); err != nil {
		return err
	}
	if f.Attempt == 0 {
		return errors.New("attempt must be >= 1")
	}
	switch f.Direction {
	case pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST:
	default:
		return fmt.Errorf("invalid frame direction %v", f.Direction)
	}
	if err := ValidateEncryptedEnvelope(f.Envelope); err != nil {
		return err
	}
	switch f.TerminalOutcome {
	case pb.CommandOutcome_COMMAND_OUTCOME_UNSPECIFIED:
	case pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED, pb.CommandOutcome_COMMAND_OUTCOME_FAILED:
		if f.Direction != pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP {
			return errors.New("terminal_outcome is only valid on HOST_TO_APP frames")
		}
	default:
		return fmt.Errorf("invalid terminal_outcome %v", f.TerminalOutcome)
	}
	if len(f.HostNonce) != KeySize {
		return fmt.Errorf("host_nonce must be %d bytes, got %d", KeySize, len(f.HostNonce))
	}
	if len(f.AppNonce) != KeySize {
		return fmt.Errorf("app_nonce must be %d bytes, got %d", KeySize, len(f.AppNonce))
	}
	return nil
}

// ValidateWireFrameBlobRef validates an S3 side-channel frame reference.
func ValidateWireFrameBlobRef(r *pb.WireFrameBlobRef) error {
	if r == nil {
		return errors.New("wire frame blob ref is required")
	}
	if err := ValidateRequestID("request_id", r.RequestId); err != nil {
		return err
	}
	if r.Attempt == 0 {
		return errors.New("attempt must be >= 1")
	}
	switch r.Direction {
	case pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST:
	default:
		return fmt.Errorf("invalid frame direction %v", r.Direction)
	}
	if r.Seq == 0 {
		return errors.New("seq must be >= 1")
	}
	return nil
}

// ValidateSocketClosed validates an in-band WebSocket close notification.
func ValidateSocketClosed(c *pb.SocketClosed) error {
	if c == nil {
		return errors.New("socket closed is required")
	}
	switch c.Reason {
	case pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED:
		return nil
	case pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL,
		pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED:
		if c.Attempt != 0 {
			return fmt.Errorf("socket closed attempt must be 0 for reason %v", c.Reason)
		}
		return nil
	default:
		return fmt.Errorf("invalid socket close reason %v", c.Reason)
	}
}

// ValidateHostSessionJoin validates the host's first WebSocket registration frame.
func ValidateHostSessionJoin(j *pb.HostSessionJoin) error {
	if j == nil {
		return errors.New("host session join is required")
	}
	if len(j.HostNonce) != SessionNonceSize {
		return fmt.Errorf("host_nonce must be %d bytes, got %d", SessionNonceSize, len(j.HostNonce))
	}
	return nil
}

// ValidateAppSessionJoined validates the relay's response to AppSessionJoin.
func ValidateAppSessionJoined(j *pb.AppSessionJoined) error {
	if j == nil {
		return errors.New("app session joined is required")
	}
	if len(j.HostNonce) != SessionNonceSize {
		return fmt.Errorf("host_nonce must be %d bytes, got %d", SessionNonceSize, len(j.HostNonce))
	}
	return nil
}

// ValidateMacPresenceUpdate validates a Mac presence update sent over the parked mac WS.
func ValidateMacPresenceUpdate(u *pb.MacPresenceUpdate) error {
	if u == nil {
		return errors.New("mac presence update is required")
	}
	switch u.Status {
	case pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED,
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_SLEEPING:
	default:
		return fmt.Errorf("invalid mac presence status %v", u.Status)
	}
	for _, id := range u.ShownRequestIds {
		if err := ValidateRequestID("shown_request_ids", id); err != nil {
			return err
		}
	}
	return nil
}

// ValidateRelaySocketFrame validates a top-level WebSocket envelope frame.
func ValidateRelaySocketFrame(f *pb.RelaySocketFrame) error {
	if f == nil {
		return errors.New("relay socket frame is required")
	}
	switch k := f.Kind.(type) {
	case *pb.RelaySocketFrame_SocketPing:
		if k.SocketPing == nil {
			return errors.New("socket_ping is required")
		}
		return nil
	case *pb.RelaySocketFrame_SocketPong:
		if k.SocketPong == nil {
			return errors.New("socket_pong is required")
		}
		return nil
	case *pb.RelaySocketFrame_SocketClosed:
		return ValidateSocketClosed(k.SocketClosed)
	case *pb.RelaySocketFrame_WireFrame:
		return ValidateWireFrame(k.WireFrame)
	case *pb.RelaySocketFrame_WireFrameBlobRef:
		return ValidateWireFrameBlobRef(k.WireFrameBlobRef)
	case *pb.RelaySocketFrame_HostSessionJoin:
		return ValidateHostSessionJoin(k.HostSessionJoin)
	case *pb.RelaySocketFrame_HostSessionJoined:
		if k.HostSessionJoined == nil {
			return errors.New("host_session_joined is required")
		}
		return nil
	case *pb.RelaySocketFrame_AppSessionJoin:
		if k.AppSessionJoin == nil {
			return errors.New("app_session_join is required")
		}
		return nil
	case *pb.RelaySocketFrame_AppSessionJoined:
		return ValidateAppSessionJoined(k.AppSessionJoined)
	case *pb.RelaySocketFrame_MacPresenceUpdate:
		return ValidateMacPresenceUpdate(k.MacPresenceUpdate)
	case *pb.RelaySocketFrame_RequestsChanged:
		if k.RequestsChanged == nil {
			return errors.New("requests_changed is required")
		}
		return nil
	default:
		return errors.New("relay socket frame kind is required")
	}
}

// ValidateSessionFrame validates a decrypted SessionFrame against its expected direction.
func ValidateSessionFrame(f *pb.SessionFrame, dir pb.FrameDirection) error {
	if f == nil {
		return errors.New("session frame is required")
	}
	switch dir {
	case pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST:
		switch p := f.Payload.(type) {
		case *pb.SessionFrame_StartCommand:
			if p.StartCommand == nil {
				return errors.New("start_command is required")
			}
			if p.StartCommand.Cols > math.MaxUint16 || p.StartCommand.Rows > math.MaxUint16 {
				return fmt.Errorf("start_command cols and rows must be <= %d", math.MaxUint16)
			}
			if len(p.StartCommand.HostNonce) != KeySize {
				return fmt.Errorf("start_command.host_nonce must be %d bytes, got %d", KeySize, len(p.StartCommand.HostNonce))
			}
			if len(p.StartCommand.AppNonce) != KeySize {
				return fmt.Errorf("start_command.app_nonce must be %d bytes, got %d", KeySize, len(p.StartCommand.AppNonce))
			}
			return nil
		case *pb.SessionFrame_TerminalResize:
			if p.TerminalResize == nil || p.TerminalResize.Cols == 0 || p.TerminalResize.Rows == 0 {
				return errors.New("terminal_resize cols and rows must be >= 1")
			}
			if p.TerminalResize.Cols > math.MaxUint16 || p.TerminalResize.Rows > math.MaxUint16 {
				return fmt.Errorf("terminal_resize cols and rows must be <= %d", math.MaxUint16)
			}
			return nil
		case *pb.SessionFrame_StdinInput:
			if p.StdinInput == nil {
				return errors.New("stdin_input is required")
			}
			return nil
		case *pb.SessionFrame_LoopbackHttpRequest:
			return ValidateLoopbackHTTPRequest(p.LoopbackHttpRequest)
		case *pb.SessionFrame_AbortAttempt:
			if p.AbortAttempt == nil {
				return errors.New("abort_attempt is required")
			}
			return nil
		default:
			return fmt.Errorf("invalid APP_TO_HOST session frame payload %T", f.Payload)
		}
	case pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP:
		switch p := f.Payload.(type) {
		case *pb.SessionFrame_TerminalOutput:
			if p.TerminalOutput == nil {
				return errors.New("terminal_output is required")
			}
			return nil
		case *pb.SessionFrame_CapturedUrl:
			return ValidateCapturedURL(p.CapturedUrl)
		case *pb.SessionFrame_LoopbackHttpResponse:
			return ValidateLoopbackHTTPResponse(p.LoopbackHttpResponse)
		case *pb.SessionFrame_CommandExited:
			if p.CommandExited == nil {
				return errors.New("command_exited is required")
			}
			return nil
		case *pb.SessionFrame_LoopbackListeners:
			return ValidateLoopbackListeners(p.LoopbackListeners)
		default:
			return fmt.Errorf("invalid HOST_TO_APP session frame payload %T", f.Payload)
		}
	default:
		return fmt.Errorf("invalid frame direction %v", dir)
	}
}

// ValidateCapturedURL validates an intercepted OAuth / auth URL.
func ValidateCapturedURL(u *pb.CapturedURL) error {
	if u == nil {
		return errors.New("captured_url is required")
	}
	parsed, err := url.Parse(u.Url)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("captured_url.url must be a valid http(s) URL: %q", u.Url)
	}
	if u.Source != "shim" && u.Source != "terminal" {
		return fmt.Errorf("captured_url.source must be 'shim' or 'terminal', got %q", u.Source)
	}
	return nil
}

// ValidateLoopbackHTTPRequest validates a forwarded loopback callback request.
func ValidateLoopbackHTTPRequest(r *pb.LoopbackHTTPRequest) error {
	if r == nil {
		return errors.New("loopback_http_request is required")
	}
	if err := requireNonEmpty("correlation_id", r.CorrelationId); err != nil {
		return err
	}
	if r.Port == 0 || r.Port > 65535 {
		return fmt.Errorf("loopback port must be 1..65535, got %d", r.Port)
	}
	if err := requireNonEmpty("method", r.Method); err != nil {
		return err
	}
	if !strings.HasPrefix(r.PathAndQuery, "/") {
		return fmt.Errorf("path_and_query must start with '/', got %q", r.PathAndQuery)
	}
	if err := requireNonEmpty("host_header", r.HostHeader); err != nil {
		return err
	}
	for _, h := range r.Headers {
		if h == nil || strings.TrimSpace(h.Name) == "" {
			return errors.New("loopback header name is required")
		}
	}
	return nil
}

// ValidateLoopbackHTTPResponse validates a local loopback replay response.
func ValidateLoopbackHTTPResponse(r *pb.LoopbackHTTPResponse) error {
	if r == nil {
		return errors.New("loopback_http_response is required")
	}
	if err := requireNonEmpty("correlation_id", r.CorrelationId); err != nil {
		return err
	}
	if strings.TrimSpace(r.ErrorMessage) == "" && (r.StatusCode < 100 || r.StatusCode > 599) {
		return fmt.Errorf("status_code must be 100..599 when error_message is empty, got %d", r.StatusCode)
	}
	for _, h := range r.Headers {
		if h == nil || strings.TrimSpace(h.Name) == "" {
			return errors.New("loopback header name is required")
		}
	}
	return nil
}

// ValidateLoopbackListeners validates active child-owned loopback listener targets.
func ValidateLoopbackListeners(l *pb.LoopbackListeners) error {
	if l == nil {
		return errors.New("loopback_listeners is required")
	}
	if len(l.Targets) > MaxLoopbackListeners {
		return fmt.Errorf("loopback_listeners exceeds %d targets (got %d)", MaxLoopbackListeners, len(l.Targets))
	}
	type targetKey struct {
		host string
		port uint32
	}
	seen := make(map[targetKey]struct{}, len(l.Targets))
	for _, t := range l.Targets {
		if t == nil {
			return errors.New("loopback target is required")
		}
		if t.Host != "127.0.0.1" && t.Host != "::1" {
			return fmt.Errorf("loopback target host must be '127.0.0.1' or '::1', got %q", t.Host)
		}
		if t.Port == 0 || t.Port > 65535 {
			return fmt.Errorf("loopback target port must be 1..65535, got %d", t.Port)
		}
		k := targetKey{host: t.Host, port: t.Port}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("duplicate loopback target %s:%d", t.Host, t.Port)
		}
		seen[k] = struct{}{}
	}
	return nil
}

// ValidateCreateRequest validates POST /v1/requests.
func ValidateCreateRequest(r *pb.CreateRequestRequest) error {
	if r == nil {
		return errors.New("create request is required")
	}
	if err := ValidateRequestID("id", r.Id); err != nil {
		return err
	}
	return ValidateRequestEnvelope(r.Payload)
}

// ValidateReadyRequest validates POST /v1/requests/{id}/ready.
func ValidateReadyRequest(r *pb.ReadyRequest) error {
	if r == nil {
		return errors.New("ready request is required")
	}
	return requireNonEmpty("device_id", r.DeviceId)
}

// ValidateSnoozeRequest validates POST /v1/requests/{id}/snooze.
func ValidateSnoozeRequest(r *pb.SnoozeRequest) error {
	if r == nil {
		return errors.New("snooze request is required")
	}
	if r.DurationSeconds == 0 {
		return errors.New("duration_seconds must be >= 1")
	}
	return nil
}

// ValidateDenyRequestRequest validates POST /v1/requests/{id}/deny. An empty
// request (no deny_reason) is a valid denial without a reason.
func ValidateDenyRequestRequest(r *pb.DenyRequestRequest) error {
	if r == nil {
		return errors.New("deny request is required")
	}
	return validateDenyReasonEnvelope(r.DenyReason)
}

// ErrDenyReasonEnvelope marks a message whose only defect is a malformed
// deny_reason envelope, so callers can still report the rest of the message.
var ErrDenyReasonEnvelope = errors.New("deny_reason")

func validateDenyReasonEnvelope(env *pb.SealedEnvelope) error {
	if env == nil {
		return nil
	}
	if err := ValidateSealedEnvelope(env); err != nil {
		return fmt.Errorf("%w: %w", ErrDenyReasonEnvelope, err)
	}
	return nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ValidateRegisterAccountKeyRequest validates POST /v1/account/key.
func ValidateRegisterAccountKeyRequest(r *pb.RegisterAccountKeyRequest) error {
	if r == nil {
		return errors.New("register account key request is required")
	}
	if !isLowerHex64(r.KeyId) {
		return errors.New("key_id must be 64 lowercase hex characters")
	}
	return nil
}

func validateDevicePlatform(p pb.DevicePlatform) error {
	switch p {
	case pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
		pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		pb.DevicePlatform_DEVICE_PLATFORM_IPADOS:
		return nil
	default:
		return fmt.Errorf("invalid device platform %v", p)
	}
}

// ValidateRegisterDeviceRequest validates POST /v1/devices.
func ValidateRegisterDeviceRequest(r *pb.RegisterDeviceRequest) error {
	if r == nil {
		return errors.New("register device request is required")
	}
	if err := requireNonEmpty("name", r.Name); err != nil {
		return err
	}
	if err := validateDevicePlatform(r.Platform); err != nil {
		return err
	}
	if r.ApnsToken != nil {
		if err := requireNonEmpty("apns_token", *r.ApnsToken); err != nil {
			return err
		}
	}
	return nil
}

// ValidateAuthRequestRecord validates a stored or transmitted AuthRequestRecord.
func ValidateAuthRequestRecord(r *pb.AuthRequestRecord) error {
	if r == nil {
		return errors.New("auth request record is required")
	}
	if err := ValidateRequestID("id", r.Id); err != nil {
		return err
	}
	if err := requireNonEmpty("user_id", r.UserId); err != nil {
		return err
	}
	if err := requireNonEmpty("host_id", r.HostId); err != nil {
		return err
	}
	switch r.State {
	case pb.RequestState_REQUEST_STATE_PENDING,
		pb.RequestState_REQUEST_STATE_SNOOZED,
		pb.RequestState_REQUEST_STATE_IN_PROGRESS,
		pb.RequestState_REQUEST_STATE_COMPLETED,
		pb.RequestState_REQUEST_STATE_DENIED,
		pb.RequestState_REQUEST_STATE_CANCELLED,
		pb.RequestState_REQUEST_STATE_EXPIRED:
	default:
		return fmt.Errorf("invalid request state %v", r.State)
	}
	if r.CreatedAt <= 0 || r.TriggerAt <= 0 || r.EscalateAt <= 0 || r.ExpiresAt <= 0 {
		return errors.New("created_at, trigger_at, escalate_at, and expires_at must be > 0")
	}
	if r.ExpiresAt <= r.CreatedAt {
		return errors.New("expires_at must be > created_at")
	}
	if r.ResolvedAt != nil {
		if !IsTerminalState(r.State) {
			return errors.New("resolved_at is only valid on terminal requests")
		}
		if r.State == pb.RequestState_REQUEST_STATE_EXPIRED {
			if *r.ResolvedAt != r.ExpiresAt {
				return errors.New("resolved_at must equal expires_at when state is EXPIRED")
			}
		} else if *r.ResolvedAt < r.CreatedAt || *r.ResolvedAt >= r.ExpiresAt {
			return errors.New("resolved_at must be within [created_at, expires_at)")
		}
	}
	if r.ActiveDeviceId != nil {
		if err := requireNonEmpty("active_device_id", *r.ActiveDeviceId); err != nil {
			return err
		}
	}
	if r.State == pb.RequestState_REQUEST_STATE_IN_PROGRESS {
		if r.ActiveDeviceId == nil {
			return errors.New("active_device_id is required when state is IN_PROGRESS")
		}
		if r.Attempt == 0 {
			return errors.New("attempt must be >= 1 when state is IN_PROGRESS")
		}
	}
	if r.State == pb.RequestState_REQUEST_STATE_SNOOZED {
		if r.SnoozeUntil == nil || *r.SnoozeUntil <= 0 {
			return errors.New("snooze_until must be > 0 when state is SNOOZED")
		}
	}
	if r.DenyReason != nil && r.State != pb.RequestState_REQUEST_STATE_DENIED {
		return errors.New("deny_reason is only valid when state is DENIED")
	}
	if err := ValidateRequestEnvelope(r.Payload); err != nil {
		return err
	}
	if r.DenyReason != nil && r.Payload.Salt == nil {
		return errors.New("requesting CLI does not support deny reasons")
	}
	return validateDenyReasonEnvelope(r.DenyReason)
}

// ValidateErrorResponse validates a relay ErrorResponse body.
func ValidateErrorResponse(r *pb.ErrorResponse) error {
	if r == nil {
		return errors.New("error response is required")
	}
	switch r.Code {
	case pb.ErrorCode_ERROR_CODE_SERVICE_UNREACHABLE,
		pb.ErrorCode_ERROR_CODE_SUBSCRIPTION_INACTIVE,
		pb.ErrorCode_ERROR_CODE_NOT_PAIRED,
		pb.ErrorCode_ERROR_CODE_ALREADY_IN_PROGRESS,
		pb.ErrorCode_ERROR_CODE_NOT_FOUND,
		pb.ErrorCode_ERROR_CODE_INVALID_REQUEST,
		pb.ErrorCode_ERROR_CODE_UNAUTHORIZED,
		pb.ErrorCode_ERROR_CODE_CONFLICT,
		pb.ErrorCode_ERROR_CODE_EXPIRED:
	default:
		return fmt.Errorf("invalid error code %v", r.Code)
	}
	return requireNonEmpty("message", r.Message)
}

// ValidatePairingInitResponse validates POST /v1/pairings response.
func ValidatePairingInitResponse(r *pb.PairingInitResponse) error {
	if r == nil {
		return errors.New("pairing init response is required")
	}
	if err := requireNonEmpty("lookup_id", r.LookupId); err != nil {
		return err
	}
	if err := requireNonEmpty("poll_token", r.PollToken); err != nil {
		return err
	}
	if r.ExpiresAt <= 0 {
		return errors.New("expires_at must be > 0")
	}
	return nil
}

// ValidatePairingSessionView validates GET /v1/pairings/{lookup_id} response.
func ValidatePairingSessionView(r *pb.PairingSessionView) error {
	if r == nil {
		return errors.New("pairing session view is required")
	}
	if err := requireNonEmpty("lookup_id", r.LookupId); err != nil {
		return err
	}
	if len(r.HostEphemeralPub) != KeySize {
		return fmt.Errorf("host_ephemeral_pub must be %d bytes", KeySize)
	}
	if len(r.PubMac) != KeySize {
		return fmt.Errorf("pub_mac must be %d bytes", KeySize)
	}
	if err := requireNonEmpty("host_name", r.HostName); err != nil {
		return err
	}
	if r.ExpiresAt <= 0 {
		return errors.New("expires_at must be > 0")
	}
	return nil
}

// ValidatePairingApproveResponse validates POST /v1/pairings/{lookup_id}/approve response.
func ValidatePairingApproveResponse(r *pb.PairingApproveResponse) error {
	if r == nil {
		return errors.New("pairing approve response is required")
	}
	return ValidateHostRecord(r.Host)
}

// ValidatePairingPollResponse validates GET /v1/pairings/{lookup_id}/status response.
func ValidatePairingPollResponse(r *pb.PairingPollResponse) error {
	if r == nil {
		return errors.New("pairing poll response is required")
	}
	if !r.Approved {
		if r.HostId != "" || len(r.HpkeEnc) > 0 || len(r.HpkeCiphertext) > 0 {
			return errors.New("unapproved pairing poll response must not contain approval credentials")
		}
		return nil
	}
	if err := requireNonEmpty("host_id", r.HostId); err != nil {
		return err
	}
	if len(r.HpkeEnc) != KeySize {
		return fmt.Errorf("hpke_enc must be %d bytes", KeySize)
	}
	if len(r.HpkeCiphertext) < AESGCMTagSize {
		return errors.New("hpke_ciphertext is too short")
	}
	return nil
}

// ValidateListRequestsResponse validates active and history request lists.
func ValidateListRequestsResponse(r *pb.ListRequestsResponse) error {
	if r == nil {
		return errors.New("list requests response is required")
	}
	for i, req := range r.Requests {
		if err := ValidateAuthRequestRecord(req); err != nil {
			return fmt.Errorf("requests[%d]: %w", i, err)
		}
	}
	return nil
}

// ValidateReadyResponse validates POST /v1/requests/{id}/ready response.
func ValidateReadyResponse(r *pb.ReadyResponse) error {
	if r == nil {
		return errors.New("ready response is required")
	}
	return ValidateAuthRequestRecord(r.Request)
}

// ValidateDeviceRecord validates a DeviceRecord.
func ValidateDeviceRecord(d *pb.DeviceRecord) error {
	if d == nil {
		return errors.New("device record is required")
	}
	if err := requireNonEmpty("id", d.Id); err != nil {
		return err
	}
	if err := requireNonEmpty("name", d.Name); err != nil {
		return err
	}
	if err := validateDevicePlatform(d.Platform); err != nil {
		return err
	}
	if d.CreatedAt <= 0 {
		return errors.New("created_at must be > 0")
	}
	return nil
}

// ValidateHostRecord validates a HostRecord.
func ValidateHostRecord(h *pb.HostRecord) error {
	if h == nil {
		return errors.New("host record is required")
	}
	if err := requireNonEmpty("id", h.Id); err != nil {
		return err
	}
	if err := requireNonEmpty("name", h.Name); err != nil {
		return err
	}
	if h.CreatedAt <= 0 {
		return errors.New("created_at must be > 0")
	}
	return nil
}

// ValidateRegisterDeviceResponse validates POST /v1/devices response.
func ValidateRegisterDeviceResponse(r *pb.RegisterDeviceResponse) error {
	if r == nil {
		return errors.New("register device response is required")
	}
	if err := ValidateDeviceRecord(r.Device); err != nil {
		return err
	}
	return requireNonEmpty("device_token", r.DeviceToken)
}

// ValidateListDevicesResponse validates GET /v1/devices response.
func ValidateListDevicesResponse(r *pb.ListDevicesResponse) error {
	if r == nil {
		return errors.New("list devices response is required")
	}
	for i, d := range r.Devices {
		if err := ValidateDeviceRecord(d); err != nil {
			return fmt.Errorf("devices[%d]: %w", i, err)
		}
	}
	for i, h := range r.Hosts {
		if err := ValidateHostRecord(h); err != nil {
			return fmt.Errorf("hosts[%d]: %w", i, err)
		}
	}
	return nil
}

// ValidateEntitlementStatus validates an EntitlementStatus payload.
func ValidateEntitlementStatus(e *pb.EntitlementStatus) error {
	if e == nil {
		return errors.New("entitlement status is required")
	}
	if e.EntitledUntil < 0 {
		return errors.New("entitled_until must be >= 0")
	}
	if e.Active && e.EntitledUntil <= 0 {
		return errors.New("entitled_until must be > 0 when active")
	}
	return nil
}

// ValidateAppleAuthRequest validates POST /v1/auth/apple.
func ValidateAppleAuthRequest(r *pb.AppleAuthRequest) error {
	if r == nil {
		return errors.New("apple auth request is required")
	}
	if err := requireNonEmpty("identity_token", r.IdentityToken); err != nil {
		return err
	}
	if err := requireNonEmpty("device_name", r.DeviceName); err != nil {
		return err
	}
	return validateDevicePlatform(r.Platform)
}

// ValidateAppleAuthResponse validates POST /v1/auth/apple response.
func ValidateAppleAuthResponse(r *pb.AppleAuthResponse) error {
	if r == nil {
		return errors.New("apple auth response is required")
	}
	if err := requireNonEmpty("user_id", r.UserId); err != nil {
		return err
	}
	if err := ValidateDeviceRecord(r.Device); err != nil {
		return err
	}
	if err := requireNonEmpty("device_token", r.DeviceToken); err != nil {
		return err
	}
	return ValidateEntitlementStatus(r.Entitlement)
}

// ValidateUpdateAPNsTokenRequest validates PUT /v1/devices/{id}/apns-token.
func ValidateUpdateAPNsTokenRequest(r *pb.UpdateAPNsTokenRequest) error {
	if r == nil {
		return errors.New("update apns token request is required")
	}
	return requireNonEmpty("apns_token", r.ApnsToken)
}

// ValidateVerifyAppStoreTransactionRequest validates POST /v1/billing/appstore/verify.
func ValidateVerifyAppStoreTransactionRequest(r *pb.VerifyAppStoreTransactionRequest) error {
	if r == nil {
		return errors.New("verify app store transaction request is required")
	}
	return requireNonEmpty("signed_transaction_jws", r.SignedTransactionJws)
}

// ValidateDeleteAccountRequest validates POST /v1/account/delete.
func ValidateDeleteAccountRequest(r *pb.DeleteAccountRequest) error {
	if r == nil {
		return errors.New("delete account request is required")
	}
	return requireNonEmpty("authorization_code", r.AuthorizationCode)
}

// IsTerminalState reports whether s is a terminal request state.
func IsTerminalState(s pb.RequestState) bool {
	switch s {
	case pb.RequestState_REQUEST_STATE_COMPLETED,
		pb.RequestState_REQUEST_STATE_DENIED,
		pb.RequestState_REQUEST_STATE_CANCELLED,
		pb.RequestState_REQUEST_STATE_EXPIRED:
		return true
	default:
		return false
	}
}

// FormatRequestState returns the canonical CLI string for a RequestState.
func FormatRequestState(s pb.RequestState) string {
	switch s {
	case pb.RequestState_REQUEST_STATE_PENDING:
		return "pending"
	case pb.RequestState_REQUEST_STATE_SNOOZED:
		return "snoozed"
	case pb.RequestState_REQUEST_STATE_IN_PROGRESS:
		return "in-progress"
	case pb.RequestState_REQUEST_STATE_COMPLETED:
		return "completed"
	case pb.RequestState_REQUEST_STATE_DENIED:
		return "denied"
	case pb.RequestState_REQUEST_STATE_CANCELLED:
		return "cancelled"
	case pb.RequestState_REQUEST_STATE_EXPIRED:
		return "expired"
	default:
		return "unknown"
	}
}

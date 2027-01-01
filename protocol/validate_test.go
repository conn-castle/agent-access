package protocol

import (
	"bytes"
	"strings"
	"testing"

	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func strPtr(s string) *string { return &s }
func u32Ptr(v uint32) *uint32 { return &v }
func i64Ptr(v int64) *int64   { return &v }

func validSealedEnvelope() *pb.SealedEnvelope {
	return &pb.SealedEnvelope{
		Version:    EnvelopeVersionV1,
		Salt:       bytes.Repeat([]byte{0x5a}, KeySize),
		Ciphertext: bytes.Repeat([]byte{0xcd}, AESGCMTagSize+8),
	}
}

const (
	testReqID1 = "req_0123456789abcdef0123456789abcdef"
	testReqID2 = "req_fedcba9876543210fedcba9876543210"
)

func validAuthRequestRecord() *pb.AuthRequestRecord {
	return &pb.AuthRequestRecord{
		Id:         testReqID1,
		UserId:     "user-1",
		HostId:     "host-1",
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  1000,
		TriggerAt:  1000,
		EscalateAt: 1300,
		ExpiresAt:  87400,
		Payload:    validSealedEnvelope(),
	}
}
func validRequestPayload() *pb.RequestPayload {
	return &pb.RequestPayload{
		Command: []string{"gh", "auth", "login"},
		Reason:  "Authenticate GitHub CLI to open a pull request.",
		Project: &pb.Project{
			Kind: &pb.Project_GitRepo{GitRepo: &pb.GitRepo{Name: "agent-access"}},
		},
		Account: strPtr("work-account"),
		Requester: &pb.Requester{
			Kind: &pb.Requester_Agent{
				Agent: &pb.AgentCaller{
					Harness:   "codex",
					Model:     "gpt-6.2-sol",
					Reasoning: strPtr("high"),
				},
			},
		},
		TtlSeconds: u32Ptr(300),
		HostName:   "linux-devbox",
	}
}

func TestValidateRequestPayload(t *testing.T) {
	if err := ValidateRequestPayload(validRequestPayload()); err != nil {
		t.Fatalf("expected valid payload, got %v", err)
	}

	// Unidentified caller and Directory project with optional fields omitted.
	minimal := &pb.RequestPayload{
		Command: []string{"aws", "sso", "login"},
		Reason:  "Refresh SSO token",
		Project: &pb.Project{
			Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/srv/app"}},
		},
		Requester: &pb.Requester{
			Kind: &pb.Requester_Unidentified{Unidentified: &pb.UnidentifiedCaller{}},
		},
		HostName: "dev-host",
	}
	if err := ValidateRequestPayload(minimal); err != nil {
		t.Fatalf("expected valid minimal payload, got %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*pb.RequestPayload)
	}{
		{"empty command", func(p *pb.RequestPayload) { p.Command = nil }},
		{"blank command[0]", func(p *pb.RequestPayload) { p.Command = []string{"   "} }},
		{"empty reason", func(p *pb.RequestPayload) { p.Reason = "" }},
		{"reason too long", func(p *pb.RequestPayload) { p.Reason = strings.Repeat("a", MaxReasonRunes+1) }},
		{"reason combining scalars > 500", func(p *pb.RequestPayload) { p.Reason = strings.Repeat("e\u0301", 251) }},
		{"reason combining scalars 500 graphemes (1000 runes)", func(p *pb.RequestPayload) { p.Reason = strings.Repeat("e\u0301", 500) }},
		{"missing project", func(p *pb.RequestPayload) { p.Project = nil }},
		{"empty project oneof", func(p *pb.RequestPayload) { p.Project = &pb.Project{} }},
		{"empty git repo name", func(p *pb.RequestPayload) {
			p.Project = &pb.Project{Kind: &pb.Project_GitRepo{GitRepo: &pb.GitRepo{Name: ""}}}
		}},
		{"empty directory path", func(p *pb.RequestPayload) {
			p.Project = &pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: " "}}}
		}},
		{"empty account when set", func(p *pb.RequestPayload) { p.Account = strPtr("") }},
		{"account too long", func(p *pb.RequestPayload) { p.Account = strPtr(strings.Repeat("x", MaxAccountRunes+1)) }},
		{"account combining scalars > 120", func(p *pb.RequestPayload) { p.Account = strPtr(strings.Repeat("e\u0301", 61)) }},
		{"missing requester", func(p *pb.RequestPayload) { p.Requester = nil }},
		{"empty requester oneof", func(p *pb.RequestPayload) { p.Requester = &pb.Requester{} }},
		{"agent missing harness", func(p *pb.RequestPayload) {
			p.Requester = &pb.Requester{Kind: &pb.Requester_Agent{Agent: &pb.AgentCaller{Model: "m"}}}
		}},
		{"agent missing model", func(p *pb.RequestPayload) {
			p.Requester = &pb.Requester{Kind: &pb.Requester_Agent{Agent: &pb.AgentCaller{Harness: "h"}}}
		}},
		{"agent empty reasoning when set", func(p *pb.RequestPayload) {
			p.Requester = &pb.Requester{Kind: &pb.Requester_Agent{Agent: &pb.AgentCaller{Harness: "h", Model: "m", Reasoning: strPtr("")}}}
		}},
		{"zero ttl when set", func(p *pb.RequestPayload) { p.TtlSeconds = u32Ptr(0) }},
		{"empty host_name", func(p *pb.RequestPayload) { p.HostName = "" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := validRequestPayload()
			tc.mutate(p)
			if err := ValidateRequestPayload(p); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestUnmarshalStrictForwardCompatAndUnknownVariants(t *testing.T) {
	valid := validRequestPayload()
	raw, err := proto.Marshal(valid)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var unk []byte
	unk = protowire.AppendTag(unk, 99, protowire.BytesType)
	unk = protowire.AppendString(unk, "future-optional-field")

	// Top-level and nested unknown optional fields are discarded on decode (standard forward compat).
	var decodedTop pb.RequestPayload
	if err := UnmarshalStrict(append(append([]byte{}, raw...), unk...), &decodedTop, ValidateRequestPayload); err != nil {
		t.Fatalf("expected unknown optional field to be ignored, got %v", err)
	}
	if !proto.Equal(&decodedTop, valid) {
		t.Fatalf("expected discarded unknown field to match valid payload: got %+v", &decodedTop)
	}

	p := validRequestPayload()
	p.Project.ProtoReflect().SetUnknown(unk)
	withNestedUnknown, err := proto.Marshal(p)
	if err != nil {
		t.Fatalf("marshal nested unknown: %v", err)
	}
	var decodedNested pb.RequestPayload
	if err := UnmarshalStrict(withNestedUnknown, &decodedNested, ValidateRequestPayload); err != nil {
		t.Fatalf("expected nested unknown optional field to be ignored, got %v", err)
	}
	if !proto.Equal(&decodedNested, valid) {
		t.Fatalf("expected discarded nested unknown field to match valid payload")
	}

	// SessionFrame with a known arm plus an unknown optional field succeeds, while unknown-only fails.
	knownFrameRaw, err := proto.Marshal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_TerminalOutput{TerminalOutput: &pb.TerminalOutput{Data: []byte("ok")}},
	})
	if err != nil {
		t.Fatalf("marshal known frame: %v", err)
	}
	var okFrame pb.SessionFrame
	if err := UnmarshalStrict(append(knownFrameRaw, unk...), &okFrame, func(f *pb.SessionFrame) error {
		return ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP)
	}); err != nil {
		t.Fatalf("expected known SessionFrame + unknown optional field to succeed, got %v", err)
	}
	var badFrame pb.SessionFrame
	if err := UnmarshalStrict(unk, &badFrame, func(f *pb.SessionFrame) error {
		return ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP)
	}); err == nil {
		t.Fatal("expected UnmarshalStrict to reject SessionFrame with no known variant")
	}
}

func TestUnmarshalStrictRejectsDuplicateOrConflictingOneofs(t *testing.T) {
	// 1. Top-level SessionFrame: earlier arm with nested unknown field overwritten by later arm.
	startWithUnknown := &pb.StartCommand{Cols: 80, Rows: 24}
	var unk []byte
	unk = protowire.AppendTag(unk, 99, protowire.VarintType)
	unk = protowire.AppendVarint(unk, 1)
	startWithUnknown.ProtoReflect().SetUnknown(unk)

	arm1, err := proto.Marshal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: startWithUnknown},
	})
	if err != nil {
		t.Fatalf("marshal arm1: %v", err)
	}
	arm2, err := proto.Marshal(&pb.SessionFrame{
		Payload: &pb.SessionFrame_StdinInput{StdinInput: &pb.StdinInput{Data: []byte("hi")}},
	})
	if err != nil {
		t.Fatalf("marshal arm2: %v", err)
	}
	var decodedFrame pb.SessionFrame
	if err := UnmarshalStrict(append(append([]byte{}, arm1...), arm2...), &decodedFrame, nil); err == nil {
		t.Fatal("expected UnmarshalStrict to reject conflicting oneof arms on SessionFrame")
	}

	// 2. Top-level SessionFrame: duplicate identical oneof arm rejected.
	var dupFrame pb.SessionFrame
	if err := UnmarshalStrict(append(append([]byte{}, arm2...), arm2...), &dupFrame, nil); err == nil {
		t.Fatal("expected UnmarshalStrict to reject duplicate oneof arm on SessionFrame")
	}

	// 3. Nested RequestPayload.Project: earlier GitRepo (with unknown field) overwritten by Directory.
	gitWithUnknown := &pb.GitRepo{Name: "repo"}
	gitWithUnknown.ProtoReflect().SetUnknown(unk)
	projArm1, _ := proto.Marshal(&pb.Project{Kind: &pb.Project_GitRepo{GitRepo: gitWithUnknown}})
	projArm2, _ := proto.Marshal(&pb.Project{Kind: &pb.Project_Directory{Directory: &pb.Directory{Path: "/tmp"}}})

	baseReq := validRequestPayload()
	baseReq.Project = nil
	baseRaw, _ := proto.Marshal(baseReq)

	var combinedProj []byte
	combinedProj = append(combinedProj, projArm1...)
	combinedProj = append(combinedProj, projArm2...)
	nestedConflicting := append([]byte{}, baseRaw...)
	nestedConflicting = protowire.AppendTag(nestedConflicting, 3, protowire.BytesType)
	nestedConflicting = protowire.AppendBytes(nestedConflicting, combinedProj)

	var badReq pb.RequestPayload
	if err := UnmarshalStrict(nestedConflicting, &badReq, ValidateRequestPayload); err == nil {
		t.Fatal("expected UnmarshalStrict to reject conflicting nested oneof arms in Project")
	}

	// 4. Split singular Project field across two tag=3 entries with different oneof arms.
	splitConflicting := append([]byte{}, baseRaw...)
	splitConflicting = protowire.AppendTag(splitConflicting, 3, protowire.BytesType)
	splitConflicting = protowire.AppendBytes(splitConflicting, projArm1)
	splitConflicting = protowire.AppendTag(splitConflicting, 3, protowire.BytesType)
	splitConflicting = protowire.AppendBytes(splitConflicting, projArm2)

	var badSplit pb.RequestPayload
	if err := UnmarshalStrict(splitConflicting, &badSplit, ValidateRequestPayload); err == nil {
		t.Fatal("expected UnmarshalStrict to reject conflicting oneof arms across merged singular submessages")
	}

	// 5. Repeated messages each with distinct oneof arms must still succeed (no false positives).
	r1 := validAuthRequestRecord()
	r2 := validAuthRequestRecord()
	r2.Id = testReqID2
	listRaw, err := proto.Marshal(&pb.ListRequestsResponse{Requests: []*pb.AuthRequestRecord{r1, r2}})
	if err != nil {
		t.Fatalf("marshal list: %v", err)
	}
	var decodedList pb.ListRequestsResponse
	if err := UnmarshalStrict(listRaw, &decodedList, ValidateListRequestsResponse); err != nil {
		t.Fatalf("expected repeated message list to pass UnmarshalStrict, got %v", err)
	}
}

func TestUnmarshalStrictRejectsWireGroupTags(t *testing.T) {
	deepStartGroup := bytes.Repeat([]byte{0x0B}, 5000)
	singleStartGroup := []byte{0x0B}
	singleEndGroup := []byte{0x0C}

	validReqRaw, err := proto.Marshal(validRequestPayload())
	if err != nil {
		t.Fatalf("marshal validRequestPayload: %v", err)
	}
	reqWithGroup := append(append([]byte{}, validReqRaw...), protowire.AppendTag(nil, 99, protowire.StartGroupType)...)

	baseReq := validRequestPayload()
	baseReq.Project = nil
	baseReqRaw, err := proto.Marshal(baseReq)
	if err != nil {
		t.Fatalf("marshal baseReq: %v", err)
	}
	nestedProjectGroup := append([]byte{}, baseReqRaw...)
	nestedProjectGroup = protowire.AppendTag(nestedProjectGroup, 3, protowire.BytesType)
	nestedProjectGroup = protowire.AppendBytes(nestedProjectGroup, deepStartGroup)

	for _, tc := range []struct {
		name string
		raw  []byte
		fn   func([]byte) error
	}{
		{"deep 5000 StartGroup on RequestPayload", deepStartGroup, func(b []byte) error {
			var m pb.RequestPayload
			return UnmarshalStrict(b, &m, ValidateRequestPayload)
		}},
		{"single StartGroup on RequestPayload", singleStartGroup, func(b []byte) error {
			var m pb.RequestPayload
			return UnmarshalStrict(b, &m, ValidateRequestPayload)
		}},
		{"single EndGroup on RequestPayload", singleEndGroup, func(b []byte) error {
			var m pb.RequestPayload
			return UnmarshalStrict(b, &m, ValidateRequestPayload)
		}},
		{"valid prefix + StartGroup on RequestPayload", reqWithGroup, func(b []byte) error {
			var m pb.RequestPayload
			return UnmarshalStrict(b, &m, ValidateRequestPayload)
		}},
		{"nested 5000 StartGroup inside Project", nestedProjectGroup, func(b []byte) error {
			var m pb.RequestPayload
			return UnmarshalStrict(b, &m, ValidateRequestPayload)
		}},
		{"deep 5000 StartGroup on SessionFrame", deepStartGroup, func(b []byte) error {
			var m pb.SessionFrame
			return UnmarshalStrict(b, &m, func(f *pb.SessionFrame) error {
				return ValidateSessionFrame(f, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST)
			})
		}},
		{"deep 5000 StartGroup on WireFrame", deepStartGroup, func(b []byte) error {
			var m pb.WireFrame
			return UnmarshalStrict(b, &m, ValidateWireFrame)
		}},
		{"nested StartGroup inside DenyRequestRequest.deny_reason", []byte{0x0a, 2, 0x0b, 0x0c}, func(b []byte) error {
			var m pb.DenyRequestRequest
			return UnmarshalStrict(b, &m, nil)
		}},
		{"nested StartGroup inside AuthRequestRecord.deny_reason", []byte{0x6a, 2, 0x0b, 0x0c}, func(b []byte) error {
			var m pb.AuthRequestRecord
			return UnmarshalStrict(b, &m, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.fn(tc.raw); err == nil {
				t.Fatalf("expected UnmarshalStrict to reject %s", tc.name)
			}
		})
	}
}

func TestValidateWireAndSessionFrames(t *testing.T) {
	env := &pb.EncryptedEnvelope{
		Version:    EnvelopeVersionV1,
		Seq:        1,
		Ciphertext: bytes.Repeat([]byte{0xab}, 32),
	}
	hostNonce := bytes.Repeat([]byte{0x11}, KeySize)
	appNonce := bytes.Repeat([]byte{0x22}, KeySize)

	validWire := &pb.WireFrame{
		RequestId: testReqID1,
		Attempt:   1,
		Direction: pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
		Envelope:  env,
		HostNonce: hostNonce,
		AppNonce:  appNonce,
	}
	if err := ValidateWireFrame(validWire); err != nil {
		t.Fatalf("expected valid wire frame, got %v", err)
	}

	// Missing or invalid host_nonce / app_nonce must fail.
	for _, tc := range []struct {
		name   string
		mutate func(*pb.WireFrame)
	}{
		{"missing host_nonce", func(w *pb.WireFrame) { w.HostNonce = nil }},
		{"short host_nonce", func(w *pb.WireFrame) { w.HostNonce = bytes.Repeat([]byte{0x11}, KeySize-1) }},
		{"long host_nonce", func(w *pb.WireFrame) { w.HostNonce = bytes.Repeat([]byte{0x11}, KeySize+1) }},
		{"missing app_nonce", func(w *pb.WireFrame) { w.AppNonce = nil }},
		{"short app_nonce", func(w *pb.WireFrame) { w.AppNonce = bytes.Repeat([]byte{0x22}, KeySize-1) }},
		{"long app_nonce", func(w *pb.WireFrame) { w.AppNonce = bytes.Repeat([]byte{0x22}, KeySize+1) }},
	} {
		w := proto.Clone(validWire).(*pb.WireFrame)
		tc.mutate(w)
		if err := ValidateWireFrame(w); err == nil {
			t.Fatalf("expected error for WireFrame %s", tc.name)
		}
	}

	// terminal_outcome on APP_TO_HOST must fail.
	badOutcomeDir := proto.Clone(validWire).(*pb.WireFrame)
	badOutcomeDir.TerminalOutcome = pb.CommandOutcome_COMMAND_OUTCOME_COMPLETED
	if err := ValidateWireFrame(badOutcomeDir); err == nil {
		t.Fatal("expected error for terminal_outcome on APP_TO_HOST frame")
	}

	// Unknown enum value must fail.
	badEnum := proto.Clone(validWire).(*pb.WireFrame)
	badEnum.Direction = pb.FrameDirection(99)
	if err := ValidateWireFrame(badEnum); err == nil {
		t.Fatal("expected error for unknown direction enum")
	}

	// Session frame direction mismatch must fail (e.g. StartCommand from Host).
	start := &pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{
			Cols:      80,
			Rows:      24,
			HostNonce: hostNonce,
			AppNonce:  appNonce,
		}},
	}
	if err := ValidateSessionFrame(start, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST); err != nil {
		t.Fatalf("expected valid StartCommand, got %v", err)
	}
	if err := ValidateSessionFrame(start, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP); err == nil {
		t.Fatal("expected error when StartCommand arrives on HOST_TO_APP")
	}

	// Loopback request checks.
	loopReq := &pb.SessionFrame{
		Payload: &pb.SessionFrame_LoopbackHttpRequest{
			LoopbackHttpRequest: &pb.LoopbackHTTPRequest{
				CorrelationId: "c1",
				Port:          1455,
				Method:        "GET",
				PathAndQuery:  "/callback?code=abc",
				HostHeader:    "localhost:1455",
			},
		},
	}
	if err := ValidateSessionFrame(loopReq, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST); err != nil {
		t.Fatalf("expected valid loopback request, got %v", err)
	}

	// CapturedURL rejects non-http schemes and unknown source.
	badURL := &pb.SessionFrame{
		Payload: &pb.SessionFrame_CapturedUrl{
			CapturedUrl: &pb.CapturedURL{Url: "file:///etc/passwd", Source: "shim"},
		},
	}
	if err := ValidateSessionFrame(badURL, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP); err == nil {
		t.Fatal("expected error for file:// captured URL")
	}

	// TerminalResize zero dims, > 65535 dims, and nil.
	validResize := &pb.SessionFrame{
		Payload: &pb.SessionFrame_TerminalResize{TerminalResize: &pb.TerminalResize{Cols: 120, Rows: 40}},
	}
	if err := ValidateSessionFrame(validResize, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST); err != nil {
		t.Fatalf("expected valid TerminalResize, got %v", err)
	}
	maxResize := &pb.SessionFrame{
		Payload: &pb.SessionFrame_TerminalResize{TerminalResize: &pb.TerminalResize{Cols: 65535, Rows: 65535}},
	}
	if err := ValidateSessionFrame(maxResize, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST); err != nil {
		t.Fatalf("expected max 65535 TerminalResize, got %v", err)
	}
	maxStart := &pb.SessionFrame{
		Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{
			Cols:      65535,
			Rows:      65535,
			HostNonce: hostNonce,
			AppNonce:  appNonce,
		}},
	}
	if err := ValidateSessionFrame(maxStart, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST); err != nil {
		t.Fatalf("expected max 65535 StartCommand, got %v", err)
	}
	for _, tc := range []struct {
		name  string
		frame *pb.SessionFrame
	}{
		{"nil TerminalResize", &pb.SessionFrame{Payload: &pb.SessionFrame_TerminalResize{TerminalResize: nil}}},
		{"zero cols", &pb.SessionFrame{Payload: &pb.SessionFrame_TerminalResize{TerminalResize: &pb.TerminalResize{Cols: 0, Rows: 24}}}},
		{"zero rows", &pb.SessionFrame{Payload: &pb.SessionFrame_TerminalResize{TerminalResize: &pb.TerminalResize{Cols: 80, Rows: 0}}}},
		{"resize cols > 65535", &pb.SessionFrame{Payload: &pb.SessionFrame_TerminalResize{TerminalResize: &pb.TerminalResize{Cols: 65536, Rows: 24}}}},
		{"resize rows > 65535", &pb.SessionFrame{Payload: &pb.SessionFrame_TerminalResize{TerminalResize: &pb.TerminalResize{Cols: 80, Rows: 65536}}}},
		{"start cols > 65535", &pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 65536, Rows: 24, HostNonce: hostNonce, AppNonce: appNonce}}}},
		{"start rows > 65535", &pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 65536, HostNonce: hostNonce, AppNonce: appNonce}}}},
		{"start missing host_nonce", &pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, AppNonce: appNonce}}}},
		{"start short host_nonce", &pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: []byte{1}, AppNonce: appNonce}}}},
		{"start missing app_nonce", &pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce}}}},
		{"start short app_nonce", &pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: &pb.StartCommand{Cols: 80, Rows: 24, HostNonce: hostNonce, AppNonce: []byte{1}}}}},
		{"nil StdinInput", &pb.SessionFrame{Payload: &pb.SessionFrame_StdinInput{StdinInput: nil}}},
		{"nil StartCommand", &pb.SessionFrame{Payload: &pb.SessionFrame_StartCommand{StartCommand: nil}}},
		{"nil AbortAttempt", &pb.SessionFrame{Payload: &pb.SessionFrame_AbortAttempt{AbortAttempt: nil}}},
	} {
		if err := ValidateSessionFrame(tc.frame, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST); err == nil {
			t.Fatalf("expected error for %s", tc.name)
		}
	}

	// AbortAttempt valid on APP_TO_HOST, rejected on HOST_TO_APP.
	abort := &pb.SessionFrame{
		Payload: &pb.SessionFrame_AbortAttempt{AbortAttempt: &pb.AbortAttempt{Reason: "user aborted"}},
	}
	if err := ValidateSessionFrame(abort, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST); err != nil {
		t.Fatalf("expected valid AbortAttempt, got %v", err)
	}
	if err := ValidateSessionFrame(abort, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP); err == nil {
		t.Fatal("expected error for AbortAttempt on HOST_TO_APP")
	}

	// CommandExited valid on HOST_TO_APP, nil rejected, rejected on APP_TO_HOST.
	exited := &pb.SessionFrame{
		Payload: &pb.SessionFrame_CommandExited{CommandExited: &pb.CommandExited{ExitCode: 0}},
	}
	if err := ValidateSessionFrame(exited, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP); err != nil {
		t.Fatalf("expected valid CommandExited, got %v", err)
	}
	if err := ValidateSessionFrame(&pb.SessionFrame{Payload: &pb.SessionFrame_CommandExited{CommandExited: nil}}, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP); err == nil {
		t.Fatal("expected error for nil CommandExited")
	}
	if err := ValidateSessionFrame(exited, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST); err == nil {
		t.Fatal("expected error for CommandExited on APP_TO_HOST")
	}
	if err := ValidateSessionFrame(&pb.SessionFrame{Payload: &pb.SessionFrame_TerminalOutput{TerminalOutput: nil}}, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP); err == nil {
		t.Fatal("expected error for nil TerminalOutput")
	}
	if err := ValidateSessionFrame(exited, pb.FrameDirection(99)); err == nil {
		t.Fatal("expected error for invalid frame direction")
	}

	// LoopbackListeners valid on HOST_TO_APP (including empty), rejected on APP_TO_HOST or invalid targets.
	listenersFrame := &pb.SessionFrame{
		Payload: &pb.SessionFrame_LoopbackListeners{
			LoopbackListeners: &pb.LoopbackListeners{
				Targets: []*pb.LoopbackTarget{
					{Host: "127.0.0.1", Port: 49152},
					{Host: "::1", Port: 49152},
				},
			},
		},
	}
	if err := ValidateSessionFrame(listenersFrame, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP); err != nil {
		t.Fatalf("expected valid LoopbackListeners, got %v", err)
	}
	if err := ValidateSessionFrame(&pb.SessionFrame{
		Payload: &pb.SessionFrame_LoopbackListeners{LoopbackListeners: &pb.LoopbackListeners{}},
	}, pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP); err != nil {
		t.Fatalf("expected empty LoopbackListeners to be valid, got %v", err)
	}
	if err := ValidateSessionFrame(listenersFrame, pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST); err == nil {
		t.Fatal("expected error for LoopbackListeners on APP_TO_HOST")
	}
	tooMany := make([]*pb.LoopbackTarget, MaxLoopbackListeners+1)
	for i := range tooMany {
		tooMany[i] = &pb.LoopbackTarget{Host: "127.0.0.1", Port: uint32(10000 + i)}
	}
	for _, tc := range []struct {
		name      string
		listeners *pb.LoopbackListeners
	}{
		{"nil", nil},
		{"nil entry", &pb.LoopbackListeners{Targets: []*pb.LoopbackTarget{nil}}},
		{"localhost host", &pb.LoopbackListeners{Targets: []*pb.LoopbackTarget{{Host: "localhost", Port: 8080}}}},
		{"wildcard host", &pb.LoopbackListeners{Targets: []*pb.LoopbackTarget{{Host: "0.0.0.0", Port: 8080}}}},
		{"port 0", &pb.LoopbackListeners{Targets: []*pb.LoopbackTarget{{Host: "127.0.0.1", Port: 0}}}},
		{"port > 65535", &pb.LoopbackListeners{Targets: []*pb.LoopbackTarget{{Host: "127.0.0.1", Port: 65536}}}},
		{"duplicate", &pb.LoopbackListeners{Targets: []*pb.LoopbackTarget{{Host: "127.0.0.1", Port: 8080}, {Host: "127.0.0.1", Port: 8080}}}},
		{"too many", &pb.LoopbackListeners{Targets: tooMany}},
	} {
		if err := ValidateLoopbackListeners(tc.listeners); err == nil {
			t.Fatalf("expected ValidateLoopbackListeners error for %s", tc.name)
		}
	}
}

func TestValidateLoopbackHTTPResponse(t *testing.T) {
	valid := &pb.LoopbackHTTPResponse{
		CorrelationId: "corr-1",
		StatusCode:    200,
		Headers: []*pb.HTTPHeader{
			{Name: "Content-Type", Value: "text/plain"},
		},
		Body: []byte("ok"),
	}
	if err := ValidateLoopbackHTTPResponse(valid); err != nil {
		t.Fatalf("expected valid loopback response, got %v", err)
	}

	// Non-empty error_message allows status_code 0.
	withErrMsg := &pb.LoopbackHTTPResponse{
		CorrelationId: "corr-2",
		StatusCode:    0,
		ErrorMessage:  "connection refused",
	}
	if err := ValidateLoopbackHTTPResponse(withErrMsg); err != nil {
		t.Fatalf("expected valid error loopback response, got %v", err)
	}

	cases := []struct {
		name string
		resp *pb.LoopbackHTTPResponse
	}{
		{"nil response", nil},
		{"empty correlation_id", &pb.LoopbackHTTPResponse{CorrelationId: "  ", StatusCode: 200}},
		{"status_code 0 without error_message", &pb.LoopbackHTTPResponse{CorrelationId: "c", StatusCode: 0}},
		{"status_code < 100 without error_message", &pb.LoopbackHTTPResponse{CorrelationId: "c", StatusCode: 99}},
		{"status_code > 599 without error_message", &pb.LoopbackHTTPResponse{CorrelationId: "c", StatusCode: 600}},
		{"nil header entry", &pb.LoopbackHTTPResponse{
			CorrelationId: "c",
			StatusCode:    200,
			Headers:       []*pb.HTTPHeader{nil},
		}},
		{"empty header name", &pb.LoopbackHTTPResponse{
			CorrelationId: "c",
			StatusCode:    200,
			Headers:       []*pb.HTTPHeader{{Name: "   ", Value: "v"}},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateLoopbackHTTPResponse(tc.resp); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestValidatePairingRequestsAndSecretPayload(t *testing.T) {
	key32 := bytes.Repeat([]byte{0x11}, KeySize)
	mac32 := bytes.Repeat([]byte{0x22}, KeySize)
	hash32 := bytes.Repeat([]byte{0x33}, KeySize)
	ct := bytes.Repeat([]byte{0x44}, AESGCMTagSize+12)

	// PairingInitRequest
	initReq := &pb.PairingInitRequest{
		LookupId:         "lookup-1",
		HostEphemeralPub: key32,
		PubMac:           mac32,
		HostName:         "devbox",
	}
	if err := ValidatePairingInitRequest(initReq); err != nil {
		t.Fatalf("expected valid PairingInitRequest, got %v", err)
	}
	for _, tc := range []struct {
		name string
		req  *pb.PairingInitRequest
	}{
		{"nil", nil},
		{"empty lookup_id", &pb.PairingInitRequest{LookupId: "", HostEphemeralPub: key32, PubMac: mac32, HostName: "h"}},
		{"short host_ephemeral_pub", &pb.PairingInitRequest{LookupId: "l", HostEphemeralPub: []byte{1}, PubMac: mac32, HostName: "h"}},
		{"short pub_mac", &pb.PairingInitRequest{LookupId: "l", HostEphemeralPub: key32, PubMac: []byte{1}, HostName: "h"}},
		{"empty host_name", &pb.PairingInitRequest{LookupId: "l", HostEphemeralPub: key32, PubMac: mac32, HostName: " "}},
	} {
		if err := ValidatePairingInitRequest(tc.req); err == nil {
			t.Fatalf("ValidatePairingInitRequest(%s) expected error", tc.name)
		}
	}

	// PairingApproveRequest
	approveReq := &pb.PairingApproveRequest{
		HostId:         "host-1",
		HpkeEnc:        key32,
		HpkeCiphertext: ct,
		HostName:       "devbox",
		HostTokenHash:  hash32,
	}
	if err := ValidatePairingApproveRequest(approveReq); err != nil {
		t.Fatalf("expected valid PairingApproveRequest, got %v", err)
	}
	for _, tc := range []struct {
		name string
		req  *pb.PairingApproveRequest
	}{
		{"nil", nil},
		{"empty host_id", &pb.PairingApproveRequest{HostId: "", HpkeEnc: key32, HpkeCiphertext: ct, HostName: "h", HostTokenHash: hash32}},
		{"bad hpke_enc len", &pb.PairingApproveRequest{HostId: "id", HpkeEnc: []byte{1}, HpkeCiphertext: ct, HostName: "h", HostTokenHash: hash32}},
		{"short hpke_ciphertext", &pb.PairingApproveRequest{HostId: "id", HpkeEnc: key32, HpkeCiphertext: []byte{1}, HostName: "h", HostTokenHash: hash32}},
		{"empty host_name", &pb.PairingApproveRequest{HostId: "id", HpkeEnc: key32, HpkeCiphertext: ct, HostName: "", HostTokenHash: hash32}},
		{"bad host_token_hash len", &pb.PairingApproveRequest{HostId: "id", HpkeEnc: key32, HpkeCiphertext: ct, HostName: "h", HostTokenHash: []byte{1}}},
	} {
		if err := ValidatePairingApproveRequest(tc.req); err == nil {
			t.Fatalf("ValidatePairingApproveRequest(%s) expected error", tc.name)
		}
	}

	// PairingSecretPayload
	secret := &pb.PairingSecretPayload{
		HostId:    "host-1",
		HostKey:   key32,
		HostToken: "tok-1",
		UserId:    "user-1",
	}
	if err := ValidatePairingSecretPayload(secret); err != nil {
		t.Fatalf("expected valid PairingSecretPayload, got %v", err)
	}
	for _, tc := range []struct {
		name string
		p    *pb.PairingSecretPayload
	}{
		{"nil", nil},
		{"empty host_id", &pb.PairingSecretPayload{HostId: "", HostKey: key32, HostToken: "t", UserId: "u"}},
		{"bad host_key len", &pb.PairingSecretPayload{HostId: "h", HostKey: []byte{1}, HostToken: "t", UserId: "u"}},
		{"empty host_token", &pb.PairingSecretPayload{HostId: "h", HostKey: key32, HostToken: " ", UserId: "u"}},
		{"empty user_id", &pb.PairingSecretPayload{HostId: "h", HostKey: key32, HostToken: "t", UserId: ""}},
	} {
		if err := ValidatePairingSecretPayload(tc.p); err == nil {
			t.Fatalf("ValidatePairingSecretPayload(%s) expected error", tc.name)
		}
	}
}

func TestValidateAuthRequestRecord(t *testing.T) {
	// Valid pending.
	pending := validAuthRequestRecord()
	if err := ValidateAuthRequestRecord(pending); err != nil {
		t.Fatalf("expected valid pending record, got %v", err)
	}

	// Valid in-progress.
	inProgress := validAuthRequestRecord()
	inProgress.State = pb.RequestState_REQUEST_STATE_IN_PROGRESS
	inProgress.ActiveDeviceId = strPtr("dev-1")
	inProgress.Attempt = 1
	if err := ValidateAuthRequestRecord(inProgress); err != nil {
		t.Fatalf("expected valid in-progress record, got %v", err)
	}

	// Valid snoozed.
	snoozed := validAuthRequestRecord()
	snoozed.State = pb.RequestState_REQUEST_STATE_SNOOZED
	snoozed.SnoozeUntil = i64Ptr(2000)
	if err := ValidateAuthRequestRecord(snoozed); err != nil {
		t.Fatalf("expected valid snoozed record, got %v", err)
	}

	// Valid terminal states.
	for _, st := range []pb.RequestState{
		pb.RequestState_REQUEST_STATE_COMPLETED,
		pb.RequestState_REQUEST_STATE_DENIED,
		pb.RequestState_REQUEST_STATE_CANCELLED,
		pb.RequestState_REQUEST_STATE_EXPIRED,
	} {
		rec := validAuthRequestRecord()
		rec.State = st
		if err := ValidateAuthRequestRecord(rec); err != nil {
			t.Fatalf("expected valid %v record, got %v", st, err)
		}
		resolved := rec.CreatedAt
		if st == pb.RequestState_REQUEST_STATE_EXPIRED {
			resolved = rec.ExpiresAt
		}
		rec.ResolvedAt = i64Ptr(resolved)
		if err := ValidateAuthRequestRecord(rec); err != nil {
			t.Fatalf("expected valid resolved_at for %v, got %v", st, err)
		}
		rec.DenyReason = validSealedEnvelope()
		if err := ValidateAuthRequestRecord(rec); (err == nil) != (st == pb.RequestState_REQUEST_STATE_DENIED) {
			t.Fatalf("unexpected deny_reason validation for %v: %v", st, err)
		}
	}

	if err := ValidateAuthRequestRecord(nil); err == nil {
		t.Fatal("expected error for nil AuthRequestRecord")
	}

	cases := []struct {
		name   string
		mutate func(*pb.AuthRequestRecord)
	}{
		{"empty id", func(r *pb.AuthRequestRecord) { r.Id = "" }},
		{"empty user_id", func(r *pb.AuthRequestRecord) { r.UserId = " " }},
		{"empty host_id", func(r *pb.AuthRequestRecord) { r.HostId = "" }},
		{"unspecified state", func(r *pb.AuthRequestRecord) { r.State = pb.RequestState_REQUEST_STATE_UNSPECIFIED }},
		{"unknown state enum", func(r *pb.AuthRequestRecord) { r.State = pb.RequestState(99) }},
		{"zero created_at", func(r *pb.AuthRequestRecord) { r.CreatedAt = 0 }},
		{"negative trigger_at", func(r *pb.AuthRequestRecord) { r.TriggerAt = -1 }},
		{"zero escalate_at", func(r *pb.AuthRequestRecord) { r.EscalateAt = 0 }},
		{"zero expires_at", func(r *pb.AuthRequestRecord) { r.ExpiresAt = 0 }},
		{"expires_at <= created_at", func(r *pb.AuthRequestRecord) { r.ExpiresAt = r.CreatedAt }},
		{"resolved_at on pending", func(r *pb.AuthRequestRecord) { r.ResolvedAt = i64Ptr(r.CreatedAt) }},
		{"resolved_at before creation", func(r *pb.AuthRequestRecord) {
			r.State = pb.RequestState_REQUEST_STATE_COMPLETED
			r.ResolvedAt = i64Ptr(r.CreatedAt - 1)
		}},
		{"expired resolved_at differs from expires_at", func(r *pb.AuthRequestRecord) {
			r.State = pb.RequestState_REQUEST_STATE_EXPIRED
			r.ResolvedAt = i64Ptr(r.ExpiresAt + 1)
		}},
		{"empty active_device_id when set", func(r *pb.AuthRequestRecord) { r.ActiveDeviceId = strPtr("  ") }},
		{"in-progress missing active_device_id", func(r *pb.AuthRequestRecord) {
			r.State = pb.RequestState_REQUEST_STATE_IN_PROGRESS
			r.ActiveDeviceId = nil
			r.Attempt = 1
		}},
		{"in-progress empty active_device_id", func(r *pb.AuthRequestRecord) {
			r.State = pb.RequestState_REQUEST_STATE_IN_PROGRESS
			r.ActiveDeviceId = strPtr("")
			r.Attempt = 1
		}},
		{"in-progress attempt 0", func(r *pb.AuthRequestRecord) {
			r.State = pb.RequestState_REQUEST_STATE_IN_PROGRESS
			r.ActiveDeviceId = strPtr("dev-1")
			r.Attempt = 0
		}},
		{"snoozed missing snooze_until", func(r *pb.AuthRequestRecord) {
			r.State = pb.RequestState_REQUEST_STATE_SNOOZED
			r.SnoozeUntil = nil
		}},
		{"snoozed zero snooze_until", func(r *pb.AuthRequestRecord) {
			r.State = pb.RequestState_REQUEST_STATE_SNOOZED
			r.SnoozeUntil = i64Ptr(0)
		}},
		{"nil payload", func(r *pb.AuthRequestRecord) { r.Payload = nil }},
		{"bad payload version", func(r *pb.AuthRequestRecord) { r.Payload.Version = 2 }},
		{"short payload salt", func(r *pb.AuthRequestRecord) { r.Payload.Salt = bytes.Repeat([]byte{1}, KeySize-1) }},
		{"long payload salt", func(r *pb.AuthRequestRecord) { r.Payload.Salt = bytes.Repeat([]byte{1}, KeySize+1) }},
		{"short payload ciphertext", func(r *pb.AuthRequestRecord) { r.Payload.Ciphertext = make([]byte, AESGCMTagSize-1) }},
		{"deny_reason on pending", func(r *pb.AuthRequestRecord) { r.DenyReason = validSealedEnvelope() }},
		{"denied with malformed deny_reason", func(r *pb.AuthRequestRecord) {
			r.State = pb.RequestState_REQUEST_STATE_DENIED
			r.DenyReason = validSealedEnvelope()
			r.DenyReason.Salt = nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := validAuthRequestRecord()
			tc.mutate(r)
			if err := ValidateAuthRequestRecord(r); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}

func TestValidateDenyReasonPayload(t *testing.T) {
	limit := strings.Repeat("é", MaxReasonRunes)
	if err := ValidateDenyReasonPayload(&pb.DenyReasonPayload{Reason: limit}); err != nil {
		t.Fatal(err)
	}
	for _, reason := range []string{"", " \n\t ", limit + "é"} {
		if err := ValidateDenyReasonPayload(&pb.DenyReasonPayload{Reason: reason}); err == nil {
			t.Fatalf("accepted invalid deny reason %q", reason)
		}
	}
}

func TestValidateDeviceAndPresenceRequests(t *testing.T) {
	// RegisterDeviceRequest
	for _, plat := range []pb.DevicePlatform{
		pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
		pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		pb.DevicePlatform_DEVICE_PLATFORM_IPADOS,
	} {
		req := &pb.RegisterDeviceRequest{Name: "My Device", Platform: plat}
		if err := ValidateRegisterDeviceRequest(req); err != nil {
			t.Fatalf("expected valid RegisterDeviceRequest for %v, got %v", plat, err)
		}
	}
	if err := ValidateRegisterDeviceRequest(&pb.RegisterDeviceRequest{
		Name:      "iPhone",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		ApnsToken: strPtr("apns-123"),
	}); err != nil {
		t.Fatalf("expected valid iOS request with apns_token, got %v", err)
	}
	for _, tc := range []struct {
		name string
		req  *pb.RegisterDeviceRequest
	}{
		{"nil", nil},
		{"empty name", &pb.RegisterDeviceRequest{Name: " ", Platform: pb.DevicePlatform_DEVICE_PLATFORM_MACOS}},
		{"unspecified platform", &pb.RegisterDeviceRequest{Name: "Mac", Platform: pb.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED}},
		{"unknown platform enum", &pb.RegisterDeviceRequest{Name: "Mac", Platform: pb.DevicePlatform(99)}},
		{"empty apns_token when set", &pb.RegisterDeviceRequest{Name: "iPhone", Platform: pb.DevicePlatform_DEVICE_PLATFORM_IOS, ApnsToken: strPtr("")}},
	} {
		if err := ValidateRegisterDeviceRequest(tc.req); err == nil {
			t.Fatalf("ValidateRegisterDeviceRequest(%s) expected error", tc.name)
		}
	}

	// MacPresenceUpdate
	for _, st := range []pb.MacPresenceStatus{
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_LOCKED,
		pb.MacPresenceStatus_MAC_PRESENCE_STATUS_SLEEPING,
	} {
		req := &pb.MacPresenceUpdate{Status: st, ShownRequestIds: []string{testReqID1}}
		if err := ValidateMacPresenceUpdate(req); err != nil {
			t.Fatalf("expected valid MacPresenceUpdate for %v, got %v", st, err)
		}
	}
	for _, tc := range []struct {
		name string
		req  *pb.MacPresenceUpdate
	}{
		{"nil", nil},
		{"unspecified status", &pb.MacPresenceUpdate{Status: pb.MacPresenceStatus_MAC_PRESENCE_STATUS_UNSPECIFIED}},
		{"removed offline status (4)", &pb.MacPresenceUpdate{Status: pb.MacPresenceStatus(4)}},
		{"unknown status enum", &pb.MacPresenceUpdate{Status: pb.MacPresenceStatus(99)}},
		{"invalid shown_request_id", &pb.MacPresenceUpdate{
			Status:          pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
			ShownRequestIds: []string{testReqID1, "req-1"},
		}},
	} {
		if err := ValidateMacPresenceUpdate(tc.req); err == nil {
			t.Fatalf("ValidateMacPresenceUpdate(%s) expected error", tc.name)
		}
	}
}

func TestRequestIDAndRelaySocketFrameCodec(t *testing.T) {
	for _, tc := range []struct {
		id   string
		want bool
	}{
		{testReqID1, true},
		{testReqID2, true},
		{"", false},
		{"req-1", false},
		{"req_0123456789ABCDEF0123456789abcdef", false},
		{"req_0123456789abcdef0123456789abcde", false},
		{"req_0123456789abcdef0123456789abcdef0", false},
		{"req_0123456789abcdef0123456789abcdeg", false},
		{"req_../0123456789abcdef0123456789ab", false},
	} {
		if got := IsValidRequestID(tc.id); got != tc.want {
			t.Fatalf("IsValidRequestID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}

	if err := ValidateCreateRequest(&pb.CreateRequestRequest{Id: "req-1", Payload: validSealedEnvelope()}); err == nil {
		t.Fatal("expected ValidateCreateRequest to reject non-regex request_id")
	}
	if err := ValidateCreateRequest(&pb.CreateRequestRequest{Id: testReqID1, Payload: validSealedEnvelope()}); err != nil {
		t.Fatalf("expected valid CreateRequestRequest, got %v", err)
	}

	for _, dir := range []pb.FrameDirection{
		pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
		pb.FrameDirection_FRAME_DIRECTION_APP_TO_HOST,
	} {
		label, err := FormatFrameDirection(dir)
		if err != nil {
			t.Fatalf("FormatFrameDirection(%v): %v", dir, err)
		}
		parsed, err := ParseFrameDirection(label)
		if err != nil || parsed != dir {
			t.Fatalf("ParseFrameDirection(%q) = (%v, %v), want %v", label, parsed, err, dir)
		}
	}
	if _, err := ParseFrameDirection("invalid"); err == nil {
		t.Fatal("expected error for invalid direction string")
	}

	hostNonce := bytes.Repeat([]byte{0x11}, SessionNonceSize)
	appNonce := bytes.Repeat([]byte{0x22}, SessionNonceSize)
	validFrames := []*pb.RelaySocketFrame{
		{Kind: &pb.RelaySocketFrame_SocketPing{SocketPing: &pb.SocketPing{}}},
		{Kind: &pb.RelaySocketFrame_SocketPong{SocketPong: &pb.SocketPong{}}},
		{Kind: &pb.RelaySocketFrame_SocketClosed{SocketClosed: &pb.SocketClosed{Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, Detail: "done"}}},
		{Kind: &pb.RelaySocketFrame_SocketClosed{SocketClosed: &pb.SocketClosed{Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_ATTEMPT_ABORTED, Detail: "app disconnected", Attempt: 2}}},
		{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: &pb.WireFrame{
			RequestId: testReqID1,
			Attempt:   1,
			Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
			Envelope:  &pb.EncryptedEnvelope{Version: EnvelopeVersionV1, Seq: 1, Ciphertext: bytes.Repeat([]byte{0xab}, 24)},
			HostNonce: hostNonce,
			AppNonce:  appNonce,
		}}},
		{Kind: &pb.RelaySocketFrame_WireFrameBlobRef{WireFrameBlobRef: &pb.WireFrameBlobRef{
			RequestId: testReqID1,
			Attempt:   1,
			Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
			Seq:       2,
		}}},
		{Kind: &pb.RelaySocketFrame_HostSessionJoin{HostSessionJoin: &pb.HostSessionJoin{HostNonce: hostNonce}}},
		{Kind: &pb.RelaySocketFrame_HostSessionJoined{HostSessionJoined: &pb.HostSessionJoined{}}},
		{Kind: &pb.RelaySocketFrame_AppSessionJoin{AppSessionJoin: &pb.AppSessionJoin{}}},
		{Kind: &pb.RelaySocketFrame_AppSessionJoined{AppSessionJoined: &pb.AppSessionJoined{HostNonce: hostNonce}}},
		{Kind: &pb.RelaySocketFrame_MacPresenceUpdate{MacPresenceUpdate: &pb.MacPresenceUpdate{
			Status:          pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
			ShownRequestIds: []string{testReqID1},
		}}},
		{Kind: &pb.RelaySocketFrame_RequestsChanged{RequestsChanged: &pb.RequestsChanged{}}},
	}
	for i, f := range validFrames {
		encoded, err := EncodeRelaySocketFrame(f)
		if err != nil {
			t.Fatalf("EncodeRelaySocketFrame[%d]: %v", i, err)
		}
		decoded, err := DecodeRelaySocketFrame(encoded)
		if err != nil {
			t.Fatalf("DecodeRelaySocketFrame[%d]: %v", i, err)
		}
		if !proto.Equal(decoded, f) {
			t.Fatalf("round-trip mismatch[%d]: got %+v, want %+v", i, decoded, f)
		}
	}

	// Reject invalid RelaySocketFrame variants.
	for _, tc := range []struct {
		name  string
		frame *pb.RelaySocketFrame
	}{
		{"nil", nil},
		{"empty oneof", &pb.RelaySocketFrame{}},
		{"unspecified close reason", &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_SocketClosed{SocketClosed: &pb.SocketClosed{}}}},
		{"attempt set on terminal close", &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_SocketClosed{SocketClosed: &pb.SocketClosed{Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_REQUEST_TERMINAL, Attempt: 1}}}},
		{"attempt set on replaced close", &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_SocketClosed{SocketClosed: &pb.SocketClosed{Reason: pb.SocketCloseReason_SOCKET_CLOSE_REASON_REPLACED, Attempt: 1}}}},
		{"short host_nonce in join", &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_HostSessionJoin{HostSessionJoin: &pb.HostSessionJoin{HostNonce: []byte{1}}}}},
		{"short host_nonce in app_joined", &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_AppSessionJoined{AppSessionJoined: &pb.AppSessionJoined{HostNonce: []byte{1}}}}},
		{"blob ref seq 0", &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrameBlobRef{WireFrameBlobRef: &pb.WireFrameBlobRef{RequestId: testReqID1, Attempt: 1, Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, Seq: 0}}}},
		{"blob ref bad request_id", &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrameBlobRef{WireFrameBlobRef: &pb.WireFrameBlobRef{RequestId: "req-1", Attempt: 1, Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP, Seq: 1}}}},
		{"oversize > 32 KiB", &pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_WireFrame{WireFrame: &pb.WireFrame{
			RequestId: testReqID1,
			Attempt:   1,
			Direction: pb.FrameDirection_FRAME_DIRECTION_HOST_TO_APP,
			Envelope:  &pb.EncryptedEnvelope{Version: EnvelopeVersionV1, Seq: 1, Ciphertext: make([]byte, 25*1024)},
			HostNonce: hostNonce,
			AppNonce:  appNonce,
		}}}},
	} {
		if _, err := EncodeRelaySocketFrame(tc.frame); err == nil {
			t.Fatalf("EncodeRelaySocketFrame(%s) expected error", tc.name)
		}
	}

	// Reject non-protocol JSON, empty, oversize, and conflicting oneof arms on decode.
	if _, err := DecodeRelaySocketFrame([]byte(`{"message":"Internal server error","connectionId":"abc","requestId":"def"}`)); err == nil {
		t.Fatal("expected API GW JSON frame to be rejected")
	}
	if _, err := DecodeRelaySocketFrame(nil); err == nil {
		t.Fatal("expected empty frame to be rejected")
	}
	if _, err := DecodeRelaySocketFrame(bytes.Repeat([]byte("A"), MaxWebSocketFrameBytes+1)); err == nil {
		t.Fatal("expected oversize frame to be rejected")
	}
	pingRaw, _ := proto.Marshal(&pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_SocketPing{SocketPing: &pb.SocketPing{}}})
	pongRaw, _ := proto.Marshal(&pb.RelaySocketFrame{Kind: &pb.RelaySocketFrame_SocketPong{SocketPong: &pb.SocketPong{}}})
	combined := append(append([]byte{}, pingRaw...), pongRaw...)
	var dupSocket pb.RelaySocketFrame
	if err := UnmarshalStrict(combined, &dupSocket, ValidateRelaySocketFrame); err == nil {
		t.Fatal("expected conflicting RelaySocketFrame oneof arms to be rejected")
	}
}

func TestValidateHTTPResponses(t *testing.T) {
	key32 := bytes.Repeat([]byte{0x11}, KeySize)
	mac32 := bytes.Repeat([]byte{0x22}, KeySize)
	ct := bytes.Repeat([]byte{0x44}, AESGCMTagSize+8)

	// ErrorResponse
	if err := ValidateErrorResponse(&pb.ErrorResponse{
		Code:    pb.ErrorCode_ERROR_CODE_NOT_FOUND,
		Message: "not found",
	}); err != nil {
		t.Fatalf("expected valid ErrorResponse, got %v", err)
	}
	for _, tc := range []struct {
		name string
		resp *pb.ErrorResponse
	}{
		{"nil", nil},
		{"unspecified code", &pb.ErrorResponse{Code: pb.ErrorCode_ERROR_CODE_UNSPECIFIED, Message: "err"}},
		{"unknown code enum", &pb.ErrorResponse{Code: pb.ErrorCode(99), Message: "err"}},
		{"empty message", &pb.ErrorResponse{Code: pb.ErrorCode_ERROR_CODE_UNAUTHORIZED, Message: "  "}},
	} {
		if err := ValidateErrorResponse(tc.resp); err == nil {
			t.Fatalf("ValidateErrorResponse(%s) expected error", tc.name)
		}
	}

	// PairingInitResponse
	if err := ValidatePairingInitResponse(&pb.PairingInitResponse{
		LookupId:  "lookup-1",
		PollToken: "poll-1",
		ExpiresAt: 1000,
	}); err != nil {
		t.Fatalf("expected valid PairingInitResponse, got %v", err)
	}
	for _, tc := range []struct {
		name string
		resp *pb.PairingInitResponse
	}{
		{"nil", nil},
		{"empty lookup_id", &pb.PairingInitResponse{LookupId: "", PollToken: "p", ExpiresAt: 10}},
		{"empty poll_token", &pb.PairingInitResponse{LookupId: "l", PollToken: " ", ExpiresAt: 10}},
		{"zero expires_at", &pb.PairingInitResponse{LookupId: "l", PollToken: "p", ExpiresAt: 0}},
	} {
		if err := ValidatePairingInitResponse(tc.resp); err == nil {
			t.Fatalf("ValidatePairingInitResponse(%s) expected error", tc.name)
		}
	}

	// PairingSessionView
	if err := ValidatePairingSessionView(&pb.PairingSessionView{
		LookupId:         "lookup-1",
		HostEphemeralPub: key32,
		PubMac:           mac32,
		HostName:         "devbox",
		ExpiresAt:        1000,
	}); err != nil {
		t.Fatalf("expected valid PairingSessionView, got %v", err)
	}
	for _, tc := range []struct {
		name string
		resp *pb.PairingSessionView
	}{
		{"nil", nil},
		{"empty lookup_id", &pb.PairingSessionView{LookupId: "", HostEphemeralPub: key32, PubMac: mac32, HostName: "h", ExpiresAt: 1}},
		{"bad pub len", &pb.PairingSessionView{LookupId: "l", HostEphemeralPub: []byte{1}, PubMac: mac32, HostName: "h", ExpiresAt: 1}},
		{"bad mac len", &pb.PairingSessionView{LookupId: "l", HostEphemeralPub: key32, PubMac: []byte{1}, HostName: "h", ExpiresAt: 1}},
		{"empty host_name", &pb.PairingSessionView{LookupId: "l", HostEphemeralPub: key32, PubMac: mac32, HostName: "", ExpiresAt: 1}},
		{"zero expires_at", &pb.PairingSessionView{LookupId: "l", HostEphemeralPub: key32, PubMac: mac32, HostName: "h", ExpiresAt: 0}},
	} {
		if err := ValidatePairingSessionView(tc.resp); err == nil {
			t.Fatalf("ValidatePairingSessionView(%s) expected error", tc.name)
		}
	}

	// PairingApproveResponse
	if err := ValidatePairingApproveResponse(&pb.PairingApproveResponse{
		Host: &pb.HostRecord{Id: "host-1", Name: "devbox", CreatedAt: 1000},
	}); err != nil {
		t.Fatalf("expected valid PairingApproveResponse, got %v", err)
	}
	if err := ValidatePairingApproveResponse(nil); err == nil {
		t.Fatal("expected error for nil PairingApproveResponse")
	}
	if err := ValidatePairingApproveResponse(&pb.PairingApproveResponse{Host: nil}); err == nil {
		t.Fatal("expected error for nil Host in PairingApproveResponse")
	}

	// PairingPollResponse
	if err := ValidatePairingPollResponse(&pb.PairingPollResponse{Approved: false}); err != nil {
		t.Fatalf("expected valid pending PairingPollResponse, got %v", err)
	}
	if err := ValidatePairingPollResponse(&pb.PairingPollResponse{
		Approved:       true,
		HostId:         "host-1",
		HpkeEnc:        key32,
		HpkeCiphertext: ct,
	}); err != nil {
		t.Fatalf("expected valid approved PairingPollResponse, got %v", err)
	}
	for _, tc := range []struct {
		name string
		resp *pb.PairingPollResponse
	}{
		{"nil", nil},
		{"pending with host_id", &pb.PairingPollResponse{Approved: false, HostId: "host-1"}},
		{"pending with hpke_enc", &pb.PairingPollResponse{Approved: false, HpkeEnc: key32}},
		{"pending with hpke_ct", &pb.PairingPollResponse{Approved: false, HpkeCiphertext: ct}},
		{"approved empty host_id", &pb.PairingPollResponse{Approved: true, HostId: "", HpkeEnc: key32, HpkeCiphertext: ct}},
		{"approved bad hpke_enc", &pb.PairingPollResponse{Approved: true, HostId: "h", HpkeEnc: []byte{1}, HpkeCiphertext: ct}},
		{"approved short hpke_ct", &pb.PairingPollResponse{Approved: true, HostId: "h", HpkeEnc: key32, HpkeCiphertext: []byte{1}}},
	} {
		if err := ValidatePairingPollResponse(tc.resp); err == nil {
			t.Fatalf("ValidatePairingPollResponse(%s) expected error", tc.name)
		}
	}

	// ListRequestsResponse
	if err := ValidateListRequestsResponse(&pb.ListRequestsResponse{}); err != nil {
		t.Fatalf("expected valid empty ListRequestsResponse, got %v", err)
	}
	if err := ValidateListRequestsResponse(&pb.ListRequestsResponse{
		Requests: []*pb.AuthRequestRecord{validAuthRequestRecord()},
	}); err != nil {
		t.Fatalf("expected valid ListRequestsResponse, got %v", err)
	}
	if err := ValidateListRequestsResponse(nil); err == nil {
		t.Fatal("expected error for nil ListRequestsResponse")
	}
	if err := ValidateListRequestsResponse(&pb.ListRequestsResponse{
		Requests: []*pb.AuthRequestRecord{nil},
	}); err == nil {
		t.Fatal("expected error for nil request element in ListRequestsResponse")
	}

	// ReadyResponse
	readyRec := validAuthRequestRecord()
	readyRec.State = pb.RequestState_REQUEST_STATE_IN_PROGRESS
	readyRec.ActiveDeviceId = strPtr("dev-1")
	readyRec.Attempt = 1
	if err := ValidateReadyResponse(&pb.ReadyResponse{Request: readyRec}); err != nil {
		t.Fatalf("expected valid ReadyResponse, got %v", err)
	}
	if err := ValidateReadyResponse(nil); err == nil {
		t.Fatal("expected error for nil ReadyResponse")
	}
	if err := ValidateReadyResponse(&pb.ReadyResponse{Request: nil}); err == nil {
		t.Fatal("expected error for nil request in ReadyResponse")
	}

	// RegisterDeviceResponse
	validDev := &pb.DeviceRecord{
		Id:        "dev-1",
		Name:      "MacBook Pro",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
		CreatedAt: 1000,
	}
	if err := ValidateRegisterDeviceResponse(&pb.RegisterDeviceResponse{
		Device:      validDev,
		DeviceToken: "tok-1",
	}); err != nil {
		t.Fatalf("expected valid RegisterDeviceResponse, got %v", err)
	}
	for _, tc := range []struct {
		name string
		resp *pb.RegisterDeviceResponse
	}{
		{"nil", nil},
		{"nil device", &pb.RegisterDeviceResponse{Device: nil, DeviceToken: "tok"}},
		{"empty device_token", &pb.RegisterDeviceResponse{Device: validDev, DeviceToken: " "}},
		{"unknown device platform", &pb.RegisterDeviceResponse{
			Device:      &pb.DeviceRecord{Id: "d", Name: "n", Platform: pb.DevicePlatform(99), CreatedAt: 100},
			DeviceToken: "tok",
		}},
	} {
		if err := ValidateRegisterDeviceResponse(tc.resp); err == nil {
			t.Fatalf("ValidateRegisterDeviceResponse(%s) expected error", tc.name)
		}
	}

	// ListDevicesResponse
	validHost := &pb.HostRecord{
		Id:        "host-1",
		Name:      "devbox",
		CreatedAt: 1000,
	}
	if err := ValidateListDevicesResponse(&pb.ListDevicesResponse{
		Devices: []*pb.DeviceRecord{validDev},
		Hosts:   []*pb.HostRecord{validHost},
	}); err != nil {
		t.Fatalf("expected valid ListDevicesResponse, got %v", err)
	}
	if err := ValidateListDevicesResponse(&pb.ListDevicesResponse{}); err != nil {
		t.Fatalf("expected valid empty ListDevicesResponse, got %v", err)
	}
	for _, tc := range []struct {
		name string
		resp *pb.ListDevicesResponse
	}{
		{"nil", nil},
		{"nil device element", &pb.ListDevicesResponse{Devices: []*pb.DeviceRecord{nil}}},
		{"device empty id", &pb.ListDevicesResponse{Devices: []*pb.DeviceRecord{{Id: "", Name: "n", Platform: pb.DevicePlatform_DEVICE_PLATFORM_IOS, CreatedAt: 1}}}},
		{"device empty name", &pb.ListDevicesResponse{Devices: []*pb.DeviceRecord{{Id: "d", Name: " ", Platform: pb.DevicePlatform_DEVICE_PLATFORM_IOS, CreatedAt: 1}}}},
		{"device unspecified platform", &pb.ListDevicesResponse{Devices: []*pb.DeviceRecord{{Id: "d", Name: "n", Platform: pb.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED, CreatedAt: 1}}}},
		{"device zero created_at", &pb.ListDevicesResponse{Devices: []*pb.DeviceRecord{{Id: "d", Name: "n", Platform: pb.DevicePlatform_DEVICE_PLATFORM_IPADOS, CreatedAt: 0}}}},
		{"nil host element", &pb.ListDevicesResponse{Hosts: []*pb.HostRecord{nil}}},
		{"host empty id", &pb.ListDevicesResponse{Hosts: []*pb.HostRecord{{Id: "", Name: "h", CreatedAt: 1}}}},
		{"host empty name", &pb.ListDevicesResponse{Hosts: []*pb.HostRecord{{Id: "h", Name: " ", CreatedAt: 1}}}},
		{"host zero created_at", &pb.ListDevicesResponse{Hosts: []*pb.HostRecord{{Id: "h", Name: "n", CreatedAt: 0}}}},
	} {
		if err := ValidateListDevicesResponse(tc.resp); err == nil {
			t.Fatalf("ValidateListDevicesResponse(%s) expected error", tc.name)
		}
	}
}

func TestValidateRegisterAccountKeyRequest(t *testing.T) {
	validKeyID := strings.Repeat("0123456789abcdef", 4)
	if err := ValidateRegisterAccountKeyRequest(&pb.RegisterAccountKeyRequest{KeyId: validKeyID}); err != nil {
		t.Fatalf("expected valid key_id, got %v", err)
	}

	for _, tc := range []struct {
		name string
		req  *pb.RegisterAccountKeyRequest
	}{
		{"nil", nil},
		{"empty", &pb.RegisterAccountKeyRequest{KeyId: ""}},
		{"too short", &pb.RegisterAccountKeyRequest{KeyId: validKeyID[:63]}},
		{"too long", &pb.RegisterAccountKeyRequest{KeyId: validKeyID + "0"}},
		{"uppercase hex", &pb.RegisterAccountKeyRequest{KeyId: strings.ToUpper(validKeyID)}},
		{"non-hex char", &pb.RegisterAccountKeyRequest{KeyId: strings.Repeat("g", 64)}},
		{"whitespace", &pb.RegisterAccountKeyRequest{KeyId: " " + validKeyID[:63]}},
	} {
		if err := ValidateRegisterAccountKeyRequest(tc.req); err == nil {
			t.Fatalf("ValidateRegisterAccountKeyRequest(%s) expected error", tc.name)
		}
	}
}

func TestValidatePhase2And3Messages(t *testing.T) {
	// EntitlementStatus
	for _, valid := range []*pb.EntitlementStatus{
		{Active: false, EntitledUntil: 0},
		{Active: false, EntitledUntil: 1700000000},
		{Active: true, EntitledUntil: 1700000000},
	} {
		if err := ValidateEntitlementStatus(valid); err != nil {
			t.Fatalf("expected valid EntitlementStatus (%+v), got %v", valid, err)
		}
		raw, err := proto.Marshal(valid)
		if err != nil {
			t.Fatalf("marshal EntitlementStatus: %v", err)
		}
		var decoded pb.EntitlementStatus
		if err := UnmarshalStrict(raw, &decoded, ValidateEntitlementStatus); err != nil {
			t.Fatalf("expected strict unmarshal of EntitlementStatus to succeed, got %v", err)
		}
	}
	for _, tc := range []struct {
		name   string
		status *pb.EntitlementStatus
	}{
		{"nil", nil},
		{"active with zero entitled_until", &pb.EntitlementStatus{Active: true, EntitledUntil: 0}},
		{"active with negative entitled_until", &pb.EntitlementStatus{Active: true, EntitledUntil: -1}},
		{"inactive with negative entitled_until", &pb.EntitlementStatus{Active: false, EntitledUntil: -10}},
	} {
		if err := ValidateEntitlementStatus(tc.status); err == nil {
			t.Fatalf("ValidateEntitlementStatus(%s) expected error", tc.name)
		}
	}

	// AppleAuthRequest
	for _, plat := range []pb.DevicePlatform{
		pb.DevicePlatform_DEVICE_PLATFORM_MACOS,
		pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		pb.DevicePlatform_DEVICE_PLATFORM_IPADOS,
	} {
		req := &pb.AppleAuthRequest{
			IdentityToken: "id-token-jwt",
			DeviceName:    "iPhone 16 Pro",
			Platform:      plat,
		}
		if err := ValidateAppleAuthRequest(req); err != nil {
			t.Fatalf("expected valid AppleAuthRequest (%v), got %v", plat, err)
		}
		raw, err := proto.Marshal(req)
		if err != nil {
			t.Fatalf("marshal AppleAuthRequest: %v", err)
		}
		var decoded pb.AppleAuthRequest
		if err := UnmarshalStrict(raw, &decoded, ValidateAppleAuthRequest); err != nil {
			t.Fatalf("expected strict unmarshal of AppleAuthRequest to succeed, got %v", err)
		}
	}
	for _, tc := range []struct {
		name string
		req  *pb.AppleAuthRequest
	}{
		{"nil", nil},
		{"empty identity_token", &pb.AppleAuthRequest{IdentityToken: "  ", DeviceName: "iPhone", Platform: pb.DevicePlatform_DEVICE_PLATFORM_IOS}},
		{"empty device_name", &pb.AppleAuthRequest{IdentityToken: "tok", DeviceName: "", Platform: pb.DevicePlatform_DEVICE_PLATFORM_IOS}},
		{"unspecified platform", &pb.AppleAuthRequest{IdentityToken: "tok", DeviceName: "iPhone", Platform: pb.DevicePlatform_DEVICE_PLATFORM_UNSPECIFIED}},
		{"unknown platform", &pb.AppleAuthRequest{IdentityToken: "tok", DeviceName: "iPhone", Platform: pb.DevicePlatform(99)}},
	} {
		if err := ValidateAppleAuthRequest(tc.req); err == nil {
			t.Fatalf("ValidateAppleAuthRequest(%s) expected error", tc.name)
		}
	}

	// AppleAuthResponse
	validDev := &pb.DeviceRecord{
		Id:        "dev-1",
		Name:      "iPhone",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IOS,
		CreatedAt: 1700000000,
	}
	validEnt := &pb.EntitlementStatus{Active: true, EntitledUntil: 1700086400}
	validAuthResp := &pb.AppleAuthResponse{
		UserId:      "user-uuid-1",
		Device:      validDev,
		DeviceToken: "dev-token-1",
		Entitlement: validEnt,
	}
	if err := ValidateAppleAuthResponse(validAuthResp); err != nil {
		t.Fatalf("expected valid AppleAuthResponse, got %v", err)
	}
	authRespRaw, err := proto.Marshal(validAuthResp)
	if err != nil {
		t.Fatalf("marshal AppleAuthResponse: %v", err)
	}
	var decodedAuthResp pb.AppleAuthResponse
	if err := UnmarshalStrict(authRespRaw, &decodedAuthResp, ValidateAppleAuthResponse); err != nil {
		t.Fatalf("expected strict unmarshal of AppleAuthResponse to succeed, got %v", err)
	}
	for _, tc := range []struct {
		name string
		resp *pb.AppleAuthResponse
	}{
		{"nil", nil},
		{"empty user_id", &pb.AppleAuthResponse{UserId: " ", Device: validDev, DeviceToken: "tok", Entitlement: validEnt}},
		{"nil device", &pb.AppleAuthResponse{UserId: "u1", Device: nil, DeviceToken: "tok", Entitlement: validEnt}},
		{"invalid device", &pb.AppleAuthResponse{UserId: "u1", Device: &pb.DeviceRecord{Id: "", Name: "iPhone", Platform: pb.DevicePlatform_DEVICE_PLATFORM_IOS, CreatedAt: 1}, DeviceToken: "tok", Entitlement: validEnt}},
		{"empty device_token", &pb.AppleAuthResponse{UserId: "u1", Device: validDev, DeviceToken: "", Entitlement: validEnt}},
		{"nil entitlement", &pb.AppleAuthResponse{UserId: "u1", Device: validDev, DeviceToken: "tok", Entitlement: nil}},
		{"invalid entitlement", &pb.AppleAuthResponse{UserId: "u1", Device: validDev, DeviceToken: "tok", Entitlement: &pb.EntitlementStatus{Active: true, EntitledUntil: 0}}},
	} {
		if err := ValidateAppleAuthResponse(tc.resp); err == nil {
			t.Fatalf("ValidateAppleAuthResponse(%s) expected error", tc.name)
		}
	}

	// UpdateAPNsTokenRequest
	apnsReq := &pb.UpdateAPNsTokenRequest{ApnsToken: "deadbeef"}
	if err := ValidateUpdateAPNsTokenRequest(apnsReq); err != nil {
		t.Fatalf("expected valid UpdateAPNsTokenRequest, got %v", err)
	}
	apnsRaw, _ := proto.Marshal(apnsReq)
	var decodedAPNs pb.UpdateAPNsTokenRequest
	if err := UnmarshalStrict(apnsRaw, &decodedAPNs, ValidateUpdateAPNsTokenRequest); err != nil {
		t.Fatalf("expected strict unmarshal of UpdateAPNsTokenRequest to succeed, got %v", err)
	}
	for _, tc := range []struct {
		name string
		req  *pb.UpdateAPNsTokenRequest
	}{
		{"nil", nil},
		{"empty apns_token", &pb.UpdateAPNsTokenRequest{ApnsToken: ""}},
		{"whitespace apns_token", &pb.UpdateAPNsTokenRequest{ApnsToken: "  \t "}},
	} {
		if err := ValidateUpdateAPNsTokenRequest(tc.req); err == nil {
			t.Fatalf("ValidateUpdateAPNsTokenRequest(%s) expected error", tc.name)
		}
	}

	// VerifyAppStoreTransactionRequest
	verifyReq := &pb.VerifyAppStoreTransactionRequest{SignedTransactionJws: "eyJhbGciOiJFUzI1NiJ9.payload.sig"}
	if err := ValidateVerifyAppStoreTransactionRequest(verifyReq); err != nil {
		t.Fatalf("expected valid VerifyAppStoreTransactionRequest, got %v", err)
	}
	verifyRaw, _ := proto.Marshal(verifyReq)
	var decodedVerify pb.VerifyAppStoreTransactionRequest
	if err := UnmarshalStrict(verifyRaw, &decodedVerify, ValidateVerifyAppStoreTransactionRequest); err != nil {
		t.Fatalf("expected strict unmarshal of VerifyAppStoreTransactionRequest to succeed, got %v", err)
	}
	for _, tc := range []struct {
		name string
		req  *pb.VerifyAppStoreTransactionRequest
	}{
		{"nil", nil},
		{"empty signed_transaction_jws", &pb.VerifyAppStoreTransactionRequest{SignedTransactionJws: ""}},
		{"whitespace signed_transaction_jws", &pb.VerifyAppStoreTransactionRequest{SignedTransactionJws: "   "}},
	} {
		if err := ValidateVerifyAppStoreTransactionRequest(tc.req); err == nil {
			t.Fatalf("ValidateVerifyAppStoreTransactionRequest(%s) expected error", tc.name)
		}
	}

	// DeleteAccountRequest
	delReq := &pb.DeleteAccountRequest{AuthorizationCode: "c123456"}
	if err := ValidateDeleteAccountRequest(delReq); err != nil {
		t.Fatalf("expected valid DeleteAccountRequest, got %v", err)
	}
	delRaw, _ := proto.Marshal(delReq)
	var decodedDel pb.DeleteAccountRequest
	if err := UnmarshalStrict(delRaw, &decodedDel, ValidateDeleteAccountRequest); err != nil {
		t.Fatalf("expected strict unmarshal of DeleteAccountRequest to succeed, got %v", err)
	}
	for _, tc := range []struct {
		name string
		req  *pb.DeleteAccountRequest
	}{
		{"nil", nil},
		{"empty authorization_code", &pb.DeleteAccountRequest{AuthorizationCode: ""}},
		{"whitespace authorization_code", &pb.DeleteAccountRequest{AuthorizationCode: "\n\t"}},
	} {
		if err := ValidateDeleteAccountRequest(tc.req); err == nil {
			t.Fatalf("ValidateDeleteAccountRequest(%s) expected error", tc.name)
		}
	}

	// Unknown optional fields are ignored on wire decode (standard Protobuf forward compatibility).
	var unk []byte
	unk = protowire.AppendTag(unk, 99, protowire.BytesType)
	unk = protowire.AppendString(unk, "unknown")

	var fwdResp pb.AppleAuthResponse
	if err := UnmarshalStrict(append(append([]byte{}, authRespRaw...), unk...), &fwdResp, ValidateAppleAuthResponse); err != nil {
		t.Fatalf("expected unknown optional field on AppleAuthResponse to be ignored, got %v", err)
	}
}

func TestLegacyRequestRequiresAbsentSalt(t *testing.T) {
	env := validSealedEnvelope()
	env.Salt = nil
	wire, err := proto.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range [][]byte{{0x10, 1}, {0x12, 0}} {
		if err := UnmarshalStrict(append(wire, field...), new(pb.SealedEnvelope), ValidateRequestEnvelope); err == nil {
			t.Fatalf("accepted nonzero session sequence or explicit empty salt: %x", field)
		}
	}
	if err := ValidateDenyRequestRequest(&pb.DenyRequestRequest{DenyReason: env}); err == nil {
		t.Fatal("accepted unsalted denial")
	}
}

package relay

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/conn-castle/agent-access/internal/e2ee"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"google.golang.org/protobuf/proto"
)

func TestStoreContract(t *testing.T) {
	backends := []struct {
		name     string
		newStore func(t *testing.T) Store
	}{
		{
			name: "MemoryStore",
			newStore: func(t *testing.T) Store {
				t.Helper()
				return NewMemoryStore()
			},
		},
		{
			name: "DynamoDBStore",
			newStore: func(t *testing.T) Store {
				t.Helper()
				store, _ := newTestDDBStore(t)
				return store
			},
		},
	}

	for _, backend := range backends {
		backend := backend
		t.Run(backend.name, func(t *testing.T) {
			runStoreContractSuite(t, backend.newStore)
		})
	}
}

func runStoreContractSuite(t *testing.T, newStore func(t *testing.T) Store) {
	t.Run("sign_in_token_collision_and_lookup_consistency", func(t *testing.T) {
		store := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

		tok1, hash1, _ := e2ee.GenerateOpaqueToken()
		uid1, dev1, _, ent1, err := store.SignInWithApple(ctx, "sub-c-1", "Phone 1", pb.DevicePlatform_DEVICE_PLATFORM_IOS, tok1, hash1, now)
		if err != nil {
			t.Fatalf("SignInWithApple 1: %v", err)
		}
		if ent1.Active {
			t.Fatalf("expected new account inactive, got %+v", ent1)
		}

		// Token collision on a brand-new subject must fail with ErrConflict without leaving orphan state.
		if _, _, _, _, err := store.SignInWithApple(ctx, "sub-c-collision", "Phone 2", pb.DevicePlatform_DEVICE_PLATFORM_IOS, tok1, hash1, now); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected ErrConflict on token collision, got %v", err)
		}

		principal, err := store.LookupToken(ctx, hash1)
		if err != nil || principal.UserID != uid1 || principal.DeviceID != dev1.Id {
			t.Fatalf("LookupToken: principal=%+v err=%v", principal, err)
		}

		// Revoke device immediately invalidates token lookup.
		kind, err := store.RevokeDeviceOrHost(ctx, uid1, dev1.Id)
		if err != nil || kind != PrincipalDevice {
			t.Fatalf("RevokeDeviceOrHost: kind=%v err=%v", kind, err)
		}
		if _, err := store.LookupToken(ctx, hash1); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized after device revocation, got %v", err)
		}

		// User session token invalidated immediately on DeleteAccount.
		_, sessHash, _ := e2ee.GenerateOpaqueToken()
		if err := store.CreateUserSession(ctx, uid1, sessHash); err != nil {
			t.Fatalf("CreateUserSession: %v", err)
		}
		if err := store.DeleteAccount(ctx, uid1); err != nil {
			t.Fatalf("DeleteAccount: %v", err)
		}
		if _, err := store.LookupToken(ctx, sessHash); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("expected ErrUnauthorized after DeleteAccount, got %v", err)
		}
	})

	t.Run("multichain_isolation_ordering_revocation_and_dedupe", func(t *testing.T) {
		store := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

		if err := store.EnsureAccount(ctx, "user-mc-a", time.Time{}, now); err != nil {
			t.Fatalf("EnsureAccount A: %v", err)
		}
		if err := store.EnsureAccount(ctx, "user-mc-b", time.Time{}, now); err != nil {
			t.Fatalf("EnsureAccount B: %v", err)
		}

		// User A owns two chains: txA (exp +10d) and txB (exp +30d).
		tA := now.Add(10 * 24 * time.Hour)
		tB := now.Add(30 * 24 * time.Hour)
		if _, err := store.VerifyOrRestoreEntitlement(ctx, "user-mc-a", "txA", "user-mc-a", tA, false, now, false, now); err != nil {
			t.Fatalf("verify txA: %v", err)
		}
		entA, err := store.VerifyOrRestoreEntitlement(ctx, "user-mc-a", "txB", "user-mc-a", tB, false, now, false, now)
		if err != nil || !entA.Active || entA.EntitledUntil != tB.Unix() {
			t.Fatalf("expected max(txA, txB) = %d, got %+v err=%v", tB.Unix(), entA, err)
		}

		// Refunding txA MUST NOT clear unrelated active chain txB on user-mc-a!
		afterRefundA, err := store.ApplyEntitlementUpdate(ctx, "", "txA", tA, true, now.Add(time.Minute), 0, "", now)
		if err != nil || !afterRefundA.Active || afterRefundA.EntitledUntil != tB.Unix() {
			t.Fatalf("refund on txA must preserve txB (%d), got %+v err=%v", tB.Unix(), afterRefundA, err)
		}
		chainA, err := store.GetEntitlementChain(ctx, "txA")
		if err != nil || !chainA.Revoked {
			t.Fatalf("expected txA chain marked revoked, got %+v err=%v", chainA, err)
		}

		// Pre-refund / out-of-order JWS (signedDate <= txA.LastSignedDate) MUST NOT reactivate txA!
		if _, err := store.ApplyEntitlementUpdate(ctx, "", "txA", tA, false, now, 0, "", now); err != nil {
			t.Fatalf("stale ApplyEntitlementUpdate: %v", err)
		}
		chainAAfterStale, _ := store.GetEntitlementChain(ctx, "txA")
		if !chainAAfterStale.Revoked {
			t.Fatal("stale notification must not reactivate refunded txA")
		}
		if _, err := store.VerifyOrRestoreEntitlement(ctx, "user-mc-a", "txA", "user-mc-a", tA, false, now.Add(time.Minute), false, now); err != nil {
			t.Fatalf("verify equal signedDate on revoked txA: %v", err)
		}
		chainAAfterEqual, _ := store.GetEntitlementChain(ctx, "txA")
		if !chainAAfterEqual.Revoked {
			t.Fatal("pre-refund JWS with signedDate <= LastSignedDate must not reactivate refunded txA")
		}

		// Transferring txB to user-mc-b clears user-mc-a (since txA is revoked) while activating user-mc-b.
		// First give user-mc-a a third active chain txC (+20d), then transfer txB -> user-mc-a keeps txC!
		tC := now.Add(20 * 24 * time.Hour)
		if _, err := store.VerifyOrRestoreEntitlement(ctx, "user-mc-a", "txC", "user-mc-a", tC, false, now, false, now); err != nil {
			t.Fatalf("verify txC: %v", err)
		}
		entB, err := store.VerifyOrRestoreEntitlement(ctx, "user-mc-b", "txB", "user-mc-a", tB, false, now.Add(2*time.Minute), true, now)
		if err != nil || !entB.Active || entB.EntitledUntil != tB.Unix() {
			t.Fatalf("restore transfer txB to B: ent=%+v err=%v", entB, err)
		}
		entAAfterTransfer, err := store.GetEntitlementStatus(ctx, "user-mc-a", now)
		if err != nil || !entAAfterTransfer.Active || entAAfterTransfer.EntitledUntil != tC.Unix() {
			t.Fatalf("expected user-mc-a to retain txC (%d) after txB transfer, got %+v err=%v", tC.Unix(), entAAfterTransfer, err)
		}

		// Atomic notificationUUID deduplication inside ApplyEntitlementUpdate:
		// failed update must NOT commit notificationUUID; retry with same UUID succeeds, and duplicate UUID is ignored.
		tExtend := now.Add(40 * 24 * time.Hour)
		if _, err := store.ApplyEntitlementUpdate(ctx, "user-mc-a", "txC", tExtend, false, now.Add(3*time.Minute), 999, "notif-uuid-1", now); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected ErrConflict for mismatched claimVersion before committing notif UUID, got %v", err)
		}
		applied, err := store.ApplyEntitlementUpdate(ctx, "", "txC", tExtend, false, now.Add(3*time.Minute), 0, "notif-uuid-1", now)
		if err != nil || !applied.Active || applied.EntitledUntil != tExtend.Unix() {
			t.Fatalf("retry ApplyEntitlementUpdate with same notificationUUID: ent=%+v err=%v", applied, err)
		}
		// Duplicate notificationUUID carrying a REFUND must be ignored idempotently.
		dupRes, err := store.ApplyEntitlementUpdate(ctx, "", "txC", tExtend, true, now.Add(4*time.Minute), 0, "notif-uuid-1", now)
		if err != nil || !dupRes.Active || dupRes.EntitledUntil != tExtend.Unix() {
			t.Fatalf("duplicate notificationUUID must be ignored idempotently, got ent=%+v err=%v", dupRes, err)
		}
	})

	t.Run("requery_claim_release_backoff_and_stale_guard", func(t *testing.T) {
		store := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
		tExp := now.Add(-time.Minute)

		if err := store.EnsureAccount(ctx, "user-rq", time.Time{}, now); err != nil {
			t.Fatalf("EnsureAccount: %v", err)
		}
		if _, err := store.VerifyOrRestoreEntitlement(ctx, "user-rq", "tx-rq", "user-rq", tExp, false, tExp, false, now); err != nil {
			t.Fatalf("verify expired: %v", err)
		}

		claimVer1, claimed, err := store.TryClaimEntitlementRequery(ctx, "user-rq", "tx-rq", tExp, now)
		if err != nil || !claimed || claimVer1 == 0 {
			t.Fatalf("initial TryClaimEntitlementRequery: ver=%d claimed=%v err=%v", claimVer1, claimed, err)
		}

		// Release claim on transient Apple failure enforces 10s retry backoff.
		if err := store.ReleaseEntitlementRequeryClaim(ctx, "user-rq", "tx-rq", tExp, claimVer1, now); err != nil {
			t.Fatalf("ReleaseEntitlementRequeryClaim: %v", err)
		}
		_, withinBackoff, err := store.TryClaimEntitlementRequery(ctx, "user-rq", "tx-rq", tExp, now.Add(5*time.Second))
		if err != nil || withinBackoff {
			t.Fatalf("expected claim blocked during 10s backoff, got claimed=%v err=%v", withinBackoff, err)
		}
		claimVer2, afterBackoff, err := store.TryClaimEntitlementRequery(ctx, "user-rq", "tx-rq", tExp, now.Add(10*time.Second))
		if err != nil || !afterBackoff || claimVer2 <= claimVer1 {
			t.Fatalf("expected claim allowed after 10s backoff with incremented version, got ver=%d claimed=%v err=%v", claimVer2, afterBackoff, err)
		}

		// Stale claimVer1 cannot ApplyEntitlementUpdate!
		if _, err := store.ApplyEntitlementUpdate(ctx, "user-rq", "tx-rq", now.Add(time.Hour), false, now.Add(11*time.Second), claimVer1, "", now.Add(11*time.Second)); !errors.Is(err, ErrConflict) {
			t.Fatalf("expected ErrConflict for stale claimVersion %d, got %v", claimVer1, err)
		}

		// Renewing entitlement to tNew with active claimVer2 clears claim; stale Release for tExp/claimVer2 must NOT clear tNew's claim!
		tNew := now.Add(20 * time.Second)
		if _, err := store.ApplyEntitlementUpdate(ctx, "user-rq", "tx-rq", tNew, false, now.Add(11*time.Second), claimVer2, "", now.Add(11*time.Second)); err != nil {
			t.Fatalf("ApplyEntitlementUpdate tNew: %v", err)
		}
		afterNewExp := tNew.Add(time.Second)
		claimVer3, claimedNew, err := store.TryClaimEntitlementRequery(ctx, "user-rq", "tx-rq", tNew, afterNewExp)
		if err != nil || !claimedNew || claimVer3 <= claimVer2 {
			t.Fatalf("TryClaimEntitlementRequery tNew: ver=%d claimed=%v err=%v", claimVer3, claimedNew, err)
		}
		// Stale release targeting tExp or old claimVer2 must be ignored!
		if err := store.ReleaseEntitlementRequeryClaim(ctx, "user-rq", "tx-rq", tExp, claimVer2, afterNewExp); err != nil {
			t.Fatalf("stale ReleaseEntitlementRequeryClaim: %v", err)
		}
		if err := store.ReleaseEntitlementRequeryClaim(ctx, "user-rq", "tx-rq", tNew, claimVer2, afterNewExp); err != nil {
			t.Fatalf("stale version ReleaseEntitlementRequeryClaim: %v", err)
		}
		_, reclaimedNew, err := store.TryClaimEntitlementRequery(ctx, "user-rq", "tx-rq", tNew, afterNewExp.Add(15*time.Second))
		if err != nil || reclaimedNew {
			t.Fatalf("stale release must not reset tNew claim, got claimed=%v err=%v", reclaimedNew, err)
		}
	})

	t.Run("conditional_clear_apns_token_and_requests", func(t *testing.T) {
		store := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

		if err := store.EnsureAccount(ctx, "user-req-c", now.Add(time.Hour), now); err != nil {
			t.Fatalf("EnsureAccount: %v", err)
		}
		_, devHash, _ := e2ee.GenerateOpaqueToken()
		if err := store.CreateDevice(ctx, &StoredDevice{
			ID:        "dev-c-1",
			UserID:    "user-req-c",
			Name:      "iPhone",
			Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IOS,
			APNSToken: "tok-v1",
			CreatedAt: now,
		}, devHash); err != nil {
			t.Fatalf("CreateDevice: %v", err)
		}
		tUpdate := now.Add(10 * time.Second)
		if err := store.UpdateDeviceAPNsToken(ctx, "user-req-c", "dev-c-1", "tok-v2", tUpdate); err != nil {
			t.Fatalf("UpdateDeviceAPNsToken: %v", err)
		}
		devs, _, _ := store.ListDevicesAndHosts(ctx, "user-req-c")
		if len(devs) != 1 || devs[0].APNsGeneration != 2 || devs[0].APNsUpdatedAt.UnixMilli() != tUpdate.UnixMilli() {
			t.Fatalf("expected APNsGeneration=2 and APNsUpdatedAt=%v, got %+v", tUpdate, devs)
		}

		for _, step := range []struct{ outdated, changed bool }{{false, false}, {true, true}, {true, false}, {false, true}} {
			changed, err := store.SetDeviceOutdatedReader(ctx, "user-req-c", "dev-c-1", step.outdated)
			devs, _, _ := store.ListDevicesAndHosts(ctx, "user-req-c")
			if err != nil || changed != step.changed || devs[0].OutdatedReader != step.outdated {
				t.Fatalf("SetDeviceOutdatedReader %+v: changed=%v dev=%+v err=%v", step, changed, devs[0], err)
			}
		}

		// Clearing with wrong userID, stale token, stale generation, or older timestamp must NOT remove tok-v2.
		if err := store.ClearDeviceAPNsToken(ctx, "other-user", "dev-c-1", "tok-v2", 2, tUpdate.UnixMilli()); err != nil {
			t.Fatalf("ClearDeviceAPNsToken wrong user: %v", err)
		}
		if err := store.ClearDeviceAPNsToken(ctx, "user-req-c", "dev-c-1", "tok-v1", 2, tUpdate.UnixMilli()); err != nil {
			t.Fatalf("ClearDeviceAPNsToken stale token: %v", err)
		}
		if err := store.ClearDeviceAPNsToken(ctx, "user-req-c", "dev-c-1", "tok-v2", 1, tUpdate.UnixMilli()); err != nil {
			t.Fatalf("ClearDeviceAPNsToken stale gen: %v", err)
		}
		if err := store.ClearDeviceAPNsToken(ctx, "user-req-c", "dev-c-1", "tok-v2", 2, tUpdate.Add(-time.Millisecond).UnixMilli()); err != nil {
			t.Fatalf("ClearDeviceAPNsToken stale timestamp: %v", err)
		}
		devs, _, _ = store.ListDevicesAndHosts(ctx, "user-req-c")
		if len(devs) != 1 || devs[0].APNSToken != "tok-v2" {
			t.Fatalf("expected tok-v2 preserved on stale/mismatched clear, got %+v", devs)
		}
		if err := store.ClearDeviceAPNsToken(ctx, "user-req-c", "dev-c-1", "tok-v2", 2, tUpdate.UnixMilli()); err != nil {
			t.Fatalf("ClearDeviceAPNsToken current: %v", err)
		}
		devs, _, _ = store.ListDevicesAndHosts(ctx, "user-req-c")
		if devs[0].APNSToken != "" {
			t.Fatalf("expected empty APNSToken, got %q", devs[0].APNSToken)
		}

		// Another relay worker can have a slightly slower clock across a second boundary.
		transitionTime := now.Add(-time.Millisecond)
		// Request active-list transitions: Create -> ListActiveRequests -> Deny/Cancel/Complete/Expire removes from active list.
		for _, tc := range []struct {
			id         string
			transition func(id string) error
		}{
			{
				id: "req_00000000000000000000000000000001",
				transition: func(id string) error {
					locked, err := store.TryAcquireReadyLock(ctx, "user-req-c", id, "dev-c-1", now.Add(30*time.Second), now)
					if err != nil {
						return err
					}
					_, err = store.CompleteRequest(ctx, id, locked.Attempt, transitionTime)
					return err
				},
			},
			{
				id: "req_00000000000000000000000000000002",
				transition: func(id string) error {
					reason := dummyEnvelope(t, make([]byte, e2ee.KeySize), id, "host-c-1")
					denied, err := store.DenyRequest(ctx, "user-req-c", id, reason, transitionTime)
					if err != nil || denied.State != pb.RequestState_REQUEST_STATE_DENIED || !proto.Equal(denied.DenyReason, reason) {
						t.Fatalf("DenyRequest: rec=%v err=%v", denied, err)
					}
					if _, err := store.DenyRequest(ctx, "user-req-c", id, nil, now.Add(time.Second)); !errors.Is(err, ErrInvalidState) {
						t.Fatalf("repeated denial: %v", err)
					}
					got, err := store.GetRequest(ctx, id, now)
					if err != nil || !proto.Equal(got.DenyReason, reason) {
						t.Fatalf("stored deny reason changed: rec=%v err=%v", got, err)
					}
					return nil
				},
			},
			{
				id: "req_00000000000000000000000000000003",
				transition: func(id string) error {
					_, err := store.CancelRequest(ctx, "user-req-c", "host-c-1", id, transitionTime)
					return err
				},
			},
			{
				id: "req_00000000000000000000000000000004",
				transition: func(id string) error {
					_, err := store.ExpireRequest(ctx, id, now.Add(2*time.Hour))
					return err
				},
			},
		} {
			if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
				Id:         tc.id,
				Payload:    dummyEnvelope(t, make([]byte, e2ee.KeySize), tc.id, "host-c-1"),
				UserId:     "user-req-c",
				HostId:     "host-c-1",
				State:      pb.RequestState_REQUEST_STATE_PENDING,
				CreatedAt:  now.Unix(),
				TriggerAt:  now.Unix(),
				EscalateAt: now.Add(5 * time.Minute).Unix(),
				ExpiresAt:  now.Add(time.Hour).Unix(),
			}); err != nil {
				t.Fatalf("%s CreateRequest: %v", tc.id, err)
			}
			active, err := store.ListActiveRequests(ctx, "user-req-c", now)
			if err != nil || len(active) != 1 || active[0].Id != tc.id {
				t.Fatalf("%s ListActiveRequests before transition: active=%+v err=%v", tc.id, active, err)
			}
			if err := tc.transition(tc.id); err != nil {
				t.Fatalf("%s transition: %v", tc.id, err)
			}
			activeAfter, err := store.ListActiveRequests(ctx, "user-req-c", now)
			if err != nil || len(activeAfter) != 0 {
				t.Fatalf("%s ListActiveRequests after transition: active=%+v err=%v", tc.id, activeAfter, err)
			}
			meta, err := store.GetRequestMeta(ctx, tc.id)
			if err != nil {
				t.Fatal(err)
			}
			wantResolved := now.Unix()
			if meta.Record.State == pb.RequestState_REQUEST_STATE_EXPIRED {
				wantResolved = meta.Record.ExpiresAt
			}
			if got := meta.Record.GetResolvedAt(); got != wantResolved {
				t.Fatalf("%s resolved_at=%d, want %d", tc.id, got, wantResolved)
			}
		}
	})

	t.Run("stale_apple_subject_repair_on_signin", func(t *testing.T) {
		store := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

		// Seed a stale APPLE_SUB -> missing userID mapping directly on either backend.
		switch s := store.(type) {
		case *MemoryStore:
			s.mu.Lock()
			s.appleSubjects["sub-stale-repair"] = "missing-user-id"
			s.mu.Unlock()
		case *DynamoDBStore:
			mem := s.client.(*memDynamoDB)
			mem.mu.Lock()
			mem.items[memCompositeKey(appleSubPK("sub-stale-repair"), metaSK())] = map[string]types.AttributeValue{
				"pk":            &types.AttributeValueMemberS{Value: appleSubPK("sub-stale-repair")},
				"sk":            &types.AttributeValueMemberS{Value: metaSK()},
				"entity_type":   &types.AttributeValueMemberS{Value: ddbEntityAppleSub},
				"apple_subject": &types.AttributeValueMemberS{Value: "sub-stale-repair"},
				"user_id":       &types.AttributeValueMemberS{Value: "missing-user-id"},
			}
			mem.mu.Unlock()
		}

		tok, hash, _ := e2ee.GenerateOpaqueToken()
		uid, dev, _, _, err := store.SignInWithApple(ctx, "sub-stale-repair", "iPhone", pb.DevicePlatform_DEVICE_PLATFORM_IOS, tok, hash, now)
		if err != nil {
			t.Fatalf("SignInWithApple stale subject repair failed: %v", err)
		}
		if uid == "" || uid == "missing-user-id" || dev == nil {
			t.Fatalf("expected repaired fresh userID, got uid=%q dev=%+v", uid, dev)
		}
		principal, err := store.LookupToken(ctx, hash)
		if err != nil || principal.UserID != uid {
			t.Fatalf("LookupToken after stale subject repair: principal=%+v err=%v", principal, err)
		}

		// Subsequent sign-in with the same subject reuses the repaired userID.
		tok2, hash2, _ := e2ee.GenerateOpaqueToken()
		uid2, _, _, _, err := store.SignInWithApple(ctx, "sub-stale-repair", "Mac", pb.DevicePlatform_DEVICE_PLATFORM_MACOS, tok2, hash2, now)
		if err != nil || uid2 != uid {
			t.Fatalf("expected second sign-in to reuse repaired uid=%q, got uid2=%q err=%v", uid, uid2, err)
		}
	})

	t.Run("serverless_folded_session_delivery_ws_and_apns_jwt", func(t *testing.T) {
		store := newStore(t)
		ctx := context.Background()
		now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

		if err := store.EnsureAccount(ctx, "user-sl", now.Add(time.Hour), now); err != nil {
			t.Fatalf("EnsureAccount: %v", err)
		}
		const reqID = "req_11112222333344445555666677778888"
		if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
			Id:         reqID,
			UserId:     "user-sl",
			HostId:     "host-sl",
			State:      pb.RequestState_REQUEST_STATE_PENDING,
			CreatedAt:  now.Unix(),
			TriggerAt:  now.Unix(),
			EscalateAt: now.Add(5 * time.Minute).Unix(),
			ExpiresAt:  now.Add(time.Hour).Unix(),
			Payload:    dummyEnvelope(t, make([]byte, e2ee.KeySize), reqID, "host-sl"),
		}); err != nil {
			t.Fatalf("CreateRequest: %v", err)
		}

		// WS_CONN CRUD
		wsConn := &WSConnRecord{
			ConnID:    "conn-host-1",
			Role:      WSRoleHost,
			UserID:    "user-sl",
			HostID:    "host-sl",
			RequestID: reqID,
			ExpiresAt: now.Add(3 * time.Hour),
		}
		if err := store.PutWSConn(ctx, wsConn); err != nil {
			t.Fatalf("PutWSConn: %v", err)
		}
		gotConn, err := store.GetWSConn(ctx, "conn-host-1")
		if err != nil || gotConn.Role != WSRoleHost || gotConn.RequestID != reqID {
			t.Fatalf("GetWSConn: got=%+v err=%v", gotConn, err)
		}
		if err := store.DeleteWSConn(ctx, "conn-host-1"); err != nil {
			t.Fatalf("DeleteWSConn: %v", err)
		}
		if _, err := store.GetWSConn(ctx, "conn-host-1"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound after DeleteWSConn, got %v", err)
		}

		// WS_MAC CRUD + TTL filtering + DeleteWSMacsByDevice
		if err := store.PutWSMac(ctx, &WSMacRecord{
			UserID:    "user-sl",
			DeviceID:  "mac-1",
			ConnID:    "conn-mac-1",
			Status:    pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
			ExpiresAt: now.Add(time.Hour),
		}); err != nil {
			t.Fatalf("PutWSMac 1: %v", err)
		}
		if err := store.PutWSMac(ctx, &WSMacRecord{
			UserID:    "user-sl",
			DeviceID:  "mac-2",
			ConnID:    "conn-mac-expired",
			Status:    pb.MacPresenceStatus_MAC_PRESENCE_STATUS_ONLINE_UNLOCKED,
			ExpiresAt: now.Add(-time.Second),
		}); err != nil {
			t.Fatalf("PutWSMac expired: %v", err)
		}
		macs, err := store.ListWSMacs(ctx, "user-sl", now)
		if err != nil || len(macs) != 1 || macs[0].ConnID != "conn-mac-1" {
			t.Fatalf("ListWSMacs TTL filter: macs=%+v err=%v", macs, err)
		}
		deletedMacs, err := store.DeleteWSMacsByDevice(ctx, "user-sl", "mac-1")
		if err != nil || len(deletedMacs) != 1 || deletedMacs[0].ConnID != "conn-mac-1" {
			t.Fatalf("DeleteWSMacsByDevice: deleted=%+v err=%v", deletedMacs, err)
		}
		if macsAfter, _ := store.ListWSMacs(ctx, "user-sl", now); len(macsAfter) != 0 {
			t.Fatalf("expected 0 live macs after DeleteWSMacsByDevice, got %+v", macsAfter)
		}

		// Shared APNS_JWT conditional put
		if _, err := store.GetAPNsJWT(ctx); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expected ErrNotFound for empty APNsJWT, got %v", err)
		}
		t1 := now
		ok1, err := store.PutAPNsJWT(ctx, time.Time{}, &APNsJWTRecord{JWT: "jwt-1", IssuedAt: t1})
		if err != nil || !ok1 {
			t.Fatalf("first PutAPNsJWT: ok=%v err=%v", ok1, err)
		}
		// Concurrent contender with empty prevIssuedAt loses.
		okLose, err := store.PutAPNsJWT(ctx, time.Time{}, &APNsJWTRecord{JWT: "jwt-lose", IssuedAt: t1.Add(time.Second)})
		if err != nil || okLose {
			t.Fatalf("expected contender PutAPNsJWT to lose, ok=%v err=%v", okLose, err)
		}
		// Refresh matching prevIssuedAt=t1 succeeds.
		t2 := t1.Add(40 * time.Minute)
		ok2, err := store.PutAPNsJWT(ctx, t1, &APNsJWTRecord{JWT: "jwt-2", IssuedAt: t2})
		if err != nil || !ok2 {
			t.Fatalf("refresh PutAPNsJWT: ok=%v err=%v", ok2, err)
		}
		gotJWT, err := store.GetAPNsJWT(ctx)
		if err != nil || gotJWT.JWT != "jwt-2" || !gotJWT.IssuedAt.Equal(t2) {
			t.Fatalf("GetAPNsJWT: got=%+v err=%v", gotJWT, err)
		}

		// Folded session bindings, lease renewal, and expiry
		nonce1 := make([]byte, 32)
		nonce2 := make([]byte, 32)
		nonce1[0], nonce2[0] = 0x11, 0x22

		// BindAppSession before host joins -> ErrHostOffline.
		locked1, err := store.TryAcquireReadyLock(ctx, "user-sl", reqID, "dev-1", now.Add(30*time.Second), now)
		if err != nil || locked1.Attempt != 1 {
			t.Fatalf("TryAcquireReadyLock 1: rec=%+v err=%v", locked1, err)
		}
		if _, err := store.BindAppSession(ctx, reqID, "user-sl", "dev-1", "app-1", 1, now.Add(45*time.Second), now); !errors.Is(err, ErrHostOffline) {
			t.Fatalf("expected ErrHostOffline when host not bound, got %v", err)
		}

		// Host changes preserve the Ready lock until the app binds.
		first, err := store.BindHostSession(ctx, reqID, "host-sl", "host-a", nonce1, now)
		if err != nil || first.ReleasedAttempt != 0 || first.Meta.Record.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS {
			t.Fatalf("host join before app: %+v err=%v", first, err)
		}
		gone, err := store.UnbindHostSession(ctx, reqID, "host-a", now)
		if err != nil || !gone.Unbound || gone.ReleasedAttempt != 0 || gone.Meta.Record.State != pb.RequestState_REQUEST_STATE_IN_PROGRESS {
			t.Fatalf("host disconnect before app: %+v err=%v", gone, err)
		}
		if _, err := store.BindHostSession(ctx, reqID, "host-sl", "host-b", nonce2, now); err != nil {
			t.Fatal(err)
		}
		app, err := store.BindAppSession(ctx, reqID, "user-sl", "dev-1", "app-1", 1, now.Add(45*time.Second), now)
		if err != nil || app.HostConnID != "host-b" || !bytes.Equal(app.HostNonce, nonce2) {
			t.Fatalf("app join after host reconnect: %+v err=%v", app, err)
		}

		// Changing the host nonce now invalidates the bound attempt.
		bindRes, err := store.BindHostSession(ctx, reqID, "host-sl", "host-c1", nonce1, now)
		if err != nil || bindRes.ReleasedAttempt != 1 || bindRes.Meta.Record.State != pb.RequestState_REQUEST_STATE_PENDING {
			t.Fatalf("BindHostSession during IN_PROGRESS: res=%+v err=%v", bindRes, err)
		}
		// Duplicate HostSessionJoin from same conn -> idempotent no-op.
		dupBind, err := store.BindHostSession(ctx, reqID, "host-sl", "host-c1", nonce1, now)
		if err != nil || dupBind.OldHostConnID != "" || dupBind.ReleasedAttempt != 0 {
			t.Fatalf("idempotent BindHostSession: res=%+v err=%v", dupBind, err)
		}

		// Acquire attempt 2, bind app, renew lease, verify ReleaseExpiredAttemptLease respects lease.
		locked2, err := store.TryAcquireReadyLock(ctx, "user-sl", reqID, "dev-1", now.Add(30*time.Second), now)
		if err != nil || locked2.Attempt != 2 {
			t.Fatalf("TryAcquireReadyLock 2: rec=%+v err=%v", locked2, err)
		}
		appBind, err := store.BindAppSession(ctx, reqID, "user-sl", "dev-1", "app-2", 2, now.Add(45*time.Second), now)
		if err != nil || appBind.HostConnID != "host-c1" || len(appBind.HostNonce) != 32 || appBind.HostNonce[0] != 0x11 {
			t.Fatalf("BindAppSession 2: res=%+v err=%v", appBind, err)
		}
		// Renew lease out to now+90s; check ReleaseExpiredAttemptLease at now+50s is a no-op!
		_, renewed, err := store.RenewAppLease(ctx, reqID, "app-2", 2, now.Add(90*time.Second), now.Add(45*time.Second))
		if err != nil || !renewed {
			t.Fatalf("RenewAppLease: renewed=%v err=%v", renewed, err)
		}
		_, expiredEarly, err := store.ReleaseExpiredAttemptLease(ctx, reqID, 2, now.Add(50*time.Second))
		if err != nil || expiredEarly {
			t.Fatalf("ReleaseExpiredAttemptLease early: expired=%v err=%v", expiredEarly, err)
		}
		// At now+90s lease expires; bindings (host_conn_id, app_conn_id, app_attempt) preserved!
		metaAfterExp, expiredOnTime, err := store.ReleaseExpiredAttemptLease(ctx, reqID, 2, now.Add(90*time.Second))
		if err != nil || !expiredOnTime || metaAfterExp.Record.State != pb.RequestState_REQUEST_STATE_PENDING ||
			metaAfterExp.HostConnID != "host-c1" || metaAfterExp.AppConnID != "app-2" || metaAfterExp.AppAttempt != 2 {
			t.Fatalf("ReleaseExpiredAttemptLease on time: expired=%v meta=%+v err=%v", expiredOnTime, metaAfterExp, err)
		}

		// Delivery mutations + Snooze returns wasMobileEscalated=true.
		if ok, err := store.MarkRequestMacNotified(ctx, reqID, now.Unix()); err != nil || !ok {
			t.Fatalf("MarkRequestMacNotified: ok=%v err=%v", ok, err)
		}
		if ok, err := store.MarkRequestMacAcked(ctx, "user-sl", reqID); err != nil || !ok {
			t.Fatalf("MarkRequestMacAcked: ok=%v err=%v", ok, err)
		}
		if ok, err := store.SetRequestMacGrace(ctx, "user-sl", reqID, now.Add(45*time.Second).Unix(), now.Unix()); err != nil || !ok {
			t.Fatalf("SetRequestMacGrace: ok=%v err=%v", ok, err)
		}
		// Save the push result and read back what a polling host sees.
		save := func(m *RequestMeta, wantUndeliverable bool) {
			t.Helper()
			if ok, err := store.SaveDeliveryAttempt(ctx, m); err != nil || !ok {
				t.Fatalf("SaveDeliveryAttempt: ok=%v err=%v", ok, err)
			}
			if rec, err := store.GetRequest(ctx, reqID, now); err != nil || rec.Undeliverable != wantUndeliverable {
				t.Fatalf("delivery outcome: rec=%v err=%v", rec, err)
			}
		}
		restart := func(observed *RequestMeta, want bool) {
			t.Helper()
			if ok, err := store.RestartRequestDelivery(ctx, observed); err != nil || ok != want {
				t.Fatalf("restart after %+v: ok=%v want=%v err=%v", observed, ok, want, err)
			}
		}
		snooze := func() {
			t.Helper()
			rec, hadAlerts, err := store.SnoozeRequest(ctx, "user-sl", reqID, now.Add(5*time.Minute), now.Add(10*time.Minute), now)
			if err != nil || !hadAlerts || rec.State != pb.RequestState_REQUEST_STATE_SNOOZED || rec.Undeliverable {
				t.Fatalf("SnoozeRequest: rec=%+v hadAlerts=%v err=%v", rec, hadAlerts, err)
			}
			if _, err := store.ResumeSnoozedRequest(ctx, reqID, now.Add(5*time.Minute)); err != nil {
				t.Fatal(err)
			}
		}
		failed := &RequestMeta{Record: &pb.AuthRequestRecord{Id: reqID, Undeliverable: true}, MobileEscalated: true}
		alerted := &RequestMeta{Record: &pb.AuthRequestRecord{Id: reqID}, MobileEscalated: true}
		save(failed, false) // A Mac ack overrides a concurrent failed push.
		restart(failed, false)
		restart(alerted, false)
		snooze()
		failed.MobileEscalated = false
		save(failed, true)
		restart(failed, true)
		restart(failed, false)
		alerted.AlertedDevices, alerted.RejectedPushes = []string{"new"}, []string{"bad"}
		save(alerted, false)
		restart(failed, false)
		restart(&RequestMeta{Record: alerted.Record, AlertedDevices: []string{"old"}}, false)
		restart(alerted, true)
		if meta, err := store.GetRequestMeta(ctx, reqID); err != nil || meta.Record.Undeliverable || meta.MobileEscalated || len(meta.AlertedDevices)+len(meta.RejectedPushes) != 0 {
			t.Fatalf("expected a fresh delivery cycle, got %+v err=%v", meta, err)
		}
		alerted.MobileEscalated = false
		save(alerted, false)
		snooze() // Also clear alerts from an unfinished cycle.

		// Complete attempt 3 preserves host_conn_id/app_conn_id/app_attempt; stale UnbindAppSession(app-2, 2) cannot touch attempt 3;
		// UnbindHostSession on terminal does NOT clear host_conn_id!
		locked3, err := store.TryAcquireReadyLock(ctx, "user-sl", reqID, "dev-1", now.Add(30*time.Second), now)
		if err != nil || locked3.Attempt != 3 {
			t.Fatalf("TryAcquireReadyLock 3: rec=%+v err=%v", locked3, err)
		}
		if _, err := store.BindAppSession(ctx, reqID, "user-sl", "dev-1", "app-3", 3, now.Add(45*time.Second), now); err != nil {
			t.Fatalf("BindAppSession 3: %v", err)
		}
		staleUnbind, err := store.UnbindAppSession(ctx, reqID, "app-2", 2, now)
		if err != nil || staleUnbind.Unbound || staleUnbind.ReleasedAttempt != 0 {
			t.Fatalf("stale UnbindAppSession must not touch attempt 3: res=%+v err=%v", staleUnbind, err)
		}
		if _, err := store.CompleteRequest(ctx, reqID, 3, now); err != nil {
			t.Fatalf("CompleteRequest 3: %v", err)
		}
		metaDone, err := store.GetRequestMeta(ctx, reqID)
		if err != nil || metaDone.HostConnID != "host-c1" || metaDone.AppConnID != "app-3" || metaDone.AppAttempt != 3 {
			t.Fatalf("CompleteRequest must preserve bindings: meta=%+v err=%v", metaDone, err)
		}
		unbindHostTerm, err := store.UnbindHostSession(ctx, reqID, "host-c1", now)
		if err != nil || unbindHostTerm.Unbound || unbindHostTerm.Meta.HostConnID != "host-c1" {
			t.Fatalf("UnbindHostSession on terminal must preserve host_conn_id: res=%+v err=%v", unbindHostTerm, err)
		}
		// Binding host on terminal returns WasTerminal=true.
		bindTerm, err := store.BindHostSession(ctx, reqID, "host-sl", "host-c2", nonce2, now)
		if err != nil || !bindTerm.WasTerminal {
			t.Fatalf("BindHostSession on terminal must return WasTerminal: res=%+v err=%v", bindTerm, err)
		}
	})
}

func TestDynamoDBStoreAtomicNotificationRetryAndAtomicDeleteAccount(t *testing.T) {
	store, ddb := newTestDDBStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	tok, hash, _ := e2ee.GenerateOpaqueToken()
	uid, _, _, _, err := store.SignInWithApple(ctx, "sub-atomic-retry", "iPhone", pb.DevicePlatform_DEVICE_PLATFORM_IOS, tok, hash, now)
	if err != nil {
		t.Fatalf("SignInWithApple: %v", err)
	}
	t1 := now.Add(24 * time.Hour)
	if _, err := store.VerifyOrRestoreEntitlement(ctx, uid, "tx-atomic-1", uid, t1, false, now, false, now); err != nil {
		t.Fatalf("VerifyOrRestoreEntitlement: %v", err)
	}

	// 1. Transient DynamoDB failure during ApplyEntitlementUpdate must NOT commit NOTIF#<uuid>;
	// retrying with the exact same notificationUUID succeeds!
	t2 := now.Add(60 * 24 * time.Hour)
	ddb.mu.Lock()
	ddb.failNextTransact = errors.New("transient ddb failure")
	ddb.mu.Unlock()
	if _, err := store.ApplyEntitlementUpdate(ctx, "", "tx-atomic-1", t2, false, now.Add(time.Minute), 0, "notif-transient-retry", now); err == nil {
		t.Fatal("expected transient error on ApplyEntitlementUpdate")
	}
	if ddb.getRawItem(notifPK("notif-transient-retry"), metaSK()) != nil {
		t.Fatal("NOTIF# must NOT be committed when ApplyEntitlementUpdate fails transiently")
	}
	entAfterRetry, err := store.ApplyEntitlementUpdate(ctx, "", "tx-atomic-1", t2, false, now.Add(time.Minute), 0, "notif-transient-retry", now)
	if err != nil || !entAfterRetry.Active || entAfterRetry.EntitledUntil != t2.Unix() {
		t.Fatalf("expected retry with same notificationUUID to succeed, got ent=%+v err=%v", entAfterRetry, err)
	}
	// Replaying the same notificationUUID with a REFUND is now deduplicated idempotently.
	dupAfterSuccess, err := store.ApplyEntitlementUpdate(ctx, "", "tx-atomic-1", t2, true, now.Add(2*time.Minute), 0, "notif-transient-retry", now)
	if err != nil || !dupAfterSuccess.Active || dupAfterSuccess.EntitledUntil != t2.Unix() {
		t.Fatalf("expected duplicate notificationUUID ignored after commit, got ent=%+v err=%v", dupAfterSuccess, err)
	}

	// 2. Transient TransactWriteItems failure in DeleteAccount keeps ACCOUNT and APPLE_SUB intact atomically;
	// retrying DeleteAccount deletes both together!
	ddb.mu.Lock()
	ddb.failNextTransact = errors.New("transient delete failure")
	ddb.mu.Unlock()
	if err := store.DeleteAccount(ctx, uid); err == nil {
		t.Fatal("expected transient error on DeleteAccount")
	}
	if _, err := store.GetAccount(ctx, uid); err != nil {
		t.Fatalf("expected ACCOUNT preserved on failed atomic DeleteAccount, got %v", err)
	}
	if ddb.getRawItem(appleSubPK("sub-atomic-retry"), metaSK()) == nil {
		t.Fatal("expected APPLE_SUB preserved on failed atomic DeleteAccount")
	}

	if err := store.DeleteAccount(ctx, uid); err != nil {
		t.Fatalf("retry DeleteAccount: %v", err)
	}
	if _, err := store.GetAccount(ctx, uid); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after DeleteAccount, got %v", err)
	}
	if ddb.getRawItem(appleSubPK("sub-atomic-retry"), metaSK()) != nil {
		t.Fatal("expected APPLE_SUB deleted atomically with ACCOUNT")
	}
}

func TestDynamoDBStoreStrongConsistencyUnderSimulatedGSILag(t *testing.T) {
	store, ddb := newTestDDBStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	tok, hash, _ := e2ee.GenerateOpaqueToken()
	userID, dev, _, _, err := store.SignInWithApple(ctx, "sub-gsi-lag", "iPhone", pb.DevicePlatform_DEVICE_PLATFORM_IOS, tok, hash, now)
	if err != nil {
		t.Fatalf("SignInWithApple: %v", err)
	}

	_, pollHash, _ := e2ee.GenerateOpaqueToken()
	_, hostTokHash, _ := e2ee.GenerateOpaqueToken()
	if err := store.CreatePairingSession(ctx, &PairingSession{
		LookupID:         "pair-lag",
		HostEphemeralPub: []byte("pub-1234567890123456789012345678"),
		PubMAC:           []byte("mac-1234567890123456789012345678"),
		HostName:         "lag-host",
		PollTokenHash:    pollHash,
		ExpiresAt:        now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreatePairingSession: %v", err)
	}
	if err := store.ApprovePairingSession(ctx, "pair-lag", &StoredHost{
		ID:        "host-lag-1",
		UserID:    userID,
		Name:      "lag-host",
		CreatedAt: now,
	}, hostTokHash, []byte("enc"), []byte("ct"), now); err != nil {
		t.Fatalf("ApprovePairingSession: %v", err)
	}

	// Enable simulated GSI lag: GSIs are now frozen at their pre-request snapshot!
	ddb.setGSILag(true)

	// 1. CreateRequest & ListActiveRequests MUST reflect created and completed requests with zero GSI lag!
	const reqLagID = "req_aaaaaaaa00000000aaaaaaaa00000001"
	if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
		Id:         reqLagID,
		UserId:     userID,
		HostId:     "host-lag-1",
		State:      pb.RequestState_REQUEST_STATE_PENDING,
		CreatedAt:  now.Unix(),
		TriggerAt:  now.Unix(),
		EscalateAt: now.Add(5 * time.Minute).Unix(),
		ExpiresAt:  now.Add(24 * time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("CreateRequest under GSI lag: %v", err)
	}
	active, err := store.ListActiveRequests(ctx, userID, now)
	if err != nil || len(active) != 1 || active[0].Id != reqLagID {
		t.Fatalf("expected ListActiveRequests to see %s despite stale GSIs, got active=%+v err=%v", reqLagID, active, err)
	}

	// Freeze GSIs AFTER reqLagID was indexed, then complete reqLagID -> ListActiveRequests MUST NOT return it!
	ddb.setGSILag(true)
	locked, err := store.TryAcquireReadyLock(ctx, userID, reqLagID, dev.Id, now.Add(30*time.Second), now)
	if err != nil {
		t.Fatalf("TryAcquireReadyLock: %v", err)
	}
	if _, err := store.CompleteRequest(ctx, reqLagID, locked.Attempt, now); err != nil {
		t.Fatalf("CompleteRequest: %v", err)
	}
	activeAfter, err := store.ListActiveRequests(ctx, userID, now)
	if err != nil || len(activeAfter) != 0 {
		t.Fatalf("expected empty ListActiveRequests after completion despite stale GSI2, got active=%+v err=%v", activeAfter, err)
	}

	// 2. Multi-chain entitlement recomputation works under GSI1 lag.
	t1 := now.Add(10 * 24 * time.Hour)
	t2 := now.Add(30 * 24 * time.Hour)
	if _, err := store.VerifyOrRestoreEntitlement(ctx, userID, "tx-lag-1", userID, t1, false, now, false, now); err != nil {
		t.Fatalf("verify tx-lag-1: %v", err)
	}
	if _, err := store.VerifyOrRestoreEntitlement(ctx, userID, "tx-lag-2", userID, t2, false, now, false, now); err != nil {
		t.Fatalf("verify tx-lag-2: %v", err)
	}
	entAfterRefund, err := store.ApplyEntitlementUpdate(ctx, userID, "tx-lag-1", t1, true, now.Add(time.Minute), 0, "", now)
	if err != nil || !entAfterRefund.Active || entAfterRefund.EntitledUntil != t2.Unix() {
		t.Fatalf("expected tx-lag-2 (%d) preserved under GSI1 lag, got %+v err=%v", t2.Unix(), entAfterRefund, err)
	}

	// 3. RevokeDeviceOrHost immediately invalidates LookupToken even if GSI1 lag prevents token sweep!
	// Snapshot GSI1 with no tokens / stale GSI1, then revoke device.
	ddb.setGSILag(false)
	// Simulate GSI1 missing the token by freezing an empty GSI snapshot before creating a new device.
	ddb.setGSILag(true)
	_, dev2Hash, _ := e2ee.GenerateOpaqueToken()
	if err := store.CreateDevice(ctx, &StoredDevice{
		ID:        "dev-lag-2",
		UserID:    userID,
		Name:      "iPad",
		Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IPADOS,
		CreatedAt: now,
	}, dev2Hash); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}
	if _, err := store.RevokeDeviceOrHost(ctx, userID, "dev-lag-2"); err != nil {
		t.Fatalf("RevokeDeviceOrHost: %v", err)
	}
	if _, err := store.LookupToken(ctx, dev2Hash); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected LookupToken ErrUnauthorized immediately after RevokeDeviceOrHost even with stale GSI1, got %v", err)
	}

	// 3b. Revoke host under GSI1 lag, then re-pair the SAME host_id with a new token:
	// old revoked host token MUST remain rejected!
	_, pollRebindHash, _ := e2ee.GenerateOpaqueToken()
	_, hostRebindTok1, _ := e2ee.GenerateOpaqueToken()
	_, hostRebindTok2, _ := e2ee.GenerateOpaqueToken()
	if err := store.CreatePairingSession(ctx, &PairingSession{
		LookupID:         "pair-rebind-1",
		HostEphemeralPub: []byte("pub-1234567890123456789012345678"),
		PubMAC:           []byte("mac-1234567890123456789012345678"),
		HostName:         "rebind-host",
		PollTokenHash:    pollRebindHash,
		ExpiresAt:        now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreatePairingSession rebind 1: %v", err)
	}
	if err := store.ApprovePairingSession(ctx, "pair-rebind-1", &StoredHost{
		ID:        "host-rebind",
		UserID:    userID,
		Name:      "rebind-host",
		CreatedAt: now,
	}, hostRebindTok1, []byte("enc"), []byte("ct"), now); err != nil {
		t.Fatalf("ApprovePairingSession rebind 1: %v", err)
	}
	if _, err := store.RevokeDeviceOrHost(ctx, userID, "host-rebind"); err != nil {
		t.Fatalf("RevokeDeviceOrHost rebind: %v", err)
	}
	// Re-pair the exact same host-rebind ID with a fresh token while TOKEN#1 was not swept due to GSI1 lag.
	if err := store.CreatePairingSession(ctx, &PairingSession{
		LookupID:         "pair-rebind-2",
		HostEphemeralPub: []byte("pub-1234567890123456789012345678"),
		PubMAC:           []byte("mac-1234567890123456789012345678"),
		HostName:         "rebind-host",
		PollTokenHash:    pollRebindHash,
		ExpiresAt:        now.Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("CreatePairingSession rebind 2: %v", err)
	}
	if err := store.ApprovePairingSession(ctx, "pair-rebind-2", &StoredHost{
		ID:        "host-rebind",
		UserID:    userID,
		Name:      "rebind-host",
		CreatedAt: now,
	}, hostRebindTok2, []byte("enc"), []byte("ct"), now); err != nil {
		t.Fatalf("ApprovePairingSession rebind 2: %v", err)
	}
	if _, err := store.LookupToken(ctx, hostRebindTok1); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked host token must NEVER become valid after re-pairing same host_id, got %v", err)
	}
	if p, err := store.LookupToken(ctx, hostRebindTok2); err != nil || p.HostID != "host-rebind" {
		t.Fatalf("expected new host token valid after re-pairing, got p=%+v err=%v", p, err)
	}

	// 4. DeleteAccount immediately invalidates host token even if GSI1 lag prevents sweeping TOKEN# item!
	if err := store.DeleteAccount(ctx, userID); err != nil {
		t.Fatalf("DeleteAccount under GSI lag: %v", err)
	}
	if _, err := store.LookupToken(ctx, hostTokHash); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected host token ErrUnauthorized immediately after DeleteAccount even with stale GSI1, got %v", err)
	}
	// Retry DeleteAccount once GSIs catch up so any remaining stale TOKEN# items are cleaned up idempotently.
	ddb.setGSILag(false)
	if err := store.DeleteAccount(ctx, userID); err != nil {
		t.Fatalf("retry DeleteAccount cleanup after ACCT# already gone: %v", err)
	}
	if err := store.DeleteAccount(ctx, userID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound once all user items are gone, got %v", err)
	}

	// Verify concurrent SignInWithApple token collision doesn't leave orphan accounts in DynamoDB.
	var wg sync.WaitGroup
	_, sharedHash, _ := e2ee.GenerateOpaqueToken()
	var successes, conflicts int
	var mu sync.Mutex
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, _, _, _, err := store.SignInWithApple(ctx, "sub-race-tok", "Phone", pb.DevicePlatform_DEVICE_PLATFORM_IOS, "tok-shared", sharedHash, now)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
			} else if errors.Is(err, ErrConflict) {
				conflicts++
			} else {
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if successes != 1 || conflicts != 3 {
		t.Fatalf("expected 1 success and 3 ErrConflict, got successes=%d conflicts=%d", successes, conflicts)
	}
}

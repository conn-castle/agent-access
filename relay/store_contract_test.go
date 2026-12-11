package relay

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/conn-castle/agent-access/internal/e2ee"
	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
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
		afterRefundA, err := store.ApplyEntitlementUpdate(ctx, "", "txA", tA, true, now.Add(time.Minute), now)
		if err != nil || !afterRefundA.Active || afterRefundA.EntitledUntil != tB.Unix() {
			t.Fatalf("refund on txA must preserve txB (%d), got %+v err=%v", tB.Unix(), afterRefundA, err)
		}
		chainA, err := store.GetEntitlementChain(ctx, "txA")
		if err != nil || !chainA.Revoked {
			t.Fatalf("expected txA chain marked revoked, got %+v err=%v", chainA, err)
		}

		// Pre-refund / out-of-order JWS (signedDate <= txA.LastSignedDate) MUST NOT reactivate txA!
		if _, err := store.ApplyEntitlementUpdate(ctx, "", "txA", tA, false, now, now); err != nil {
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

		// RecordNotificationUUID deduplicates atomically.
		first, err := store.RecordNotificationUUID(ctx, "notif-uuid-1", now.Add(24*time.Hour))
		if err != nil || !first {
			t.Fatalf("first RecordNotificationUUID: recorded=%v err=%v", first, err)
		}
		dup, err := store.RecordNotificationUUID(ctx, "notif-uuid-1", now.Add(24*time.Hour))
		if err != nil || dup {
			t.Fatalf("duplicate RecordNotificationUUID: recorded=%v err=%v", dup, err)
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

		claimed, err := store.TryClaimEntitlementRequery(ctx, "user-rq", tExp, now)
		if err != nil || !claimed {
			t.Fatalf("initial TryClaimEntitlementRequery: claimed=%v err=%v", claimed, err)
		}

		// Release claim on transient Apple failure enforces 10s retry backoff.
		if err := store.ReleaseEntitlementRequeryClaim(ctx, "user-rq", tExp, now); err != nil {
			t.Fatalf("ReleaseEntitlementRequeryClaim: %v", err)
		}
		withinBackoff, err := store.TryClaimEntitlementRequery(ctx, "user-rq", tExp, now.Add(5*time.Second))
		if err != nil || withinBackoff {
			t.Fatalf("expected claim blocked during 10s backoff, got claimed=%v err=%v", withinBackoff, err)
		}
		afterBackoff, err := store.TryClaimEntitlementRequery(ctx, "user-rq", tExp, now.Add(10*time.Second))
		if err != nil || !afterBackoff {
			t.Fatalf("expected claim allowed after 10s backoff, got claimed=%v err=%v", afterBackoff, err)
		}

		// Renewing entitlement to tNew clears claim; stale Release for tExp must NOT clear tNew's claim!
		tNew := now.Add(20 * time.Second)
		if _, err := store.ApplyEntitlementUpdate(ctx, "user-rq", "tx-rq", tNew, false, now.Add(11*time.Second), now.Add(11*time.Second)); err != nil {
			t.Fatalf("ApplyEntitlementUpdate tNew: %v", err)
		}
		afterNewExp := tNew.Add(time.Second)
		claimedNew, err := store.TryClaimEntitlementRequery(ctx, "user-rq", tNew, afterNewExp)
		if err != nil || !claimedNew {
			t.Fatalf("TryClaimEntitlementRequery tNew: claimed=%v err=%v", claimedNew, err)
		}
		// Stale release targeting tExp must be ignored!
		if err := store.ReleaseEntitlementRequeryClaim(ctx, "user-rq", tExp, afterNewExp); err != nil {
			t.Fatalf("stale ReleaseEntitlementRequeryClaim: %v", err)
		}
		reclaimedNew, err := store.TryClaimEntitlementRequery(ctx, "user-rq", tNew, afterNewExp.Add(15*time.Second))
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
			APNSToken: "tok-v2",
			CreatedAt: now,
		}, devHash); err != nil {
			t.Fatalf("CreateDevice: %v", err)
		}

		// Clearing with stale token must NOT remove tok-v2.
		if err := store.ClearDeviceAPNsToken(ctx, "dev-c-1", "tok-v1"); err != nil {
			t.Fatalf("ClearDeviceAPNsToken stale: %v", err)
		}
		devs, _, _ := store.ListDevicesAndHosts(ctx, "user-req-c")
		if len(devs) != 1 || devs[0].APNSToken != "tok-v2" {
			t.Fatalf("expected tok-v2 preserved on stale clear, got %+v", devs)
		}
		if err := store.ClearDeviceAPNsToken(ctx, "dev-c-1", "tok-v2"); err != nil {
			t.Fatalf("ClearDeviceAPNsToken current: %v", err)
		}
		devs, _, _ = store.ListDevicesAndHosts(ctx, "user-req-c")
		if devs[0].APNSToken != "" {
			t.Fatalf("expected empty APNSToken, got %q", devs[0].APNSToken)
		}

		// Request active-list transitions: Create -> ListActiveRequests -> Deny/Cancel/Complete/Expire removes from active list.
		for _, tc := range []struct {
			id         string
			transition func(id string) error
		}{
			{
				id: "req-c-complete",
				transition: func(id string) error {
					locked, err := store.TryAcquireReadyLock(ctx, "user-req-c", id, "dev-c-1", now)
					if err != nil {
						return err
					}
					_, err = store.CompleteRequest(ctx, id, locked.Attempt, now)
					return err
				},
			},
			{
				id: "req-c-deny",
				transition: func(id string) error {
					_, err := store.DenyRequest(ctx, "user-req-c", id, now)
					return err
				},
			},
			{
				id: "req-c-cancel",
				transition: func(id string) error {
					_, err := store.CancelRequest(ctx, "user-req-c", "host-c-1", id, now)
					return err
				},
			},
			{
				id: "req-c-expire",
				transition: func(id string) error {
					_, err := store.ExpireRequest(ctx, id, now.Add(2*time.Hour))
					return err
				},
			},
		} {
			if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
				Id:         tc.id,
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
		}
	})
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
	if err := store.CreateRequest(ctx, &pb.AuthRequestRecord{
		Id:         "req-lag-1",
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
	if err != nil || len(active) != 1 || active[0].Id != "req-lag-1" {
		t.Fatalf("expected ListActiveRequests to see req-lag-1 despite stale GSIs, got active=%+v err=%v", active, err)
	}

	// Freeze GSIs AFTER req-lag-1 was indexed in GSI2, then complete req-lag-1 -> ListActiveRequests MUST NOT return it!
	ddb.setGSILag(true)
	locked, err := store.TryAcquireReadyLock(ctx, userID, "req-lag-1", dev.Id, now)
	if err != nil {
		t.Fatalf("TryAcquireReadyLock: %v", err)
	}
	if _, err := store.CompleteRequest(ctx, "req-lag-1", locked.Attempt, now); err != nil {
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
	entAfterRefund, err := store.ApplyEntitlementUpdate(ctx, userID, "tx-lag-1", t1, true, now.Add(time.Minute), now)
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

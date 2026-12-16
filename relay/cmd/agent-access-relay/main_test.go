package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/conn-castle/agent-access/protocol/gen/go/agentaccessv1"
	"github.com/conn-castle/agent-access/relay"
)

func mapEnv(values map[string]string) func(string) string {
	return func(k string) string {
		return values[k]
	}
}

func generateTestP8PEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}))
}

func TestValidateProductionGuard(t *testing.T) {
	cases := []struct {
		name    string
		devAuth bool
		env     map[string]string
		wantErr bool
	}{
		{
			name:    "dev_auth_false_allows_production_and_table",
			devAuth: false,
			env: map[string]string{
				"RELAY_ENV":            "production",
				"AGENT_ACCESS_ENV":     "production",
				"NODE_ENV":             "production",
				"RELAY_DYNAMODB_TABLE": "AgentAccessStack-RelayTable",
			},
			wantErr: false,
		},
		{
			name:    "dev_auth_true_allowed_in_empty_env",
			devAuth: true,
			env:     map[string]string{},
			wantErr: false,
		},
		{
			name:    "dev_auth_true_allowed_in_development_env",
			devAuth: true,
			env: map[string]string{
				"RELAY_ENV":        "development",
				"AGENT_ACCESS_ENV": "local",
				"NODE_ENV":         "test",
			},
			wantErr: false,
		},
		{
			name:    "dev_auth_true_rejected_when_RELAY_ENV_production",
			devAuth: true,
			env: map[string]string{
				"RELAY_ENV": "production",
			},
			wantErr: true,
		},
		{
			name:    "dev_auth_true_rejected_when_RELAY_ENV_case_insensitive_production",
			devAuth: true,
			env: map[string]string{
				"RELAY_ENV": " Production ",
			},
			wantErr: true,
		},
		{
			name:    "dev_auth_true_rejected_when_AGENT_ACCESS_ENV_production",
			devAuth: true,
			env: map[string]string{
				"AGENT_ACCESS_ENV": "PRODUCTION",
			},
			wantErr: true,
		},
		{
			name:    "dev_auth_true_rejected_when_NODE_ENV_production",
			devAuth: true,
			env: map[string]string{
				"NODE_ENV": "production",
			},
			wantErr: true,
		},
		{
			name:    "dev_auth_true_rejected_when_RELAY_DYNAMODB_TABLE_set",
			devAuth: true,
			env: map[string]string{
				"RELAY_DYNAMODB_TABLE": "AgentAccessRelayTable",
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateProductionGuard(tc.devAuth, mapEnv(tc.env))
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestBuildRelayRuntime(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	p8 := generateTestP8PEM(t)

	validProdEnv := func() map[string]string {
		return map[string]string{
			"RELAY_ENV":               "production",
			"RELAY_DYNAMODB_TABLE":    "AgentAccessRelayTable",
			"APPLE_BUNDLE_ID":         "com.conncastle.agentaccess",
			"APPLE_TEAM_ID":           "TEAM123456",
			"APPLE_PRODUCT_ID":        "dev.agentaccess.pro.custom",
			"SIWA_KEY_ID":             "SIWAKEY1",
			"SIWA_PRIVATE_KEY_P8":     p8,
			"APPSTORE_ISSUER_ID":      "11111111-2222-3333-4444-555555555555",
			"APPSTORE_KEY_ID":         "ASKEY1",
			"APPSTORE_PRIVATE_KEY_P8": p8,
			"APNS_KEY_ID":             "APNSKEY1",
			"APNS_PRIVATE_KEY_P8":     strings.ReplaceAll(p8, "\n", `\n`),
			"APNS_USE_SANDBOX":        "false",
		}
	}

	t.Run("local_dev_defaults_to_memory_store", func(t *testing.T) {
		rt, err := buildRelayRuntime(context.Background(), true, mapEnv(nil), logger, nil)
		if err != nil {
			t.Fatalf("buildRelayRuntime: %v", err)
		}
		if _, ok := rt.store.(*relay.MemoryStore); !ok {
			t.Fatalf("expected *relay.MemoryStore, got %T", rt.store)
		}
		if !rt.cfg.EnableDevAuth {
			t.Fatal("expected EnableDevAuth=true")
		}
		if rt.cfg.AppleAuthVerifier != nil || rt.cfg.AppStoreVerifier != nil || rt.notifier != nil {
			t.Fatal("expected real verifiers and notifier nil when env vars unset")
		}
	})

	t.Run("version_reports_configured_revision", func(t *testing.T) {
		t.Setenv("RELEASE_REVISION", "ambient")
		env := mapEnv(map[string]string{"RELEASE_REVISION": " deployed ", "LATEST_CLI_VERSION": "0.2.0"})
		rt, err := buildRelayRuntime(t.Context(), true, env, logger, nil)
		if err != nil {
			t.Fatal(err)
		}
		server := relay.NewServer(rt.store, nil, nil, logger, rt.cfg)
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/cli/version", nil))
		var body struct{ Revision string }
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK || body.Revision != "deployed" {
			t.Fatalf("version response %d: %s", rec.Code, rec.Body)
		}
	})

	t.Run("production_rejects_dev_auth", func(t *testing.T) {
		env := validProdEnv()
		_, err := buildRelayRuntime(context.Background(), true, mapEnv(env), logger, func(_ context.Context, _ string) (relay.Store, error) {
			return relay.NewMemoryStore(), nil
		})
		if err == nil {
			t.Fatal("expected error when devAuth=true in production")
		}
	})

	t.Run("production_fails_loudly_for_each_missing_required_var", func(t *testing.T) {
		required := []string{
			"RELAY_DYNAMODB_TABLE",
			"APPLE_BUNDLE_ID",
			"APPLE_TEAM_ID",
			"SIWA_KEY_ID",
			"SIWA_PRIVATE_KEY_P8",
			"APPSTORE_ISSUER_ID",
			"APPSTORE_KEY_ID",
			"APPSTORE_PRIVATE_KEY_P8",
			"APNS_KEY_ID",
			"APNS_PRIVATE_KEY_P8",
		}
		for _, missingKey := range required {
			env := validProdEnv()
			delete(env, missingKey)
			_, err := buildRelayRuntime(context.Background(), false, mapEnv(env), logger, func(_ context.Context, _ string) (relay.Store, error) {
				return relay.NewMemoryStore(), nil
			})
			if err == nil || !strings.Contains(err.Error(), missingKey) {
				t.Fatalf("missing %s: expected error mentioning %s, got %v", missingKey, missingKey, err)
			}
		}
	})

	t.Run("production_fails_on_invalid_pem_or_bool_or_store_error", func(t *testing.T) {
		env := validProdEnv()
		env["APNS_USE_SANDBOX"] = "not-a-bool"
		if _, err := buildRelayRuntime(context.Background(), false, mapEnv(env), logger, nil); err == nil {
			t.Fatal("expected error for invalid APNS_USE_SANDBOX")
		}

		env = validProdEnv()
		env["SIWA_PRIVATE_KEY_P8"] = "not-a-pem"
		if _, err := buildRelayRuntime(context.Background(), false, mapEnv(env), logger, func(_ context.Context, _ string) (relay.Store, error) {
			return relay.NewMemoryStore(), nil
		}); err == nil {
			t.Fatal("expected error for invalid SIWA_PRIVATE_KEY_P8")
		}

		env = validProdEnv()
		if _, err := buildRelayRuntime(context.Background(), false, mapEnv(env), logger, func(_ context.Context, _ string) (relay.Store, error) {
			return nil, errors.New("ddb init boom")
		}); err == nil {
			t.Fatal("expected error when ddbFactory fails")
		}
	})

	t.Run("production_wires_dynamodb_verifiers_apns_and_product_id", func(t *testing.T) {
		env := validProdEnv()
		var gotTable string
		fakeStore := relay.NewMemoryStore()
		rt, err := buildRelayRuntime(context.Background(), false, mapEnv(env), logger, func(_ context.Context, tableName string) (relay.Store, error) {
			gotTable = tableName
			return fakeStore, nil
		})
		if err != nil {
			t.Fatalf("buildRelayRuntime: %v", err)
		}
		if gotTable != "AgentAccessRelayTable" {
			t.Fatalf("expected table AgentAccessRelayTable, got %q", gotTable)
		}
		if rt.store != fakeStore {
			t.Fatalf("expected store from ddbFactory")
		}
		if !rt.cfg.RequireSealedReader || !rt.isProd || rt.ddbTable != "AgentAccessRelayTable" {
			t.Fatalf("unexpected runtime flags: isProd=%v ddbTable=%q", rt.isProd, rt.ddbTable)
		}
		if rt.cfg.ExpectedProductID != "dev.agentaccess.pro.custom" {
			t.Fatalf("expected custom product id, got %q", rt.cfg.ExpectedProductID)
		}
		if _, ok := rt.cfg.AppleAuthVerifier.(*relay.RealAppleAuthVerifier); !ok {
			t.Fatalf("expected *relay.RealAppleAuthVerifier, got %T", rt.cfg.AppleAuthVerifier)
		}
		if _, ok := rt.cfg.AppStoreVerifier.(*relay.RealAppStoreVerifier); !ok {
			t.Fatalf("expected *relay.RealAppStoreVerifier, got %T", rt.cfg.AppStoreVerifier)
		}
		if _, ok := rt.notifier.(*relay.APNsNotifier); !ok {
			t.Fatalf("expected *relay.APNsNotifier, got %T", rt.notifier)
		}
	})

	t.Run("production_detected_across_env_keys", func(t *testing.T) {
		for _, envKey := range []string{"RELAY_ENV", "AGENT_ACCESS_ENV", "NODE_ENV"} {
			env := validProdEnv()
			delete(env, "RELAY_ENV")
			env[envKey] = "production"
			rt, err := buildRelayRuntime(context.Background(), false, mapEnv(env), logger, func(_ context.Context, _ string) (relay.Store, error) {
				return relay.NewMemoryStore(), nil
			})
			if err != nil {
				t.Fatalf("%s=production: buildRelayRuntime error: %v", envKey, err)
			}
			if !rt.isProd {
				t.Fatalf("%s=production: expected isProd=true", envKey)
			}
		}
	})

	t.Run("on_unregistered_clears_device_apns_token", func(t *testing.T) {
		store := relay.NewMemoryStore()
		ctx := context.Background()
		now := time.Now().UTC()
		if err := store.EnsureAccount(ctx, "user-apns", now.Add(time.Hour), now); err != nil {
			t.Fatalf("EnsureAccount: %v", err)
		}
		if err := store.CreateDevice(ctx, &relay.StoredDevice{
			ID:        "dev-ios-1",
			UserID:    "user-apns",
			Name:      "iPhone",
			Platform:  pb.DevicePlatform_DEVICE_PLATFORM_IOS,
			APNSToken: "stale-apns-tok",
			CreatedAt: now,
		}, []byte("01234567890123456789012345678901")); err != nil {
			t.Fatalf("CreateDevice: %v", err)
		}
		if err := store.UpdateDeviceAPNsToken(ctx, "user-apns", "dev-ios-1", "current-apns-tok", now.Add(time.Second)); err != nil {
			t.Fatalf("UpdateDeviceAPNsToken: %v", err)
		}

		cb := onUnregisteredDeviceToken(store, logger)
		devs, _, err := store.ListDevicesAndHosts(ctx, "user-apns")
		if err != nil || len(devs) != 1 {
			t.Fatalf("ListDevicesAndHosts: devs=%+v err=%v", devs, err)
		}
		curGen := devs[0].APNsGeneration
		updatedMS := devs[0].APNsUpdatedAt.UnixMilli()

		// Mismatched userID, token, generation, or older timestamp must NOT clear current token.
		cb(ctx, "other-user", "dev-ios-1", "current-apns-tok", curGen, updatedMS)
		cb(ctx, "user-apns", "dev-ios-1", "different-token", curGen, updatedMS)
		cb(ctx, "user-apns", "dev-ios-1", "current-apns-tok", curGen-1, updatedMS)
		cb(ctx, "user-apns", "dev-ios-1", "current-apns-tok", curGen, updatedMS-1)
		devs, _, err = store.ListDevicesAndHosts(ctx, "user-apns")
		if err != nil {
			t.Fatalf("ListDevicesAndHosts: %v", err)
		}
		if len(devs) != 1 || devs[0].APNSToken != "current-apns-tok" {
			t.Fatalf("expected APNSToken preserved on stale/mismatched 410, got %+v", devs)
		}

		// Matching userID, token, generation, and timestamp >= APNsUpdatedAt clears it.
		cb(ctx, "user-apns", "dev-ios-1", "current-apns-tok", curGen, updatedMS)
		devs, _, err = store.ListDevicesAndHosts(ctx, "user-apns")
		if err != nil {
			t.Fatalf("ListDevicesAndHosts: %v", err)
		}
		if len(devs) != 1 || devs[0].APNSToken != "" {
			t.Fatalf("expected cleared APNSToken, got %+v", devs)
		}
	})

	t.Run("resolve_listen_addr", func(t *testing.T) {
		if got := resolveListenAddr("127.0.0.1:8080", false, mapEnv(map[string]string{"PORT": "9090"})); got != ":9090" {
			t.Fatalf("expected :9090 from PORT, got %q", got)
		}
		if got := resolveListenAddr(":8080", true, mapEnv(map[string]string{"PORT": "9090"})); got != ":8080" {
			t.Fatalf("expected explicit flag :8080 to win over PORT, got %q", got)
		}
		if got := resolveListenAddr("127.0.0.1:8080", false, mapEnv(nil)); got != "127.0.0.1:8080" {
			t.Fatalf("expected default addr, got %q", got)
		}
	})

	t.Run("ws_keepalive_env_overrides_and_validation", func(t *testing.T) {
		ctx := context.Background()
		rt, err := buildRelayRuntime(ctx, true, mapEnv(map[string]string{
			"RELAY_WS_KEEPALIVE_INTERVAL": "1s",
			"RELAY_WS_KEEPALIVE_TIMEOUT":  "5s",
		}), logger, nil)
		if err != nil {
			t.Fatalf("expected valid ws keepalive env overrides to succeed, got %v", err)
		}
		if rt.cfg.WSKeepaliveInterval != time.Second {
			t.Fatalf("WSKeepaliveInterval = %v, want 1s", rt.cfg.WSKeepaliveInterval)
		}
		if rt.cfg.WSKeepaliveTimeout != 5*time.Second {
			t.Fatalf("WSKeepaliveTimeout = %v, want 5s", rt.cfg.WSKeepaliveTimeout)
		}

		for _, env := range []map[string]string{
			{"RELAY_WS_KEEPALIVE_INTERVAL": "bogus"},
			{"RELAY_WS_KEEPALIVE_INTERVAL": "0s"},
			{"RELAY_WS_KEEPALIVE_INTERVAL": "-1s"},
			{"RELAY_WS_KEEPALIVE_TIMEOUT": "not-a-duration"},
			{"RELAY_WS_KEEPALIVE_TIMEOUT": "0"},
			{"RELAY_WS_KEEPALIVE_TIMEOUT": "-500ms"},
		} {
			if _, err := buildRelayRuntime(ctx, true, mapEnv(env), logger, nil); err == nil {
				t.Fatalf("expected startup failure for invalid ws keepalive env %+v", env)
			}
		}
	})
}

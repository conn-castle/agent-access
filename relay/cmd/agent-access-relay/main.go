package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/conn-castle/agent-access/relay"
)

type relayRuntime struct {
	store    relay.Store
	notifier relay.Notifier
	cfg      relay.Config
	isProd   bool
	ddbTable string
}

func productionEnvKey(lookupEnv func(string) string) (string, bool) {
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	for _, key := range []string{"RELAY_ENV", "AGENT_ACCESS_ENV", "NODE_ENV"} {
		if strings.EqualFold(strings.TrimSpace(lookupEnv(key)), "production") {
			return key, true
		}
	}
	return "", false
}

func validateProductionGuard(devAuth bool, lookupEnv func(string) string) error {
	if !devAuth {
		return nil
	}
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	if key, isProd := productionEnvKey(lookupEnv); isProd {
		return fmt.Errorf("--dev-auth cannot be enabled when %s=production", key)
	}
	if strings.TrimSpace(lookupEnv("RELAY_DYNAMODB_TABLE")) != "" {
		return errors.New("--dev-auth cannot be enabled when RELAY_DYNAMODB_TABLE is set")
	}
	return nil
}

func normalizePEMEnv(raw string) []byte {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if !strings.Contains(trimmed, "\n") && strings.Contains(trimmed, `\n`) {
		trimmed = strings.ReplaceAll(trimmed, `\n`, "\n")
	}
	return []byte(trimmed)
}

func parseOptionalBoolEnv(key, raw string) (bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, nil
	}
	v, err := strconv.ParseBool(trimmed)
	if err != nil {
		return false, fmt.Errorf("invalid boolean for %s: %w", key, err)
	}
	return v, nil
}

func parseOptionalPositiveDurationEnv(key, raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid duration for %s: %w", key, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s must be > 0, got %s", key, d)
	}
	return d, nil
}

type storeFactory func(ctx context.Context, tableName string) (relay.Store, error)

func defaultDynamoStoreFactory(ctx context.Context, tableName string) (relay.Store, error) {
	awsCfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("load AWS SDK config: %w", err)
	}
	client := dynamodb.NewFromConfig(awsCfg)
	return relay.NewDynamoDBStore(client, tableName)
}

func onUnregisteredDeviceToken(store relay.Store, logger *slog.Logger) func(context.Context, string, string, string, uint64, int64) {
	return func(cbCtx context.Context, userID, deviceID, sentToken string, apnsGen uint64, apns410TimestampMs int64) {
		if clearErr := store.ClearDeviceAPNsToken(cbCtx, userID, deviceID, sentToken, apnsGen, apns410TimestampMs); clearErr != nil && logger != nil {
			logger.Warn("failed clearing unregistered apns token",
				slog.String("device_id", deviceID),
				slog.Any("error", clearErr),
			)
		}
	}
}

func buildRelayRuntime(
	ctx context.Context,
	devAuth bool,
	lookupEnv func(string) string,
	logger *slog.Logger,
	ddbFactory storeFactory,
) (*relayRuntime, error) {
	if lookupEnv == nil {
		lookupEnv = os.Getenv
	}
	if err := validateProductionGuard(devAuth, lookupEnv); err != nil {
		return nil, err
	}
	if ddbFactory == nil {
		ddbFactory = defaultDynamoStoreFactory
	}

	_, isProd := productionEnvKey(lookupEnv)
	tableName := strings.TrimSpace(lookupEnv("RELAY_DYNAMODB_TABLE"))

	bundleID := strings.TrimSpace(lookupEnv("APPLE_BUNDLE_ID"))
	teamID := strings.TrimSpace(lookupEnv("APPLE_TEAM_ID"))
	productID := strings.TrimSpace(lookupEnv("APPLE_PRODUCT_ID"))

	siwaKeyID := strings.TrimSpace(lookupEnv("SIWA_KEY_ID"))
	siwaPrivateKey := normalizePEMEnv(lookupEnv("SIWA_PRIVATE_KEY_P8"))

	appStoreIssuerID := strings.TrimSpace(lookupEnv("APPSTORE_ISSUER_ID"))
	appStoreKeyID := strings.TrimSpace(lookupEnv("APPSTORE_KEY_ID"))
	appStorePrivateKey := normalizePEMEnv(lookupEnv("APPSTORE_PRIVATE_KEY_P8"))

	apnsKeyID := strings.TrimSpace(lookupEnv("APNS_KEY_ID"))
	apnsPrivateKey := normalizePEMEnv(lookupEnv("APNS_PRIVATE_KEY_P8"))
	apnsUseSandbox, err := parseOptionalBoolEnv("APNS_USE_SANDBOX", lookupEnv("APNS_USE_SANDBOX"))
	if err != nil {
		return nil, err
	}

	if isProd {
		var missing []string
		for _, req := range []struct {
			name string
			val  string
		}{
			{"RELAY_DYNAMODB_TABLE", tableName},
			{"APPLE_BUNDLE_ID", bundleID},
			{"APPLE_TEAM_ID", teamID},
			{"SIWA_KEY_ID", siwaKeyID},
			{"SIWA_PRIVATE_KEY_P8", string(siwaPrivateKey)},
			{"APPSTORE_ISSUER_ID", appStoreIssuerID},
			{"APPSTORE_KEY_ID", appStoreKeyID},
			{"APPSTORE_PRIVATE_KEY_P8", string(appStorePrivateKey)},
			{"APNS_KEY_ID", apnsKeyID},
			{"APNS_PRIVATE_KEY_P8", string(apnsPrivateKey)},
		} {
			if strings.TrimSpace(req.val) == "" {
				missing = append(missing, req.name)
			}
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("missing required production configuration: %s", strings.Join(missing, ", "))
		}
	}

	var store relay.Store
	if tableName != "" {
		store, err = ddbFactory(ctx, tableName)
		if err != nil {
			return nil, fmt.Errorf("initialize dynamodb store: %w", err)
		}
	} else {
		store = relay.NewMemoryStore()
	}

	cfg := relay.DefaultConfig()
	cfg.EnableDevAuth = devAuth
	cfg.RequireSealedReader = true
	if wsKeepaliveInterval, err := parseOptionalPositiveDurationEnv("RELAY_WS_KEEPALIVE_INTERVAL", lookupEnv("RELAY_WS_KEEPALIVE_INTERVAL")); err != nil {
		return nil, err
	} else if wsKeepaliveInterval > 0 {
		cfg.WSKeepaliveInterval = wsKeepaliveInterval
	}
	if wsKeepaliveTimeout, err := parseOptionalPositiveDurationEnv("RELAY_WS_KEEPALIVE_TIMEOUT", lookupEnv("RELAY_WS_KEEPALIVE_TIMEOUT")); err != nil {
		return nil, err
	} else if wsKeepaliveTimeout > 0 {
		cfg.WSKeepaliveTimeout = wsKeepaliveTimeout
	}
	if productID != "" {
		cfg.ExpectedProductID = productID
	}
	cfg.ReleaseRevision = strings.TrimSpace(lookupEnv("RELEASE_REVISION"))
	cfg.MinCLIVersion = strings.TrimSpace(lookupEnv("MIN_CLI_VERSION"))
	cfg.LatestCLIVersion = strings.TrimSpace(lookupEnv("LATEST_CLI_VERSION"))
	if relURL := strings.TrimSpace(lookupEnv("CLI_RELEASES_LATEST_URL")); relURL != "" {
		cfg.CLIReleasesLatestURL = relURL
	} else if !devAuth {
		cfg.CLIReleasesLatestURL = relay.DefaultCLIReleasesLatestURL
	}

	if bundleID != "" && (isProd || (teamID != "" && siwaKeyID != "" && len(siwaPrivateKey) > 0)) {
		verifier, err := relay.NewRealAppleAuthVerifier(relay.AppleAuthConfig{
			ClientID:      bundleID,
			TeamID:        teamID,
			KeyID:         siwaKeyID,
			PrivateKeyPEM: siwaPrivateKey,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize apple auth verifier: %w", err)
		}
		cfg.AppleAuthVerifier = verifier
	}

	if bundleID != "" && (isProd || (appStoreIssuerID != "" && appStoreKeyID != "" && len(appStorePrivateKey) > 0)) {
		verifier, err := relay.NewRealAppStoreVerifier(relay.AppStoreConfig{
			BundleID:      bundleID,
			IssuerID:      appStoreIssuerID,
			KeyID:         appStoreKeyID,
			PrivateKeyPEM: appStorePrivateKey,
		})
		if err != nil {
			return nil, fmt.Errorf("initialize app store verifier: %w", err)
		}
		cfg.AppStoreVerifier = verifier
	}

	var notifier relay.Notifier
	if bundleID != "" && teamID != "" && apnsKeyID != "" && len(apnsPrivateKey) > 0 {
		apnsNotifier, err := relay.NewAPNsNotifier(relay.APNsConfig{
			Topic:          bundleID,
			TeamID:         teamID,
			KeyID:          apnsKeyID,
			PrivateKeyPEM:  apnsPrivateKey,
			UseSandbox:     apnsUseSandbox,
			Logger:         logger,
			OnUnregistered: onUnregisteredDeviceToken(store, logger),
		})
		if err != nil {
			return nil, fmt.Errorf("initialize apns notifier: %w", err)
		}
		notifier = apnsNotifier
	}

	return &relayRuntime{
		store:    store,
		notifier: notifier,
		cfg:      cfg,
		isProd:   isProd,
		ddbTable: tableName,
	}, nil
}

func resolveListenAddr(flagAddr string, addrExplicit bool, lookupEnv func(string) string) string {
	if addrExplicit {
		return flagAddr
	}
	if lookupEnv != nil {
		if port := strings.TrimSpace(lookupEnv("PORT")); port != "" {
			if strings.HasPrefix(port, ":") {
				return port
			}
			return ":" + port
		}
	}
	return flagAddr
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	devAuth := flag.Bool("dev-auth", false, "enable local dev auth endpoints (/v1/dev/session, unverified Apple/App Store dev tokens, and DELETE /v1/account)")
	flag.Parse()

	addrExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "addr" {
			addrExplicit = true
		}
	})

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	rt, err := buildRelayRuntime(ctx, *devAuth, os.Getenv, logger, nil)
	if err != nil {
		logger.Error("relay startup configuration failed", slog.String("error", err.Error()))
		os.Exit(1)
	}

	if *devAuth {
		logger.Warn("dev-auth enabled: unverified dev session, Apple/App Store dev tokens, and DELETE /v1/account endpoints are active; do not use in production")
	}

	listenAddr := resolveListenAddr(*addr, addrExplicit, os.Getenv)
	srv := relay.NewServer(rt.store, relay.RealClock{}, rt.notifier, logger, rt.cfg)
	var schedulerWG sync.WaitGroup
	schedulerWG.Add(1)
	go func() {
		defer schedulerWG.Done()
		srv.RunScheduler(ctx)
	}()

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		logger.Info("agent-access relay draining")
		srv.Shutdown()
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer shutdownCancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Warn("relay graceful shutdown timed out", slog.String("error", err.Error()))
		}
	}()

	logger.Info("agent-access relay listening",
		slog.String("addr", listenAddr),
		slog.Bool("dev_auth", *devAuth),
		slog.Bool("production", rt.isProd),
		slog.Bool("dynamodb_enabled", rt.ddbTable != ""),
	)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		cancel()
		<-shutdownDone
		schedulerWG.Wait()
		logger.Error("relay server failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
	<-shutdownDone
	schedulerWG.Wait()
}

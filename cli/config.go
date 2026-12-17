package cli

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/conn-castle/agent-access/internal/e2ee"
)

const (
	DefaultRelayURL       = "https://api.agent-access.dev"
	LegacyDefaultRelayURL = "https://relay.agent-access.dev"
	DefaultWSURL          = "wss://ws.agent-access.dev"
	EnvConfigDir          = "AGENT_ACCESS_CONFIG_DIR"
	EnvRelayURL           = "AGENT_ACCESS_RELAY_URL"
	EnvWSURL              = "AGENT_ACCESS_WS_URL"
)

func migrateLegacyRelayURL(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return raw, false
	}
	if !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Hostname(), "relay.agent-access.dev") {
		return raw, false
	}
	if port := u.Port(); port != "" && port != "443" {
		return raw, false
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return raw, false
	}
	return DefaultRelayURL, true
}

// HostConfig holds the host's persisted pairing identity and per-host E2EE key.
type HostConfig struct {
	RelayURL      string `json:"relay_url"`
	HostID        string `json:"host_id"`
	HostName      string `json:"host_name"`
	HostKeyBase64 string `json:"host_key"`
	HostToken     string `json:"host_token"`
	UserID        string `json:"user_id"`
}

func (c *HostConfig) HostKey() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(c.HostKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("decode host_key: %w", err)
	}
	if len(key) != e2ee.KeySize {
		return nil, fmt.Errorf("invalid host_key length %d", len(key))
	}
	return key, nil
}

func ConfigDir() (string, error) {
	if override := strings.TrimSpace(os.Getenv(EnvConfigDir)); override != "" {
		return override, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(base, "agent-access"), nil
}

func ConfigPath() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

func LoadConfig() (*HostConfig, error) {
	path, err := ConfigPath()
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &CLIError{Code: ErrCodeNotPaired, ExitCode: ExitNotPaired, Message: "host is not paired; run `agent-access init` first"}
		}
		return nil, fmt.Errorf("stat config: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("config file %s has unsafe permissions %04o (group/other access not allowed)", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &CLIError{Code: ErrCodeNotPaired, ExitCode: ExitNotPaired, Message: "host is not paired; run `agent-access init` first"}
		}
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg HostConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if cfg.RelayURL == "" || cfg.HostID == "" || cfg.HostToken == "" || cfg.HostKeyBase64 == "" {
		return nil, &CLIError{Code: ErrCodeNotPaired, ExitCode: ExitNotPaired, Message: "host config is incomplete; run `agent-access init`"}
	}
	if migrated, ok := migrateLegacyRelayURL(cfg.RelayURL); ok {
		cfg.RelayURL = migrated
	}
	if _, err := cfg.HostKey(); err != nil {
		return nil, &CLIError{Code: ErrCodeNotPaired, ExitCode: ExitNotPaired, Message: "host key is corrupt; run `agent-access init`"}
	}
	return &cfg, nil
}

func SaveConfig(cfg *HostConfig) error {
	dir, err := ConfigDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	path := filepath.Join(dir, "config.json")
	tmp, err := os.CreateTemp(dir, "config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("commit config: %w", err)
	}
	return nil
}

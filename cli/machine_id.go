package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

const machineIDDomainTag = "agent-access/v1/machine-id|"

var (
	platformUUIDPattern      = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)
	cachedMachineFingerprint string
	machineFingerprintOnce   sync.Once
)

// machineFingerprintForPlatformUUID derives a 64-char lowercase hex SHA-256
// digest from a normalized hardware UUID so same-machine Mac apps can detect
// local hosts without exposing raw hardware identifiers.
func machineFingerprintForPlatformUUID(rawUUID string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(rawUUID))
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(machineIDDomainTag + trimmed))
	return hex.EncodeToString(sum[:])
}

func parseIOPlatformUUID(ioregOutput string) string {
	m := platformUUIDPattern.FindStringSubmatch(ioregOutput)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func localMachineFingerprint() string {
	machineFingerprintOnce.Do(func() {
		if runtime.GOOS != "darwin" {
			return
		}
		out, err := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		if err != nil {
			return
		}
		if raw := parseIOPlatformUUID(string(out)); raw != "" {
			cachedMachineFingerprint = machineFingerprintForPlatformUUID(raw)
		}
	})
	return cachedMachineFingerprint
}

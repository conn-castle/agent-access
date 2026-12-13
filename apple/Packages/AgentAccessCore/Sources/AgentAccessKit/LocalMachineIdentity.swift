import CryptoKit
import Foundation
#if os(macOS)
import Darwin
import IOKit
#endif

public enum LocalMachineIdentity {
    static let domainTag = "agent-access/v1/machine-id|"

    public static func fingerprint(forPlatformUUID rawUUID: String) -> String? {
        let normalized = rawUUID.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard !normalized.isEmpty else { return nil }
        let digest = SHA256.hash(data: Data((domainTag + normalized).utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func currentFingerprint() -> String? {
        #if os(macOS)
        if let raw = readHostUUID() ?? readIOPlatformUUID() {
            return fingerprint(forPlatformUUID: raw)
        }
        return nil
        #else
        return nil
        #endif
    }

    #if os(macOS)
    private static func readHostUUID() -> String? {
        var rawUUID: uuid_t = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        var timeout = timespec(tv_sec: 1, tv_nsec: 0)
        guard gethostuuid(&rawUUID, &timeout) == 0 else { return nil }
        let isNonZero = withUnsafeBytes(of: rawUUID) { bytes in
            bytes.contains { $0 != 0 }
        }
        guard isNonZero else { return nil }
        return UUID(uuid: rawUUID).uuidString.uppercased()
    }

    private static func readIOPlatformUUID() -> String? {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }
        guard let prop = IORegistryEntryCreateCFProperty(
            service,
            "IOPlatformUUID" as CFString,
            kCFAllocatorDefault,
            0
        )?.takeRetainedValue() as? String else {
            return nil
        }
        let trimmed = prop.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed.uppercased()
    }
    #endif
}

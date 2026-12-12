import Foundation
import Security

public enum KeychainStoreError: Error, LocalizedError, Equatable, Sendable {
    case invalidAccountKeyLength(Int)
    case invalidData
    case unhandledStatus(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .invalidAccountKeyLength(let count):
            return "Account key must be 32 bytes, got \(count)."
        case .invalidData:
            return "Keychain item contained invalid data."
        case .unhandledStatus(let status):
            return "Keychain operation failed with status \(status)."
        }
    }
}

public protocol KeychainStoring: Sendable {
    func loadAccountKey(userID: String) throws -> Data?
    func saveAccountKey(_ key: Data, userID: String) throws
    @discardableResult
    func saveAccountKeyIfAbsent(_ key: Data, userID: String) throws -> Bool
    func deleteAccountKey(userID: String) throws

    func loadStagedAccountKey(userID: String) throws -> Data?
    func saveStagedAccountKey(_ key: Data, userID: String) throws
    func clearStagedAccountKey(userID: String) throws

    func loadDeviceToken(relayOrigin: String) throws -> String?
    func saveDeviceToken(_ token: String, relayOrigin: String) throws

    func loadDeviceID(relayOrigin: String) throws -> String?
    func saveDeviceID(_ deviceID: String, relayOrigin: String) throws

    func loadUserID(relayOrigin: String) throws -> String?
    func saveUserID(_ userID: String, relayOrigin: String) throws

    func loadLocalHostIDs() throws -> Set<String>
    func addLocalHostID(_ hostID: String) throws
    func removeLocalHostID(_ hostID: String) throws

    func clearLocalState(includeAccountKeyForUserID userID: String?) throws
}

protocol SecItemPerforming: Sendable {
    func copyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus
    func add(_ attributes: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus
    func update(_ query: CFDictionary, _ attributesToUpdate: CFDictionary) -> OSStatus
    func delete(_ query: CFDictionary) -> OSStatus
}

private struct SystemSecItemClient: SecItemPerforming {
    func copyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
        SecItemCopyMatching(query, result)
    }

    func add(_ attributes: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
        SecItemAdd(attributes, result)
    }

    func update(_ query: CFDictionary, _ attributesToUpdate: CFDictionary) -> OSStatus {
        SecItemUpdate(query, attributesToUpdate)
    }

    func delete(_ query: CFDictionary) -> OSStatus {
        SecItemDelete(query)
    }
}

public final class SystemKeychainStore: KeychainStoring, @unchecked Sendable {
    public static let accountKeyLength = 32

    private let syncService: String
    private let localService: String
    private let accessGroup: String?
    private let secItem: SecItemPerforming

    private enum LocalAccount {
        static let localHostIDs = "local-host-ids"

        static func deviceToken(relayOrigin: String) -> String {
            "device-token.\(relayOrigin)"
        }

        static func deviceID(relayOrigin: String) -> String {
            "device-id.\(relayOrigin)"
        }

        static func userID(relayOrigin: String) -> String {
            "user-id.\(relayOrigin)"
        }

        static func stagedAccountKey(userID: String) -> String {
            "staged-account-key.\(userID)"
        }
    }

    public convenience init(
        syncService: String = "dev.agentaccess.account-key",
        localService: String = "dev.agentaccess.device-local",
        useDataProtectionKeychainForSync: Bool = true,
        accessGroup: String? = nil
    ) {
        _ = useDataProtectionKeychainForSync
        self.init(
            syncService: syncService,
            localService: localService,
            accessGroup: accessGroup,
            secItem: SystemSecItemClient()
        )
    }

    init(
        syncService: String = "dev.agentaccess.account-key",
        localService: String = "dev.agentaccess.device-local",
        accessGroup: String? = nil,
        secItem: SecItemPerforming
    ) {
        self.syncService = syncService
        self.localService = localService
        self.accessGroup = accessGroup
        self.secItem = secItem
    }

    // MARK: - iCloud Keychain Synced Account Key

    public func loadAccountKey(userID: String) throws -> Data? {
        guard !userID.isEmpty else { return nil }
        let query = accountKeyReadQuery(userID: userID)

        var result: AnyObject?
        let status = secItem.copyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainStoreError.unhandledStatus(status)
        }
        guard let data = result as? Data else {
            throw KeychainStoreError.invalidData
        }
        guard data.count == Self.accountKeyLength else {
            throw KeychainStoreError.invalidAccountKeyLength(data.count)
        }
        return data
    }

    public func saveAccountKey(_ key: Data, userID: String) throws {
        guard key.count == Self.accountKeyLength else {
            throw KeychainStoreError.invalidAccountKeyLength(key.count)
        }
        guard !userID.isEmpty else {
            throw KeychainStoreError.invalidData
        }

        let query = accountKeyBaseQuery(userID: userID)
        let updateAttributes = accountKeyUpdateAttributes(key)

        let updateStatus = secItem.update(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw KeychainStoreError.unhandledStatus(updateStatus)
        }

        let addQuery = accountKeyAddQuery(key, userID: userID)
        let addStatus = secItem.add(addQuery as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            let retryStatus = secItem.update(query as CFDictionary, updateAttributes as CFDictionary)
            guard retryStatus == errSecSuccess else {
                throw KeychainStoreError.unhandledStatus(retryStatus)
            }
            return
        }
        guard addStatus == errSecSuccess else {
            throw KeychainStoreError.unhandledStatus(addStatus)
        }
    }

    @discardableResult
    public func saveAccountKeyIfAbsent(_ key: Data, userID: String) throws -> Bool {
        guard key.count == Self.accountKeyLength else {
            throw KeychainStoreError.invalidAccountKeyLength(key.count)
        }
        guard !userID.isEmpty else {
            throw KeychainStoreError.invalidData
        }

        let addQuery = accountKeyAddQuery(key, userID: userID)
        let addStatus = secItem.add(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return true
        }
        if addStatus == errSecDuplicateItem {
            // Compare / validate existing synced key without ever overwriting it.
            _ = try loadAccountKey(userID: userID)
            return false
        }
        throw KeychainStoreError.unhandledStatus(addStatus)
    }

    public func deleteAccountKey(userID: String) throws {
        guard !userID.isEmpty else { return }
        let query = accountKeyDeleteQuery(userID: userID)
        let status = secItem.delete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStoreError.unhandledStatus(status)
        }
    }

    // MARK: - Staged Candidate Account Key (Device-Local Only)

    public func loadStagedAccountKey(userID: String) throws -> Data? {
        guard !userID.isEmpty else { return nil }
        guard let data = try loadLocalData(account: LocalAccount.stagedAccountKey(userID: userID)) else {
            return nil
        }
        guard data.count == Self.accountKeyLength else {
            throw KeychainStoreError.invalidAccountKeyLength(data.count)
        }
        return data
    }

    public func saveStagedAccountKey(_ key: Data, userID: String) throws {
        guard key.count == Self.accountKeyLength else {
            throw KeychainStoreError.invalidAccountKeyLength(key.count)
        }
        guard !userID.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        try saveLocalData(key, account: LocalAccount.stagedAccountKey(userID: userID))
    }

    public func clearStagedAccountKey(userID: String) throws {
        guard !userID.isEmpty else { return }
        let query = localDeleteQuery(account: LocalAccount.stagedAccountKey(userID: userID))
        let status = secItem.delete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStoreError.unhandledStatus(status)
        }
    }

    // MARK: - Origin-Bound Device-Local Credentials (Never Synced)

    public func loadDeviceToken(relayOrigin: String) throws -> String? {
        guard !relayOrigin.isEmpty else { return nil }
        return try loadLocalString(account: LocalAccount.deviceToken(relayOrigin: relayOrigin))
    }

    public func saveDeviceToken(_ token: String, relayOrigin: String) throws {
        guard !relayOrigin.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        try saveLocalString(token, account: LocalAccount.deviceToken(relayOrigin: relayOrigin))
    }

    public func loadDeviceID(relayOrigin: String) throws -> String? {
        guard !relayOrigin.isEmpty else { return nil }
        return try loadLocalString(account: LocalAccount.deviceID(relayOrigin: relayOrigin))
    }

    public func saveDeviceID(_ deviceID: String, relayOrigin: String) throws {
        guard !relayOrigin.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        try saveLocalString(deviceID, account: LocalAccount.deviceID(relayOrigin: relayOrigin))
    }

    public func loadUserID(relayOrigin: String) throws -> String? {
        guard !relayOrigin.isEmpty else { return nil }
        return try loadLocalString(account: LocalAccount.userID(relayOrigin: relayOrigin))
    }

    public func saveUserID(_ userID: String, relayOrigin: String) throws {
        guard !relayOrigin.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        try saveLocalString(userID, account: LocalAccount.userID(relayOrigin: relayOrigin))
    }

    public func loadLocalHostIDs() throws -> Set<String> {
        guard let data = try loadLocalData(account: LocalAccount.localHostIDs) else {
            return []
        }
        guard let decoded = try? JSONDecoder().decode([String].self, from: data) else {
            throw KeychainStoreError.invalidData
        }
        return Set(decoded)
    }

    public func addLocalHostID(_ hostID: String) throws {
        var ids = try loadLocalHostIDs()
        ids.insert(hostID)
        try saveLocalHostIDs(ids)
    }

    public func removeLocalHostID(_ hostID: String) throws {
        var ids = try loadLocalHostIDs()
        ids.remove(hostID)
        try saveLocalHostIDs(ids)
    }

    public func clearLocalState(includeAccountKeyForUserID userID: String?) throws {
        let status = secItem.delete(localDeleteQuery(account: nil) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStoreError.unhandledStatus(status)
        }
        if let userID, !userID.isEmpty {
            try deleteAccountKey(userID: userID)
        }
    }

    // MARK: - Query Builders (Internal for Unit Testing Real Attributes)

    func accountKeyBaseQuery(userID: String) -> [String: Any] {
        syncBaseQuery(account: accountKeyAccount(userID: userID))
    }

    func accountKeyReadQuery(userID: String) -> [String: Any] {
        var query = accountKeyBaseQuery(userID: userID)
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return query
    }

    func accountKeyUpdateAttributes(_ key: Data) -> [String: Any] {
        [
            kSecValueData as String: key,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock,
        ]
    }

    func accountKeyAddQuery(_ key: Data, userID: String) -> [String: Any] {
        var query = accountKeyBaseQuery(userID: userID)
        query[kSecValueData as String] = key
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        return query
    }

    func accountKeyDeleteQuery(userID: String) -> [String: Any] {
        accountKeyBaseQuery(userID: userID)
    }

    func localReadQuery(account: String) -> [String: Any] {
        var query = localBaseQuery(account: account)
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        return query
    }

    func localUpdateQuery(account: String) -> [String: Any] {
        localBaseQuery(account: account)
    }

    func localUpdateAttributes(_ data: Data) -> [String: Any] {
        [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
    }

    func localAddQuery(_ data: Data, account: String) -> [String: Any] {
        var query = localBaseQuery(account: account)
        query[kSecValueData as String] = data
        query[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return query
    }

    func localDeleteQuery(account: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: localService,
            kSecAttrSynchronizable as String: kCFBooleanFalse!,
        ]
        if let account {
            query[kSecAttrAccount as String] = account
        }
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = kCFBooleanTrue!
        #endif
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    // MARK: - Helpers

    private func accountKeyAccount(userID: String) -> String {
        "account-key.\(userID)"
    }

    private func syncBaseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: syncService,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanTrue!,
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = kCFBooleanTrue!
        #endif
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private func localBaseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: localService,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse!,
        ]
        #if os(macOS)
        query[kSecUseDataProtectionKeychain as String] = kCFBooleanTrue!
        #endif
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private func loadLocalString(account: String) throws -> String? {
        guard let data = try loadLocalData(account: account) else {
            return nil
        }
        guard let string = String(data: data, encoding: .utf8) else {
            throw KeychainStoreError.invalidData
        }
        return string
    }

    private func saveLocalString(_ value: String, account: String) throws {
        try saveLocalData(Data(value.utf8), account: account)
    }

    private func loadLocalData(account: String) throws -> Data? {
        let query = localReadQuery(account: account)

        var result: AnyObject?
        let status = secItem.copyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainStoreError.unhandledStatus(status)
        }
        guard let data = result as? Data else {
            throw KeychainStoreError.invalidData
        }
        return data
    }

    private func saveLocalData(_ data: Data, account: String) throws {
        let query = localUpdateQuery(account: account)
        let updateAttributes = localUpdateAttributes(data)

        let updateStatus = secItem.update(query as CFDictionary, updateAttributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus != errSecItemNotFound {
            throw KeychainStoreError.unhandledStatus(updateStatus)
        }

        let addQuery = localAddQuery(data, account: account)
        let addStatus = secItem.add(addQuery as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            let retryStatus = secItem.update(query as CFDictionary, updateAttributes as CFDictionary)
            guard retryStatus == errSecSuccess else {
                throw KeychainStoreError.unhandledStatus(retryStatus)
            }
            return
        }
        guard addStatus == errSecSuccess else {
            throw KeychainStoreError.unhandledStatus(addStatus)
        }
    }

    private func saveLocalHostIDs(_ ids: Set<String>) throws {
        let data = try JSONEncoder().encode(ids.sorted())
        try saveLocalData(data, account: LocalAccount.localHostIDs)
    }
}

public final class InMemoryKeychainStore: KeychainStoring, @unchecked Sendable {
    public struct StoredItemMetadata: Equatable, Sendable {
        public let synchronizable: Bool
        public let thisDeviceOnly: Bool
    }

    private let lock = NSLock()
    private var accountKeys: [String: Data] = [:]
    private var stagedAccountKeys: [String: Data] = [:]
    private var deviceTokens: [String: String] = [:]
    private var deviceIDs: [String: String] = [:]
    private var userIDs: [String: String] = [:]
    private var localHostIDs: Set<String> = []
    private var metadata: [String: StoredItemMetadata] = [:]

    public init() {}

    public func itemMetadata(forKey key: String) -> StoredItemMetadata? {
        lock.lock()
        defer { lock.unlock() }
        return metadata[key]
    }

    public func loadAccountKey(userID: String) throws -> Data? {
        guard !userID.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return accountKeys[userID]
    }

    public func saveAccountKey(_ key: Data, userID: String) throws {
        guard key.count == SystemKeychainStore.accountKeyLength else {
            throw KeychainStoreError.invalidAccountKeyLength(key.count)
        }
        guard !userID.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        lock.lock()
        defer { lock.unlock() }
        accountKeys[userID] = key
        metadata["account-key.\(userID)"] = StoredItemMetadata(
            synchronizable: true,
            thisDeviceOnly: false
        )
    }

    @discardableResult
    public func saveAccountKeyIfAbsent(_ key: Data, userID: String) throws -> Bool {
        guard key.count == SystemKeychainStore.accountKeyLength else {
            throw KeychainStoreError.invalidAccountKeyLength(key.count)
        }
        guard !userID.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        lock.lock()
        defer { lock.unlock() }
        if accountKeys[userID] != nil {
            return false
        }
        accountKeys[userID] = key
        metadata["account-key.\(userID)"] = StoredItemMetadata(
            synchronizable: true,
            thisDeviceOnly: false
        )
        return true
    }

    public func deleteAccountKey(userID: String) throws {
        lock.lock()
        defer { lock.unlock() }
        accountKeys.removeValue(forKey: userID)
        metadata.removeValue(forKey: "account-key.\(userID)")
    }

    public func loadStagedAccountKey(userID: String) throws -> Data? {
        guard !userID.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return stagedAccountKeys[userID]
    }

    public func saveStagedAccountKey(_ key: Data, userID: String) throws {
        guard key.count == SystemKeychainStore.accountKeyLength else {
            throw KeychainStoreError.invalidAccountKeyLength(key.count)
        }
        guard !userID.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        lock.lock()
        defer { lock.unlock() }
        stagedAccountKeys[userID] = key
        metadata["staged-account-key.\(userID)"] = StoredItemMetadata(
            synchronizable: false,
            thisDeviceOnly: true
        )
    }

    public func clearStagedAccountKey(userID: String) throws {
        guard !userID.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        stagedAccountKeys.removeValue(forKey: userID)
        metadata.removeValue(forKey: "staged-account-key.\(userID)")
    }

    public func loadDeviceToken(relayOrigin: String) throws -> String? {
        guard !relayOrigin.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return deviceTokens[relayOrigin]
    }

    public func saveDeviceToken(_ token: String, relayOrigin: String) throws {
        guard !relayOrigin.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        lock.lock()
        defer { lock.unlock() }
        deviceTokens[relayOrigin] = token
        metadata["device-token.\(relayOrigin)"] = StoredItemMetadata(synchronizable: false, thisDeviceOnly: true)
    }

    public func loadDeviceID(relayOrigin: String) throws -> String? {
        guard !relayOrigin.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return deviceIDs[relayOrigin]
    }

    public func saveDeviceID(_ deviceID: String, relayOrigin: String) throws {
        guard !relayOrigin.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        lock.lock()
        defer { lock.unlock() }
        deviceIDs[relayOrigin] = deviceID
        metadata["device-id.\(relayOrigin)"] = StoredItemMetadata(synchronizable: false, thisDeviceOnly: true)
    }

    public func loadUserID(relayOrigin: String) throws -> String? {
        guard !relayOrigin.isEmpty else { return nil }
        lock.lock()
        defer { lock.unlock() }
        return userIDs[relayOrigin]
    }

    public func saveUserID(_ userID: String, relayOrigin: String) throws {
        guard !relayOrigin.isEmpty else {
            throw KeychainStoreError.invalidData
        }
        lock.lock()
        defer { lock.unlock() }
        userIDs[relayOrigin] = userID
        metadata["user-id.\(relayOrigin)"] = StoredItemMetadata(synchronizable: false, thisDeviceOnly: true)
    }

    public func loadLocalHostIDs() throws -> Set<String> {
        lock.lock()
        defer { lock.unlock() }
        return localHostIDs
    }

    public func addLocalHostID(_ hostID: String) throws {
        lock.lock()
        defer { lock.unlock() }
        localHostIDs.insert(hostID)
        metadata["local-host-ids"] = StoredItemMetadata(synchronizable: false, thisDeviceOnly: true)
    }

    public func removeLocalHostID(_ hostID: String) throws {
        lock.lock()
        defer { lock.unlock() }
        localHostIDs.remove(hostID)
        metadata["local-host-ids"] = StoredItemMetadata(synchronizable: false, thisDeviceOnly: true)
    }

    public func clearLocalState(includeAccountKeyForUserID userID: String?) throws {
        lock.lock()
        defer { lock.unlock() }
        deviceTokens.removeAll()
        deviceIDs.removeAll()
        userIDs.removeAll()
        stagedAccountKeys.removeAll()
        localHostIDs.removeAll()
        for key in metadata.keys where !key.hasPrefix("account-key.") {
            metadata.removeValue(forKey: key)
        }
        if let userID, !userID.isEmpty {
            accountKeys.removeValue(forKey: userID)
            metadata.removeValue(forKey: "account-key.\(userID)")
        }
    }
}

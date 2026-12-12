import Foundation
import Security
import Testing
@testable import AgentAccessKit

private final class SpySecItemClient: SecItemPerforming, @unchecked Sendable {
    enum Operation: @unchecked Sendable {
        case copyMatching([String: Any])
        case add([String: Any])
        case update(query: [String: Any], attributes: [String: Any])
        case delete([String: Any])
    }

    private let lock = NSLock()
    private var _operations: [Operation] = []
    var addHandler: (@Sendable ([String: Any]) -> OSStatus)?
    var copyMatchingHandler: (@Sendable ([String: Any]) -> (OSStatus, AnyObject?))?
    var updateHandler: (@Sendable ([String: Any], [String: Any]) -> OSStatus)?
    var deleteHandler: (@Sendable ([String: Any]) -> OSStatus)?

    var operations: [Operation] {
        lock.withLock { _operations }
    }

    func copyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
        let dict = (query as NSDictionary) as? [String: Any] ?? [:]
        lock.withLock { _operations.append(.copyMatching(dict)) }
        if let handler = copyMatchingHandler {
            let (status, value) = handler(dict)
            if let result {
                result.pointee = value
            }
            return status
        }
        return errSecItemNotFound
    }

    func add(_ attributes: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
        let dict = (attributes as NSDictionary) as? [String: Any] ?? [:]
        lock.withLock { _operations.append(.add(dict)) }
        if let handler = addHandler {
            return handler(dict)
        }
        return errSecSuccess
    }

    func update(_ query: CFDictionary, _ attributesToUpdate: CFDictionary) -> OSStatus {
        let q = (query as NSDictionary) as? [String: Any] ?? [:]
        let attrs = (attributesToUpdate as NSDictionary) as? [String: Any] ?? [:]
        lock.withLock { _operations.append(.update(query: q, attributes: attrs)) }
        if let handler = updateHandler {
            return handler(q, attrs)
        }
        return errSecSuccess
    }

    func delete(_ query: CFDictionary) -> OSStatus {
        let dict = (query as NSDictionary) as? [String: Any] ?? [:]
        lock.withLock { _operations.append(.delete(dict)) }
        if let handler = deleteHandler {
            return handler(dict)
        }
        return errSecSuccess
    }
}

@Test func inMemoryKeychainStoreSeparatesSyncableAndDeviceLocalItems() throws {
    let store = InMemoryKeychainStore()
    let accountKey = Data(repeating: 0xAA, count: 32)
    let stagedKey = Data(repeating: 0xCC, count: 32)
    let origin = "https://agent-access.dev:443"

    try store.saveAccountKey(accountKey, userID: "user-1")
    try store.saveStagedAccountKey(stagedKey, userID: "user-1")
    try store.saveDeviceToken("tok-device-1", relayOrigin: origin)
    try store.saveDeviceID("dev-1", relayOrigin: origin)
    try store.saveUserID("user-1", relayOrigin: origin)
    try store.addLocalHostID("host-local-1")

    #expect(try store.loadAccountKey(userID: "user-1") == accountKey)
    #expect(try store.loadStagedAccountKey(userID: "user-1") == stagedKey)
    #expect(try store.loadDeviceToken(relayOrigin: origin) == "tok-device-1")
    #expect(try store.loadDeviceID(relayOrigin: origin) == "dev-1")
    #expect(try store.loadUserID(relayOrigin: origin) == "user-1")
    #expect(try store.loadLocalHostIDs() == ["host-local-1"])

    let accountMeta = store.itemMetadata(forKey: "account-key.user-1")
    #expect(accountMeta == InMemoryKeychainStore.StoredItemMetadata(synchronizable: true, thisDeviceOnly: false))

    for localKey in [
        "staged-account-key.user-1",
        "device-token.\(origin)",
        "device-id.\(origin)",
        "user-id.\(origin)",
        "local-host-ids",
    ] {
        let meta = store.itemMetadata(forKey: localKey)
        #expect(meta == InMemoryKeychainStore.StoredItemMetadata(synchronizable: false, thisDeviceOnly: true))
    }
}

@Test func keychainStoreBindsCredentialsToRelayOrigin() throws {
    let store = InMemoryKeychainStore()
    let prodOrigin = "https://agent-access.dev:443"
    let localOrigin = "http://127.0.0.1:8080"

    try store.saveDeviceToken("prod-token", relayOrigin: prodOrigin)
    try store.saveDeviceID("prod-dev", relayOrigin: prodOrigin)
    try store.saveUserID("prod-user", relayOrigin: prodOrigin)

    #expect(try store.loadDeviceToken(relayOrigin: prodOrigin) == "prod-token")
    #expect(try store.loadDeviceID(relayOrigin: prodOrigin) == "prod-dev")
    #expect(try store.loadUserID(relayOrigin: prodOrigin) == "prod-user")

    #expect(try store.loadDeviceToken(relayOrigin: localOrigin) == nil)
    #expect(try store.loadDeviceID(relayOrigin: localOrigin) == nil)
    #expect(try store.loadUserID(relayOrigin: localOrigin) == nil)
}

@Test func inMemoryKeychainStoreSaveAccountKeyIfAbsentNeverOverwrites() throws {
    let store = InMemoryKeychainStore()
    let keyA = Data(repeating: 0xAA, count: 32)
    let keyB = Data(repeating: 0xBB, count: 32)

    #expect(try store.saveAccountKeyIfAbsent(keyA, userID: "user-1") == true)
    #expect(try store.saveAccountKeyIfAbsent(keyB, userID: "user-1") == false)
    #expect(try store.loadAccountKey(userID: "user-1") == keyA)
}

@Test func inMemoryKeychainStoreRejectsInvalidAccountKeyLength() throws {
    let store = InMemoryKeychainStore()
    #expect(throws: KeychainStoreError.invalidAccountKeyLength(16)) {
        try store.saveAccountKey(Data(repeating: 0x11, count: 16), userID: "user-1")
    }
    #expect(throws: KeychainStoreError.invalidAccountKeyLength(16)) {
        try store.saveAccountKeyIfAbsent(Data(repeating: 0x11, count: 16), userID: "user-1")
    }
    #expect(throws: KeychainStoreError.invalidAccountKeyLength(16)) {
        try store.saveStagedAccountKey(Data(repeating: 0x11, count: 16), userID: "user-1")
    }
}

@Test func clearLocalStatePreservesOrWipesAccountKeyAsRequested() throws {
    let store = InMemoryKeychainStore()
    let accountKey = Data(repeating: 0xBB, count: 32)
    let stagedKey = Data(repeating: 0xCC, count: 32)
    let origin = "https://agent-access.dev:443"

    try store.saveAccountKey(accountKey, userID: "user-1")
    try store.saveStagedAccountKey(stagedKey, userID: "user-1")
    try store.saveDeviceToken("tok-1", relayOrigin: origin)
    try store.saveDeviceID("dev-1", relayOrigin: origin)
    try store.saveUserID("user-1", relayOrigin: origin)
    try store.addLocalHostID("host-1")

    // Clear device-local state only (keep AccountKey in iCloud Keychain)
    try store.clearLocalState(includeAccountKeyForUserID: nil)
    #expect(try store.loadDeviceToken(relayOrigin: origin) == nil)
    #expect(try store.loadDeviceID(relayOrigin: origin) == nil)
    #expect(try store.loadUserID(relayOrigin: origin) == nil)
    #expect(try store.loadStagedAccountKey(userID: "user-1") == nil)
    #expect(try store.loadLocalHostIDs().isEmpty)
    #expect(try store.loadAccountKey(userID: "user-1") == accountKey)

    // Clear local state AND AccountKey
    try store.saveDeviceToken("tok-2", relayOrigin: origin)
    try store.clearLocalState(includeAccountKeyForUserID: "user-1")
    #expect(try store.loadDeviceToken(relayOrigin: origin) == nil)
    #expect(try store.loadAccountKey(userID: "user-1") == nil)
}

@Test func systemKeychainStoreQueryAttributesEnforceDataProtectionAndSyncFlags() throws {
    let store = SystemKeychainStore(
        syncService: "dev.agentaccess.test.sync",
        localService: "dev.agentaccess.test.local",
        useDataProtectionKeychainForSync: false // Ignored on macOS; Data Protection is always enforced.
    )
    let key = Data(repeating: 0x42, count: 32)

    let syncRead = store.accountKeyReadQuery(userID: "u-1")
    let syncAdd = store.accountKeyAddQuery(key, userID: "u-1")
    let syncUpdate = store.accountKeyUpdateAttributes(key)
    let syncDelete = store.accountKeyDeleteQuery(userID: "u-1")

    for q in [syncRead, syncAdd, syncDelete] {
        #expect(q[kSecAttrSynchronizable as String] as? Bool == true)
        #if os(macOS)
        #expect(q[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #endif
    }
    #expect(syncAdd[kSecAttrAccessible as String] as? String == (kSecAttrAccessibleAfterFirstUnlock as String))
    #expect(syncUpdate[kSecAttrAccessible as String] as? String == (kSecAttrAccessibleAfterFirstUnlock as String))

    let localRead = store.localReadQuery(account: "device-token.https://agent-access.dev:443")
    let localUpdateQuery = store.localUpdateQuery(account: "device-token.https://agent-access.dev:443")
    let localUpdateAttrs = store.localUpdateAttributes(Data("tok".utf8))
    let localAdd = store.localAddQuery(Data("tok".utf8), account: "staged-account-key.u-1")
    let localDelete = store.localDeleteQuery(account: nil)

    for q in [localRead, localUpdateQuery, localAdd, localDelete] {
        #expect(q[kSecAttrSynchronizable as String] as? Bool == false)
        #if os(macOS)
        #expect(q[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #endif
    }
    #expect(localAdd[kSecAttrAccessible as String] as? String == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String))
    #expect(localUpdateAttrs[kSecAttrAccessible as String] as? String == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String))
}

@Test func systemKeychainStoreSaveIfAbsentAndStagedOperationsViaSecItemSpy() throws {
    let spy = SpySecItemClient()
    let store = SystemKeychainStore(
        syncService: "dev.agentaccess.test.sync",
        localService: "dev.agentaccess.test.local",
        secItem: spy
    )

    let existingKey = Data(repeating: 0x11, count: 32)
    let candidateKey = Data(repeating: 0x22, count: 32)

    // 1. Insert succeeds when absent -> returns true, never calls SecItemUpdate.
    #expect(try store.saveAccountKeyIfAbsent(candidateKey, userID: "user-1") == true)

    // 2. Duplicate item on SecItemAdd -> loads existing key without overwriting, returns false.
    spy.addHandler = { _ in errSecDuplicateItem }
    spy.copyMatchingHandler = { _ in (errSecSuccess, existingKey as NSData) }
    #expect(try store.saveAccountKeyIfAbsent(candidateKey, userID: "user-1") == false)

    let updateOps = spy.operations.filter {
        if case .update = $0 { return true }
        return false
    }
    #expect(updateOps.isEmpty)

    // 3. Staged key + origin-bound local credentials emit Data Protection + ThisDeviceOnly attributes.
    spy.addHandler = { _ in errSecSuccess }
    spy.updateHandler = { _, _ in errSecItemNotFound }
    try store.saveStagedAccountKey(candidateKey, userID: "user-1")
    try store.saveDeviceToken("tok-1", relayOrigin: "https://agent-access.dev:443")

    let addQueries = spy.operations.compactMap { op -> [String: Any]? in
        if case .add(let attrs) = op { return attrs }
        return nil
    }
    #expect(addQueries.count == 4)
    for attrs in addQueries {
        #if os(macOS)
        #expect(attrs[kSecUseDataProtectionKeychain as String] as? Bool == true)
        #endif
    }

    let localAdds = addQueries.filter { ($0[kSecAttrService as String] as? String) == "dev.agentaccess.test.local" }
    #expect(localAdds.count == 2)
    for attrs in localAdds {
        #expect(attrs[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(attrs[kSecAttrAccessible as String] as? String == (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String))
    }
}

@Test func systemKeychainStoreRetriesUpdateOnConcurrentDuplicateItemRace() throws {
    let spy = SpySecItemClient()
    let store = SystemKeychainStore(
        syncService: "dev.agentaccess.test.sync",
        localService: "dev.agentaccess.test.local",
        secItem: spy
    )

    final class Counter: @unchecked Sendable {
        var count = 0
    }
    let updateCalls = Counter()
    spy.updateHandler = { _, _ in
        updateCalls.count += 1
        return updateCalls.count == 1 ? errSecItemNotFound : errSecSuccess
    }
    spy.addHandler = { _ in errSecDuplicateItem }

    // Concurrent insert between update(NotFound) and add(Duplicate) must retry update and succeed.
    let key = Data(repeating: 0x33, count: 32)
    try store.saveAccountKey(key, userID: "user-race")
    #expect(updateCalls.count == 2)

    updateCalls.count = 0
    try store.saveDeviceToken("tok-race", relayOrigin: "https://agent-access.dev:443")
    #expect(updateCalls.count == 2)
}

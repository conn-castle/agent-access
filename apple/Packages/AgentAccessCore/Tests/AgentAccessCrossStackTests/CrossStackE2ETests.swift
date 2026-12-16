#if os(macOS)
import AgentAccessE2EE
import AgentAccessKit
import AgentAccessProtocol
import Darwin
import Foundation
import Testing

private struct StubSubscriptionController: SubscriptionControlling {
    func loadProducts() async throws -> [SubscriptionProductInfo] { [] }

    func purchase(userID: String) async throws -> EntitlementSummary {
        EntitlementSummary(active: true, entitledUntil: Date().addingTimeInterval(3600))
    }

    func restorePurchases() async throws -> EntitlementSummary {
        EntitlementSummary(active: true, entitledUntil: Date().addingTimeInterval(3600))
    }

    func listenForTransactions(
        onUpdate: @escaping @Sendable (EntitlementSummary) async -> Void
    ) -> Task<Void, Never> {
        Task {}
    }

    func manageSubscriptions() async throws {}
}

private final class URLCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var urls: [URL] = []

    func record(_ url: URL) {
        lock.withLock { urls.append(url) }
    }

    func snapshot() -> [URL] {
        lock.withLock { urls }
    }
}

private enum CrossStackError: Error, CustomStringConvertible {
    case message(String)

    var description: String {
        switch self {
        case .message(let text):
            return text
        }
    }
}

private struct CommandOutput: Sendable {
    let status: Int32
    let stdout: String
    let stderr: String
}

/// Manages real compiled `agent-access-relay` and `agent-access` CLI processes
/// for cross-stack Swift <-> Go end-to-end tests.
private final class CrossStackHarness: @unchecked Sendable {
    let cliPath: String
    let relayPath: String
    let tempDir: URL
    let cliConfigDir: URL
    let relayLogURL: URL
    let relayURL: URL
    let wsKeepaliveInterval: String
    let wsKeepaliveTimeout: String

    private var relayProcess: Process?
    private var relayLogHandle: FileHandle?
    private var spawnedRequestIDs: [String] = []
    private var tornDown = false

    init(
        wsKeepaliveInterval: String = "1s",
        wsKeepaliveTimeout: String = "5s"
    ) throws {
        let env = ProcessInfo.processInfo.environment
        guard let cli = env["AGENT_ACCESS_E2E_CLI"], !cli.isEmpty else {
            throw CrossStackError.message("AGENT_ACCESS_E2E_CLI must be set (run via `make check-e2e`)")
        }
        guard let relay = env["AGENT_ACCESS_E2E_RELAY"], !relay.isEmpty else {
            throw CrossStackError.message("AGENT_ACCESS_E2E_RELAY must be set (run via `make check-e2e`)")
        }
        let fm = FileManager.default
        guard fm.isExecutableFile(atPath: cli) else {
            throw CrossStackError.message("AGENT_ACCESS_E2E_CLI is not executable: \(cli)")
        }
        guard fm.isExecutableFile(atPath: relay) else {
            throw CrossStackError.message("AGENT_ACCESS_E2E_RELAY is not executable: \(relay)")
        }

        self.cliPath = cli
        self.relayPath = relay
        self.wsKeepaliveInterval = wsKeepaliveInterval
        self.wsKeepaliveTimeout = wsKeepaliveTimeout

        let root = fm.temporaryDirectory.appendingPathComponent("agent-access-e2e-\(UUID().uuidString.lowercased())", isDirectory: true)
        let cfgDir = root.appendingPathComponent("cli-config", isDirectory: true)
        try fm.createDirectory(at: cfgDir, withIntermediateDirectories: true)
        self.tempDir = root
        self.cliConfigDir = cfgDir
        self.relayLogURL = root.appendingPathComponent("relay.log", isDirectory: false)
        fm.createFile(atPath: relayLogURL.path, contents: nil)

        let port = try Self.allocateFreeLoopbackPort()
        guard let url = URL(string: "http://127.0.0.1:\(port)") else {
            throw CrossStackError.message("failed to construct relay URL for port \(port)")
        }
        self.relayURL = url
    }

    deinit {
        if !tornDown {
            forceKillChildren()
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    static func allocateFreeLoopbackPort() throws -> UInt16 {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw CrossStackError.message("socket() failed: errno=\(errno)")
        }
        defer { _ = Darwin.close(fd) }

        var opt: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRes == 0 else {
            throw CrossStackError.message("bind() failed: errno=\(errno)")
        }

        var boundAddr = sockaddr_in()
        var addrLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        let nameRes = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.getsockname(fd, sockPtr, &addrLen)
            }
        }
        guard nameRes == 0 else {
            throw CrossStackError.message("getsockname() failed: errno=\(errno)")
        }
        return UInt16(bigEndian: boundAddr.sin_port)
    }

    func startRelay() async throws {
        let handle = try FileHandle(forWritingTo: relayLogURL)
        self.relayLogHandle = handle

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: relayPath)
        let port = relayURL.port ?? 0
        proc.arguments = ["--dev-auth", "--addr", "127.0.0.1:\(port)"]
        var env = ProcessInfo.processInfo.environment
        env["RELAY_WS_KEEPALIVE_INTERVAL"] = wsKeepaliveInterval
        env["RELAY_WS_KEEPALIVE_TIMEOUT"] = wsKeepaliveTimeout
        // Ensure production guards are not tripped by any outer shell variables.
        env.removeValue(forKey: "RELAY_ENV")
        env.removeValue(forKey: "AGENT_ACCESS_ENV")
        env.removeValue(forKey: "NODE_ENV")
        env.removeValue(forKey: "RELAY_DYNAMODB_TABLE")
        proc.environment = env
        proc.standardOutput = handle
        proc.standardError = handle
        try proc.run()
        self.relayProcess = proc

        let healthURL = relayURL.appendingPathComponent("healthz")
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }

        let deadline = ContinuousClock.now + .seconds(10)
        while ContinuousClock.now < deadline {
            if !proc.isRunning {
                throw CrossStackError.message("relay exited early (status=\(proc.terminationStatus)):\n\(relayLogContents())")
            }
            if let (_, response) = try? await session.data(from: healthURL),
               let http = response as? HTTPURLResponse,
               http.statusCode == 200 {
                return
            }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw CrossStackError.message("timed out waiting for relay /healthz:\n\(relayLogContents())")
    }

    func cliEnvironment() -> [String: String] {
        var env = ProcessInfo.processInfo.environment
        env["AGENT_ACCESS_CONFIG_DIR"] = cliConfigDir.path
        env["AGENT_ACCESS_NO_AUTO_UPDATE"] = "1"
        env["AGENT_ACCESS_WS_KEEPALIVE_INTERVAL"] = wsKeepaliveInterval
        env["AGENT_ACCESS_WS_KEEPALIVE_TIMEOUT"] = wsKeepaliveTimeout
        return env
    }

    func runCLI(_ arguments: [String]) async throws -> CommandOutput {
        try await runProcess(executable: cliPath, arguments: arguments, environment: cliEnvironment())
    }

    func runProcess(
        executable: String,
        arguments: [String],
        environment: [String: String]? = nil
    ) async throws -> CommandOutput {
        let outURL = tempDir.appendingPathComponent("proc-out-\(UUID().uuidString.lowercased()).log")
        let errURL = tempDir.appendingPathComponent("proc-err-\(UUID().uuidString.lowercased()).log")
        FileManager.default.createFile(atPath: outURL.path, contents: nil)
        FileManager.default.createFile(atPath: errURL.path, contents: nil)
        defer {
            try? FileManager.default.removeItem(at: outURL)
            try? FileManager.default.removeItem(at: errURL)
        }

        let outHandle = try FileHandle(forWritingTo: outURL)
        let errHandle = try FileHandle(forWritingTo: errURL)
        defer {
            try? outHandle.close()
            try? errHandle.close()
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = arguments
        if let environment {
            proc.environment = environment
        }
        proc.standardOutput = outHandle
        proc.standardError = errHandle

        let status: Int32 = try await withCheckedThrowingContinuation { continuation in
            proc.terminationHandler = { finished in
                continuation.resume(returning: finished.terminationStatus)
            }
            do {
                try proc.run()
            } catch {
                proc.terminationHandler = nil
                continuation.resume(throwing: error)
            }
        }

        try? outHandle.synchronize()
        try? errHandle.synchronize()
        let stdout = (try? String(contentsOf: outURL, encoding: .utf8)) ?? ""
        let stderr = (try? String(contentsOf: errURL, encoding: .utf8)) ?? ""
        return CommandOutput(status: status, stdout: stdout, stderr: stderr)
    }

    @MainActor
    func setupSignedInCoordinator(
        keepaliveInterval: Duration = .seconds(1),
        pingTimeout: Duration = .seconds(5),
        loopbackHandler: LoopbackSessionHandling? = nil
    ) async throws -> (coordinator: AppCoordinator, relayClient: URLSessionRelayClient) {
        let relayClient = try URLSessionRelayClient(
            baseURL: relayURL,
            keepaliveInterval: keepaliveInterval,
            pingTimeout: pingTimeout
        )
        let keychain = InMemoryKeychainStore()
        let coordinator = AppCoordinator(
            keychain: keychain,
            relayClient: relayClient,
            subscriptionController: StubSubscriptionController(),
            loopbackHandler: loopbackHandler ?? DefaultLoopbackSessionHandler(),
            platform: .macos,
            deviceName: "CrossStackMac"
        )
        let devSubject = "e2e-sub-\(UUID().uuidString.lowercased())"
        try await coordinator.signInWithApple(identityToken: "dev-token:\(devSubject)")
        let userID = try #require(coordinator.userID)
        _ = try await relayClient.verifyAppStoreTransaction(
            jws: "dev-jws:tx-\(UUID().uuidString.lowercased()):\(userID)"
        )
        await coordinator.refreshBillingStatus()
        #expect(coordinator.entitlement?.active == true)
        return (coordinator, relayClient)
    }

    @MainActor
    func pairHost(
        coordinator: AppCoordinator,
        hostName: String = "cross-stack-mac",
        isLocalMacHost: Bool = false
    ) async throws -> Agentaccess_V1_HostRecord {
        let outURL = tempDir.appendingPathComponent("init-out-\(UUID().uuidString.lowercased()).log")
        let errURL = tempDir.appendingPathComponent("init-err-\(UUID().uuidString.lowercased()).log")
        FileManager.default.createFile(atPath: outURL.path, contents: nil)
        FileManager.default.createFile(atPath: errURL.path, contents: nil)
        let outHandle = try FileHandle(forWritingTo: outURL)
        let errHandle = try FileHandle(forWritingTo: errURL)
        defer {
            try? outHandle.close()
            try? errHandle.close()
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: cliPath)
        proc.arguments = [
            "init",
            "--relay", relayURL.absoluteString,
            "--name", hostName,
            "--poll-interval", "100ms",
        ]
        proc.environment = cliEnvironment()
        proc.standardOutput = outHandle
        proc.standardError = errHandle
        try proc.run()
        defer {
            if proc.isRunning {
                proc.terminate()
                proc.waitUntilExit()
            }
        }

        // Wait for `Code: <CODE>` on stdout.
        let codeRegex = try NSRegularExpression(pattern: #"Code:\s*([A-Z0-9-]+)"#)
        var pairingCode: String?
        let codeDeadline = ContinuousClock.now + .seconds(10)
        while ContinuousClock.now < codeDeadline {
            let text = (try? String(contentsOf: outURL, encoding: .utf8)) ?? ""
            let range = NSRange(text.startIndex..<text.endIndex, in: text)
            if let match = codeRegex.firstMatch(in: text, range: range),
               let codeRange = Range(match.range(at: 1), in: text) {
                pairingCode = String(text[codeRange])
                break
            }
            if !proc.isRunning {
                let errText = (try? String(contentsOf: errURL, encoding: .utf8)) ?? ""
                throw CrossStackError.message("agent-access init exited before printing code (status=\(proc.terminationStatus)): stdout=\(text) stderr=\(errText)")
            }
            try await Task.sleep(for: .milliseconds(50))
        }

        let code = try #require(pairingCode, "Pairing code was never printed by `agent-access init`")
        let host = try await coordinator.approvePairing(rawCodeOrURI: code, isLocalMacHost: isLocalMacHost)

        // Wait for `agent-access init` to finish saving config.json and exit 0.
        let exitDeadline = ContinuousClock.now + .seconds(10)
        while proc.isRunning && ContinuousClock.now < exitDeadline {
            try await Task.sleep(for: .milliseconds(50))
        }
        if proc.isRunning {
            proc.terminate()
            proc.waitUntilExit()
            throw CrossStackError.message("agent-access init timed out after approval")
        }
        let stdout = (try? String(contentsOf: outURL, encoding: .utf8)) ?? ""
        let stderr = (try? String(contentsOf: errURL, encoding: .utf8)) ?? ""
        if proc.terminationStatus != 0 {
            throw CrossStackError.message("agent-access init failed (status=\(proc.terminationStatus)): stdout=\(stdout) stderr=\(stderr)")
        }
        return host
    }

    func submitRequest(reason: String, command: [String]) async throws -> String {
        var args = ["request", "--json", "--reason", reason, "--"]
        args.append(contentsOf: command)
        let result = try await runCLI(args)
        guard result.status == 0 else {
            throw CrossStackError.message("agent-access request failed (status=\(result.status)): stdout=\(result.stdout) stderr=\(result.stderr)")
        }
        guard let data = result.stdout.data(using: .utf8),
              let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let id = json["id"] as? String, !id.isEmpty else {
            throw CrossStackError.message("invalid JSON from `agent-access request`: \(result.stdout)")
        }
        spawnedRequestIDs.append(id)
        try await waitForHostConnected(requestID: id)
        return id
    }

    func waitForHostConnected(requestID: String, timeout: Duration = .seconds(10)) async throws {
        let deadline = ContinuousClock.now + timeout
        while ContinuousClock.now < deadline {
            let logText = relayLogContents()
            for rawLine in logText.split(whereSeparator: \.isNewline) {
                guard let data = String(rawLine).data(using: .utf8),
                      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                    continue
                }
                if (obj["msg"] as? String) == "host session connected",
                   (obj["request_id"] as? String) == requestID {
                    return
                }
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        throw CrossStackError.message("timed out waiting for detached helper to connect for \(requestID)")
    }

    func waitRequest(requestID: String, timeout: String = "15s") async throws -> String {
        let result = try await runCLI(["wait", "--timeout", timeout, "--json", requestID])
        guard result.status == 0 else {
            throw CrossStackError.message("agent-access wait failed (status=\(result.status)): stdout=\(result.stdout) stderr=\(result.stderr)")
        }
        guard let data = result.stdout.data(using: .utf8),
              let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let state = json["state"] as? String else {
            throw CrossStackError.message("invalid JSON from `agent-access wait`: \(result.stdout)")
        }
        return state
    }

    func writeScript(_ name: String, contents: String) throws -> URL {
        let url = tempDir.appendingPathComponent(name, isDirectory: false)
        try contents.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    func relayLogContents() -> String {
        try? relayLogHandle?.synchronize()
        return (try? String(contentsOf: relayLogURL, encoding: .utf8)) ?? ""
    }

    func helperLogContents() -> String {
        var combined = ""
        let rotated = cliConfigDir.appendingPathComponent("helper.log.1")
        if let text = try? String(contentsOf: rotated, encoding: .utf8) {
            combined += text
        }
        let current = cliConfigDir.appendingPathComponent("helper.log")
        if let text = try? String(contentsOf: current, encoding: .utf8) {
            combined += text
        }
        return combined
    }

    func dumpDiagnostics(context: String) {
        let diag = DiagnosticLog.readRecentLogs(maxBytes: 128 * 1024)
        print("""
        ========== CROSS-STACK DIAGNOSTICS (\(context)) ==========
        --- RELAY LOG ---
        \(relayLogContents())
        --- HELPER LOG ---
        \(helperLogContents())
        --- SWIFT DIAGNOSTIC LOG ---
        \(diag)
        ==========================================================
        """)
    }

    private func survivingHelperPIDs(for requestID: String) async -> [Int32] {
        guard let output = try? await runProcess(
            executable: "/usr/bin/pgrep",
            arguments: ["-f", "_helper --request-id \(requestID)"]
        ), output.status == 0 else {
            return []
        }
        return output.stdout
            .split(whereSeparator: \.isNewline)
            .compactMap { Int32($0.trimmingCharacters(in: .whitespaces)) }
    }

    private func forceKillChildren() {
        for reqID in spawnedRequestIDs {
            let killer = Process()
            killer.executableURL = URL(fileURLWithPath: "/usr/bin/pkill")
            killer.arguments = ["-9", "-f", "_helper --request-id \(reqID)"]
            try? killer.run()
            killer.waitUntilExit()
        }
        if let relay = relayProcess, relay.isRunning {
            relay.terminate()
            let deadline = Date().addingTimeInterval(2)
            while relay.isRunning && Date() < deadline {
                usleep(20_000)
            }
            if relay.isRunning {
                kill(relay.processIdentifier, SIGKILL)
                relay.waitUntilExit()
            }
        }
        relayProcess = nil
        try? relayLogHandle?.close()
        relayLogHandle = nil
    }

    /// Verifies all detached helpers exited cleanly, stops the relay, and cleans up temp files.
    func verifyCleanTeardown(context: String) async {
        defer {
            tornDown = true
            forceKillChildren()
            try? FileManager.default.removeItem(at: tempDir)
        }

        // Give detached helpers a short window to finish exiting after completion.
        var leaked: [String: [Int32]] = [:]
        let deadline = ContinuousClock.now + .seconds(5)
        while ContinuousClock.now < deadline {
            leaked.removeAll()
            for reqID in spawnedRequestIDs {
                let pids = await survivingHelperPIDs(for: reqID)
                if !pids.isEmpty {
                    leaked[reqID] = pids
                }
            }
            if leaked.isEmpty {
                break
            }
            try? await Task.sleep(for: .milliseconds(100))
        }

        if !leaked.isEmpty {
            dumpDiagnostics(context: "\(context) [leaked helper processes: \(leaked)]")
            Issue.record("Detached helper process(es) survived teardown: \(leaked)")
        }

        if let relay = relayProcess, relay.isRunning {
            relay.terminate()
            let stopDeadline = ContinuousClock.now + .seconds(3)
            while relay.isRunning && ContinuousClock.now < stopDeadline {
                try? await Task.sleep(for: .milliseconds(50))
            }
            if relay.isRunning {
                kill(relay.processIdentifier, SIGKILL)
                relay.waitUntilExit()
            }
        }
        relayProcess = nil
        try? relayLogHandle?.close()
        relayLogHandle = nil
    }
}

private func waitUntil(
    timeout: Duration = .seconds(15),
    pollInterval: Duration = .milliseconds(50),
    condition: @MainActor () async -> Bool
) async -> Bool {
    let deadline = ContinuousClock.now + timeout
    while ContinuousClock.now < deadline {
        if await condition() {
            return true
        }
        try? await Task.sleep(for: pollInterval)
    }
    return await condition()
}

private func parseDiagnosticPingRTTs(from logText: String) -> (okRTTs: [Int], failures: [String]) {
    var okRTTs: [Int] = []
    var failures: [String] = []
    for rawLine in logText.split(whereSeparator: \.isNewline) {
        let line = String(rawLine)
        if line.contains("[relay.ws] ws_ping_ok") {
            if let range = line.range(of: "rtt_ms=") {
                let tail = line[range.upperBound...].split(separator: " ", maxSplits: 1).first ?? ""
                if let rtt = Int(tail) {
                    okRTTs.append(rtt)
                }
            }
        } else if line.contains("ws_ping_timeout") || line.contains("ws_ping_error") || line.contains("ws_keepalive_") {
            failures.append(line)
        }
    }
    return (okRTTs, failures)
}

private func parseRelayPingRTTs(
    from logText: String,
    requestID: String
) -> (appRTTs: [Int], hostRTTs: [Int], failures: [String]) {
    var appRTTs: [Int] = []
    var hostRTTs: [Int] = []
    var failures: [String] = []
    for rawLine in logText.split(whereSeparator: \.isNewline) {
        let line = String(rawLine)
        guard let data = line.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            continue
        }
        guard (obj["request_id"] as? String) == requestID else {
            continue
        }
        let event = obj["event"] as? String ?? ""
        if event == "ws_ping_ok" {
            let role = obj["role"] as? String ?? ""
            let rtt = (obj["rtt_ms"] as? NSNumber)?.intValue ?? -1
            if role == "app" {
                appRTTs.append(rtt)
            } else if role == "host" {
                hostRTTs.append(rtt)
            }
        } else if event == "ws_keepalive_timeout" || event == "ws_keepalive_failed" {
            failures.append(line)
        }
    }
    return (appRTTs, hostRTTs, failures)
}

private func parseHelperPingRTTs(
    from logText: String,
    requestID: String
) -> (okRTTs: [Int], failures: [String]) {
    var okRTTs: [Int] = []
    var failures: [String] = []
    let reqNeedle = "request_id=\(requestID)"
    for rawLine in logText.split(whereSeparator: \.isNewline) {
        let line = String(rawLine)
        guard line.contains(reqNeedle) else { continue }
        if line.contains("event=ws_ping_ok") {
            if let range = line.range(of: "rtt_ms=") {
                let tail = line[range.upperBound...].split(separator: " ", maxSplits: 1).first ?? ""
                if let rtt = Int(tail) {
                    okRTTs.append(rtt)
                }
            }
        } else if line.contains("event=ws_keepalive_timeout") || line.contains("event=ws_keepalive_failed") {
            failures.append(line)
        }
    }
    return (okRTTs, failures)
}

@Suite("Cross-Stack E2E (Swift <-> Go Relay <-> CLI)", .serialized)
struct CrossStackE2ETests {

    @Test(.enabled(if: ProcessInfo.processInfo.environment["RELEASED_CLI"] != nil)) @MainActor
    func releasedRequestSurvivesReaderUpgrade() async throws {
        let harness = try CrossStackHarness()
        try await harness.startRelay()
        let (coordinator, client) = try await harness.setupSignedInCoordinator()
        _ = try await harness.pairHost(coordinator: coordinator, isLocalMacHost: false)
        let id = try await harness.submitRequest(reason: "Released request", command: ["/usr/bin/true"])
        try await coordinator.refreshRequests()
        let request = try #require(coordinator.requests.first(where: { $0.id == id }))
        #expect(request.reason == "Released request")
        #expect(!request.supportsDenyReason)
        await #expect(throws: RelayClientError.self) {
            try await coordinator.deny(requestID: id, reason: "unsupported")
        }
        try await coordinator.deny(requestID: id)
        let denied = try await client.getRequest(id: id, waitSeconds: nil)
        #expect(denied.state == .denied && !denied.hasDenyReason)
        #expect(try await harness.waitRequest(requestID: id) == "denied")
        let upgraded = try #require(ProcessInfo.processInfo.environment["UPGRADED_CLI"])
        let result = try await harness.runProcess(executable: upgraded, arguments: ["wait", "--timeout", "0", id],
                                                  environment: harness.cliEnvironment())
        #expect(result.status == 0 && result.stdout.trimmingCharacters(in: .whitespacesAndNewlines) == "denied")
        await harness.verifyCleanTeardown(context: "released request")
    }

    // Scenario 1: Idle session survives bidirectional WebSocket keepalive on all 4 legs
    // (Swift->Relay, Relay->Swift, Relay->CLI, CLI->Relay) and completes via delayed stdin.
    @Test @MainActor
    func idleSessionSurvivesBidirectionalKeepaliveAndDelayedStdin() async throws {
        DiagnosticLog.clearLogs()
        let harness = try CrossStackHarness(wsKeepaliveInterval: "1s", wsKeepaliveTimeout: "5s")
        var passed = false
        defer {
            if !passed {
                harness.dumpDiagnostics(context: "idleSessionSurvivesBidirectionalKeepaliveAndDelayedStdin")
            }
        }

        try await harness.startRelay()
        let (coordinator, _) = try await harness.setupSignedInCoordinator(
            keepaliveInterval: .seconds(1),
            pingTimeout: .seconds(5)
        )
        _ = try await harness.pairHost(coordinator: coordinator, isLocalMacHost: false)

        let scriptURL = try harness.writeScript(
            "idle_stdin.py",
            contents: """
            import sys, time
            print("READY_FOR_IDLE", flush=True)
            time.sleep(12)
            print("PASTE_KEY_NOW", flush=True)
            line = sys.stdin.readline().strip()
            if line != "secret-paste-ok":
                print(f"UNEXPECTED_INPUT={line}", flush=True)
                sys.exit(2)
            print("PASTE_ACCEPTED", flush=True)
            """
        )

        let reqID = try await harness.submitRequest(
            reason: "Cross-stack idle keepalive test",
            command: ["/usr/bin/env", "python3", scriptURL.path]
        )

        let requestFound = await waitUntil(timeout: .seconds(10)) {
            try? await coordinator.refreshRequests()
            return coordinator.requests.contains { $0.id == reqID }
        }
        try #require(requestFound, "Request \(reqID) did not appear in coordinator")

        try await coordinator.startReady(requestID: reqID)

        let readySeen = await waitUntil(timeout: .seconds(10)) {
            coordinator.activeSession?.terminalText.contains("READY_FOR_IDLE") == true
        }
        try #require(readySeen, "Initial prompt never arrived")

        let promptSeen = await waitUntil(timeout: .seconds(25)) {
            coordinator.activeSession?.terminalText.contains("PASTE_KEY_NOW") == true
                || coordinator.activeSession?.isFailed == true
        }
        try #require(promptSeen, "Session did not reach PASTE_KEY_NOW after 12s idle hold")
        #expect(coordinator.activeSession?.isFailed == false)
        #expect(coordinator.activeSession?.errorMessage == nil)

        try await coordinator.sendStdin("secret-paste-ok\n")

        let completed = await waitUntil(timeout: .seconds(10)) {
            coordinator.activeSession?.isCompleted == true
        }
        #expect(completed)
        let waitState = try await harness.waitRequest(requestID: reqID, timeout: "10s")
        #expect(waitState == "completed")

        // Verify all 4 keepalive legs logged >= 8 healthy pings with < 1000ms RTT and zero timeouts.
        let swiftStats = parseDiagnosticPingRTTs(from: DiagnosticLog.readRecentLogs(maxBytes: 128 * 1024))
        let relayStats = parseRelayPingRTTs(from: harness.relayLogContents(), requestID: reqID)
        let helperStats = parseHelperPingRTTs(from: harness.helperLogContents(), requestID: reqID)

        #expect(swiftStats.failures.isEmpty, "Unexpected Swift keepalive failures: \(swiftStats.failures)")
        #expect(swiftStats.okRTTs.count >= 8, "Expected >= 8 Swift->Relay ws_ping_ok, got \(swiftStats.okRTTs.count)")
        #expect((swiftStats.okRTTs.max() ?? 9999) < 1000, "Swift->Relay max RTT too high: \(swiftStats.okRTTs)")

        #expect(relayStats.failures.isEmpty, "Unexpected Relay keepalive failures: \(relayStats.failures)")
        #expect(relayStats.appRTTs.count >= 8, "Expected >= 8 Relay->Swift ws_ping_ok, got \(relayStats.appRTTs.count)")
        #expect((relayStats.appRTTs.max() ?? 9999) < 1000, "Relay->Swift max RTT too high: \(relayStats.appRTTs)")
        #expect(relayStats.hostRTTs.count >= 8, "Expected >= 8 Relay->CLI ws_ping_ok, got \(relayStats.hostRTTs.count)")
        #expect((relayStats.hostRTTs.max() ?? 9999) < 1000, "Relay->CLI max RTT too high: \(relayStats.hostRTTs)")

        #expect(helperStats.failures.isEmpty, "Unexpected CLI keepalive failures: \(helperStats.failures)")
        #expect(helperStats.okRTTs.count >= 8, "Expected >= 8 CLI->Relay ws_ping_ok, got \(helperStats.okRTTs.count)")
        #expect((helperStats.okRTTs.max() ?? 9999) < 1000, "CLI->Relay max RTT too high: \(helperStats.okRTTs)")

        passed = true
        await harness.verifyCleanTeardown(context: "idleSessionSurvivesBidirectionalKeepaliveAndDelayedStdin")
    }

    // Scenario 2: Same-Mac host paired without the "This Mac" flag auto-detects via
    // real Go ioreg UUID <-> Swift gethostuuid() parity and avoids NWError 48 bind conflict.
    @Test @MainActor
    func sameMacHostAutoDetectsMachineIDWithoutLocalFlagAndAvoidsBindConflict() async throws {
        DiagnosticLog.clearLogs()
        let harness = try CrossStackHarness()
        var passed = false
        defer {
            if !passed {
                harness.dumpDiagnostics(context: "sameMacHostAutoDetectsMachineIDWithoutLocalFlagAndAvoidsBindConflict")
            }
        }

        try #require(
            LocalMachineIdentity.currentFingerprint() != nil,
            "LocalMachineIdentity.currentFingerprint() must return a real macOS fingerprint"
        )

        try await harness.startRelay()
        let openedURLs = URLCollector()
        let loopbackHandler = MacAppLoopbackHandler(openURL: { url in
            openedURLs.record(url)
            return true
        })
        let (coordinator, _) = try await harness.setupSignedInCoordinator(loopbackHandler: loopbackHandler)

        // Explicitly pair with isLocalMacHost: false (simulates pairing this Mac via iPhone QR).
        let host = try await harness.pairHost(coordinator: coordinator, isLocalMacHost: false)
        #expect(!coordinator.localPairedHostIDs.contains(host.id))

        let portFile = harness.tempDir.appendingPathComponent("same_mac_port.txt")
        let scriptURL = try harness.writeScript(
            "same_mac_oauth.py",
            contents: """
            import http.server, socketserver, sys, urllib.parse
            got_code = None

            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    global got_code
                    parsed = urllib.parse.urlparse(self.path)
                    qs = urllib.parse.parse_qs(parsed.query)
                    if parsed.path == "/callback" and qs.get("code") == ["same-mac-e2e-ok"]:
                        got_code = qs["code"][0]
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b"OK")
                        return
                    self.send_response(400)
                    self.end_headers()
                def log_message(self, format, *args):
                    pass

            httpd = socketserver.TCPServer(("127.0.0.1", 0), Handler)
            port = httpd.server_address[1]
            with open(sys.argv[1], "w") as f:
                f.write(str(port))
            redirect = urllib.parse.quote(f"http://127.0.0.1:{port}/callback", safe="")
            print(f"Open https://auth.example.test/authorize?redirect_uri={redirect}", flush=True)
            httpd.handle_request()
            httpd.server_close()
            if got_code != "same-mac-e2e-ok":
                sys.exit(2)
            print("OAUTH_COMPLETE", flush=True)
            """
        )

        let reqID = try await harness.submitRequest(
            reason: "Cross-stack same-Mac loopback test",
            command: ["/usr/bin/env", "python3", scriptURL.path, portFile.path]
        )

        let requestFound = await waitUntil(timeout: .seconds(10)) {
            try? await coordinator.refreshRequests()
            return coordinator.requests.contains { $0.id == reqID }
        }
        try #require(requestFound, "Request \(reqID) did not appear in coordinator")

        // Real Go ioreg UUID <-> Swift gethostuuid() parity must auto-detect this Mac.
        #expect(coordinator.localPairedHostIDs.contains(host.id))

        try await coordinator.startReady(requestID: reqID)

        let linkCaptured = await waitUntil(timeout: .seconds(10)) {
            coordinator.activeSession?.links.contains { $0.url.host == "auth.example.test" } == true
        }
        try #require(linkCaptured, "OAuth authorize link was never captured")

        let link = try #require(coordinator.activeSession?.links.first { $0.url.host == "auth.example.test" })
        let opened = await coordinator.openCapturedLink(link)
        #expect(opened == true)
        #expect(openedURLs.snapshot().contains(link.url))
        #expect(await loopbackHandler.activeForwarderCount == 0)
        #expect(coordinator.activeSession?.errorMessage == nil)

        // Complete the login by hitting the CLI's loopback callback port directly (just like Safari on the same Mac).
        let portText = try String(contentsOf: portFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let callbackURL = try #require(URL(string: "http://127.0.0.1:\(portText)/callback?code=same-mac-e2e-ok"))
        let urlSession = URLSession(configuration: .ephemeral)
        defer { urlSession.invalidateAndCancel() }
        let (_, response) = try await urlSession.data(from: callbackURL)
        #expect((response as? HTTPURLResponse)?.statusCode == 200)

        let completed = await waitUntil(timeout: .seconds(10)) {
            coordinator.activeSession?.isCompleted == true
        }
        #expect(completed)
        let waitState = try await harness.waitRequest(requestID: reqID, timeout: "10s")
        #expect(waitState == "completed")

        passed = true
        await harness.verifyCleanTeardown(context: "sameMacHostAutoDetectsMachineIDWithoutLocalFlagAndAvoidsBindConflict")
    }

    // Scenario 3: Pasted loopback callback URL replays through E2EE to the real CLI listener.
    @Test @MainActor
    func pastedCallbackURLReplaysThroughE2EE() async throws {
        DiagnosticLog.clearLogs()
        let harness = try CrossStackHarness()
        var passed = false
        defer {
            if !passed {
                harness.dumpDiagnostics(context: "pastedCallbackURLReplaysThroughE2EE")
            }
        }

        try await harness.startRelay()
        let (coordinator, _) = try await harness.setupSignedInCoordinator()
        _ = try await harness.pairHost(coordinator: coordinator, isLocalMacHost: false)

        let portFile = harness.tempDir.appendingPathComponent("pasted_port.txt")
        let receivedFile = harness.tempDir.appendingPathComponent("pasted_received.txt")
        let scriptURL = try harness.writeScript(
            "pasted_callback.py",
            contents: """
            import http.server, socketserver, sys, urllib.parse
            got_code = None

            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    global got_code
                    parsed = urllib.parse.urlparse(self.path)
                    qs = urllib.parse.parse_qs(parsed.query)
                    if parsed.path == "/oauth/callback" and qs.get("code") == ["pasted-e2e-code"]:
                        got_code = qs["code"][0]
                        with open(sys.argv[2], "w") as f:
                            f.write(got_code)
                        self.send_response(200)
                        self.send_header("Content-Type", "text/plain")
                        self.end_headers()
                        self.wfile.write(b"REPLAY_OK")
                        return
                    self.send_response(400)
                    self.end_headers()
                def log_message(self, format, *args):
                    pass

            httpd = socketserver.TCPServer(("127.0.0.1", 0), Handler)
            port = httpd.server_address[1]
            with open(sys.argv[1], "w") as f:
                f.write(str(port))
            # Emit a provider URL without redirect_uri so pasted-callback fallback is enabled.
            print("Visit https://provider.example.test/login to authenticate", flush=True)
            httpd.handle_request()
            httpd.server_close()
            if got_code != "pasted-e2e-code":
                sys.exit(2)
            print("PASTED_CALLBACK_DONE", flush=True)
            """
        )

        let reqID = try await harness.submitRequest(
            reason: "Cross-stack pasted callback replay test",
            command: ["/usr/bin/env", "python3", scriptURL.path, portFile.path, receivedFile.path]
        )

        let requestFound = await waitUntil(timeout: .seconds(10)) {
            try? await coordinator.refreshRequests()
            return coordinator.requests.contains { $0.id == reqID }
        }
        try #require(requestFound)

        try await coordinator.startReady(requestID: reqID)

        let urlCaptured = await waitUntil(timeout: .seconds(10)) {
            coordinator.activeSession?.links.contains { $0.url.host == "provider.example.test" } == true
                && FileManager.default.fileExists(atPath: portFile.path)
        }
        try #require(urlCaptured, "Provider URL was not captured or callback server did not bind")

        let portText = try String(contentsOf: portFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let replayResponse = try await coordinator.submitPastedLoopbackURL(
            "http://127.0.0.1:\(portText)/oauth/callback?code=pasted-e2e-code"
        )
        #expect(replayResponse.statusCode == 200)
        #expect(String(decoding: replayResponse.body, as: UTF8.self) == "REPLAY_OK")

        let receivedCode = try String(contentsOf: receivedFile, encoding: .utf8)
        #expect(receivedCode == "pasted-e2e-code")

        let completed = await waitUntil(timeout: .seconds(10)) {
            coordinator.activeSession?.isCompleted == true
        }
        #expect(completed)
        let waitState = try await harness.waitRequest(requestID: reqID, timeout: "10s")
        #expect(waitState == "completed")

        passed = true
        await harness.verifyCleanTeardown(context: "pastedCallbackURLReplaysThroughE2EE")
    }

    // Scenario 4: Failed command preserves terminal output; Retry succeeds with stdin.
    @Test @MainActor
    func failedCommandPreservesTerminalOutputAndRetrySucceeds() async throws {
        DiagnosticLog.clearLogs()
        let harness = try CrossStackHarness()
        var passed = false
        defer {
            if !passed {
                harness.dumpDiagnostics(context: "failedCommandPreservesTerminalOutputAndRetrySucceeds")
            }
        }

        try await harness.startRelay()
        let (coordinator, _) = try await harness.setupSignedInCoordinator()
        _ = try await harness.pairHost(coordinator: coordinator, isLocalMacHost: false)

        let markerURL = harness.tempDir.appendingPathComponent("attempt1.marker")
        let scriptURL = try harness.writeScript(
            "fail_then_succeed.py",
            contents: """
            import os, sys
            marker = sys.argv[1]
            if not os.path.exists(marker):
                with open(marker, "w") as f:
                    f.write("attempt1")
                print("ATTEMPT1_FAILURE_DETAIL_LINE", flush=True)
                sys.exit(1)
            print("ATTEMPT2_ENTER_CODE", flush=True)
            line = sys.stdin.readline().strip()
            if line != "retry-pass-123":
                sys.exit(3)
            print("ATTEMPT2_OK", flush=True)
            """
        )

        let reqID = try await harness.submitRequest(
            reason: "Cross-stack retry after failure test",
            command: ["/usr/bin/env", "python3", scriptURL.path, markerURL.path]
        )

        let requestFound = await waitUntil(timeout: .seconds(10)) {
            try? await coordinator.refreshRequests()
            return coordinator.requests.contains { $0.id == reqID }
        }
        try #require(requestFound)

        try await coordinator.startReady(requestID: reqID)

        let failed = await waitUntil(timeout: .seconds(10)) {
            coordinator.activeSession?.isFailed == true
        }
        try #require(failed, "Expected attempt 1 to fail")
        #expect(coordinator.activeSession?.failedExitCode == 1)
        #expect(coordinator.activeSession?.terminalText.contains("ATTEMPT1_FAILURE_DETAIL_LINE") == true)

        try await coordinator.retryFailedSession()

        let retryPrompt = await waitUntil(timeout: .seconds(10)) {
            coordinator.activeSession?.attempt == 2
                && coordinator.activeSession?.terminalText.contains("ATTEMPT2_ENTER_CODE") == true
        }
        try #require(retryPrompt, "Retry attempt 2 did not reach ATTEMPT2_ENTER_CODE")

        try await coordinator.sendStdin("retry-pass-123\n")

        let completed = await waitUntil(timeout: .seconds(10)) {
            coordinator.activeSession?.isCompleted == true
        }
        #expect(completed)
        let waitState = try await harness.waitRequest(requestID: reqID, timeout: "10s")
        #expect(waitState == "completed")

        passed = true
        await harness.verifyCleanTeardown(context: "failedCommandPreservesTerminalOutputAndRetrySucceeds")
    }

    // Scenario 5: A deny reason typed in the app reaches the real CLI end-to-end encrypted;
    // a blank reason stays a bare denial.
    @Test @MainActor
    func denyReasonReachesCLIEndToEndEncrypted() async throws {
        DiagnosticLog.clearLogs()
        let harness = try CrossStackHarness()
        var passed = false
        defer {
            if !passed {
                harness.dumpDiagnostics(context: "denyReasonReachesCLIEndToEndEncrypted")
            }
        }

        try await harness.startRelay()
        let (coordinator, _) = try await harness.setupSignedInCoordinator()
        _ = try await harness.pairHost(coordinator: coordinator, isLocalMacHost: false)

        let denyReason = "Wrong AWS account — retry with --profile prod"
        let reasonedID = try await harness.submitRequest(reason: "Cross-stack deny reason test", command: ["/usr/bin/true"])
        let bareID = try await harness.submitRequest(reason: "Cross-stack bare deny test", command: ["/usr/bin/true"])
        let requestsFound = await waitUntil(timeout: .seconds(10)) {
            try? await coordinator.refreshRequests()
            return Set(coordinator.requests.map(\.id)).isSuperset(of: [reasonedID, bareID])
        }
        try #require(requestsFound)

        try await coordinator.deny(requestID: reasonedID, reason: "  \(denyReason)\n")
        try await coordinator.deny(requestID: bareID, reason: "   ")

        func waitJSON(_ requestID: String) async throws -> [String: String] {
            let result = try await harness.runCLI(["wait", "--timeout", "10s", "--json", requestID])
            try #require(result.status == 0, "wait --json failed: \(result.stderr)")
            return try #require(try JSONSerialization.jsonObject(with: Data(result.stdout.utf8)) as? [String: String])
        }
        func waitText(_ requestID: String) async throws -> String {
            let result = try await harness.runCLI(["wait", "--timeout", "0", requestID])
            try #require(result.status == 0, "wait failed: \(result.stderr)")
            return result.stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        #expect(try await waitJSON(reasonedID) == ["id": reasonedID, "state": "denied", "deny_reason": denyReason])
        #expect(try await waitText(reasonedID) == "denied (reason=\(denyReason))")
        #expect(try await waitJSON(bareID) == ["id": bareID, "state": "denied"])
        #expect(try await waitText(bareID) == "denied")

        // The relay only ever handled the opaque envelope.
        #expect(!harness.relayLogContents().contains(denyReason))

        passed = true
        await harness.verifyCleanTeardown(context: "denyReasonReachesCLIEndToEndEncrypted")
    }
}
#endif

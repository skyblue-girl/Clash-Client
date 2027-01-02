import Foundation
import SwiftUI

// Root TUN service (macOS only): a launchd daemon running the embedded
// mihomo core as root, Verge Rev style. No developer certificate needed:
// the user authorizes installation once with an admin password, after
// which the daemon watches an "enabled" flag file in the user's config
// directory and starts/stops the core. The core's external controller
// listens on 127.0.0.1 only and requires a per-install secret.
//
// This replaces the Network Extension tunnel on macOS (unsigned builds
// cannot load it): the in-app node UI, connections and traffic talk to
// the root core's controller API while TUN is running. Modules/MITM do
// not exist on macOS in this fork.

@MainActor
final class ClashMacRootTunController: ObservableObject {
    static let shared = ClashMacRootTunController()

    /// Effective (override-script-applied) profile text, injected by the
    /// app so root TUN runs exactly what the profile page shows.
    static var profileTextProvider: (@MainActor () async -> String?)?

    @Published private(set) var installed = false
    @Published private(set) var running = false
    @Published private(set) var busy = false
    @Published var message = ""
    @Published private(set) var traffic = ClashTrafficSnapshot()
    private(set) var proxiesData: Data?
    private(set) var mode = "rule"
    private var pollTask: Task<Void, Never>?
    private var lastTotals: (up: Int64, down: Int64, at: Date)?

    init() {
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.poll()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    private var enabledFlagExists: Bool {
        FileManager.default.fileExists(
            atPath: configDirectory.appendingPathComponent("enabled").path)
    }

    private func poll() async {
        installed = FileManager.default.fileExists(atPath: plistPath)
        guard enabledFlagExists else {
            if running { running = false; proxiesData = nil; traffic = ClashTrafficSnapshot() }
            return
        }
        guard await apiVersion() != nil else {
            if running { running = false }
            return
        }
        running = true
        if let (_, data) = await api("GET", "/proxies") { proxiesData = data }
        if let (_, data) = await api("GET", "/configs"),
           let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let value = object["mode"] as? String {
            mode = value
        }
        if let (_, data) = await api("GET", "/connections"),
           let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let up = (object["uploadTotal"] as? NSNumber)?.int64Value ?? 0
            let down = (object["downloadTotal"] as? NSNumber)?.int64Value ?? 0
            let now = Date()
            var next = traffic
            if let last = lastTotals, now > last.at {
                let span = now.timeIntervalSince(last.at)
                next.upload = max(0, Int64(Double(up - last.up) / span))
                next.download = max(0, Int64(Double(down - last.down) / span))
                next.uploadHistory = Array((next.uploadHistory + [next.upload]).suffix(30))
                next.downloadHistory = Array((next.downloadHistory + [next.download]).suffix(30))
            }
            next.uploadTotal = up
            next.downloadTotal = down
            lastTotals = (up, down, now)
            traffic = next
        }
    }

    @discardableResult
    func api(_ method: String, _ path: String, body: Data? = nil) async -> (Int, Data)? {
        guard let url = URL(string: "http://127.0.0.1:\(Self.controllerPort)\(path)") else { return nil }
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpBody = body
        if body != nil { request.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        request.timeoutInterval = 5
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              let http = response as? HTTPURLResponse else { return nil }
        return (http.statusCode, data)
    }

    private static func escaped(_ name: String) -> String {
        name.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? name
    }

    func select(group: String, name: String) async -> Bool {
        let body = try? JSONSerialization.data(withJSONObject: ["name": name])
        guard let (status, _) = await api("PUT", "/proxies/\(Self.escaped(group))", body: body),
              status == 204 || status == 200 else {
            message = "Root TUN: switching \(group) to \(name) failed."
            return false
        }
        await poll()
        // Read back: only claim success when the core holds the pick.
        if let data = proxiesData,
           let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let proxies = object["proxies"] as? [String: Any],
           let entry = proxies[group] as? [String: Any],
           entry["now"] as? String == name {
            return true
        }
        message = "Root TUN: \(group) did not take \(name)."
        return false
    }

    func unfix(group: String) async -> Bool {
        guard let (status, _) = await api("DELETE", "/proxies/\(Self.escaped(group))"),
              status == 204 || status == 200 else {
            message = "Root TUN: unfixing \(group) failed."
            return false
        }
        await poll()
        return true
    }

    func testDelay(name: String, url: String) async -> Int {
        let target = url.isEmpty ? "https://www.gstatic.com/generate_204" : url
        let query = "url=\(target.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? target)&timeout=5000"
        guard let (status, data) = await api(
            "GET", "/proxies/\(Self.escaped(name))/delay?\(query)"),
            status == 200,
            let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            let delay = (object["delay"] as? NSNumber)?.intValue else { return -1 }
        return delay
    }

    func closeConnections() async {
        _ = await api("DELETE", "/connections")
    }

    static let controllerPort = 19090
    static let mixedPort = 17890

    private var label: String {
        (Bundle.main.bundleIdentifier ?? "clash") + ".roottun"
    }
    private var helperDirectory: String { "/Library/PrivilegedHelperTools/\(label)" }
    private var plistPath: String { "/Library/LaunchDaemons/\(label).plist" }
    private var configDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser
        return base.appendingPathComponent(Bundle.main.bundleIdentifier ?? "clash", isDirectory: true)
            .appendingPathComponent("roottun", isDirectory: true)
    }
    private var bundledCore: URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/clash-core")
    }
    private var secret: String {
        let key = "roottun.secret"
        if let saved = UserDefaults.standard.string(forKey: key), !saved.isEmpty { return saved }
        let generated = UUID().uuidString
        UserDefaults.standard.set(generated, forKey: key)
        return generated
    }

    func refresh() async {
        installed = FileManager.default.fileExists(atPath: plistPath)
        let version = await apiVersion()
        running = installed && version != nil
    }

    // MARK: - Install / uninstall (one admin prompt each)

    func install() async {
        guard !busy else { return }
        guard FileManager.default.isExecutableFile(atPath: bundledCore.path) else {
            message = "Embedded core missing (Contents/Helpers/clash-core)."
            return
        }
        busy = true
        defer { busy = false }
        do {
            try FileManager.default.createDirectory(at: configDirectory, withIntermediateDirectories: true)
            let script = installScript()
            let ok = try await runPrivileged(script)
            message = ok ? "TUN service installed." : "Installation was cancelled or failed."
        } catch {
            message = "Install failed: \(error.localizedDescription)"
        }
        await refresh()
    }

    func uninstall() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        stopFlag()
        let script = """
        #!/bin/sh
        launchctl bootout system/\(label) 2>/dev/null || true
        rm -f '\(plistPath)'
        rm -rf '\(helperDirectory)'
        """
        let ok = (try? await runPrivileged(script)) ?? false
        message = ok ? "TUN service uninstalled." : "Uninstall was cancelled or failed."
        await refresh()
    }

    private func installScript() -> String {
        let wrapper = """
        #!/bin/sh
        DIR="$1"
        CORE="$(dirname "$0")/clash-core"
        while :; do
          if [ -f "$DIR/enabled" ] && [ -f "$DIR/config.yaml" ]; then
            "$CORE" -d "$DIR" -f "$DIR/config.yaml" >>"$DIR/core.log" 2>&1 &
            pid=$!
            while [ -f "$DIR/enabled" ] && kill -0 "$pid" 2>/dev/null; do sleep 2; done
            kill "$pid" 2>/dev/null
            wait "$pid" 2>/dev/null
          else
            sleep 2
          fi
        done
        """
        let plist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
        <key>Label</key><string>\(label)</string>
        <key>ProgramArguments</key><array>
        <string>/bin/sh</string>
        <string>\(helperDirectory)/run.sh</string>
        <string>\(configDirectory.path)</string>
        </array>
        <key>RunAtLoad</key><true/>
        <key>KeepAlive</key><true/>
        <key>ThrottleInterval</key><integer>5</integer>
        </dict></plist>
        """
        let user = NSUserName()
        return """
        #!/bin/sh
        set -e
        mkdir -p '\(helperDirectory)' '\(configDirectory.path)'
        cp '\(bundledCore.path)' '\(helperDirectory)/clash-core'
        chmod 755 '\(helperDirectory)/clash-core'
        cat > '\(helperDirectory)/run.sh' <<'WRAPPER_EOF'
        \(wrapper)
        WRAPPER_EOF
        chmod 755 '\(helperDirectory)/run.sh'
        cat > '\(plistPath)' <<'PLIST_EOF'
        \(plist)
        PLIST_EOF
        chown root:wheel '\(plistPath)' '\(helperDirectory)/clash-core' '\(helperDirectory)/run.sh'
        chmod 644 '\(plistPath)'
        for f in GeoIP.dat GeoSite.dat geoip.metadb; do
          src="\(Bundle.main.bundleURL.path)/Contents/Resources/$f"
          if [ -f "$src" ]; then cp "$src" '\(configDirectory.path)/' || true; fi
        done
        chown -R '\(user)' '\(configDirectory.path)' || true
        launchctl bootout system/\(label) 2>/dev/null || true
        launchctl bootstrap system '\(plistPath)'
        """
    }

    private func runPrivileged(_ script: String) async throws -> Bool {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("clash-roottun-\(UUID().uuidString).sh")
        try script.write(to: url, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: url) }
        let command = "/bin/sh '\(url.path)'"
        let appleScript = "do shell script \"\(command)\" with administrator privileges"
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
                process.arguments = ["-e", appleScript]
                process.standardOutput = Pipe()
                process.standardError = Pipe()
                do {
                    try process.run()
                    process.waitUntilExit()
                    continuation.resume(returning: process.terminationStatus == 0)
                } catch {
                    continuation.resume(returning: false)
                }
            }
        }
    }

    // MARK: - Start / stop TUN

    func start() async {
        guard !busy else { return }
        if !installed {
            await install()
            guard installed else { return }
        }
        let provided = await Self.profileTextProvider?()
        guard let profile = provided ?? ActiveConfigurationText.current(), !profile.isEmpty else {
            message = "No active profile to run."
            return
        }
        busy = true
        defer { busy = false }
        do {
            try FileManager.default.createDirectory(at: configDirectory, withIntermediateDirectories: true)
            stopFlag()
            // Give a previously running core a moment to exit so the new
            // config is the one that loads.
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            let config = Self.rootTunConfig(from: profile, secret: secret)
            let configURL = configDirectory.appendingPathComponent("config.yaml")
            try config.write(to: configURL, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configURL.path)
            FileManager.default.createFile(
                atPath: configDirectory.appendingPathComponent("enabled").path, contents: nil)
            for _ in 0..<15 {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                if let version = await apiVersion() {
                    message = "Root TUN running (core \(version))."
                    await refresh()
                    return
                }
            }
            message = "Core did not come up; see \(configDirectory.path)/core.log"
        } catch {
            message = "Start failed: \(error.localizedDescription)"
        }
        await refresh()
    }

    func stop() async {
        stopFlag()
        message = "Root TUN stopped."
        try? await Task.sleep(nanoseconds: 1_000_000_000)
        await refresh()
    }

    private func stopFlag() {
        try? FileManager.default.removeItem(at: configDirectory.appendingPathComponent("enabled"))
    }

    private func apiVersion() async -> String? {
        var request = URLRequest(url: URL(string: "http://127.0.0.1:\(Self.controllerPort)/version")!)
        request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        request.timeoutInterval = 2
        guard let (data, response) = try? await URLSession.shared.data(for: request),
              (response as? HTTPURLResponse)?.statusCode == 200,
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return nil }
        return object["version"] as? String ?? "unknown"
    }

    // MARK: - Config transform

    /// Strip listener/controller/tun keys from the profile and append the
    /// root-TUN ones. Line-based top-level key removal; indented blocks
    /// belonging to a stripped key go with it.
    static func rootTunConfig(from profile: String, secret: String) -> String {
        let stripped: Set<String> = [
            "tun", "external-controller", "external-controller-tls",
            "external-controller-unix", "external-controller-pipe",
            "external-ui", "secret", "mixed-port", "port", "socks-port",
            "redir-port", "tproxy-port", "allow-lan", "bind-address",
        ]
        var kept: [String] = []
        var skipping = false
        var hasDNS = false
        for line in profile.components(separatedBy: "\n") {
            let isTopLevel = !line.isEmpty && !line.hasPrefix(" ") && !line.hasPrefix("\t")
                && !line.hasPrefix("#") && line.contains(":")
            if isTopLevel {
                let key = String(line.prefix(while: { $0 != ":" }))
                    .trimmingCharacters(in: .whitespaces)
                skipping = stripped.contains(key)
                if key == "dns" { hasDNS = true }
            }
            if !skipping { kept.append(line) }
        }
        var result = kept.joined(separator: "\n")
        if !result.hasSuffix("\n") { result += "\n" }
        result += """
        mixed-port: \(mixedPort)
        allow-lan: false
        bind-address: 127.0.0.1
        external-controller: 127.0.0.1:\(controllerPort)
        secret: '\(secret)'
        tun:
          enable: true
          stack: gvisor
          auto-route: true
          auto-detect-interface: true
          dns-hijack:
            - any:53

        """
        if !hasDNS {
            result += """
            dns:
              enable: true
              enhanced-mode: fake-ip
              fake-ip-range: 198.18.0.1/16
              nameserver:
                - 223.5.5.5
                - 8.8.8.8

            """
        }
        return result
    }
}

struct ClashMacRootTunSection: View {
    @ObservedObject private var controller = ClashMacRootTunController.shared

    var body: some View {
        Section {
            LabeledContent("Service", value: controller.installed ? "Installed" : "Not installed")
            LabeledContent("TUN", value: controller.running ? "Running" : "Stopped")
            if controller.installed {
                if controller.running {
                    Button("Stop Root TUN") { Task { await controller.stop() } }
                } else {
                    Button("Start Root TUN") { Task { await controller.start() } }
                }
                Button("Uninstall TUN Service", role: .destructive) {
                    Task { await controller.uninstall() }
                }
            } else {
                Button("Install TUN Service…") { Task { await controller.install() } }
            }
            if !controller.message.isEmpty {
                Text(controller.message)
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Root TUN Service")
        } footer: {
            Text("Runs the embedded core as root via launchd (one admin password to install), so TUN works without a developer certificate. Uses the active profile (override script included); node switching, connections and traffic in the app talk to this core. Controller: 127.0.0.1:\(ClashMacRootTunController.controllerPort) with secret.")
        }
        .disabled(controller.busy)
        .task { await controller.refresh() }
    }
}

// MARK: - Node UI bridge

/// NodesCommanding decorator: while root TUN runs, node switching,
/// latency tests and connection closing go to the root core's
/// controller API; otherwise everything forwards to the NE command
/// client unchanged.
@MainActor
final class ClashMacRootTunCommandProxy: NodesCommanding {
    private let base: ClashCommandClient
    private let root = ClashMacRootTunController.shared
    private var rootError = ""
    private var rootFailure: SelectionFailure = .notAnswered

    init(base: ClashCommandClient) { self.base = base }

    private var rootActive: Bool { root.running }

    var isConnected: Bool { rootActive || base.isConnected }
    var tunnelIsUp: Bool { rootActive || base.tunnelIsUp }
    var isReopeningControlSession: Bool { base.isReopeningControlSession }
    var coreSession: String? { rootActive ? "roottun" : base.coreSession }
    var mode: String { rootActive ? root.mode : base.mode }
    var proxiesData: Data? { rootActive ? root.proxiesData : base.proxiesData }
    var lastCommandError: String { rootActive ? rootError : base.lastCommandError }
    var lastSelectionFailure: SelectionFailure { rootActive ? rootFailure : base.lastSelectionFailure }
    var extensionMemoryBytes: Int64 { base.extensionMemoryBytes }
    var nodeListRevision: String? { base.nodeListRevision }
    var nodePages: NodePageSource? { rootActive ? nil : base.nodePages }
    var checksSelections: Bool { rootActive ? false : base.checksSelections }
    var proxiesRunning: ExpectedConfigurationGate.Running {
        rootActive ? .notSaid : base.proxiesRunning
    }

    func whatRuns() async -> ExpectedConfigurationGate.Running {
        rootActive ? .notSaid : await base.whatRuns()
    }

    func refreshMetadata() async {
        if rootActive { await root.refresh() } else { await base.refreshMetadata() }
    }

    func nodesRefreshMetadata() async -> Bool {
        if rootActive { await root.refresh(); return root.proxiesData != nil }
        return await base.nodesRefreshMetadata()
    }

    func select(group: String, name: String) async -> Bool {
        guard rootActive else { return await base.select(group: group, name: name) }
        let ok = await root.select(group: group, name: name)
        rootError = ok ? "" : root.message
        rootFailure = ok ? .notAnswered : .notHeld
        return ok
    }

    func select(group: String, name: String, expect: ExpectedConfigurationGate.Revision) async -> Bool {
        if rootActive { return await select(group: group, name: name) }
        return await base.select(group: group, name: name, expect: expect)
    }

    func unfix(group: String) async -> Bool {
        guard rootActive else { return await base.unfix(group: group) }
        let ok = await root.unfix(group: group)
        rootError = ok ? "" : root.message
        return ok
    }

    func unfix(group: String, expect: ExpectedConfigurationGate.Revision) async -> Bool {
        if rootActive { return await unfix(group: group) }
        return await base.unfix(group: group, expect: expect)
    }

    func closeConnectionsAfterProxySelection() async {
        if rootActive { await root.closeConnections() }
        else { await base.closeConnectionsAfterProxySelection() }
    }

    func closeConnectionsMoved(by picks: [ProxyGroupPick]) async {
        if rootActive { await root.closeConnections() }
        else { await base.closeConnectionsMoved(by: picks) }
    }

    func closeConnectionsMoved(
        by picks: [ProxyGroupPick], whileRuns expect: ExpectedConfigurationGate.Revision
    ) async -> Bool {
        if rootActive { await root.closeConnections(); return true }
        return await base.closeConnectionsMoved(by: picks, whileRuns: expect)
    }

    func reconnectAfterRuntimeChange() { base.reconnectAfterRuntimeChange() }

    func nodesTestDelay(name: String, url: String) async -> Int {
        if rootActive { return await root.testDelay(name: name, url: url) }
        return await base.nodesTestDelay(name: name, url: url)
    }

    func nodesTestDelayWithReason(name: String, url: String) async -> (delay: Int, category: String) {
        if rootActive {
            let delay = await root.testDelay(name: name, url: url)
            return (delay, delay < 0 ? "root-tun-delay-failed" : "")
        }
        return await base.nodesTestDelayWithReason(name: name, url: url)
    }

    func extensionFootprintBytes() async -> Int64 { await base.extensionFootprintBytes() }

    func nodesProviderCatalog() async throws -> ProviderRuntimeCatalog {
        rootActive ? .empty : try await base.nodesProviderCatalog()
    }

    func nodesHealthCheckProvider(named name: String) async -> [String: Int] {
        rootActive ? [:] : await base.nodesHealthCheckProvider(named: name)
    }

    func nodesProxyDelays() async -> Data? {
        rootActive ? nil : await base.nodesProxyDelays()
    }

    func nodesProxyDelaysPage(since: Int64, after: String, limit: Int) async -> Data? {
        rootActive ? nil : await base.nodesProxyDelaysPage(since: since, after: after, limit: limit)
    }

    func nodesProxyDelaysPageRead(since: Int64, after: String, limit: Int) async -> DelayPageRead {
        rootActive ? .unsupported
            : await base.nodesProxyDelaysPageRead(since: since, after: after, limit: limit)
    }

    func nodesProviderReadings(named name: String, since: Int64) async -> [String: Int]? {
        rootActive ? nil : await base.nodesProviderReadings(named: name, since: since)
    }
}

// MARK: - Connections feed

/// Polls the root core's /connections (same JSON shape the parser
/// already reads) so the Connections page works under root TUN.
final class ClashMacRootTunConnectionsTransport: ConnectionSourceTransport, @unchecked Sendable {
    private let receive: (ConnectionTransportEvent) -> Void
    private var task: Task<Void, Never>?
    private let lock = NSLock()
    private var closed = false

    init(receive: @escaping (ConnectionTransportEvent) -> Void) {
        self.receive = receive
    }

    func connect() throws {
        task = Task { [weak self] in
            var announced = false
            while !Task.isCancelled {
                guard let self, !self.isClosed else { return }
                let result = await ClashMacRootTunController.shared.api("GET", "/connections")
                if let (status, data) = result, status == 200,
                   let text = String(data: data, encoding: .utf8) {
                    if !announced { self.receive(.connected); announced = true }
                    self.receive(.snapshot(text))
                } else if announced {
                    self.receive(.disconnected("Root TUN is not running."))
                    return
                }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    func close() {
        lock.lock(); closed = true; lock.unlock()
        task?.cancel()
    }

    func snapshot() throws -> String {
        let semaphore = DispatchSemaphore(value: 0)
        var text: String?
        Task {
            if let (status, data) = await ClashMacRootTunController.shared.api("GET", "/connections"),
               status == 200 {
                text = String(data: data, encoding: .utf8)
            }
            semaphore.signal()
        }
        _ = semaphore.wait(timeout: .now() + 5)
        guard let text else {
            throw NSError(domain: "Clash.Connections", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "Root TUN is not running."])
        }
        return text
    }

    func closeConnection(_ id: String) throws {
        Task { _ = await ClashMacRootTunController.shared.api("DELETE", "/connections/\(id)") }
    }

    func closeConnections() throws {
        Task { await ClashMacRootTunController.shared.closeConnections() }
    }

    @MainActor
    static func makeSource() -> ConnectionObservationSource<[ClashConnection]> {
        ConnectionObservationSource(
            maxFrames: 8,
            maxBytes: 64 * 1_024 * 1_024,
            parse: ConnectionsParser.parseValid,
            memoizesIdenticalFrames: false
        ) { receive in
            ClashMacRootTunConnectionsTransport(receive: receive)
        }
    }
}

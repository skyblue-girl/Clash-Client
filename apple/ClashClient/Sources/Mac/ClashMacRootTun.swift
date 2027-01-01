import Foundation
import SwiftUI

// Root TUN service (macOS only): a launchd daemon running the embedded
// mihomo core as root, Verge Rev style. No developer certificate needed:
// the user authorizes installation once with an admin password, after
// which the daemon watches an "enabled" flag file in the user's config
// directory and starts/stops the core. The core's external controller
// listens on 127.0.0.1 only and requires a per-install secret.
//
// This is independent of the Network Extension tunnel: module/MITM
// processing and the in-app node UI still belong to the NE path and do
// not apply while root TUN is running.

@MainActor
final class ClashMacRootTunController: ObservableObject {
    @Published private(set) var installed = false
    @Published private(set) var running = false
    @Published private(set) var busy = false
    @Published var message = ""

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
        guard installed else {
            message = "Install the TUN service first."
            return
        }
        guard let profile = ActiveConfigurationText.current(), !profile.isEmpty else {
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
    @StateObject private var controller = ClashMacRootTunController()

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
            Text("Runs the embedded core as root via launchd (one admin password to install), so TUN works without a developer certificate. Uses the active profile; modules/MITM and in-app node switching do not apply in this mode. Controller: 127.0.0.1:\(ClashMacRootTunController.controllerPort) with secret.")
        }
        .disabled(controller.busy)
        .task { await controller.refresh() }
    }
}

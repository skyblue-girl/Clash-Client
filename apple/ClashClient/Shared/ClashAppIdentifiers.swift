import Foundation
#if canImport(Security)
import Security
#endif

// Identifiers are derived from the running bundle ID instead of being
// hardcoded to the upstream "org.example.clash", so sideloaded builds
// signed under a different bundle ID (e.g. com.feng.clash) still find
// their app group container and packet tunnel extension.
enum ClashAppIdentifiers {
    // Sideloading tools may append the team ID to every bundle ID
    // (SideStore/AltStore: com.feng.clash.TEAMID,
    // com.feng.clash.extension.TEAMID), so split the running bundle ID
    // into base + optional team suffix instead of assuming a plain ID.
    private static let parsed: (base: String, teamSuffix: String) = {
        let id = Bundle.main.bundleIdentifier ?? "com.feng.clash"
        let parts = id.split(separator: ".").map(String.init)
        func isTeam(_ part: String) -> Bool {
            part.count == 10
                && part.allSatisfy { $0.isUppercase || $0.isNumber }
                && part.contains(where: { $0.isLetter })
        }
        let markers = ["extension", "controls", "share", "widgets",
                       "core", "packet-tunnel", "tvextension"]
        if let idx = parts.firstIndex(where: { markers.contains($0) }),
           idx >= 2 {
            // SideStore: com.feng.clash.TEAMID.extension
            // Others:    com.feng.clash.extension.TEAMID
            let before = Array(parts[..<idx])
            let after = Array(parts[(idx + 1)...])
            if let last = before.last, isTeam(last), before.count >= 3 {
                return (before.dropLast().joined(separator: "."), last)
            }
            if let first = after.first, isTeam(first) {
                return (before.joined(separator: "."), first)
            }
            return (before.joined(separator: "."), "")
        }
        // Main app: com.feng.clash.TEAMID
        if parts.count >= 4, let last = parts.last, isTeam(last) {
            return (parts.dropLast().joined(separator: "."), last)
        }
        return (id, "")
    }()

    static var base: String { parsed.base }

    private static func withSuffix(_ name: String) -> String {
        parsed.teamSuffix.isEmpty
            ? base + "." + name
            : base + "." + parsed.teamSuffix + "." + name
    }

    static var appBundleID: String {
        parsed.teamSuffix.isEmpty ? base : base + "." + parsed.teamSuffix
    }

    static var macAppBundleID: String { appBundleID }

    static var tvAppBundleID: String { appBundleID }

    static var packetTunnelExtensionBundleID: String { withSuffix("extension") }

    static var macPacketTunnelExtensionBundleID: String { withSuffix("packet-tunnel") }

    static var controlsExtensionBundleID: String { withSuffix("controls") }

    static var shareExtensionBundleID: String { withSuffix("share") }

    static var tvPacketTunnelExtensionBundleID: String { withSuffix("tvextension") }

    // Sideloading tools may rewrite the app group (e.g. appending the
    // team ID), so probe the likely candidates and keep the first one
    // whose container actually exists and is writable.
    static let appGroup: String = {
        // Prefer whatever app group the signing profile actually grants
        // (read from embedded.mobileprovision), so nothing is hardcoded
        // to a particular signer or team.
        var candidates = provisionedAppGroups()
        candidates.append("group." + base)
        if let team = teamID() {
            candidates.append("group." + base + "." + team)
        }
        for candidate in candidates {
            if let url = FileManager.default
                .containerURL(forSecurityApplicationGroupIdentifier: candidate),
               (try? FileManager.default.createDirectory(
                   at: url, withIntermediateDirectories: true)) != nil,
               FileManager.default.isWritableFile(atPath: url.path) {
                return candidate
            }
        }
        return candidates.first ?? ("group." + base)
    }()

    private static func provisionedAppGroups() -> [String] {
        guard let path = Bundle.main.path(
                forResource: "embedded", ofType: "mobileprovision"),
              let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8)),
              let plist = try? PropertyListSerialization.propertyList(
                  from: data.subdata(in: start.lowerBound..<end.upperBound),
                  format: nil) as? [String: Any],
              let entitlements = plist["Entitlements"] as? [String: Any],
              let groups = entitlements[
                  "com.apple.security.application-groups"] as? [String]
        else { return [] }
        return groups
    }

    static var defaultsSuite: String {
        return appGroup
    }

    static var iCloudContainer: String { "iCloud." + base }

    static var backgroundRefreshTask: String { base + ".refresh" }

    static let keychainService = "org.example.clash.credentials"

    private static func teamID() -> String? {
        #if canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: "clash.teamid.probe",
            kSecAttrService as String: "clash.teamid.probe",
            kSecReturnAttributes as String: true,
        ]
        var result: CFTypeRef?
        var status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            status = SecItemAdd(query as CFDictionary, &result)
        }
        guard status == errSecSuccess,
              let attrs = result as? [String: Any],
              let group = attrs[kSecAttrAccessGroup as String] as? String
        else { return nil }
        return group.components(separatedBy: ".").first
        #else
        return nil
        #endif
    }
}

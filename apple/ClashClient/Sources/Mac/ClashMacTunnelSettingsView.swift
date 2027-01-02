import ClashClientUI
import SwiftUI

// macOS fork: the Network Extension tunnel cannot load in unsigned
// builds, so its settings (Enforce Routes, Include All Networks,
// APNs, Hide VPN Icon, HomeKit, ...) are removed. Root TUN is the
// only tunnel on macOS.
struct ClashMacTunnelSettingsView: View {
    @ObservedObject var vpn: VPNController

    var body: some View {
        ClashMacSettingsFormContainer {
            ClashMacRootTunSection()
        }
    }
}

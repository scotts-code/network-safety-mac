# Setup

## 1. Build
1. Install Xcode 15 or later and XcodeGen: `brew install xcodegen`.
2. Clone the repo, then run once: `Tools/install-git-hooks.sh` and `xcodegen generate`.
3. Open `NetGuard.xcodeproj`. Select the NetGuard target, Signing & Capabilities, and choose your own Team (do not commit it).
4. Confirm: App Sandbox is **off**, Hardened Runtime is **on**. Both come from `project.yml`.
5. Run. A shield icon appears in the menu bar (there is no Dock icon).

## 2. Permissions on first launch
- **Location (While Using).** Allow it. macOS hides the Wi-Fi name and address without it. NetGuard never reads your coordinates.
- **Notifications.** Allow banners and sounds.
- If the SSID or BSSID shows as unavailable, check System Settings, Privacy & Security, Location Services, and enable NetGuard.

## 3. Optional: Wireshark (LAN Guard and RF Sweep)
1. Install Wireshark from wireshark.org. Keep it at `/Applications/Wireshark.app`.
2. Run the "Install ChmodBPF" package from the Wireshark disk image, then log out and back in.
3. Relaunch NetGuard. The tshark controls enable themselves.
Until then the popover shows "Requires Wireshark + ChmodBPF".

## 4. Optional: Flipper Zero WiFi board
1. Flash the Marauder firmware to the WiFi dev board, following the Marauder project's own instructions.
2. On the Flipper, open the USB-UART bridge app, connect it to the Mac by USB, then toggle the sensor in NetGuard.
Until then the row shows "Marauder firmware not detected".

## 5. First live test (checklist)
- [ ] Menu bar icon is green, yellow or blue to match your connection.
- [ ] Trust Current AP stores the pair; reopening the popover still shows it.
- [ ] Toggling Wi-Fi off with a wired or USB connection turns the icon blue.
- [ ] A notification appears when you move off 6 GHz.
- [ ] With tshark installed: LAN Guard toggles on and the tshark process stops when NetGuard quits.
- [ ] RF Sweep warns first, pauses Wi-Fi for about 30 seconds, then reconnects and shows a count.

## 6. Sharing the repo
Run `Tools/install-git-hooks.sh` before your first commit, and add your own
names and device addresses to `.privacy-blocklist`. See CONTRIBUTING.md.
To share the app as a download, sign with a Developer ID and notarize it.

# NetGuard build prompt

This is the original build prompt, unchanged, followed by the amendments agreed
before the build started. Where they differ, **the amendments win**. Every later
change is logged in [DECISIONS.md](DECISIONS.md).

## Amendments

1. **2.4 GHz is YELLOW, not RED.** A 2.4 GHz connection with no active threat is
   the Acceptable Fallback state. It still triggers the "dropped off 6 GHz"
   notification. `Open` and `WEP` security stay RED.
2. **Inbound SYNs only.** A capture on `en0` sees this Mac's own outbound SYNs.
   The scan rule counts only SYN packets whose destination is this Mac's own
   address, so ordinary browsing never trips it.
3. **Marauder firmware may be absent.** The Flipper WiFi board ships without
   Marauder firmware. The Flipper row shows "Marauder firmware not detected"
   and never fails. The 2.4 GHz sensor works once the board is flashed and the
   Flipper runs its USB-UART bridge app.
4. **tshark may be absent.** Wireshark and ChmodBPF are not installed yet. All
   tshark controls stay disabled with the "Requires Wireshark + ChmodBPF" notice.
5. **Project generated with XcodeGen** (`project.yml`), so builds are
   reproducible locally and in GitHub Actions.
6. **Nothing leaves the Mac.** No network-sending APIs, no URLs, no telemetry,
   no third-party imports. `Tools/privacy_check.py` enforces this in git hooks
   and CI. Network identifiers are never written to logs or committed.
7. **Setup note for other people** in [SETUP.md](SETUP.md).

## Original prompt

Build a complete, production-ready native macOS 14+ menu bar application in Swift and SwiftUI called **NetGuard** (a local wireless & network security watchdog). Do not use third-party Swift packages—use only Apple system frameworks (`SwiftUI`, `CoreWLAN`, `Network`, `CoreLocation`, `UserNotifications`, `Darwin`).

### 1. Project & Entitlements Setup
Provide step-by-step instructions for setting up the Xcode target, specifically:
- Disable **App Sandbox** (required to spawn `/Applications/Wireshark.app/Contents/MacOS/tshark` and open `/dev/cu.usbmodem*` serial ports) while keeping **Hardened Runtime** enabled.
- Add `NSLocationWhenInUseUsageDescription` to `Info.plist` and request `CLLocationManager` authorization on launch so macOS allows `CoreWLAN` to read unredacted `ssid` and `bssid` values.
- Request `UNUserNotificationCenter` permission on launch for native macOS banner and sound alerts.

### 2. Menu Bar UI & Color-Coded Badge (`NetGuardApp.swift` & `MenuBarView.swift`)
- Use `MenuBarExtra` with `.menuBarExtraStyle(.window)` so clicking the menu bar icon opens a clean, compact popover dashboard.
- Render the menu bar icon using an SF Symbol (`shield.lefthalf.filled`) with `.symbolRenderingMode(.palette)` and dynamic two-tone colors based on highest-severity state:
  1. **RED (`.white`, `.red`) — Critical / Active Threat:** Any active `tshark` alert, Flipper Zero deauth alert, BSSID mismatch (Evil Twin), `2.4GHz` band connection, or `Open`/`WEP` security.
  2. **BLUE (`.white`, `.blue`) — Wired / USB Tethered:** Wi-Fi is intentionally powered off and an active wired/USB interface (`en5`, `en7`, etc.) provides internet connectivity.
  3. **GREEN (`.white`, `.green`) — Optimal Baseline:** Connected on `6GHz` band with `WPA3` security and no active threats.
  4. **YELLOW (`.black`, `.yellow`) — Acceptable Fallback:** Connected on `5GHz` band or `WPA2` security with no active threats.
- In the menu bar popover, display:
  - Current Status Banner (Band, Channel, Security Protocol, SSID, BSSID, and DNS servers).
  - **"Trust Current AP"** button (pins the current `SSID -> BSSID` pair in `UserDefaults`; alerts if that SSID ever appears with a different BSSID).
  - **Continuous LAN Guard** toggle (runs `tshark` passively on `en0` without interrupting Wi-Fi).
  - **30-Second RF Airwave Sweep** button (warns the user that Wi-Fi will pause for 30 seconds, runs a monitor-mode sweep, and displays the summary result in the popover).
  - **Flipper Zero 2.4 GHz Sensor** toggle/status row (connects to `/dev/cu.usbmodemflip_*` when plugged in).
  - Recent Threat Log list (last 10 alerts with timestamps and a "Clear" button).

### 3. Wi-Fi & Network Watcher (`WiFiMonitor.swift`)
- Use `NWPathMonitor` to detect network changes immediately, supplemented by a 15-second fallback timer.
- Query `CWWiFiClient.shared().interface()` to read `wlanChannel()?.channelBand` (`2.4GHz`, `5GHz`, `6GHz`), `security()` (`WPA3 Personal`, `WPA3 Transition`, `WPA2 Personal`, `Open`, `WEP`), `ssid()`, `bssid()`, and `rssiValue()`.
- Parse active DNS servers via `scutil --dns` and flag if DNS changes unexpectedly on a trusted network.
- Trigger a debounced macOS notification (60-second per-category cooldown) whenever the connection drops off `6GHz`, uses weaker encryption than `WPA3`, or fails BSSID pinning.

### 4. Wireshark `tshark` Engine (`TSharkRunner.swift`)
- At startup, verify whether `/Applications/Wireshark.app/Contents/MacOS/tshark` exists; if missing, disable `tshark` controls gracefully with a `"Requires Wireshark + ChmodBPF"` notice instead of crashing.
- **Continuous LAN Guard Mode:** Spawn `tshark -i en0 -l -Y "arp.duplicate-address-detected or (tcp.flags.syn == 1 and tcp.flags.ack == 0)"` as a background `Process`. Trigger a Red alert (with a 60-second cooldown) if ARP spoofing is detected or if >15 TCP SYN packets hit distinct ports/hosts within 5 seconds.
- **30-Second RF Airwave Sweep Mode:** Call `CWInterface.disassociate()` first (required on Apple Silicon macOS so monitor mode captures frames), then run `tshark -i en0 -I -a duration:30 -Y "wlan.fc.type_subtype == 0x0c or wlan.fc.type_subtype == 0x08"` to count deauthentication frames (`0x0c`) and check beacon frames (`0x08`) for duplicate SSIDs with unknown BSSIDs. When finished, re-enable/reconnect Wi-Fi automatically and show the count in the popover.
- Ensure all child `tshark` processes are cleanly terminated on app quit (`applicationWillTerminate`).

### 5. Flipper Zero USB Serial Sensor (`FlipperSerialMonitor.swift`)
- Scan `/dev` for `/dev/cu.usbmodemflip_*` (falling back to `/dev/cu.usbmodem*`).
- Open the port using POSIX `open()` (`O_RDWR | O_NOCTTY | O_NONBLOCK`) configured via `termios` at `115200` baud 8N1 raw mode.
- Send `"sniffdeauth\r\n"` to start ESP32 Marauder 2.4 GHz monitoring, read lines asynchronously on a background `Task`, and trigger the Red badge + macOS notification (with 60-second cooldown) if `"deauth"`, `"disassoc"`, or `"pwnagotchi"` appears.

Organize the output into clean, complete, well-commented Swift files (`NetGuardApp.swift`, `WiFiMonitor.swift`, `TSharkRunner.swift`, `FlipperSerialMonitor.swift`, and `MenuBarView.swift`) with zero placeholder `TODO` comments so I can paste them directly into Xcode and build.

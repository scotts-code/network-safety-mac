# NetGuard

A small macOS menu bar app that watches **your own Mac's** Wi-Fi connection and
warns you about the signs of someone trying to intercept it or steal
credentials: an evil-twin access point, ARP or gateway spoofing, DNS changes,
deauthentication floods, and weak or open security.

- Passive by design. It never scans, probes or attacks other devices.
- Nothing leaves your Mac. No network calls, no telemetry, no accounts.
- Apple system frameworks only.

The menu bar shield changes color:

| Color | Meaning |
|-------|---------|
| Green | 6 GHz, WPA3, no threats |
| Yellow | 5 GHz or 2.4 GHz, or WPA2, no threats |
| Blue | Wi-Fi off, using a wired or USB connection |
| Red | Active threat, BSSID mismatch, or Open/WEP security |

Optional extras: Wireshark's `tshark` for LAN and airwave checks, and a Flipper
Zero WiFi board running Marauder as a 2.4 GHz deauth sensor. Both are detected
automatically and skipped when absent.

See [docs/SETUP.md](docs/SETUP.md) to build and run it, and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what it can and cannot detect.
Only use it on networks you own or are authorized to monitor.

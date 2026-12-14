# NetGuard specification

## Goal
Warn the owner of a MacBook, quickly and quietly, when the Wi-Fi network they
are on shows signs of interception or credential theft.

## Non-goals
Scanning other people's devices, attacking or disrupting any network,
uploading data, managing a fleet, Windows or Linux support.

## Alert types
| Alert | Trigger | Severity |
|-------|---------|----------|
| Evil twin | Trusted SSID seen with a BSSID other than the pinned one | Red |
| Weak security | Open or WEP | Red |
| ARP spoofing | tshark `arp.duplicate-address-detected` | Red |
| Port scan | More than 15 inbound SYNs to this Mac, distinct ports or hosts, within 5 s | Red |
| Deauth flood | 10 or more deauth frames in a 30 s sweep, or Marauder reports deauth/disassoc/pwnagotchi | Red |
| Unknown access point | A sweep hears a trusted SSID from a BSSID you have not trusted | Red |
| DNS change | DNS servers differ from the baseline on a trusted network | Notification |
| Band downgrade | Left 6 GHz | Notification |
| Weaker than WPA3 | WPA2, WPA3 Transition | Notification |

Notifications share a 60-second cooldown per category.

## Badge states
Red (any active threat, BSSID mismatch, Open/WEP), Blue (Wi-Fi off, wired or
USB internet), Green (6 GHz and WPA3, no threats), Yellow (5 GHz, 2.4 GHz or
WPA2, no threats). Highest severity wins.

## Popover
Status banner (band, channel, security, SSID, BSSID, DNS), Trust Current AP,
Continuous LAN Guard toggle, 30-Second RF Airwave Sweep, Flipper sensor row,
last 10 alerts with Clear.

## Data kept
Only on this Mac, in `UserDefaults`: pinned SSID-to-BSSID pairs, DNS baseline,
toggle states, and the last 10 alerts. Nothing is exported.

# Threat model

NetGuard protects one user on one Mac. It detects; it does not block.

## Detected
- **Evil twin / rogue AP.** The pinned BSSID for a trusted SSID changes, or a sweep sees the same SSID from an unknown BSSID. Limits: roaming between a network's legitimate access points looks like a mismatch, so pin each one (Trust Current AP again) or expect an alert.
- **ARP / gateway spoofing.** tshark reports duplicate-address detection. Limit: only sees ARP traffic that reaches this Mac.
- **Inbound scanning.** Many inbound SYNs to this Mac in 5 seconds. Limit: a noisy neighbor or a router health check can look similar.
- **Deauthentication attacks.** Counted during a 30-second monitor-mode sweep, and live through a Marauder board on 2.4 GHz. Limits: the sweep is one channel at a time and pauses Wi-Fi; WPA3 and 802.11w protect management frames, so a flood there is less harmful.
- **DNS tampering.** Resolver list differs from the baseline on a trusted network. Limit: legitimate VPN or profile changes also change DNS.
- **Weak security.** Open, WEP, WPA2 and WPA3 Transition are reported.

## Not detected
Compromised routers that keep the same BSSID and DNS, TLS interception by a trusted CA, malware already on the Mac, attacks on other devices, and anything on a network the Mac is not connected to (except what a sweep hears).

## Assumptions
The Mac itself is not compromised. The user pins access points while on a network they trust. Use only on networks you own or are authorized to monitor.

## Privacy and data handling
The app makes no network connections. Alerts are stored locally and capped at 10. Location permission is requested only because macOS hides the SSID and BSSID without it; coordinates are never read.

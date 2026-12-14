# NetGuard: instructions for Claude

NetGuard is a native macOS 14+ menu bar app (Swift, SwiftUI) that watches this
Mac's own Wi-Fi connection for signs of evil twins, ARP spoofing, deauth
attacks and weak security. Read `docs/BUILD_PROMPT.md` (amendments first),
`docs/ARCHITECTURE.md` and `docs/DECISIONS.md` before changing anything.

## Hard rules

- **Apple system frameworks only.** Allowed imports are listed in `Tools/privacy_check.py`. No Swift packages.
- **Nothing leaves the Mac.** No `URLSession`, sockets, URL literals, analytics or crash reporters. The code guard in `Tools/privacy_check.py` fails the build otherwise.
- **Passive and defensive.** Observe this Mac's connection. Never scan, probe, deauth or attack other devices. The 30-second sweep only listens.
- **No personal data in the repo.** No SSIDs, BSSIDs, MAC addresses, private IPs, hostnames, Flipper names, screenshots or captures. Use `ExampleNet`, `192.0.2.x` and `00:00:5e:00:53:xx` in docs and tests. Never log network identifiers with `privacy: .public`.
- **Leave `DEVELOPMENT_TEAM` empty** in committed files.
- Every external tool (tshark, Flipper) must degrade gracefully when missing.
- No placeholder `TODO` comments in shipped code.

## Commands

```
Tools/install-git-hooks.sh                  # once per clone: turns on privacy hooks
python3 Tools/test_privacy_check.py         # self-test the privacy guard
python3 Tools/privacy_check.py --all --history
brew install xcodegen && xcodegen generate  # creates NetGuard.xcodeproj
xcodebuild build -project NetGuard.xcodeproj -scheme NetGuard -destination 'generic/platform=macOS' CODE_SIGNING_ALLOWED=NO
xcodebuild test  -project NetGuard.xcodeproj -scheme NetGuard -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO
```

## Workflow

Run the privacy check before every commit. Log choices in `docs/DECISIONS.md`.
Alert logic lives in pure, testable types (`ThreatEvaluator`, `SynScanDetector`,
`MarauderLineParser`) with unit tests; keep it out of views.

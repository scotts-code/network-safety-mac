# Contributing

## Privacy

This project is built in public, so nothing personal may be committed. A
privacy check (`Tools/privacy_check.py`) runs on every commit through git
hooks, and again in CI on every push and pull request. It blocks:

- commit emails that are not GitHub noreply addresses
- MAC addresses and BSSIDs in any notation, in any text file including code
- private network addresses and `.local` hostnames
- Flipper and ESP32 serial names carrying a real device name
- Wi-Fi network names written as literals (use `ExampleNet`)
- home-directory paths, Xcode team IDs, personal email addresses
- packet captures, logs, crash reports, keys, certificates, databases and
  screenshots
- code that could send data off the Mac (network APIs, URLs, third-party imports)
- any term in your private blocklist (the project's public GitHub account name
  and its noreply email are exempt from this match only)

Set up once after cloning:

```
git config user.email 12345678+your-username@users.noreply.github.com
Tools/install-git-hooks.sh
```

Then list your name, networks and the MAC addresses of your devices in
`.privacy-blocklist` at the repository root. That file is git-ignored. In CI the
same list comes from the `PRIVACY_BLOCKLIST` repository secret.

Hooks are local. CI is the backstop, and on a public repo it runs after the
push, so install the hooks before your first commit.

## Test values

Use `ExampleNet`, `192.0.2.x`, `00:00:5e:00:53:xx` and `usbmodemflip_*` in docs,
tests and fixtures.

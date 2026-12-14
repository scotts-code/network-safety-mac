#!/usr/bin/env python3
# NetGuard: personal-information and data-leak check.
# Adapted from the open-SIGINT-station privacy check (same author).
# SPDX-License-Identifier: GPL-3.0-or-later
"""Blocks personal information and outbound-data code from entering the repository.

Runs as git pre-commit, commit-msg and pre-push hooks (see
Tools/install-git-hooks.sh) and in CI on every push and pull request.

Personal information (all text files, including source code):
  * commit author, committer or co-author emails that are not GitHub noreply
  * email addresses, home-directory paths, Xcode DEVELOPMENT_TEAM ids
  * MAC addresses / BSSIDs in every common format: aa:bb:.., aa-bb-.., aabb.ccdd.eeff, aabbccddeeff
  * private LAN addresses (RFC 1918, link-local, IPv6 fe80/fc/fd): use 192.0.2.x in docs and tests
  * Bonjour / hostnames ending in .local
  * Flipper / ESP32 serial port names that carry a real device name or id
  * Wi-Fi network names assigned as literals (use ExampleNet in tests)
  * any term in your private blocklist (.privacy-blocklist locally, the
    PRIVACY_BLOCKLIST secret in CI): your name, LLC, street, network names,
    device MAC addresses. The project's own public GitHub identity (the account
    name and its noreply email) is hidden from the blocklist match only, so a
    blocklisted word that is part of the account name does not fail every commit.
In data and documentation files only: latitude/longitude and similar fields.

Never allowed as files: packet captures, GPS tracks, crash logs, certificates,
keys, databases, env files, and images outside App/Assets.xcassets (a
screenshot can show an SSID or BSSID; review and add it by hand with git add -f
only after checking it).

Code guard (Swift files under App/): the app must never send data off the
machine. It fails on network-sending APIs, URLs, third-party imports, logging
that marks values public, print or NSLog of network identifiers, and child
processes other than the approved list.

Usage:
  privacy_check.py --staged             check staged files and your git identity
  privacy_check.py --commit-msg FILE    check a commit message
  privacy_check.py --all [--history]    check every tracked file [and every commit]
"""

import argparse
import json
import os
import re
import subprocess
import sys

# MARK: - Personal information rules

ALLOWED_EMAIL = re.compile(
    r"""^(
        ([0-9]+\+)?[A-Za-z0-9-]+(\[bot\])?@users\.noreply\.github\.com
      | noreply@github\.com
      | noreply@anthropic\.com
      | [^@\s]+@(example\.(com|org|net)|[^@\s]+\.(invalid|test|example))
    )$""",
    re.X | re.I,
)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")

GENERIC_USERS = {"runner", "user", "username", "you", "your-name", "yourname", "me", "example", "shared", "ubuntu", "builder", "vscode", "claude"}
HOME_PATH = re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\\\?Users\\\\?)([A-Za-z0-9._-]+)")

# MAC addresses in four common notations.
MAC_SEP = re.compile(r"(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])")
MAC_DOT = re.compile(r"(?<![0-9A-Fa-f.])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])")
MAC_BARE = re.compile(r"(?<![0-9A-Za-z_-])(?=[0-9A-Fa-f]{12}(?![0-9A-Za-z_-]))(?=[0-9]*[A-Fa-f])(?=[A-Fa-f]*[0-9])[0-9A-Fa-f]{12}")
ALLOWED_MACS = {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "00:11:22:33:44:55", "aa:bb:cc:dd:ee:ff"}
DOC_MAC_PREFIXES = ("00:00:5e:00:53:", "00:00:5e:00:52:")  # RFC 7042 documentation range

# Private and link-local addresses. Documentation ranges (192.0.2.x,
# 198.51.100.x, 203.0.113.x, 2001:db8::) are fine.
PRIVATE_IPV4 = re.compile(
    r"(?<![0-9.])(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?![0-9])"
)
PRIVATE_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:fe80|f[cd][0-9a-f]{2}):[0-9A-Fa-f:]*[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])", re.I)
# Public (global unicast) IPv6 addresses, such as the DNS or router addresses an
# ISP hands out. The documentation range 2001:db8:: is fine.
GLOBAL_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])[23][0-9a-f]{3}(?::[0-9a-f]{0,4}){3,7}(?![0-9A-Fa-f:])", re.I)
LOCAL_HOSTNAME = re.compile(r"\b([A-Za-z0-9][A-Za-z0-9-]*)\.local\b")
ALLOWED_LOCAL_HOSTS = {"example", "host", "hostname", "mac", "macbook", "router", "printer", "your-mac"}

# Serial port names: usbmodemflip_<NAME> carries the Flipper's own name;
# usbmodem<digits> is a hardware location id. Wildcards and placeholders pass.
FLIPPER_PORT = re.compile(r"usbmodemflip_([A-Za-z0-9._-]+)")
ALLOWED_FLIPPER_NAMES = {"name", "example", "xxxx", "yourname", "flipper"}
USB_PORT_ID = re.compile(r"usbmodem(?!flip)([0-9A-Za-z]{4,})")
ALLOWED_PORT_IDS = {"0000", "xxxx", "XXXX"}

# Wi-Fi network name assigned as a literal.
SSID_LITERAL = re.compile(r"""(?ix)\bssid["']?\s*[:=]\s*["']([^"'\n]+)["']""")
ALLOWED_SSID = re.compile(r"^(example|test|fake|sample|my[- ]?network|your|network|ssid|<)", re.I)

DEVELOPMENT_TEAM = re.compile(r'DEVELOPMENT_TEAM(\[[^\]]*\])?"?\s*[:=]\s*"?([A-Z0-9]{10})"?')

LOCATION_ASSIGNMENT = re.compile(
    r"""(?ix)(?:^|[\s"'{,])
    (?:[a-z0-9_]+:)?(geolocation|latitude_i|longitude_i|latitudei|longitudei|latitude|longitude|lat|lon|lng|altitude|elevation|coordinates|gps|gridsquare|maidenhead|locator|qth)
    ["']?\s*[:=]\s*(?!null\b|none\b|""|''|\[\s*\]|\{\s*\}|$)\S"""
)
LOCATION_KEYS = {
    "geolocation", "location", "latitude", "longitude", "lat", "lon", "lng", "long",
    "altitude", "alt", "elevation", "coordinates", "coords", "position", "gps",
    "address", "street", "postcode", "zipcode",
}
COORDINATE_PAIR = re.compile(r"(?<![\d.])(-?\d{1,2}\.\d{4,})\s*[,;/ ]\s*(-?\d{1,3}\.\d{4,})(?!\d|\.\d)")

DATA_EXTENSIONS = {".json", ".yaml", ".yml", ".plist", ".md", ".txt", ".csv", ".xml", ".toml", ".ini", ".cfg", ".conf", ".log"}
FORBIDDEN_EXTENSIONS = {
    ".pcap", ".pcapng", ".cap", ".har", ".gpx", ".kml", ".kmz", ".nmea",
    ".crash", ".ips", ".diag", ".log", ".mobileconfig",
    ".p12", ".pfx", ".pem", ".key", ".cer", ".crt", ".provisionprofile", ".keychain", ".keychain-db",
    ".sqlite", ".sqlite3", ".db", ".env", ".xcuserstate",
}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".heic", ".gif", ".tiff", ".bmp", ".webp"}
IMAGE_ALLOWED_PREFIX = "App/Assets.xcassets/"
MAX_FILE_BYTES = 5 * 1024 * 1024
SELF_TEST_FILES = {"privacy_check.py", "test_privacy_check.py"}

# MARK: - Code guard (Swift files under App/)

CODE_GUARD_PREFIX = "App/"
NETWORK_API = re.compile(
    r"\b(?:URLSession|URLRequest|NWConnection|NWListener|NWProtocol\w*|CFNetwork|CFSocket|CFStream|WKWebView|"
    r"NSURLConnection|MessageUI|MFMail\w*|getaddrinfo|gethostbyname)\b"
    r"|\b(?:socket|sendto|sendmsg|Darwin\.connect)\s*\("
)
URL_LITERAL = re.compile(r"""["'](?:https?|ftp|wss?)://""", re.I)
IMPORT_LINE = re.compile(r"^\s*(?:@testable\s+)?import\s+(?:struct\s+|class\s+|enum\s+|func\s+)?([A-Za-z0-9_]+)")
ALLOWED_IMPORTS = {"SwiftUI", "Foundation", "CoreWLAN", "Network", "CoreLocation", "UserNotifications", "Darwin", "AppKit", "Combine", "OSLog", "os", "Observation", "ServiceManagement"}
LOG_PUBLIC = re.compile(r"privacy:\s*\.public")
LOG_SENSITIVE = re.compile(r"(?i)\b(print|NSLog|debugPrint|dump)\s*\(.*\b(ssid|bssid|mac|macaddress|dns|gateway|ip|hostname)\b")
EXEC_LITERAL = re.compile(r'(?:fileURLWithPath:|launchPath\s*=|executablePath\s*=|CommandRunner\.run\()\s*"([^"]+)"')
ALLOWED_EXECUTABLES = {
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    "/opt/homebrew/bin/tshark",
    "/usr/local/bin/tshark",
    "/usr/sbin/scutil",
    "/usr/sbin/networksetup",
    "/usr/sbin/netstat",
    "/usr/sbin/arp",
    "/dev",
}


class Report:
    def __init__(self):
        self.problems = []

    def add(self, where, message):
        self.problems.append(f"{where}: {message}")


# MARK: - Git helpers

def git(*args, input_bytes=None):
    result = subprocess.run(["git", *args], input=input_bytes, capture_output=True, check=True)
    return result.stdout


def repo_root():
    return git("rev-parse", "--show-toplevel").decode().strip()


# The project's own public GitHub identity: the account name, its noreply
# email and links to its repositories. They are public by definition (they are
# in every link to the repository), so they are hidden from the blocklist
# match. A blocklisted term anywhere else, such as a home folder or a
# hostname, is still caught.
PUBLIC_IDENTITY = re.compile(
    r"283060031\+scotts-code@users\.noreply\.github\.com"
    r"|(?<![A-Za-z0-9_-])scotts-code(?![A-Za-z0-9_-])",
    re.I,
)


def blocklisted(blocklist, *texts):
    """True when any blocklisted term appears outside the public identity."""
    for text in texts:
        masked = PUBLIC_IDENTITY.sub(" ", text)
        if any(pattern.search(masked) for pattern in blocklist):
            return True
    return False


def load_blocklist(root):
    terms = []
    path = os.path.join(root, ".privacy-blocklist")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            terms += f.read().splitlines()
    terms += os.environ.get("PRIVACY_BLOCKLIST", "").splitlines()
    terms = [t.strip() for t in terms if t.strip() and not t.strip().startswith("#")]
    patterns = []
    for t in terms:
        patterns.append(re.compile(r"(?<![A-Za-z0-9])" + re.escape(t) + r"(?![A-Za-z0-9])", re.I))
        # A MAC address in the blocklist also matches its other notations.
        digits = re.sub(r"[^0-9A-Fa-f]", "", t)
        if len(digits) == 12 and re.fullmatch(r"([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}|[0-9A-Fa-f]{4}(\.[0-9A-Fa-f]{4}){2}", t):
            low = digits.lower()
            for sep in (":", "-"):
                patterns.append(re.compile(re.escape(sep.join(low[i:i + 2] for i in range(0, 12, 2))), re.I))
            patterns.append(re.compile(re.escape(low), re.I))
            patterns.append(re.compile(re.escape(".".join(low[i:i + 4] for i in range(0, 12, 4))), re.I))
    return patterns


# MARK: - Checks

def check_email(where, email, report, role="email"):
    if not ALLOWED_EMAIL.match(email):
        report.add(where, f"{role} {email!r} is not a GitHub noreply address")


def check_identity(where, name, email, blocklist, report):
    check_email(where, email, report, "commit email")
    if blocklisted(blocklist, name, email):
        report.add(where, "commit name or email contains a blocklisted term")


def mac_allowed(text):
    norm = text.lower().replace("-", ":")
    return norm in ALLOWED_MACS or norm.startswith(DOC_MAC_PREFIXES)


def check_text(where, text, blocklist, report, data_file):
    for match in EMAIL.finditer(text):
        check_email(where, match.group(0), report)
    for match in HOME_PATH.finditer(text):
        if match.group(1).lower() not in GENERIC_USERS:
            report.add(where, f"personal path {match.group(0)!r}")
    for match in DEVELOPMENT_TEAM.finditer(text):
        report.add(where, "Xcode DEVELOPMENT_TEAM is set; leave it empty in committed files")
    if blocklisted(blocklist, text):
        report.add(where, "contains a blocklisted term")
    for rx in (MAC_SEP, MAC_DOT):
        for match in rx.finditer(text):
            if not mac_allowed(match.group(0)):
                report.add(where, f"MAC address {match.group(0)!r}")
    for match in MAC_BARE.finditer(text):
        report.add(where, f"possible MAC address without separators {match.group(0)!r}")
    for match in PRIVATE_IPV4.finditer(text):
        report.add(where, f"private network address {match.group(0)!r} (use 192.0.2.x in docs and tests)")
    for match in PRIVATE_IPV6.finditer(text):
        report.add(where, f"private IPv6 address {match.group(0)!r}")
    for match in GLOBAL_IPV6.finditer(text):
        if not match.group(0).lower().startswith("2001:db8"):
            report.add(where, f"public IPv6 address {match.group(0)!r} (use 2001:db8:: in docs and tests)")
    for match in LOCAL_HOSTNAME.finditer(text):
        if match.group(1).lower() not in ALLOWED_LOCAL_HOSTS:
            report.add(where, f"local hostname {match.group(0)!r}")
    for match in FLIPPER_PORT.finditer(text):
        if match.group(1).lower() not in ALLOWED_FLIPPER_NAMES:
            report.add(where, f"serial port {match.group(0)!r} carries a real device name")
    for match in USB_PORT_ID.finditer(text):
        if match.group(1) not in ALLOWED_PORT_IDS:
            report.add(where, f"serial port id {match.group(0)!r} is a hardware location id")
    for match in SSID_LITERAL.finditer(text):
        if not ALLOWED_SSID.match(match.group(1)) and "\\(" not in match.group(1) and "%" not in match.group(1):
            report.add(where, f"Wi-Fi network name literal {match.group(1)!r} (use ExampleNet)")
    if data_file:
        for match in LOCATION_ASSIGNMENT.finditer(text):
            report.add(where, f"location field {match.group(1)!r} has a value")
        for match in COORDINATE_PAIR.finditer(text):
            lat, lon = float(match.group(1)), float(match.group(2))
            if abs(lat) <= 90 and abs(lon) <= 180 and (abs(lat) >= 1 or abs(lon) >= 1):
                report.add(where, f"looks like coordinates: {match.group(0)!r}")


def check_code_guard(path, text, report):
    """The app must never send data out of the machine."""
    if not (path.startswith(CODE_GUARD_PREFIX) and path.endswith(".swift")):
        return
    for number, line in enumerate(text.splitlines(), 1):
        where = f"{path}:{number}"
        stripped = line.strip()
        match = IMPORT_LINE.match(line)
        if match and match.group(1) not in ALLOWED_IMPORTS:
            report.add(where, f"import {match.group(1)} is not an approved Apple system framework")
        if stripped.startswith("//"):
            continue
        code = re.sub(r"\s//.*$", "", line)  # drop a trailing comment; "https://" has no space before //
        if NETWORK_API.search(code):
            report.add(where, "network-sending API: NetGuard must not send data off this Mac")
        if URL_LITERAL.search(code):
            report.add(where, "URL literal: NetGuard must not contact remote hosts")
        if LOG_PUBLIC.search(code):
            report.add(where, "logging marked privacy: .public would write network identifiers to the system log")
        if LOG_SENSITIVE.search(code):
            report.add(where, "print or NSLog of a network identifier")
        for exe in EXEC_LITERAL.finditer(code):
            target = exe.group(1)
            if target not in ALLOWED_EXECUTABLES:
                report.add(where, f"child process {target!r} is not on the approved list in Tools/privacy_check.py")


def walk_json(value, path, where, report):
    if isinstance(value, dict):
        for key, child in value.items():
            name = re.sub(r"[^a-z]", "", key.split(":")[-1].lower())
            if name in LOCATION_KEYS and child not in (None, "", [], {}):
                report.add(where, f"location field {key!r} at {path or '/'} has a value")
            walk_json(child, f"{path}/{key}", where, report)
    elif isinstance(value, list):
        for i, child in enumerate(value):
            walk_json(child, f"{path}[{i}]", where, report)


def extension(path):
    return os.path.splitext(os.path.basename(path).lower())[1]


def check_file(path, data, blocklist, report):
    ext = extension(path)
    name = os.path.basename(path).lower()
    if ext in FORBIDDEN_EXTENSIONS or name == ".env" or name.startswith(".env."):
        report.add(path, f"{ext or name} files may contain captures, secrets or identifiers and are never committed")
        return
    if ext in IMAGE_EXTENSIONS and not path.startswith(IMAGE_ALLOWED_PREFIX):
        report.add(path, "images can show SSIDs, BSSIDs or addresses; review by hand, then add with git add -f and a path allowed in Tools/privacy_check.py")
        return
    if len(data) > MAX_FILE_BYTES:
        report.add(path, f"file is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB")
    if b"\0" in data[:8192]:
        return  # other binary files
    text = data.decode("utf-8", errors="replace")
    if os.path.basename(path) in SELF_TEST_FILES:
        return  # these scripts hold the example patterns they enforce
    check_text(path, text, blocklist, report, ext in DATA_EXTENSIONS)
    check_code_guard(path, text, report)
    if ext == ".json":
        try:
            walk_json(json.loads(text), "", path, report)
        except ValueError:
            pass


def check_files(paths, read, blocklist, report):
    for path in paths:
        check_file(path, read(path), blocklist, report)


def check_message(where, message, blocklist, report):
    for match in re.finditer(r"(?im)^[A-Za-z-]+-by:\s*(.*?)\s*<([^>]+)>", message):
        check_identity(where, match.group(1), match.group(2), blocklist, report)
    for match in EMAIL.finditer(message):
        check_email(where, match.group(0), report)
    if blocklisted(blocklist, message):
        report.add(where, "commit message contains a blocklisted term")
    scratch = Report()
    check_text(where, message, [], scratch, False)
    for problem in scratch.problems:
        if "MAC address" in problem or "private network" in problem or "serial port" in problem:
            report.problems.append(problem)


def check_history(blocklist, report):
    """Checks every commit: identities, messages, and every added line, so a
    file that was added and later deleted is still caught."""
    log = git("log", "--all", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x01").decode("utf-8", "replace")
    for record in log.split("\x01"):
        record = record.strip("\n")
        if not record:
            continue
        sha, author, author_email, committer, committer_email, message = record.split("\x00", 5)
        where = f"commit {sha[:10]}"
        check_identity(where, author, author_email, blocklist, report)
        check_identity(where, committer, committer_email, blocklist, report)
        check_message(where, message, blocklist, report)
        diff = git("show", "--format=", "--unified=0", "--no-color", "--no-ext-diff", sha).decode("utf-8", "replace")
        current = None
        for line in diff.splitlines():
            if line.startswith("+++ "):
                current = line[6:] if line.startswith("+++ b/") else None
            elif line.startswith("+") and current and os.path.basename(current) not in SELF_TEST_FILES:
                if extension(current) in FORBIDDEN_EXTENSIONS | IMAGE_EXTENSIONS:
                    continue  # reported by name below
                check_text(f"{where} {current}", line[1:], blocklist, report, extension(current) in DATA_EXTENSIONS)
        for name in git("show", "--format=", "--name-only", "--diff-filter=A", sha).decode().splitlines():
            ext = extension(name)
            if ext in FORBIDDEN_EXTENSIONS or (ext in IMAGE_EXTENSIONS and not name.startswith(IMAGE_ALLOWED_PREFIX)):
                report.add(f"{where} {name}", "forbidden file type was committed (it stays in history)")


# MARK: - Entry point

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--staged", action="store_true")
    mode.add_argument("--commit-msg", metavar="FILE")
    mode.add_argument("--all", action="store_true")
    parser.add_argument("--history", action="store_true", help="with --all, also check every commit")
    args = parser.parse_args()

    root = repo_root()
    os.chdir(root)
    blocklist = load_blocklist(root)
    report = Report()

    if args.staged:
        for var in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
            ident = git("var", var).decode().strip()
            match = re.match(r"(.*) <([^>]*)>", ident)
            if match:
                check_identity("your git identity", match.group(1), match.group(2), blocklist, report)
        paths = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").decode().split("\0")
        paths = [p for p in paths if p]
        read = lambda p: git("show", f":{p}")  # noqa: E731  staged content
        check_files(paths, read, blocklist, report)
    elif args.commit_msg:
        with open(args.commit_msg, encoding="utf-8", errors="replace") as f:
            message = "\n".join(l for l in f.read().splitlines() if not l.startswith("#"))
        check_message("commit message", message, blocklist, report)
    else:
        paths = [p for p in git("ls-files", "-z").decode().split("\0") if p and os.path.isfile(p)]

        def read(p):
            with open(p, "rb") as f:
                return f.read()

        check_files(paths, read, blocklist, report)
        if args.history:
            if os.path.exists(os.path.join(root, ".git", "shallow")):
                print("Note: shallow clone; history check covers only the commits present.", file=sys.stderr)
            if subprocess.run(["git", "rev-parse", "--verify", "-q", "HEAD"], capture_output=True).returncode == 0:
                check_history(blocklist, report)

    if report.problems:
        print("Privacy check FAILED. Personal information or outbound-data code must not be committed:\n", file=sys.stderr)
        for problem in sorted(set(report.problems)):
            print(f"  - {problem}", file=sys.stderr)
        print(
            "\nFix the items above (see CONTRIBUTING.md, 'Privacy'). To set a noreply email:\n"
            "  git config user.email 12345678+your-username@users.noreply.github.com",
            file=sys.stderr,
        )
        return 1
    if not blocklist:
        print("Privacy check passed (no private blocklist found; names and device addresses are not checked).")
    else:
        print(f"Privacy check passed ({len(blocklist)} private patterns checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

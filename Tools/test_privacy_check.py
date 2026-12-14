#!/usr/bin/env python3
# NetGuard: self-test for Tools/privacy_check.py. Run: python3 Tools/test_privacy_check.py
# SPDX-License-Identifier: GPL-3.0-or-later
# Test values are built from pieces so this file does not trip the check it tests.
import importlib.util
import os
import re
import sys

here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("pc", os.path.join(here, "privacy_check.py"))
pc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pc)

HEX = "a1b2c3d4e5f6"
MAC_COLON = ":".join(HEX[i:i + 2] for i in range(0, 12, 2))
MAC_DASH = "-".join(HEX[i:i + 2] for i in range(0, 12, 2))
MAC_DOT = ".".join(HEX[i:i + 4] for i in range(0, 12, 4))
PRIV = ".".join(["192", "168", "1", "23"])
PRIV10 = ".".join(["10", "0", "0", "7"])
USER = "/Us" + "ers/" + "scott"
FLIP = "/dev/cu.usbmodem" + "flip_" + "Scottie" + "1"
PORT = "/dev/cu.usbmodem" + "14101"
V6 = ":".join(["2600", "4040", "2db0", "cc00"]) + "::1"


def run(path, text, blocklist=()):
    report = pc.Report()
    pc.check_file(path, text.encode(), [re.compile(b, re.I) for b in blocklist], report)
    return report.problems


def expect(label, problems, bad):
    ok = bool(problems) == bad
    print(("PASS " if ok else "FAIL ") + label + ("" if ok else f"  -> {problems}"))
    return ok


results = [
    expect("mac colon", run("a.md", f"ap {MAC_COLON}"), True),
    expect("mac dash in swift", run("App/X.swift", f'let b = "{MAC_DASH}"'), True),
    expect("mac dotted", run("a.txt", MAC_DOT), True),
    expect("mac bare", run("a.txt", HEX), True),
    expect("mac placeholder ok", run("a.md", "ff:ff:ff:ff:ff:ff and 00:00:5e:00:53:01"), False),
    expect("uuid not flagged", run("a.md", "123e4567-e89b-12d3-a456-426614174000"), False),
    expect("git sha not flagged", run("a.md", "3a7bd3e2360a3d29eea436fcfb7e44c735d117c4"), False),
    expect("private ip", run("a.md", f"gateway {PRIV}"), True),
    expect("private ip 10", run("a.md", PRIV10), True),
    expect("public ipv6", run("a.md", f"dns {V6}"), True),
    expect("doc ipv6 ok", run("a.md", "dns 2001:db8::53"), False),
    expect("doc ip ok", run("a.md", "gateway 192.0.2.1"), False),
    expect("home path", run("a.md", USER + "/x"), True),
    expect("generic home ok", run("a.md", "/Users/you/x"), False),
    expect("flipper name", run("a.md", FLIP), True),
    expect("flipper wildcard ok", run("App/F.swift", 'let p = "/dev/cu.usbmodemflip_"\n// /dev/cu.usbmodemflip_*'), False),
    expect("usb port id", run("a.md", PORT), True),
    expect("ssid literal", run("App/T.swift", 'let ssid = "HomeWifi5G"'), True),
    expect("ssid example ok", run("App/T.swift", 'let ssid = "ExampleNet"'), False),
    expect("ssid var ok", run("App/T.swift", "let ssid: String? = iface.ssid()"), False),
    expect("local host", run("a.md", "Scotts-Mac" + ".local"), True),
    expect("blocklist mac other notation", run("a.md", MAC_DOT, [re.escape(MAC_COLON)]), True),
    expect("pcap file", run("cap.pcap", "x"), True),
    expect("png outside assets", run("docs/shot.png", "x"), True),
    expect("png in assets ok", run("App/Assets.xcassets/a.png", "x"), False),
    expect("urlsession", run("App/N.swift", "let s = URLSession.shared"), True),
    expect("url literal", run("App/N.swift", 'let u = "https://example.com"'), True),
    expect("url in comment ok", run("App/N.swift", "// see https://developer.apple.com"), False),
    expect("third-party import", run("App/N.swift", "import Alamofire"), True),
    expect("apple import ok", run("App/N.swift", "import CoreWLAN\nimport SwiftUI"), False),
    expect("log public", run("App/N.swift", 'logger.info("\\(x, privacy: .public)")'), True),
    expect("print bssid", run("App/N.swift", "print(bssid)"), True),
    expect("curl exec", run("App/N.swift", 'p.executableURL = URL(fileURLWithPath: "/usr/bin/curl")'), True),
    expect("tshark exec ok", run("App/N.swift", 'URL(fileURLWithPath: "/usr/sbin/scutil")'), False),
    expect("code guard only in App", run("Tools/x.swift", "let s = URLSession.shared"), False),
    expect("email", run("a.md", "me@" + "gmail.com"), True),
    expect("noreply ok", run("a.md", "1+x@users.noreply.github.com"), False),
]
print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)

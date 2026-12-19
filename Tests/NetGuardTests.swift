// NetGuardTests.swift
// Unit tests for NetGuard's pure logic. Values are documentation placeholders
// (ExampleNet, 192.0.2.x, 00:00:5e:00:53:xx), never real network identifiers.

import XCTest
@testable import NetGuard

private let apOne = "00:00:5e:00:53:01"
private let apTwo = "00:00:5e:00:53:02"

private func snapshot(
    powered: Bool = true,
    connected: Bool = true,
    band: WiFiBand = .ghz6,
    security: SecurityKind = .wpa3Personal,
    wired: String? = nil
) -> WiFiSnapshot {
    var value = WiFiSnapshot()
    value.poweredOn = powered
    value.connected = connected
    value.band = band
    value.security = security
    value.ssid = "ExampleNet"
    value.bssid = apOne
    value.wiredInterface = wired
    return value
}

final class ThreatEvaluatorTests: XCTestCase {
    func testGreenOnSixGHzWPA3() {
        XCTAssertEqual(ThreatEvaluator.badge(for: snapshot(), activeThreat: false, bssidMismatch: false), .green)
    }

    func testYellowOnFiveGHz() {
        let value = snapshot(band: .ghz5)
        XCTAssertEqual(ThreatEvaluator.badge(for: value, activeThreat: false, bssidMismatch: false), .yellow)
    }

    func testYellowOnTwoPointFourGHzWithNoThreat() {
        let value = snapshot(band: .ghz2_4, security: .wpa2Personal)
        XCTAssertEqual(ThreatEvaluator.badge(for: value, activeThreat: false, bssidMismatch: false), .yellow)
    }

    func testYellowOnWPA2() {
        let value = snapshot(band: .ghz5, security: .wpa2Personal)
        XCTAssertEqual(ThreatEvaluator.badge(for: value, activeThreat: false, bssidMismatch: false), .yellow)
    }

    func testRedOnOpenAndWEP() {
        for security in [SecurityKind.open, .wep] {
            let value = snapshot(band: .ghz5, security: security)
            XCTAssertEqual(ThreatEvaluator.badge(for: value, activeThreat: false, bssidMismatch: false), .unsafe)
        }
    }

    func testRedOnActiveThreatAndMismatch() {
        XCTAssertEqual(ThreatEvaluator.badge(for: snapshot(), activeThreat: true, bssidMismatch: false), .red)
        XCTAssertEqual(ThreatEvaluator.badge(for: snapshot(), activeThreat: false, bssidMismatch: true), .red)
    }

    func testReasonNamesBandAndSecurityWhenYellow() {
        let value = snapshot(band: .ghz5, security: .wpa2Personal)
        let text = ThreatEvaluator.reason(for: value, badge: .yellow, threat: nil, bssidMismatch: false)
        XCTAssertTrue(text.contains("5 GHz instead of 6 GHz"))
        XCTAssertTrue(text.contains("is weaker than WPA3"))
        XCTAssertTrue(text.hasSuffix("No active threats."))
    }

    func testReasonOnlyNamesWhatIsTrue() {
        let bandOnly = snapshot(band: .ghz5, security: .wpa3Personal)
        let bandText = ThreatEvaluator.reason(for: bandOnly, badge: .yellow, threat: nil, bssidMismatch: false)
        XCTAssertTrue(bandText.contains("5 GHz instead of 6 GHz"))
        XCTAssertFalse(bandText.contains("weaker than WPA3"))

        let securityOnly = snapshot(band: .ghz6, security: .wpa2Personal)
        let securityText = ThreatEvaluator.reason(for: securityOnly, badge: .yellow, threat: nil, bssidMismatch: false)
        XCTAssertTrue(securityText.contains("is weaker than WPA3"))
        XCTAssertFalse(securityText.contains("instead of 6 GHz"))
    }

    func testReasonForRedNamesTheCause() {
        let mismatch = ThreatEvaluator.reason(for: snapshot(), badge: .red, threat: nil, bssidMismatch: true)
        XCTAssertTrue(mismatch.contains("not trusted"))
        let threat = ThreatEvaluator.reason(for: snapshot(), badge: .red, threat: "ARP spoofing", bssidMismatch: false)
        XCTAssertEqual(threat, "Active threat: ARP spoofing.")
        let open = snapshot(band: .ghz5, security: .open)
        XCTAssertTrue(ThreatEvaluator.reason(for: open, badge: .unsafe, threat: nil, bssidMismatch: false).contains("unsafe"))
    }

    func testReasonWhenNotConnected() {
        let on = snapshot(connected: false)
        XCTAssertTrue(ThreatEvaluator.reason(for: on, badge: .idle, threat: nil, bssidMismatch: false).contains("not connected"))
        let off = snapshot(powered: false, connected: false)
        XCTAssertTrue(ThreatEvaluator.reason(for: off, badge: .idle, threat: nil, bssidMismatch: false).contains("Wi-Fi is off"))
    }

    func testSummaryIsShortAndNamesWhatIsTrue() {
        let value = snapshot(band: .ghz5, security: .wpa2Personal)
        let text = ThreatEvaluator.summary(for: value, badge: .yellow, threat: nil, bssidMismatch: false)
        XCTAssertEqual(text, "5 GHz link, WPA2 Personal encryption, no active threats.")
        let green = ThreatEvaluator.summary(for: snapshot(), badge: .green, threat: nil, bssidMismatch: false)
        XCTAssertEqual(green, "6 GHz link, WPA3 encryption, no active threats.")
    }

    func testSweepExplainsTheGreyShield() {
        let value = snapshot(connected: false)
        let short = ThreatEvaluator.summary(for: value, badge: .idle, threat: nil, bssidMismatch: false, sweeping: true)
        XCTAssertTrue(short.contains("Sweep in progress"))
        let full = ThreatEvaluator.reason(for: value, badge: .idle, threat: nil, bssidMismatch: false, sweeping: true)
        XCTAssertTrue(full.contains("shield is grey"))
    }

    func testBlueWhenWiFiOffAndWired() {
        let value = snapshot(powered: false, connected: false, wired: "en5")
        XCTAssertEqual(ThreatEvaluator.badge(for: value, activeThreat: false, bssidMismatch: false), .blue)
    }

    func testIdleWhenWiFiOffAndNoWired() {
        let value = snapshot(powered: false, connected: false)
        XCTAssertEqual(ThreatEvaluator.badge(for: value, activeThreat: false, bssidMismatch: false), .idle)
    }

    func testThreatBeatsWired() {
        let value = snapshot(powered: false, connected: false, wired: "en7")
        XCTAssertEqual(ThreatEvaluator.badge(for: value, activeThreat: true, bssidMismatch: false), .red)
    }
}

final class DNSParserTests: XCTestCase {
    func testParsesAndDeduplicates() {
        let output = """
        resolver #1
          nameserver[0] : 192.0.2.53
          nameserver[1] : 2001:db8::53
          flags    : Request A records
        resolver #2
          nameserver[0] : 192.0.2.53
        """
        XCTAssertEqual(DNSParser.nameservers(from: output), ["192.0.2.53", "2001:db8::53"])
    }

    func testEmptyOutput() {
        XCTAssertEqual(DNSParser.nameservers(from: ""), [])
    }
}

final class CooldownTests: XCTestCase {
    func testSecondEventInsideIntervalIsBlocked() {
        var cooldown = Cooldown(interval: 60)
        let start = Date()
        XCTAssertTrue(cooldown.allow("a", now: start))
        XCTAssertFalse(cooldown.allow("a", now: start.addingTimeInterval(30)))
        XCTAssertTrue(cooldown.allow("b", now: start.addingTimeInterval(30)))
        XCTAssertTrue(cooldown.allow("a", now: start.addingTimeInterval(61)))
    }
}

final class PinStoreTests: XCTestCase {
    private func makeDefaults() -> UserDefaults {
        let name = "netguard.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: name)!
        defaults.removePersistentDomain(forName: name)
        return defaults
    }

    func testMismatchOnlyForPinnedSSID() {
        var store = PinStore(defaults: makeDefaults())
        XCTAssertFalse(store.mismatch(ssid: "ExampleNet", bssid: apOne))
        store.trust(ssid: "ExampleNet", bssid: apOne, dns: ["192.0.2.53"])
        XCTAssertFalse(store.mismatch(ssid: "ExampleNet", bssid: apOne.uppercased()))
        XCTAssertTrue(store.mismatch(ssid: "ExampleNet", bssid: apTwo))
        XCTAssertFalse(store.mismatch(ssid: "ExampleOther", bssid: apTwo))
        XCTAssertEqual(store.dnsBaseline(for: "ExampleNet"), ["192.0.2.53"])
    }

    func testSeveralAccessPointsCanBeTrusted() {
        var store = PinStore(defaults: makeDefaults())
        store.trust(ssid: "ExampleNet", bssid: apOne, dns: [])
        store.trust(ssid: "ExampleNet", bssid: apTwo, dns: [])
        XCTAssertTrue(store.isTrusted(ssid: "ExampleNet", bssid: apTwo))
        XCTAssertEqual(store.allBSSIDs.count, 2)
    }

    func testPinsSurviveReload() {
        let defaults = makeDefaults()
        var first = PinStore(defaults: defaults)
        first.trust(ssid: "ExampleNet", bssid: apOne, dns: [])
        let second = PinStore(defaults: defaults)
        XCTAssertTrue(second.isTrusted(ssid: "ExampleNet", bssid: apOne))
    }
}

final class SynScanDetectorTests: XCTestCase {
    private let local: Set<String> = ["192.0.2.10"]

    func testInboundBurstTriggers() {
        var detector = SynScanDetector()
        let start = Date()
        var result: Int?
        for port in 1...20 {
            result = detector.record(
                source: "192.0.2.99", destination: "192.0.2.10", port: port,
                local: local, at: start.addingTimeInterval(Double(port) * 0.1)
            ) ?? result
        }
        XCTAssertNotNil(result)
    }

    func testOutboundSynsAreIgnored() {
        var detector = SynScanDetector()
        let start = Date()
        for port in 1...40 {
            let hit = detector.record(
                source: "192.0.2.10", destination: "198.51.100.7", port: port,
                local: local, at: start.addingTimeInterval(Double(port) * 0.05)
            )
            XCTAssertNil(hit)
        }
    }

    func testSlowTrafficDoesNotTrigger() {
        var detector = SynScanDetector()
        let start = Date()
        for port in 1...40 {
            let hit = detector.record(
                source: "192.0.2.99", destination: "192.0.2.10", port: port,
                local: local, at: start.addingTimeInterval(Double(port) * 2)
            )
            XCTAssertNil(hit)
        }
    }
}

final class LANLineParserTests: XCTestCase {
    func testParsesArp() {
        XCTAssertEqual(LANLineParser.parse("|||||192.0.2.1|00:00:5e:00:53:01"), .arp)
    }

    func testParsesSyn() {
        let packet = LANLineParser.parse("192.0.2.99||192.0.2.10||443||")
        XCTAssertEqual(packet, .syn(source: "192.0.2.99", destination: "192.0.2.10", port: 443))
    }

    func testRejectsShortLines() {
        XCTAssertNil(LANLineParser.parse("garbage"))
    }
}

final class SweepAnalyzerTests: XCTestCase {
    func testCountsDeauthAndFindsUnknownAccessPoint() {
        var lines = Array(repeating: "0x000c|\(apOne)|", count: 12)
        lines.append("0x0008|\(apOne)|ExampleNet")
        lines.append("0x0008|\(apTwo)|ExampleNet")
        lines.append("0x0008|\(apTwo)|NeighborNet")
        let summary = SweepAnalyzer.analyze(lines: lines, watchedSSIDs: ["ExampleNet"], knownBSSIDs: [apOne])
        XCTAssertEqual(summary.deauthCount, 12)
        XCTAssertEqual(summary.beaconCount, 3)
        XCTAssertEqual(summary.rogueSSIDs, ["ExampleNet"])
        XCTAssertTrue(summary.isThreat)
    }

    func testQuietAirIsNotAThreat() {
        let lines = ["0x000c|\(apOne)|", "0x0008|\(apOne)|ExampleNet"]
        let summary = SweepAnalyzer.analyze(lines: lines, watchedSSIDs: ["ExampleNet"], knownBSSIDs: [apOne])
        XCTAssertFalse(summary.isThreat)
    }

    func testSubtypeParsing() {
        XCTAssertEqual(SweepAnalyzer.parseSubtype("0x000c"), 12)
        XCTAssertEqual(SweepAnalyzer.parseSubtype("0x0008"), 8)
        XCTAssertEqual(SweepAnalyzer.parseSubtype("12"), 12)
        XCTAssertNil(SweepAnalyzer.parseSubtype("abc"))
    }
}

final class MarauderLineParserTests: XCTestCase {
    func testBannerAndEchoAreNotAlerts() {
        XCTAssertEqual(MarauderLineParser.classify("ESP32 Marauder v1"), .banner)
        XCTAssertEqual(MarauderLineParser.classify("sniffdeauth"), .banner)
        XCTAssertEqual(MarauderLineParser.classify("Starting Deauthentication sniff"), .banner)
    }

    func testAlerts() {
        if case .alert = MarauderLineParser.classify("deauth frame seen") {} else { XCTFail("deauth") }
        if case .alert = MarauderLineParser.classify("DISASSOC frame") {} else { XCTFail("disassoc") }
        if case .alert = MarauderLineParser.classify("Pwnagotchi detected") {} else { XCTFail("pwnagotchi") }
    }

    func testOrdinaryLinesAreIgnored() {
        XCTAssertEqual(MarauderLineParser.classify("-60 Ch: 6"), .other)
    }
}

@MainActor
final class AlertCenterTests: XCTestCase {
    private func makeCenter() -> AlertCenter {
        let name = "netguard.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: name)!
        defaults.removePersistentDomain(forName: name)
        return AlertCenter(defaults: defaults, postsNotifications: false)
    }

    func testCooldownPerCategory() {
        let center = makeCenter()
        let start = Date()
        XCTAssertTrue(center.raise(.arpSpoof, "one", now: start))
        XCTAssertFalse(center.raise(.arpSpoof, "two", now: start.addingTimeInterval(10)))
        XCTAssertTrue(center.raise(.portScan, "three", now: start.addingTimeInterval(10)))
        XCTAssertEqual(center.log.count, 2)
    }

    func testKeepsLastTen() {
        let center = makeCenter()
        let start = Date()
        for index in 0..<15 {
            center.raise(.dnsChange, "n\(index)", now: start.addingTimeInterval(Double(index) * 61))
        }
        XCTAssertEqual(center.log.count, 10)
        XCTAssertEqual(center.log.first?.message, "n14")
    }

    func testActiveThreatWindowAndClear() {
        let center = makeCenter()
        let start = Date()
        center.raise(.deauthSensor, "x", now: start)
        XCTAssertTrue(center.hasActiveThreat(now: start.addingTimeInterval(60)))
        XCTAssertFalse(center.hasActiveThreat(now: start.addingTimeInterval(AlertCenter.activeWindow + 1)))
        center.clear()
        XCTAssertFalse(center.hasActiveThreat(now: start))
        XCTAssertTrue(center.log.isEmpty)
    }

    func testNoticesDoNotCountAsActiveThreats() {
        let center = makeCenter()
        center.raise(.bandDowngrade, "x")
        XCTAssertFalse(center.hasActiveThreat())
    }
}


final class NetworkRateTests: XCTestCase {
    private let start = Date(timeIntervalSince1970: 1_000)

    func testFirstSampleIsOnlyABaseline() {
        var sampler = NetworkRateSampler()
        XCTAssertNil(sampler.update(["en0": InterfaceCounter(received: 100, sent: 100)], at: start))
    }

    func testRateIsBytesPerSecond() {
        var sampler = NetworkRateSampler()
        _ = sampler.update(["en0": InterfaceCounter(received: 100, sent: 100)], at: start)
        let rate = sampler.update(["en0": InterfaceCounter(received: 2148, sent: 1124)], at: start.addingTimeInterval(2))
        XCTAssertEqual(rate?.down, 1024)
        XCTAssertEqual(rate?.up, 512)
    }

    func testWiredAndWirelessAreAdded() {
        var sampler = NetworkRateSampler()
        _ = sampler.update(
            ["en0": InterfaceCounter(received: 0, sent: 0), "en5": InterfaceCounter(received: 0, sent: 0)],
            at: start
        )
        let rate = sampler.update(
            ["en0": InterfaceCounter(received: 1000, sent: 10), "en5": InterfaceCounter(received: 3000, sent: 20)],
            at: start.addingTimeInterval(1)
        )
        XCTAssertEqual(rate?.down, 4000)
        XCTAssertEqual(rate?.up, 30)
    }

    func testCounterWrapIsCounted() {
        var sampler = NetworkRateSampler()
        _ = sampler.update(["en0": InterfaceCounter(received: UInt32.max - 99, sent: 0)], at: start)
        let rate = sampler.update(["en0": InterfaceCounter(received: 100, sent: 0)], at: start.addingTimeInterval(1))
        XCTAssertEqual(rate?.down, 200)
    }

    func testCounterResetIsNotASpike() {
        var sampler = NetworkRateSampler()
        _ = sampler.update(["en0": InterfaceCounter(received: 2_000_000_000, sent: 0)], at: start)
        let rate = sampler.update(["en0": InterfaceCounter(received: 500, sent: 0)], at: start.addingTimeInterval(1))
        XCTAssertEqual(rate?.down, 0)
    }

    func testNewInterfaceIsOnlyABaseline() {
        var sampler = NetworkRateSampler()
        _ = sampler.update(["en0": InterfaceCounter(received: 0, sent: 0)], at: start)
        let rate = sampler.update(
            ["en0": InterfaceCounter(received: 0, sent: 0), "en5": InterfaceCounter(received: 9_000_000, sent: 9_000_000)],
            at: start.addingTimeInterval(1)
        )
        XCTAssertEqual(rate?.down, 0)
        XCTAssertEqual(rate?.up, 0)
    }

    func testOnlyPhysicalInterfacesAreCounted() {
        XCTAssertTrue(InterfaceCounters.isPhysical("en0"))
        XCTAssertTrue(InterfaceCounters.isPhysical("en5"))
        for name in ["lo0", "utun3", "bridge0", "awdl0", "llw0", "ap1"] {
            XCTAssertFalse(InterfaceCounters.isPhysical(name))
        }
    }

    func testFormatter() {
        XCTAssertEqual(RateFormatter.text(0), "0.0 KB/s")
        XCTAssertEqual(RateFormatter.text(1024), "1.0 KB/s")
        XCTAssertEqual(RateFormatter.text(1_500_000), "1.4 MB/s")
    }
}


final class ShieldEvaluatorTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 100_000)

    private func shield(
        _ value: WiFiSnapshot,
        threat: Bool = false,
        mismatch: Bool = false,
        watching: Bool = false,
        sweep: SweepOutcome? = nil
    ) -> ShieldState {
        ShieldEvaluator.shield(
            for: value, activeThreat: threat, bssidMismatch: mismatch,
            watching: watching, sweep: sweep, now: now
        )
    }

    func testLeftHalfRatesBandAndSecurityAndTakesTheWorse() {
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot()), .green)
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot(band: .ghz5, security: .wpa3Personal)), .yellow)
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot(band: .ghz6, security: .wpa2Personal)), .yellow)
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot(band: .ghz2_4, security: .wpa3Personal)), .orange)
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot(band: .ghz5, security: .wpa)), .orange)
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot(band: .ghz6, security: .open)), .red)
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot(band: .ghz2_4, security: .wep)), .red)
    }

    func testLeftHalfForWiredAndNotConnected() {
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot(powered: false, connected: false, wired: "en5")), .blue)
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot(powered: false, connected: false)), .grey)
        XCTAssertEqual(ShieldEvaluator.configuration(for: snapshot(connected: false)), .grey)
    }

    func testPoorConfigurationIsNotAThreat() {
        let open = snapshot(band: .ghz2_4, security: .open)
        let state = shield(open, watching: true)
        XCTAssertEqual(state.left, .red)
        XCTAssertEqual(state.right, .green)
    }

    func testRightHalfIsRedForThreatOrUntrustedAccessPoint() {
        XCTAssertEqual(shield(snapshot(), threat: true).right, .red)
        XCTAssertEqual(shield(snapshot(), mismatch: true).right, .red)
        XCTAssertFalse(shield(snapshot(), threat: true).rightDimmed)
    }

    func testRightHalfIsGreyWhenNothingIsWatching() {
        XCTAssertEqual(shield(snapshot()).right, .grey)
        XCTAssertEqual(shield(snapshot(), watching: true).right, .green)
    }

    func testWiredSweepResultIsDimmedThenFadesToGrey() {
        let wired = snapshot(powered: false, connected: false, wired: "en5")
        let clear = SweepOutcome(date: now.addingTimeInterval(-600), foundThreat: false)
        let found = SweepOutcome(date: now.addingTimeInterval(-600), foundThreat: true)
        let old = SweepOutcome(date: now.addingTimeInterval(-3601), foundThreat: false)
        XCTAssertEqual(shield(wired, sweep: clear), ShieldState(left: .blue, right: .green, rightDimmed: true))
        XCTAssertEqual(shield(wired, sweep: found), ShieldState(left: .blue, right: .red, rightDimmed: true))
        XCTAssertEqual(shield(wired, sweep: old), ShieldState(left: .blue, right: .grey))
        XCTAssertEqual(shield(wired).right, .grey)
    }

    func testOperationsTextExplainsTheRightHalf() {
        XCTAssertTrue(ShieldEvaluator.operationsText(for: ShieldState(left: .blue, right: .grey), wired: true).contains("wired"))
        XCTAssertTrue(ShieldEvaluator.operationsText(for: ShieldState(left: .green, right: .grey), wired: false).contains("nothing is watching"))
        XCTAssertTrue(ShieldEvaluator.operationsText(for: ShieldState(left: .green, right: .green), wired: false).contains("found no threats"))
        XCTAssertTrue(ShieldEvaluator.operationsText(for: ShieldState(left: .green, right: .red), wired: false).contains("threat is active"))
    }

    func testConfigurationTextNamesTheColorAndBothReasons() {
        let text = ShieldEvaluator.configurationText(for: snapshot(band: .ghz5, security: .wpa2Personal))
        XCTAssertTrue(text.contains("yellow"))
        XCTAssertTrue(text.contains("5 GHz"))
        XCTAssertTrue(text.contains("WPA2"))
        XCTAssertTrue(text.contains("WPA3"))
        let open = ShieldEvaluator.configurationText(for: snapshot(band: .ghz6, security: .open))
        XCTAssertTrue(open.contains("red"))
        XCTAssertTrue(open.contains("no encryption"))
        let wired = ShieldEvaluator.configurationText(for: snapshot(powered: false, connected: false, wired: "en5"))
        XCTAssertTrue(wired.contains("blue"))
    }
}

final class FlipperGuideTests: XCTestCase {
    func testMaskerReplacesDeviceAddresses() {
        let masked = MarauderLineMasker.mask("Ch: 6 BSSID: 00:00:5e:00:53:01 Client: 00-00-5E-00-53-02")
        XCTAssertFalse(masked.contains("00:00:5e"))
        XCTAssertFalse(masked.contains("00-00-5E"))
        XCTAssertEqual(masked, "Ch: 6 BSSID: xx:xx:xx:xx:xx:xx Client: xx:xx:xx:xx:xx:xx")
    }

    func testMaskerDropsControlCharactersAndShortensLongLines() {
        XCTAssertEqual(MarauderLineMasker.mask("ab\u{07}c\u{1B}d"), "abcd")
        let long = String(repeating: "a", count: 500)
        XCTAssertEqual(MarauderLineMasker.mask(long).count, MarauderLineMasker.maxLength)
    }

    func testDiagnosticsCountsBytesAndKeepsOnlyRecentLines() {
        var diagnostics = FlipperDiagnostics()
        diagnostics.record(bytes: 10, lines: [])
        XCTAssertEqual(diagnostics.bytesReceived, 10)
        XCTAssertTrue(diagnostics.sampleLines.isEmpty)

        let many = (1...30).map { "line \($0)" }
        diagnostics.record(bytes: 90, lines: many)
        XCTAssertEqual(diagnostics.bytesReceived, 100)
        XCTAssertEqual(diagnostics.sampleLines.count, FlipperDiagnostics.maxSampleLines)
        XCTAssertEqual(diagnostics.sampleLines.last, "line 30")
        XCTAssertEqual(diagnostics.sampleLines.first, "line 19")
    }

    func testDiagnosticsSkipsBlankLinesAndMasksAddresses() {
        var diagnostics = FlipperDiagnostics()
        diagnostics.record(bytes: 5, lines: ["   ", "", "Client 00:00:5e:00:53:03"])
        XCTAssertEqual(diagnostics.sampleLines, ["Client xx:xx:xx:xx:xx:xx"])
    }

    func testClearingSamplesKeepsTheByteCount() {
        var diagnostics = FlipperDiagnostics()
        diagnostics.record(bytes: 7, lines: ["hello"])
        diagnostics.clearSamples()
        XCTAssertTrue(diagnostics.sampleLines.isEmpty)
        XCTAssertEqual(diagnostics.bytesReceived, 7)
    }

    func testCaptureFlagStartsOffAndToggles() {
        let flag = SampleCaptureFlag()
        XCTAssertFalse(flag.isOn)
        flag.isOn = true
        XCTAssertTrue(flag.isOn)
    }

    func testGuideCoversTheKeySteps() {
        let everyTime = FlipperGuide.everyTime.joined(separator: " ")
        XCTAssertTrue(everyTime.contains("USB-UART Bridge"))
        XCTAssertTrue(everyTime.contains("115200"))
        XCTAssertTrue(everyTime.contains("Host"))
        let trouble = FlipperGuide.trouble.joined(separator: " ")
        XCTAssertTrue(trouble.contains("115200"))
        XCTAssertTrue(trouble.contains("Host"))
        XCTAssertTrue(trouble.contains("RESET"))
        let install = FlipperGuide.install.joined(separator: " ")
        XCTAssertTrue(install.contains("Clean install"))
        XCTAssertTrue(install.contains("BOOT"))
    }

    func testGuideContainsNoLinksOrPersonalNames() {
        let all = (FlipperGuide.everyTime + FlipperGuide.trouble + FlipperGuide.install
            + [FlipperGuide.safetyNote, FlipperGuide.testLinesNote]).joined(separator: " ")
        XCTAssertFalse(all.contains("://"))
        XCTAssertFalse(all.contains("usbmodemflip_"))
    }
}

final class MarauderBootTextTests: XCTestCase {
    /// Startup text captured from a real board (no device addresses in it).
    private let bootLines = [
        "ESP-ROM:esp32s2-rc4-20191025",
        "Build:Oct 25 2019",
        "rst:0x1 (POWERON),boot:0x8 (SPI_FAST_FLASH_BOOT)",
        "SPIWP:0xee",
        "mode:DIO, clock div:1",
        "load:0x3ffe6100,len:0x524",
        "entry 0x4004c18c",
        "ESP-IDF version is: v4.4.5",
        "Failed to mount SD Card",
        "SD Card NOT Supported",
        "Could not detect GPS baudrate"
    ]

    func testStartupTextIsNeverAnAlert() {
        for line in bootLines {
            if case .alert = MarauderLineParser.classify(line) { XCTFail("alert on: \(line)") }
        }
    }

    func testRomAndIdfLinesMarkARestart() {
        XCTAssertEqual(MarauderLineParser.classify("ESP-ROM:esp32s2-rc4-20191025"), .boot)
        XCTAssertEqual(MarauderLineParser.classify("rst:0x1 (POWERON),boot:0x8 (SPI_FAST_FLASH_BOOT)"), .boot)
        XCTAssertEqual(MarauderLineParser.classify("ESP-IDF version is: v4.4.5"), .boot)
    }

    func testMarauderStartupLinesCountAsTheFirmwareAnswering() {
        XCTAssertEqual(MarauderLineParser.classify("Failed to mount SD Card"), .banner)
        XCTAssertEqual(MarauderLineParser.classify("SD Card NOT Supported"), .banner)
        XCTAssertEqual(MarauderLineParser.classify("Could not detect GPS baudrate"), .banner)
    }

    func testOrdinaryStartupDetailsAreIgnored() {
        XCTAssertEqual(MarauderLineParser.classify("SPIWP:0xee"), .other)
        XCTAssertEqual(MarauderLineParser.classify("load:0x3ffe6100,len:0x524"), .other)
    }
}

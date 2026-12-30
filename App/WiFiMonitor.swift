// WiFiMonitor.swift
// NetGuard: Wi-Fi and network watcher, alert center and the app model.
//
// Everything here stays on this Mac. Nothing is sent anywhere, and network
// identifiers (SSID, BSSID, DNS servers) are never written to the system log.
//
// Pure, testable pieces: WiFiBand, SecurityKind, DNSParser, ThreatEvaluator,
// Cooldown, PinStore, SweepAnalyzer. They have unit tests in Tests/.

import AppKit
import Combine
import CoreWLAN
import Darwin
import Foundation
import Network
import UserNotifications

// MARK: - Wi-Fi model

/// The radio band of the current channel.
enum WiFiBand: Equatable {
    case ghz2_4
    case ghz5
    case ghz6
    case unknown

    init(_ band: CWChannelBand) {
        switch band {
        case .band2GHz: self = .ghz2_4
        case .band5GHz: self = .ghz5
        case .band6GHz: self = .ghz6
        default: self = .unknown
        }
    }

    var label: String {
        switch self {
        case .ghz2_4: return "2.4 GHz"
        case .ghz5: return "5 GHz"
        case .ghz6: return "6 GHz"
        case .unknown: return "Unknown"
        }
    }
}

/// The Wi-Fi security protocol in use, reduced to what NetGuard cares about.
enum SecurityKind: Equatable {
    case open
    case wep
    case wpa
    case wpa2Personal
    case wpa3Transition
    case wpa3Personal
    case other
    case unknown

    init(_ security: CWSecurity) {
        switch security {
        case CWSecurity.none: self = .open
        case .WEP, .dynamicWEP: self = .wep
        case .wpaPersonal, .wpaPersonalMixed: self = .wpa
        case .wpa2Personal: self = .wpa2Personal
        case .wpa3Transition: self = .wpa3Transition
        case .wpa3Personal: self = .wpa3Personal
        case .unknown: self = .unknown
        default: self = .other
        }
    }

    var label: String {
        switch self {
        case .open: return "Open"
        case .wep: return "WEP"
        case .wpa: return "WPA Personal"
        case .wpa2Personal: return "WPA2 Personal"
        case .wpa3Transition: return "WPA3 Transition"
        case .wpa3Personal: return "WPA3 Personal"
        case .other: return "Other"
        case .unknown: return "Unknown"
        }
    }

    /// Open and WEP protect nothing. These are always critical.
    var isWeak: Bool { self == .open || self == .wep }

    /// True for protocols we know are weaker than WPA3 Personal. Unknown and
    /// enterprise networks are not reported, to avoid false alarms.
    var isWeakerThanWPA3: Bool {
        switch self {
        case .open, .wep, .wpa, .wpa2Personal, .wpa3Transition: return true
        case .wpa3Personal, .other, .unknown: return false
        }
    }
}

/// Everything NetGuard knows about the connection at one moment.
struct WiFiSnapshot: Equatable {
    var interfaceName = "en0"
    var poweredOn = false
    var connected = false
    var ssid: String?
    var bssid: String?
    var band: WiFiBand = .unknown
    var channel: Int?
    var security: SecurityKind = .unknown
    var rssi: Int?
    var dnsServers: [String] = []
    /// Name of an active wired or USB interface (en5, en7, ...) when Wi-Fi is off.
    var wiredInterface: String?
    /// False when macOS reports no usable network path at all (Wi-Fi or wired).
    var hasNetwork = true

    /// Changes when the band, security or access point changes.
    var postureKey: String {
        "\(band.label)|\(security.label)|\(bssid ?? "-")"
    }
}

// MARK: - DNS parsing

enum DNSParser {
    /// Reads `nameserver[n] : address` lines from `scutil --dns` output and
    /// returns each address once, in order.
    static func nameservers(from output: String) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for line in output.split(whereSeparator: { $0.isNewline }) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix("nameserver["), let colon = trimmed.firstIndex(of: ":") else { continue }
            let value = trimmed[trimmed.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if !value.isEmpty, seen.insert(value).inserted {
                result.append(value)
            }
        }
        return result
    }
}

// MARK: - Badge and threat evaluation

/// The menu bar badge, by highest severity.
enum Badge: Equatable {
    case red
    case unsafe
    case blue
    case green
    case yellow
    case idle

    var title: String {
        switch self {
        case .red: return "Threat"
        case .unsafe: return "Unsafe security"
        case .blue: return "Wired"
        case .green: return "Optimal"
        case .yellow: return "Acceptable"
        case .idle: return "Not connected"
        }
    }

    var detail: String {
        switch self {
        case .red: return "Active threat or untrusted access point"
        case .unsafe: return "Open or WEP security: anyone nearby can read your traffic"
        case .blue: return "Wi-Fi is off; using a wired or USB connection"
        case .green: return "6 GHz with WPA3 and no active threats"
        case .yellow: return "5 GHz, 2.4 GHz or WPA2, no active threats"
        case .idle: return "No network connection"
        }
    }
}

enum ThreatEvaluator {
    /// Highest severity wins: red, then blue, green, yellow.
    static func badge(for snapshot: WiFiSnapshot, activeThreat: Bool, bssidMismatch: Bool) -> Badge {
        if activeThreat || bssidMismatch { return .red }
        if snapshot.connected && snapshot.security.isWeak { return .unsafe }
        if !snapshot.poweredOn {
            return snapshot.wiredInterface != nil ? .blue : .idle
        }
        guard snapshot.connected else { return .idle }
        if snapshot.band == .ghz6 && snapshot.security == .wpa3Personal { return .green }
        return .yellow
    }

    /// The full explanation of the current rating, shown on hover.
    static func reason(
        for snapshot: WiFiSnapshot,
        badge: Badge,
        threat: String?,
        bssidMismatch: Bool,
        sweeping: Bool = false
    ) -> String {
        if sweeping {
            return "A sweep is in progress. Wi-Fi is paused while NetGuard listens, which is why the shield is grey."
        }
        switch badge {
        case .red:
            if bssidMismatch {
                return "This network name is served by an access point you have not trusted. Possible evil twin."
            }
            if let threat {
                return "Active threat: \(threat)."
            }
            return badge.detail
        case .unsafe:
            return "\(snapshot.security.label) security is unsafe. Anyone nearby can read your traffic."
        case .blue:
            return "Wi-Fi is off. Using a wired or USB connection."
        case .idle:
            return snapshot.poweredOn ? "Wi-Fi is on but not connected to a network." : "Wi-Fi is off and no wired connection was found."
        case .green:
            return "6 GHz with WPA3. No active threats."
        case .yellow:
            var reasons: [String] = []
            if snapshot.band != .ghz6 && snapshot.band != .unknown {
                reasons.append("\(snapshot.band.label) instead of 6 GHz")
            }
            if snapshot.security.isWeakerThanWPA3 {
                reasons.append("\(snapshot.security.label) is weaker than WPA3")
            }
            if reasons.isEmpty {
                reasons.append("Band or security could not be fully read")
            }
            return reasons.joined(separator: "; ") + ". No active threats."
        }
    }

    /// The short line under the status title: what is true now.
    static func summary(
        for snapshot: WiFiSnapshot,
        badge: Badge,
        threat: String?,
        bssidMismatch: Bool,
        sweeping: Bool = false
    ) -> String {
        if sweeping { return "Sweep in progress. Wi-Fi is paused." }
        switch badge {
        case .green:
            return "6 GHz link, WPA3 encryption, no active threats."
        case .yellow:
            let band = snapshot.band == .unknown ? "Unknown band" : "\(snapshot.band.label) link"
            return "\(band), \(snapshot.security.label) encryption, no active threats."
        case .red:
            if bssidMismatch { return "Untrusted access point." }
            if let threat { return "Active threat: \(threat)." }
            return badge.detail
        case .unsafe:
            return "\(snapshot.security.label) security is unsafe."
        case .blue, .idle:
            return reason(for: snapshot, badge: badge, threat: threat, bssidMismatch: bssidMismatch)
        }
    }
}

// MARK: - Cooldown

/// Allows one event per key per interval (60 seconds by default).
struct Cooldown {
    let interval: TimeInterval
    private var last: [String: Date] = [:]

    init(interval: TimeInterval = 60) {
        self.interval = interval
    }

    mutating func allow(_ key: String, now: Date = Date()) -> Bool {
        if let previous = last[key], now.timeIntervalSince(previous) < interval {
            return false
        }
        last[key] = now
        return true
    }
}

// MARK: - Alerts

enum AlertCategory: String, Codable, CaseIterable {
    case evilTwin
    case weakSecurity
    case weakerThanWPA3
    case bandDowngrade
    case dnsChange
    case arpSpoof
    case portScan
    case deauthSweep
    case deauthSensor
    case rogueBeacon

    var title: String {
        switch self {
        case .evilTwin: return "Possible evil twin"
        case .weakSecurity: return "Unsafe Wi-Fi security"
        case .weakerThanWPA3: return "Security weaker than WPA3"
        case .bandDowngrade: return "Left 6 GHz"
        case .dnsChange: return "DNS servers changed"
        case .arpSpoof: return "ARP spoofing"
        case .portScan: return "Inbound port scan"
        case .deauthSweep: return "Deauthentication flood"
        case .deauthSensor: return "Deauth activity (2.4 GHz sensor)"
        case .rogueBeacon: return "Unknown access point"
        }
    }

    /// Categories raised by packet or radio sensors keep the badge red for a
    /// while after they fire.
    var countsAsActiveThreat: Bool {
        switch self {
        case .arpSpoof, .portScan, .deauthSweep, .deauthSensor, .rogueBeacon: return true
        case .evilTwin, .weakSecurity, .weakerThanWPA3, .bandDowngrade, .dnsChange: return false
        }
    }

    var isCritical: Bool {
        switch self {
        case .weakerThanWPA3, .bandDowngrade, .dnsChange: return false
        default: return true
        }
    }
}

struct ThreatAlert: Codable, Identifiable, Equatable {
    var id = UUID()
    var date: Date
    var category: AlertCategory
    var message: String
}

/// Keeps the last 10 alerts, applies the per-category cooldown and posts
/// macOS notifications. Alerts are stored only in this Mac's UserDefaults.
@MainActor
final class AlertCenter: ObservableObject {
    static let maxEntries = 10
    static let activeWindow: TimeInterval = 300

    @Published private(set) var log: [ThreatAlert] = []

    private var cooldown = Cooldown(interval: 60)
    private var lastActive: [AlertCategory: Date] = [:]
    private let defaults: UserDefaults
    private let postsNotifications: Bool
    private let storageKey = "netguard.alertLog"

    init(defaults: UserDefaults = .standard, postsNotifications: Bool = true) {
        self.defaults = defaults
        self.postsNotifications = postsNotifications
        if let data = defaults.data(forKey: storageKey),
           let saved = try? JSONDecoder().decode([ThreatAlert].self, from: data) {
            log = Array(saved.prefix(Self.maxEntries))
        }
    }

    /// Records an alert unless the same category fired within the last 60 seconds.
    /// Returns true when the alert was recorded.
    @discardableResult
    func raise(_ category: AlertCategory, _ message: String, now: Date = Date()) -> Bool {
        if category.countsAsActiveThreat {
            lastActive[category] = now
        }
        guard cooldown.allow(category.rawValue, now: now) else { return false }
        log.insert(ThreatAlert(date: now, category: category, message: message), at: 0)
        if log.count > Self.maxEntries {
            log.removeLast(log.count - Self.maxEntries)
        }
        save()
        if postsNotifications {
            post(category, message)
        }
        return true
    }

    /// True while a sensor-raised critical alert is recent.
    func hasActiveThreat(now: Date = Date()) -> Bool {
        lastActive.values.contains { now.timeIntervalSince($0) < Self.activeWindow }
    }

    /// The most recent category that is currently counted as an active threat.
    func activeThreatCategory(now: Date = Date()) -> AlertCategory? {
        lastActive
            .filter { now.timeIntervalSince($0.value) < Self.activeWindow }
            .max { $0.value < $1.value }?
            .key
    }

    func clear() {
        log = []
        lastActive = [:]
        save()
    }

    private func save() {
        if let data = try? JSONEncoder().encode(log) {
            defaults.set(data, forKey: storageKey)
        }
    }

    private func post(_ category: AlertCategory, _ message: String) {
        let content = UNMutableNotificationContent()
        content.title = "NetGuard: \(category.title)"
        content.body = message
        content.sound = .default
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}

// MARK: - Trusted access points

/// Pinned SSID-to-BSSID pairs and the DNS servers seen when each network was
/// trusted. A network can have several trusted access points (mesh, roaming).
struct PinStore {
    private(set) var pins: [String: [String]]
    private(set) var dnsBaselines: [String: [String]]
    private let defaults: UserDefaults
    private let pinsKey = "netguard.pins"
    private let dnsKey = "netguard.dnsBaselines"

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        pins = defaults.dictionary(forKey: pinsKey) as? [String: [String]] ?? [:]
        dnsBaselines = defaults.dictionary(forKey: dnsKey) as? [String: [String]] ?? [:]
    }

    var watchedSSIDs: Set<String> { Set(pins.keys) }
    var allBSSIDs: Set<String> { Set(pins.values.flatMap { $0 }) }

    func isPinned(ssid: String) -> Bool { pins[ssid] != nil }

    func isTrusted(ssid: String?, bssid: String?) -> Bool {
        guard let ssid, let bssid, let known = pins[ssid] else { return false }
        return known.contains(bssid.lowercased())
    }

    /// True when this SSID is pinned but the access point is not one we trust.
    func mismatch(ssid: String?, bssid: String?) -> Bool {
        guard let ssid, let bssid, let known = pins[ssid] else { return false }
        return !known.contains(bssid.lowercased())
    }

    func dnsBaseline(for ssid: String) -> [String]? { dnsBaselines[ssid] }

    mutating func trust(ssid: String, bssid: String, dns: [String]) {
        var list = pins[ssid] ?? []
        let value = bssid.lowercased()
        if !list.contains(value) { list.append(value) }
        pins[ssid] = list
        if !dns.isEmpty { dnsBaselines[ssid] = dns }
        defaults.set(pins, forKey: pinsKey)
        defaults.set(dnsBaselines, forKey: dnsKey)
    }
}

// MARK: - Radio sweep analysis

/// The result of a 30-second monitor-mode sweep. It holds counts and the names
/// of suspicious networks only; no captured addresses are kept.
struct SweepSummary: Equatable {
    static let deauthAlertThreshold = 10

    var deauthCount = 0
    var beaconCount = 0
    var rogueSSIDs: [String] = []

    var isThreat: Bool {
        deauthCount >= Self.deauthAlertThreshold || !rogueSSIDs.isEmpty
    }

    var message: String {
        var parts = ["\(deauthCount) deauthentication \(deauthCount == 1 ? "frame" : "frames"), \(beaconCount) \(beaconCount == 1 ? "beacon" : "beacons") heard."]
        if !rogueSSIDs.isEmpty {
            let names = rogueSSIDs.map { "\u{201C}\($0)\u{201D}" }.joined(separator: ", ")
            parts.append("Unknown access point advertising \(names).")
        } else {
            parts.append("No unknown access points for your trusted networks.")
        }
        if deauthCount >= Self.deauthAlertThreshold {
            parts.append("That many deauthentication frames can mean an attack.")
        }
        return parts.joined(separator: " ")
    }
}

enum SweepAnalyzer {
    /// Reads tshark field lines of the form `subtype|bssid|ssid` (subtype 0x0c
    /// is deauthentication, 0x08 is a beacon).
    static func analyze(lines: [String], watchedSSIDs: Set<String>, knownBSSIDs: Set<String>) -> SweepSummary {
        var summary = SweepSummary()
        var rogue = Set<String>()
        let known = Set(knownBSSIDs.map { $0.lowercased() })
        for line in lines {
            let fields = line.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
            guard fields.count >= 2, let subtype = parseSubtype(fields[0]) else { continue }
            switch subtype {
            case 0x0c:
                summary.deauthCount += 1
            case 0x08:
                summary.beaconCount += 1
                let bssid = fields[1].lowercased()
                let ssid = fields.count > 2 ? fields[2] : ""
                if !ssid.isEmpty, watchedSSIDs.contains(ssid), !bssid.isEmpty, !known.contains(bssid) {
                    rogue.insert(ssid)
                }
            default:
                break
            }
        }
        summary.rogueSSIDs = rogue.sorted()
        return summary
    }

    static func parseSubtype(_ text: String) -> Int? {
        let value = text.trimmingCharacters(in: .whitespaces).lowercased()
        if value.hasPrefix("0x") {
            return Int(value.dropFirst(2), radix: 16)
        }
        return Int(value)
    }
}

// MARK: - Running local commands

enum CommandRunner {
    /// Runs an approved system tool and returns its standard output.
    /// The approved list lives in Tools/privacy_check.py.
    static func run(_ path: String, _ arguments: [String]) async -> String? {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: path)
                process.arguments = arguments
                let output = Pipe()
                process.standardOutput = output
                process.standardError = FileHandle.nullDevice
                do {
                    try process.run()
                } catch {
                    continuation.resume(returning: nil)
                    return
                }
                let data = output.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                continuation.resume(returning: String(data: data, encoding: .utf8))
            }
        }
    }
}

enum DNSReader {
    static func current() async -> [String] {
        guard let output = await CommandRunner.run("/usr/sbin/scutil", ["--dns"]) else { return [] }
        return DNSParser.nameservers(from: output)
    }
}

// MARK: - Wi-Fi monitor

/// Watches the Wi-Fi interface. `NWPathMonitor` reports changes immediately;
/// a 15-second timer is the fallback.
@MainActor
final class WiFiMonitor {
    var onUpdate: ((WiFiSnapshot) -> Void)?

    private let pathMonitor = NWPathMonitor()
    private var timer: Timer?
    private var lastPath: NWPath?
    private var refreshing = false

    func start() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                self?.lastPath = path
                await self?.refresh()
            }
        }
        pathMonitor.start(queue: DispatchQueue(label: "netguard.path"))
        timer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            Task { @MainActor in
                await self?.refresh()
            }
        }
        Task { [self] in await refresh() }
    }

    func stop() {
        pathMonitor.cancel()
        timer?.invalidate()
        timer = nil
    }

    /// Reads the interface and publishes a fresh snapshot.
    func refresh() async {
        if refreshing { return }
        refreshing = true
        defer { refreshing = false }
        var snapshot = readWiFi()
        snapshot.wiredInterface = InterfaceCounters.activeWiredInterface(excluding: snapshot.interfaceName)
        snapshot.hasNetwork = lastPath.map { $0.status == .satisfied } ?? true
        snapshot.dnsServers = await DNSReader.current()
        onUpdate?(snapshot)
    }

    /// A fresh reading, for decisions that cannot wait for the next refresh.
    func currentSnapshot() -> WiFiSnapshot { readWiFi() }

    private func readWiFi() -> WiFiSnapshot {
        var snapshot = WiFiSnapshot()
        guard let interface = CWWiFiClient.shared().interface() else { return snapshot }
        snapshot.interfaceName = interface.interfaceName ?? "en0"
        snapshot.poweredOn = interface.powerOn()
        guard snapshot.poweredOn else { return snapshot }
        let channel = interface.wlanChannel()
        let rssi = interface.rssiValue()
        snapshot.ssid = interface.ssid()
        snapshot.bssid = interface.bssid()?.lowercased()
        // A channel alone is not a connection: after a sweep the radio can still
        // report the last channel it listened on while joined to nothing.
        snapshot.connected = channel != nil && (rssi != 0 || snapshot.ssid != nil)
        if let channel, snapshot.connected {
            snapshot.band = WiFiBand(channel.channelBand)
            snapshot.channel = channel.channelNumber
            snapshot.security = SecurityKind(interface.security())
            snapshot.rssi = rssi == 0 ? nil : rssi
        }
        return snapshot
    }

    /// Drops the current association. Needed before a monitor-mode capture:
    /// without it the capture stays attached to the network and hears nothing.
    func disassociate() {
        CWWiFiClient.shared().interface()?.disassociate()
    }

    func switchOn() async -> Bool {
        guard let interface = CWWiFiClient.shared().interface() else { return false }
        await setPower(true, on: interface)
        for _ in 0..<6 {
            if interface.powerOn() { return true }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        return interface.powerOn()
    }

    /// Switches Wi-Fi off without waiting. Used when the app quits in the
    /// middle of a sweep that had turned Wi-Fi on.
    func switchOffNow() {
        try? CWWiFiClient.shared().interface()?.setPower(false)
    }

    func switchOff() async {
        guard let interface = CWWiFiClient.shared().interface() else { return }
        await setPower(false, on: interface)
        try? await Task.sleep(nanoseconds: 1_000_000_000)
        await refresh()
    }

    private func setPower(_ on: Bool, on interface: CWInterface) async {
        do {
            try interface.setPower(on)
        } catch {
            _ = await CommandRunner.run(
                "/usr/sbin/networksetup",
                ["-setairportpower", interface.interfaceName ?? "en0", on ? "on" : "off"]
            )
        }
    }

    /// Gives macOS a few seconds to rejoin on its own. NetGuard cannot join a
    /// protected network for the person: macOS refuses to let an app do that
    /// without the saved password, which NetGuard must never read. After a
    /// deliberate disconnect macOS usually waits for the person to choose the
    /// network again.
    func reconnect(to ssid: String?) async -> ReconnectResult {
        if await waitForConnection(seconds: 6) {
            await refresh()
            return ReconnectResult(connected: true, detail: "rejoined on its own")
        }
        await refresh()
        return ReconnectResult(connected: readWiFi().connected, detail: "macOS did not rejoin")
    }

    private func waitForConnection(seconds: Int) async -> Bool {
        for _ in 0..<seconds {
            if readWiFi().connected { return true }
            try? await Task.sleep(nanoseconds: 1_000_000_000)
        }
        return readWiFi().connected
    }
}

struct ReconnectResult {
    var connected: Bool
    var detail: String
}

// MARK: - App model

/// Remembers that a sweep switched Wi-Fi on because it was off before. Stored
/// so a quit or crash in the middle of a sweep can be put right: a clean quit
/// switches Wi-Fi back off, and the next launch tells the person if a crash
/// left it on.
struct SweepPowerMarker {
    static let key = "netguard.sweepTurnedWiFiOn"
    let defaults: UserDefaults

    var isSet: Bool { defaults.bool(forKey: Self.key) }
    func set() { defaults.set(true, forKey: Self.key) }
    func clear() { defaults.removeObject(forKey: Self.key) }
}

enum SweepState: Equatable {
    case idle
    case running(secondsLeft: Int)
    /// The listening is over; Wi-Fi is being switched back to how it was.
    case restoring
    case finished(SweepSummary)
    case failed(String)
}

/// The single source of truth for the UI. Monitors report here; the model
/// raises alerts and recomputes the badge.
@MainActor
final class AppModel: ObservableObject {
    static let shared = AppModel()

    @Published private(set) var snapshot = WiFiSnapshot()
    @Published private(set) var badge: Badge = .idle
    @Published private(set) var bssidMismatch = false
    @Published private(set) var isTrusted = false
    @Published var locationAuthorized = false
    @Published var notificationsAuthorized = false
    @Published private(set) var tsharkAvailability: TSharkAvailability = .ready
    @Published private(set) var lanGuardOn = false
    @Published private(set) var lanGuardNotice: String?
    @Published private(set) var sweepState: SweepState = .idle
    @Published private(set) var reconnectNotice: String?
    @Published private(set) var showRates = false
    @Published private(set) var shield = ShieldState.off
    @Published private(set) var attention: AttentionPhase = .quiet
    @Published private(set) var rate: NetworkRate?
    @Published private(set) var flipperState: FlipperState = .off
    @Published private(set) var flipperEnabled = false

    let alerts: AlertCenter

    private let defaults: UserDefaults
    private var pins: PinStore
    private let wifi = WiFiMonitor()
    private let tshark = TSharkRunner()
    private let flipper = FlipperSerialMonitor()
    private var cancellables = Set<AnyCancellable>()
    private var lastPostureKey: String?
    private var lastDNSKey: String?
    private var sweepTask: Task<Void, Never>?
    private var rateTask: Task<Void, Never>?
    private var attentionTask: Task<Void, Never>?
    private var lastAttentionAlertID: UUID?
    private var sweepOutcome: SweepOutcome?
    private var rateSampler = NetworkRateSampler()
    private var started = false

    init(defaults: UserDefaults = .standard, postsNotifications: Bool = true) {
        self.defaults = defaults
        self.pins = PinStore(defaults: defaults)
        self.alerts = AlertCenter(defaults: defaults, postsNotifications: postsNotifications)
        alerts.objectWillChange
            .sink { [weak self] _ in
                self?.objectWillChange.send()
                // The log changes after this notification, so recompute afterwards.
                Task { @MainActor [weak self] in self?.recomputeBadge() }
            }
            .store(in: &cancellables)
        lastAttentionAlertID = alerts.log.first?.id
    }

    // MARK: Lifecycle

    func start() {
        guard !started else { return }
        started = true

        tsharkAvailability = TSharkRunner.availability()

        wifi.onUpdate = { [weak self] snapshot in self?.handle(snapshot) }
        tshark.onEvent = { [weak self] event in
            Task { @MainActor in self?.handle(tsharkEvent: event) }
        }
        flipper.onState = { [weak self] state in
            self?.flipperState = state
            self?.recomputeBadge()
        }
        flipper.onAlert = { [weak self] message in
            self?.alerts.raise(.deauthSensor, message)
            self?.recomputeBadge()
        }

        // A leftover marker means the last run ended in the middle of a sweep
        // that had switched Wi-Fi on. Do not switch it off here: the person
        // may be using it by now. Just say so.
        let marker = SweepPowerMarker(defaults: defaults)
        if marker.isSet {
            marker.clear()
            if CWWiFiClient.shared().interface()?.powerOn() == true {
                reconnectNotice = "NetGuard was closed during a sweep. Wi-Fi was off before the sweep, so it may have been left on. Switch it off in the Wi-Fi menu if you want it off."
            }
        }

        wifi.start()

        if defaults.bool(forKey: "netguard.lanGuard") {
            setLANGuard(true)
        }
        if defaults.bool(forKey: "netguard.flipper") {
            setFlipperEnabled(true)
        }
        if defaults.bool(forKey: "netguard.showRates") {
            setShowRates(true)
        }
    }

    /// Stops every child process. Called when the app quits.
    func shutdown() {
        sweepTask?.cancel()
        // A sweep that turned Wi-Fi on must not leave it on when the app quits.
        let marker = SweepPowerMarker(defaults: defaults)
        if marker.isSet {
            wifi.switchOffNow()
            marker.clear()
        }
        attentionTask?.cancel()
        rateTask?.cancel()
        tshark.terminateAll()
        flipper.shutdown()
        wifi.stop()
    }

    func refreshNow() {
        Task { [self] in await wifi.refresh() }
    }

    // MARK: Wi-Fi handling

    private func handle(_ new: WiFiSnapshot) {
        snapshot = new
        let mismatch = new.connected && pins.mismatch(ssid: new.ssid, bssid: new.bssid)
        if mismatch && !bssidMismatch, let ssid = new.ssid {
            alerts.raise(
                .evilTwin,
                "\u{201C}\(ssid)\u{201D} is being served by an access point you have not trusted. This can be an evil twin."
            )
        }
        bssidMismatch = mismatch
        isTrusted = pins.isTrusted(ssid: new.ssid, bssid: new.bssid)
        evaluatePosture(new)
        evaluateDNS(new)
        recomputeBadge()
    }

    /// Alerts when the band, security or access point changes to something
    /// weaker than the optimal baseline, rather than every 15 seconds.
    private func evaluatePosture(_ new: WiFiSnapshot) {
        // Wi-Fi is deliberately paused during a sweep; readings then are not changes.
        if sweepBusy { return }
        guard new.connected else {
            lastPostureKey = nil
            return
        }
        guard new.postureKey != lastPostureKey else { return }
        lastPostureKey = new.postureKey

        if new.security.isWeak {
            alerts.raise(.weakSecurity, "This network uses \(new.security.label) security. Anyone nearby can read your traffic.")
        } else if new.security.isWeakerThanWPA3 {
            alerts.raise(.weakerThanWPA3, "This network uses \(new.security.label), which is weaker than WPA3.")
        }
        if new.band != .ghz6 && new.band != .unknown {
            alerts.raise(.bandDowngrade, "Connected on \(new.band.label) instead of 6 GHz.")
        }
    }

    private func evaluateDNS(_ new: WiFiSnapshot) {
        guard new.connected,
              let ssid = new.ssid,
              pins.isTrusted(ssid: ssid, bssid: new.bssid),
              let baseline = pins.dnsBaseline(for: ssid),
              !new.dnsServers.isEmpty
        else {
            lastDNSKey = nil
            return
        }
        if Set(new.dnsServers) != Set(baseline) {
            let key = new.dnsServers.sorted().joined(separator: ",")
            if key != lastDNSKey {
                lastDNSKey = key
                alerts.raise(.dnsChange, "DNS servers on \u{201C}\(ssid)\u{201D} changed since you trusted it.")
            }
        } else {
            lastDNSKey = nil
        }
    }

    /// The line under the status title: what is causing the current rating.
    var statusDetail: String {
        var lines: [String] = []
        // The cause of a red right half, or why the shield is grey mid-sweep.
        if badge == .red || sweepBusy {
            lines.append(ThreatEvaluator.reason(
                for: snapshot,
                badge: badge,
                threat: alerts.activeThreatCategory()?.title,
                bssidMismatch: bssidMismatch,
                sweeping: sweepBusy
            ))
        }
        lines.append(ShieldEvaluator.configurationText(for: snapshot))
        lines.append(ShieldEvaluator.operationsText(for: shield, wired: !snapshot.poweredOn))
        return lines.joined(separator: "\n")
    }

    /// The short version of the line above, shown under the status title.
    var statusSummary: String {
        ThreatEvaluator.summary(
            for: snapshot,
            badge: badge,
            threat: alerts.activeThreatCategory()?.title,
            bssidMismatch: bssidMismatch,
            sweeping: sweepBusy
        )
    }

    /// True while a sweep is listening or restoring Wi-Fi.
    var sweepBusy: Bool {
        switch sweepState {
        case .running, .restoring: return true
        default: return false
        }
    }

    private func recomputeBadge() {
        let threat = alerts.hasActiveThreat()
        badge = ThreatEvaluator.badge(for: snapshot, activeThreat: threat, bssidMismatch: bssidMismatch)
        shield = ShieldEvaluator.shield(
            for: snapshot,
            activeThreat: threat,
            bssidMismatch: bssidMismatch,
            watching: isWatching,
            sweep: sweepOutcome
        )
        noteNewThreatAlert()
    }

    /// True while LAN Guard is running on a connected Wi-Fi link, or the
    /// Flipper sensor is listening.
    private var isWatching: Bool {
        (lanGuardOn && snapshot.poweredOn && snapshot.connected) || (flipperEnabled && flipperState == .listening)
    }

    /// A new threat alert makes the red !! flash for 20 seconds. Poor
    /// configurations (weak security, a weaker band) never do.
    private func noteNewThreatAlert() {
        guard let top = alerts.log.first, top.id != lastAttentionAlertID else { return }
        lastAttentionAlertID = top.id
        guard top.category.countsAsActiveThreat || top.category == .evilTwin else { return }
        attentionTask?.cancel()
        attentionTask = Task { @MainActor [weak self] in
            for step in 0..<40 {
                guard let self, !Task.isCancelled else { return }
                self.attention = step % 2 == 0 ? .on : .off
                try? await Task.sleep(nanoseconds: 500_000_000)
            }
            self?.attention = .quiet
        }
    }

    // MARK: Actions

    /// Pins the current SSID and access point, and remembers today's DNS servers.
    func trustCurrentAP() {
        guard let ssid = snapshot.ssid, let bssid = snapshot.bssid else { return }
        pins.trust(ssid: ssid, bssid: bssid, dns: snapshot.dnsServers)
        handle(snapshot)
    }

    func clearAlerts() {
        alerts.clear()
        attentionTask?.cancel()
        attention = .quiet
        recomputeBadge()
    }

    func setLANGuard(_ on: Bool) {
        lanGuardNotice = nil
        defer { recomputeBadge() }
        guard on else {
            tshark.stopLANGuard()
            lanGuardOn = false
            defaults.set(false, forKey: "netguard.lanGuard")
            return
        }
        guard tsharkAvailability == .ready else {
            lanGuardOn = false
            return
        }
        tshark.startLANGuard(interface: snapshot.interfaceName)
        lanGuardOn = true
        defaults.set(true, forKey: "netguard.lanGuard")
    }

    /// Shows live upload and download speed next to the shield, once a second.
    func setShowRates(_ on: Bool) {
        showRates = on
        defaults.set(on, forKey: "netguard.showRates")
        rateTask?.cancel()
        rateTask = nil
        rate = nil
        guard on else { return }
        rateSampler = NetworkRateSampler()
        rateTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                if let next = self.rateSampler.update(InterfaceCounters.read(), at: Date()) {
                    self.rate = next
                }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    /// The menu bar item: the shield, with speed or a no-network symbol beside it.
    var menuBarImage: NSImage {
        let mark: AttentionMark
        switch attention {
        case .on: mark = .bang(bright: true)
        case .off: mark = .bang(bright: false)
        case .quiet: mark = (alerts.hasActiveThreat() || bssidMismatch) ? .dot : AttentionMark.quiet
        }
        return MenuBarLabel.image(
            shield: shield,
            title: badge.title,
            attention: mark,
            showRate: showRates,
            rate: rate,
            noNetwork: !snapshot.hasNetwork
        )
    }

    func setFlipperEnabled(_ on: Bool) {
        defer { recomputeBadge() }
        flipperEnabled = on
        defaults.set(on, forKey: "netguard.flipper")
        flipper.setEnabled(on)
    }

    // MARK: tshark events

    private func handle(tsharkEvent event: TSharkEvent) {
        switch event {
        case .arpSpoof:
            alerts.raise(.arpSpoof, "Two devices are claiming the same address on your network. Someone may be impersonating your router.")
        case .portScan(let ports):
            alerts.raise(.portScan, "Something on your network probed \(ports) ports on this Mac within 5 seconds.")
        case .lanGuardStopped(let reason):
            lanGuardOn = false
            lanGuardNotice = reason
            defaults.set(false, forKey: "netguard.lanGuard")
        }
        recomputeBadge()
    }

    // MARK: RF airwave sweep

    /// Pauses Wi-Fi for 30 seconds, listens in monitor mode, then puts Wi-Fi
    /// back as it was: reconnected if it was connected, switched off again if
    /// it was off.
    func runSweep() {
        guard tsharkAvailability == .ready else { return }
        if sweepBusy { return }

        // The shown snapshot can be up to 15 seconds old, so a Wi-Fi switch
        // flipped just before pressing the button would be missed. Read live.
        let live = wifi.currentSnapshot()
        let watched = pins.watchedSSIDs.union(live.ssid.map { [$0] } ?? [])
        var known = pins.allBSSIDs
        if let bssid = live.bssid { known.insert(bssid.lowercased()) }
        let interface = live.interfaceName
        let seconds = 30
        let wifiWasOff = !live.poweredOn
        let resumeLANGuard = lanGuardOn && !wifiWasOff
        let ssidBefore = live.ssid

        sweepTask = Task { @MainActor [self] in
            reconnectNotice = nil
            if lanGuardOn { tshark.stopLANGuard() }
            sweepState = .running(secondsLeft: seconds)

            let marker = SweepPowerMarker(defaults: defaults)
            if wifiWasOff {
                marker.set()
                guard await wifi.switchOn() else {
                    marker.clear()
                    sweepState = .failed("NetGuard could not switch Wi-Fi on. Turn Wi-Fi on in the menu bar and try again.")
                    return
                }
            }
            wifi.disassociate()

            let ticker = Task { @MainActor [self] in
                var left = seconds
                while left > 0 && !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    left -= 1
                    if case .running = sweepState { sweepState = .running(secondsLeft: max(left, 0)) }
                }
            }
            let run = await tshark.sweep(interface: interface, seconds: seconds)
            ticker.cancel()

            sweepState = .restoring
            if wifiWasOff {
                await wifi.switchOff()
                marker.clear()
            } else {
                let result = await wifi.reconnect(to: ssidBefore)
                if !result.connected {
                    reconnectNotice = "Wi-Fi is not connected. macOS does not let apps rejoin for you after a sweep. Choose your network in the Wi-Fi menu in the menu bar."
                } else if let before = ssidBefore, let now = snapshot.ssid, before != now {
                    reconnectNotice = "Wi-Fi rejoined a different saved network than before."
                }
            }
            if resumeLANGuard { tshark.startLANGuard(interface: interface) }

            if let problem = run.errorText, run.lines.isEmpty {
                sweepState = .failed(problem)
                return
            }
            let summary = SweepAnalyzer.analyze(lines: run.lines, watchedSSIDs: watched, knownBSSIDs: known)
            sweepState = .finished(summary)
            sweepOutcome = SweepOutcome(date: Date(), foundThreat: summary.isThreat)
            if summary.deauthCount >= SweepSummary.deauthAlertThreshold {
                alerts.raise(.deauthSweep, "Heard \(summary.deauthCount) deauthentication frames in 30 seconds.")
            }
            if !summary.rogueSSIDs.isEmpty {
                let names = summary.rogueSSIDs.map { "\u{201C}\($0)\u{201D}" }.joined(separator: ", ")
                alerts.raise(.rogueBeacon, "An access point you have not trusted is advertising \(names).")
            }
            recomputeBadge()
        }
    }
}

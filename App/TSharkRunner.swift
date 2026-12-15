// TSharkRunner.swift
// NetGuard: Wireshark tshark engine for the LAN Guard and the RF airwave sweep.
//
// tshark is optional. When Wireshark or ChmodBPF is missing, the controls stay
// disabled with a notice and nothing crashes. tshark runs with -n, so it never
// does reverse-DNS lookups, and it never writes a capture file.

import Darwin
import Foundation

// MARK: - Availability

enum TSharkAvailability: Equatable {
    case ready
    case missingWireshark
    case missingChmodBPF

    /// Shown in the popover when the tshark controls are disabled.
    var notice: String? {
        switch self {
        case .ready: return nil
        case .missingWireshark, .missingChmodBPF: return "Requires Wireshark + ChmodBPF"
        }
    }
}

enum TSharkEvent: Equatable {
    case arpSpoof
    case portScan(ports: Int)
    case lanGuardStopped(String)
}

/// The outcome of one sweep: tshark field lines, plus any error text.
struct SweepRun {
    var lines: [String]
    var errorText: String?
}

// MARK: - Line buffering

/// Collects raw bytes and returns complete lines. Safe to call from any thread.
final class LineAccumulator: @unchecked Sendable {
    private var buffer = Data()
    private let lock = NSLock()

    func append(_ data: Data) -> [String] {
        lock.lock()
        defer { lock.unlock() }
        buffer.append(data)
        var lines: [String] = []
        while let index = buffer.firstIndex(where: { $0 == 0x0A || $0 == 0x0D }) {
            let lineData = buffer.subdata(in: buffer.startIndex..<index)
            buffer.removeSubrange(buffer.startIndex...index)
            if !lineData.isEmpty, let line = String(data: lineData, encoding: .utf8) {
                lines.append(line)
            }
        }
        return lines
    }

    /// Returns any final partial line.
    func flush() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        defer { buffer.removeAll() }
        guard !buffer.isEmpty, let line = String(data: buffer, encoding: .utf8) else { return [] }
        return [line]
    }
}

// MARK: - Packet parsing and scan detection

/// One interesting packet from the LAN Guard filter.
enum LANPacket: Equatable {
    case arp
    case syn(source: String, destination: String, port: Int)
}

enum LANLineParser {
    /// Fields: ip.src | ipv6.src | ip.dst | ipv6.dst | tcp.dstport | arp.src.proto_ipv4 | arp.src.hw_mac
    static func parse(_ line: String) -> LANPacket? {
        let fields = line.split(separator: "|", omittingEmptySubsequences: false).map { first(of: String($0)) }
        guard fields.count >= 7 else { return nil }
        if !fields[5].isEmpty || !fields[6].isEmpty {
            return .arp
        }
        let source = fields[0].isEmpty ? fields[1] : fields[0]
        let destination = fields[2].isEmpty ? fields[3] : fields[2]
        guard !source.isEmpty, !destination.isEmpty, let port = Int(fields[4]) else { return nil }
        return .syn(source: source.lowercased(), destination: destination.lowercased(), port: port)
    }

    /// tshark joins repeated fields (tunneled packets) with commas; keep the first.
    private static func first(of value: String) -> String {
        value.split(separator: ",", omittingEmptySubsequences: true).first.map(String.init) ?? ""
    }
}

/// Counts TCP SYN packets aimed at this Mac. Outbound SYNs from this Mac are
/// ignored, so normal browsing never trips it.
struct SynScanDetector {
    var windowSeconds: TimeInterval = 5
    var threshold = 15
    private var events: [(time: Date, key: String)] = []

    /// Returns the number of distinct (source, port) pairs when it exceeds the
    /// threshold within the window, and then starts a fresh window.
    mutating func record(source: String, destination: String, port: Int, local: Set<String>, at now: Date) -> Int? {
        guard local.contains(destination.lowercased()) else { return nil }
        events.append((time: now, key: "\(source)|\(port)"))
        events.removeAll { now.timeIntervalSince($0.time) > windowSeconds }
        let distinct = Set(events.map { $0.key }).count
        if distinct > threshold {
            events.removeAll()
            return distinct
        }
        return nil
    }
}

/// This Mac's own addresses on an interface, read locally with getifaddrs.
enum LocalAddresses {
    static func current(interface: String) -> Set<String> {
        var result = Set<String>()
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return result }
        defer { freeifaddrs(head) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            guard String(cString: entry.pointee.ifa_name) == interface,
                  let address = entry.pointee.ifa_addr else { continue }
            let family = Int32(address.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let status = getnameinfo(
                address, socklen_t(address.pointee.sa_len),
                &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST
            )
            if status == 0 {
                var text = String(cString: host)
                if let percent = text.firstIndex(of: "%") { text = String(text[..<percent]) }
                result.insert(text.lowercased())
            }
        }
        return result
    }
}

// MARK: - Runner

/// Starts and stops tshark. Callbacks arrive on background threads, so the
/// owner hops to the main actor before touching UI state.
final class TSharkRunner: @unchecked Sendable {
    static let path = "/Applications/Wireshark.app/Contents/MacOS/tshark"

    static let lanFilter = "arp.duplicate-address-detected or (tcp.flags.syn == 1 and tcp.flags.ack == 0)"
    static let lanFields = [
        "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.dstport", "arp.src.proto_ipv4", "arp.src.hw_mac",
    ]
    static let sweepFilter = "wlan.fc.type_subtype == 0x0c or wlan.fc.type_subtype == 0x08"
    static let sweepFields = ["wlan.fc.type_subtype", "wlan.bssid", "wlan.ssid"]

    var onEvent: (@Sendable (TSharkEvent) -> Void)?

    private let lock = NSLock()
    private var lanProcess: Process?
    private var sweepProcess: Process?
    private var intentionalStops = Set<ObjectIdentifier>()
    private var detector = SynScanDetector()
    private var localAddresses = Set<String>()
    private var localAddressesDate = Date.distantPast

    /// Checks that tshark exists and that this account can read the capture devices.
    static func availability() -> TSharkAvailability {
        guard FileManager.default.isExecutableFile(atPath: path) else { return .missingWireshark }
        let readable = (0..<8).contains { index in
            let device = "/dev/bpf\(index)"
            return FileManager.default.isReadableFile(atPath: device) && FileManager.default.isWritableFile(atPath: device)
        }
        return readable ? .ready : .missingChmodBPF
    }

    private static func fieldArguments(_ fields: [String]) -> [String] {
        ["-T", "fields", "-E", "separator=|"] + fields.flatMap { ["-e", $0] }
    }

    // MARK: Continuous LAN Guard

    /// Runs tshark passively on the Wi-Fi interface. Wi-Fi keeps working.
    func startLANGuard(interface: String) {
        stopLANGuard()

        let process = Process()
        process.executableURL = URL(fileURLWithPath: Self.path)
        process.arguments = ["-i", interface, "-n", "-l", "-Y", Self.lanFilter] + Self.fieldArguments(Self.lanFields)
        let output = Pipe()
        let errors = Pipe()
        process.standardOutput = output
        process.standardError = errors

        let lines = LineAccumulator()
        let errorLines = ErrorTail()
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            if data.isEmpty {
                handle.readabilityHandler = nil
                return
            }
            for line in lines.append(data) {
                self?.handleLANLine(line, interface: interface)
            }
        }
        errors.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty {
                handle.readabilityHandler = nil
                return
            }
            errorLines.add(String(data: data, encoding: .utf8) ?? "")
        }
        process.terminationHandler = { [weak self] finished in
            output.fileHandleForReading.readabilityHandler = nil
            errors.fileHandleForReading.readabilityHandler = nil
            guard let self else { return }
            self.lock.lock()
            let intentional = self.intentionalStops.remove(ObjectIdentifier(finished)) != nil
            if self.lanProcess === finished { self.lanProcess = nil }
            self.lock.unlock()
            if !intentional {
                let detail = errorLines.summary()
                let reason = detail.isEmpty
                    ? "LAN Guard stopped unexpectedly."
                    : "LAN Guard stopped: \(detail)"
                self.onEvent?(.lanGuardStopped(reason))
            }
        }

        lock.lock()
        detector = SynScanDetector()
        localAddresses = []
        localAddressesDate = .distantPast
        lock.unlock()

        do {
            try process.run()
            lock.lock()
            lanProcess = process
            lock.unlock()
        } catch {
            onEvent?(.lanGuardStopped("LAN Guard could not start tshark."))
        }
    }

    func stopLANGuard() {
        lock.lock()
        let process = lanProcess
        lanProcess = nil
        if let process { intentionalStops.insert(ObjectIdentifier(process)) }
        lock.unlock()
        Self.stop(process)
    }

    private func handleLANLine(_ line: String, interface: String) {
        guard let packet = LANLineParser.parse(line) else { return }
        switch packet {
        case .arp:
            onEvent?(.arpSpoof)
        case .syn(let source, let destination, let port):
            let now = Date()
            lock.lock()
            if now.timeIntervalSince(localAddressesDate) > 30 {
                localAddresses = LocalAddresses.current(interface: interface)
                localAddressesDate = now
            }
            let local = localAddresses
            let ports = detector.record(source: source, destination: destination, port: port, local: local, at: now)
            lock.unlock()
            if let ports {
                onEvent?(.portScan(ports: ports))
            }
        }
    }

    // MARK: 30-second RF airwave sweep

    /// Listens in monitor mode for `seconds` and returns the matching frames as
    /// `subtype|bssid|ssid` lines. Monitor mode drops the Wi-Fi connection by itself.
    func sweep(interface: String, seconds: Int) async -> SweepRun {
        await withCheckedContinuation { continuation in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: Self.path)
            process.arguments = ["-i", interface, "-I", "-n", "-a", "duration:\(seconds)", "-Y", Self.sweepFilter]
                + Self.fieldArguments(Self.sweepFields)
            let output = Pipe()
            let errors = Pipe()
            process.standardOutput = output
            process.standardError = errors

            let collector = SweepCollector()
            output.fileHandleForReading.readabilityHandler = { handle in
                let data = handle.availableData
                if data.isEmpty {
                    handle.readabilityHandler = nil
                    return
                }
                collector.add(data)
            }
            errors.fileHandleForReading.readabilityHandler = { handle in
                let data = handle.availableData
                if data.isEmpty {
                    handle.readabilityHandler = nil
                    return
                }
                collector.addError(String(data: data, encoding: .utf8) ?? "")
            }
            process.terminationHandler = { [weak self] finished in
                output.fileHandleForReading.readabilityHandler = nil
                errors.fileHandleForReading.readabilityHandler = nil
                collector.add(output.fileHandleForReading.readDataToEndOfFile())
                self?.lock.lock()
                if self?.sweepProcess === finished { self?.sweepProcess = nil }
                self?.lock.unlock()
                continuation.resume(returning: collector.result(exitStatus: finished.terminationStatus))
            }

            do {
                lock.lock()
                sweepProcess = process
                lock.unlock()
                try process.run()
            } catch {
                lock.lock()
                sweepProcess = nil
                lock.unlock()
                continuation.resume(returning: SweepRun(lines: [], errorText: "Could not start tshark."))
                return
            }
            // Safety net: end the sweep if tshark overruns its own timer.
            DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(seconds + 15)) {
                if process.isRunning { process.terminate() }
            }
        }
    }

    func cancelSweep() {
        lock.lock()
        let process = sweepProcess
        lock.unlock()
        Self.stop(process)
    }

    // MARK: Shutdown

    /// Stops every child process. Called when the app quits.
    func terminateAll() {
        lock.lock()
        let processes = [lanProcess, sweepProcess]
        if let lan = lanProcess { intentionalStops.insert(ObjectIdentifier(lan)) }
        lanProcess = nil
        sweepProcess = nil
        lock.unlock()
        for process in processes {
            Self.stop(process)
        }
    }

    /// Asks tshark to stop cleanly (SIGINT, which also stops its dumpcap child),
    /// then terminates it, then kills it if it is still running.
    private static func stop(_ process: Process?) {
        guard let process, process.isRunning else { return }
        process.interrupt()
        for _ in 0..<10 where process.isRunning {
            usleep(50_000)
        }
        if process.isRunning { process.terminate() }
        for _ in 0..<10 where process.isRunning {
            usleep(50_000)
        }
        if process.isRunning { kill(process.processIdentifier, SIGKILL) }
    }
}

// MARK: - Small helpers

/// Keeps the last few lines of tshark's error output for a readable message.
final class ErrorTail: @unchecked Sendable {
    private var text = ""
    private let lock = NSLock()

    func add(_ chunk: String) {
        lock.lock()
        defer { lock.unlock() }
        text += chunk
        if text.count > 400 { text = String(text.suffix(400)) }
    }

    func summary() -> String {
        lock.lock()
        defer { lock.unlock() }
        let lines = text.split(whereSeparator: { $0.isNewline }).map { $0.trimmingCharacters(in: .whitespaces) }
        let useful = lines.last { $0.lowercased().contains("permission") || $0.lowercased().contains("error") } ?? lines.last ?? ""
        return String(useful.prefix(160))
    }
}

/// Gathers sweep output from tshark's reader threads.
final class SweepCollector: @unchecked Sendable {
    private let lines = LineAccumulator()
    private let errors = ErrorTail()
    private var collected: [String] = []
    private let lock = NSLock()

    func add(_ data: Data) {
        let new = data.isEmpty ? [] : lines.append(data)
        guard !new.isEmpty else { return }
        lock.lock()
        collected += new
        lock.unlock()
    }

    func addError(_ text: String) {
        errors.add(text)
    }

    func result(exitStatus: Int32) -> SweepRun {
        let rest = lines.flush()
        lock.lock()
        let all = collected + rest
        lock.unlock()
        let detail = errors.summary()
        let problem: String? = exitStatus != 0 && all.isEmpty
            ? (detail.isEmpty ? "tshark could not capture. Check Wireshark and ChmodBPF." : detail)
            : nil
        return SweepRun(lines: all, errorText: problem)
    }
}

// FlipperSerialMonitor.swift
// NetGuard: Flipper Zero WiFi board as a 2.4 GHz deauthentication sensor.
//
// The board runs ESP32 Marauder firmware and is reached over USB serial. When
// the firmware is not installed the row says so and nothing else happens.
// Raw serial lines are never stored or logged, because they can contain the
// addresses of nearby devices; only a short fixed alert message is kept.

import Darwin
import Foundation

// MARK: - State

enum FlipperState: Equatable {
    case off
    case searching
    case connecting
    case listening
    case noMarauder
    case error(String)

    var label: String {
        switch self {
        case .off: return "Off"
        case .searching: return "Plug in the Flipper WiFi board"
        case .connecting: return "Connecting\u{2026}"
        case .listening: return "Listening on 2.4 GHz"
        case .noMarauder: return "Marauder firmware not detected"
        case .error(let message): return message
        }
    }
}

// MARK: - Line classification

enum MarauderLine: Equatable {
    /// Startup text and command echoes. Never an alert, even though they
    /// contain the word "deauth".
    case banner
    case alert(String)
    case other
}

enum MarauderLineParser {
    static func classify(_ line: String) -> MarauderLine {
        let text = line.lowercased()
        if text.contains("marauder") || text.contains("sniffdeauth") || text.contains("stopscan") || text.hasPrefix("starting") {
            return .banner
        }
        if text.contains("pwnagotchi") {
            return .alert("A Pwnagotchi was detected nearby on 2.4 GHz.")
        }
        if text.contains("disassoc") {
            return .alert("Disassociation frames were heard on 2.4 GHz.")
        }
        if text.contains("deauth") {
            return .alert("Deauthentication frames were heard on 2.4 GHz.")
        }
        return .other
    }
}

// MARK: - Monitor

@MainActor
final class FlipperSerialMonitor {
    var onState: ((FlipperState) -> Void)?
    var onAlert: ((String) -> Void)?

    private(set) var state: FlipperState = .off {
        didSet { if state != oldValue { onState?(state) } }
    }

    private var enabled = false
    private var task: Task<Void, Never>?
    private var pollTimer: Timer?
    private let alertCooldown = AlertGate(interval: 60)

    private enum SessionEvent {
        case state(FlipperState)
        case alert(String)
        case ended
    }

    /// Turns the sensor on or off. While on, the monitor looks for the board
    /// every 3 seconds, so plugging it in later works.
    func setEnabled(_ on: Bool) {
        enabled = on
        pollTimer?.invalidate()
        pollTimer = nil
        if on {
            state = .searching
            poll()
            pollTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
                Task { @MainActor in self?.poll() }
            }
        } else {
            task?.cancel()
            task = nil
            state = .off
        }
    }

    /// Stops the reader. Called when the app quits.
    func shutdown() {
        enabled = false
        pollTimer?.invalidate()
        pollTimer = nil
        task?.cancel()
        task = nil
    }

    /// Finds the board: only `/dev/cu.usbmodemflip_*`, the name the Flipper's
    /// USB-UART bridge gives its port. Any other USB serial device is left
    /// alone, because opening a port can reset a board and NetGuard sends it a
    /// command.
    static func findPort() -> String? {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: "/dev") else { return nil }
        return port(in: names)
    }

    /// The pure part of `findPort`, so it can be tested with a list of names.
    nonisolated static func port(in deviceNames: [String]) -> String? {
        guard let name = deviceNames.filter({ $0.hasPrefix("cu.usbmodemflip_") }).sorted().first else { return nil }
        return "/dev/" + name
    }

    private func poll() {
        guard enabled, task == nil, let port = Self.findPort() else { return }
        state = .connecting
        task = Task.detached { [weak self] in
            await FlipperSerialMonitor.runSession(port: port) { event in
                Task { @MainActor in self?.handle(event) }
            }
        }
    }

    private func handle(_ event: SessionEvent) {
        switch event {
        case .state(let new):
            // Keep "no Marauder" visible until real Marauder text arrives.
            state = new
        case .alert(let message):
            if alertCooldown.allow() {
                onAlert?(message)
            }
        case .ended:
            task = nil
            state = enabled ? .searching : .off
        }
    }

    // MARK: Serial session

    /// Opens the port, starts Marauder's deauth sniffer and reads lines until
    /// cancelled or the board is unplugged.
    private nonisolated static func runSession(port: String, report: @escaping @Sendable (SessionEvent) -> Void) async {
        let descriptor = Darwin.open(port, O_RDWR | O_NOCTTY | O_NONBLOCK)
        guard descriptor >= 0 else {
            report(.state(.error("Could not open the serial port (in use or no permission)")))
            report(.ended)
            return
        }
        defer { Darwin.close(descriptor) }
        guard configure(descriptor) else {
            report(.state(.error("Could not configure the serial port")))
            report(.ended)
            return
        }

        sendText(descriptor, "sniffdeauth\r\n")

        let started = Date()
        let lines = LineAccumulator()
        var buffer = [UInt8](repeating: 0, count: 1024)
        var heardMarauder = false
        var reportedNoMarauder = false

        while !Task.isCancelled {
            let count = read(descriptor, &buffer, buffer.count)
            if count > 0 {
                for line in lines.append(Data(buffer[0..<count])) {
                    switch MarauderLineParser.classify(line) {
                    case .banner:
                        heardMarauder = true
                        report(.state(.listening))
                    case .alert(let message):
                        heardMarauder = true
                        report(.state(.listening))
                        report(.alert(message))
                    case .other:
                        break
                    }
                }
            } else if count == 0 || errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR {
                // No data right now. If the device node is gone, the board was unplugged.
                if count == 0 && !FileManager.default.fileExists(atPath: port) { break }
                try? await Task.sleep(nanoseconds: 100_000_000)
            } else {
                break
            }
            if !heardMarauder && !reportedNoMarauder && Date().timeIntervalSince(started) > 6 {
                reportedNoMarauder = true
                report(.state(.noMarauder))
            }
        }

        sendText(descriptor, "stopscan\r\n")
        report(.ended)
    }

    /// 115200 baud, 8N1, raw mode.
    private nonisolated static func configure(_ descriptor: Int32) -> Bool {
        var settings = termios()
        guard tcgetattr(descriptor, &settings) == 0 else { return false }
        cfmakeraw(&settings)
        cfsetspeed(&settings, speed_t(B115200))
        settings.c_cflag |= tcflag_t(CLOCAL | CREAD)
        settings.c_cflag &= ~tcflag_t(CSIZE | PARENB | CSTOPB)
        settings.c_cflag |= tcflag_t(CS8)
        return tcsetattr(descriptor, TCSANOW, &settings) == 0
    }

    private nonisolated static func sendText(_ descriptor: Int32, _ text: String) {
        let bytes = Array(text.utf8)
        _ = Darwin.write(descriptor, bytes, bytes.count)
    }
}

/// Lets one alert through per interval (60 seconds).
final class AlertGate: @unchecked Sendable {
    private let interval: TimeInterval
    private var last = Date.distantPast
    private let lock = NSLock()

    init(interval: TimeInterval) {
        self.interval = interval
    }

    func allow(now: Date = Date()) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if now.timeIntervalSince(last) < interval { return false }
        last = now
        return true
    }
}

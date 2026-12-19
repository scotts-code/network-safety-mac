// FlipperGuide.swift
// NetGuard: setup help for the Flipper sensor and a safe "test lines" view.
//
// The test lines exist so a person can see that the board is answering. They
// are held in memory only while the panel is open, device addresses are
// replaced with placeholders, and nothing is logged or written to disk.

import Foundation

// MARK: - Masking

enum MarauderLineMasker {
    static let maxLength = 120

    /// Drops control characters, replaces device addresses with a placeholder
    /// and shortens the line. Network names are not detected, which is why the
    /// panel tells the person to check a line before sharing it.
    static func mask(_ line: String) -> String {
        let printable = String(String.UnicodeScalarView(
            line.unicodeScalars.filter { $0.value >= 32 && $0.value != 127 }
        ))
        let masked = printable.replacingOccurrences(
            of: "([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}",
            with: "xx:xx:xx:xx:xx:xx",
            options: .regularExpression
        )
        return String(masked.prefix(maxLength))
    }
}

// MARK: - Diagnostics

/// What the sensor has sent since the session began: a byte count and the
/// latest few masked lines.
struct FlipperDiagnostics: Equatable {
    static let maxSampleLines = 12

    private(set) var bytesReceived = 0
    private(set) var sampleLines: [String] = []

    mutating func record(bytes: Int, lines: [String]) {
        bytesReceived += bytes
        for line in lines {
            let masked = MarauderLineMasker.mask(line)
            if masked.trimmingCharacters(in: .whitespaces).isEmpty { continue }
            sampleLines.append(masked)
        }
        if sampleLines.count > Self.maxSampleLines {
            sampleLines.removeFirst(sampleLines.count - Self.maxSampleLines)
        }
    }

    mutating func clearSamples() {
        sampleLines = []
    }
}

/// A switch the serial reader checks before it hands over raw lines.
final class SampleCaptureFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var on = false

    var isOn: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return on
        }
        set {
            lock.lock()
            on = newValue
            lock.unlock()
        }
    }
}

// MARK: - Help text

enum FlipperGuide {
    static let everyTimeTitle = "Each time you use the sensor"
    static let everyTime = [
        "Seat the Wi-Fi board on the Flipper's pins.",
        "Turn the Flipper on and plug its USB-C port into this Mac. Use the Flipper's port, not the board's.",
        "On the Flipper, open Apps, then GPIO, then USB-UART Bridge. In its config, leave the baud rate on Host, which means the Mac decides (NetGuard sets 115200 when it connects) and leave the pins at 13 and 14. Then start the bridge and leave it running.",
        "Tick the Flipper sensor box here. Within about 10 seconds it should say it is listening."
    ]

    static let troubleTitle = "If it says the Marauder software is not detected"
    static let trouble = [
        "On the Flipper's bridge screen, a baud rate of 9600 is normal when no program is connected, because it follows the last program that used the port. NetGuard sets 115200 when it connects.",
        "The bridge screen shows counters for data sent and received. Sent rising while received stays at zero means the board is not answering.",
        "Tap RESET once on the board, then switch the sensor off and on here.",
        "Only one program can use the port. Close any Terminal session that has it open.",
        "If it still stays silent, install the Marauder software using the steps below."
    ]

    static let installTitle = "First-time install of the Marauder software"
    static let install = [
        "Update the Flipper's own software first, using the Flipper phone app or qFlipper.",
        "Seat the board on the Flipper and plug the board's own USB-C port into this Mac with a cable that carries data.",
        "Put the board in bootloader mode: hold BOOT, tap RESET, then release BOOT.",
        "In Google Chrome, open the Marauder web installer. Search the web for ESP32 Marauder installer from its author, justcallmekoko.",
        "Choose Flipper Zero WiFi Dev Board, the newest stable version, and Clean install. Skip the backup only if the board is brand new.",
        "Press Flash firmware and pick the ESP32-S2 port. Wait for it to finish.",
        "Move the cable to the Flipper's port, tap RESET on the board, and follow the steps for each use."
    ]

    static let safetyNote = "NetGuard only listens. It never uses the Marauder attack features."

    static let testLinesNote = "Test lines show what the board is sending. Device addresses are replaced, but a line can still contain a network name, so check it before you share it. Nothing is saved."
}

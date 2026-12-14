// NetworkRate.swift
// NetGuard: live upload and download speed for the menu bar.
//
// Rates come from the byte counters macOS keeps for each network interface,
// read locally with getifaddrs. Nothing is sent anywhere, stored or logged.

import AppKit
import Darwin
import Foundation

/// Bytes per second, summed over the physical connections.
struct NetworkRate: Equatable {
    var up: Double
    var down: Double
}

/// Running byte totals for one interface.
struct InterfaceCounter: Equatable {
    var received: UInt32
    var sent: UInt32
}

/// Turns running byte totals into rates. The counters are 32 bit and wrap at
/// 4 GB, so a drop is treated as a wrap only when the wrapped amount is
/// physically possible (at most 10 Gbit/s). Any other drop is a counter reset,
/// for example an interface that went down, and counts as zero.
struct NetworkRateSampler {
    static let maxBytesPerSecond = 1_250_000_000.0

    private var previous: [String: InterfaceCounter] = [:]
    private var previousDate: Date?

    mutating func update(_ counters: [String: InterfaceCounter], at date: Date) -> NetworkRate? {
        guard let lastDate = previousDate else {
            previous = counters
            previousDate = date
            return nil
        }
        let elapsed = date.timeIntervalSince(lastDate)
        guard elapsed > 0 else { return nil }
        let limit = Self.maxBytesPerSecond * elapsed

        var down: UInt64 = 0
        var up: UInt64 = 0
        for (name, now) in counters {
            // An interface seen for the first time is only a baseline.
            guard let before = previous[name] else { continue }
            down += Self.delta(now.received, before.received, limit: limit)
            up += Self.delta(now.sent, before.sent, limit: limit)
        }
        previous = counters
        previousDate = date
        return NetworkRate(up: Double(up) / elapsed, down: Double(down) / elapsed)
    }

    static func delta(_ now: UInt32, _ before: UInt32, limit: Double) -> UInt64 {
        if now >= before { return UInt64(now - before) }
        let wrapped = UInt64(now) + (UInt64(UInt32.max) + 1 - UInt64(before))
        return Double(wrapped) <= limit ? wrapped : 0
    }
}

/// Reads the byte counters of the physical connections: Wi-Fi, ethernet and
/// USB or Thunderbolt adapters and tethering (en0, en5, ...). Loopback, VPN
/// tunnels and bridges are left out, because VPN traffic would otherwise be
/// counted twice, once inside the tunnel and once on the real connection.
enum InterfaceCounters {
    static func isPhysical(_ name: String) -> Bool {
        name.hasPrefix("en")
    }

    static func read() -> [String: InterfaceCounter] {
        var result: [String: InterfaceCounter] = [:]
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return result }
        defer { freeifaddrs(head) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let name = String(cString: entry.pointee.ifa_name)
            guard isPhysical(name),
                  let address = entry.pointee.ifa_addr,
                  Int32(address.pointee.sa_family) == AF_LINK,
                  Int32(entry.pointee.ifa_flags) & IFF_UP != 0,
                  let data = entry.pointee.ifa_data else { continue }
            let counters = data.assumingMemoryBound(to: if_data.self).pointee
            result[name] = InterfaceCounter(received: counters.ifi_ibytes, sent: counters.ifi_obytes)
        }
        return result
    }
}

extension InterfaceCounters {
    /// A wired, USB or tethered connection that is up and has a usable address
    /// (en5, en7, ...), other than the Wi-Fi interface. Read locally with
    /// getifaddrs, so it does not depend on which connection macOS prefers.
    static func activeWiredInterface(excluding wifi: String) -> String? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return nil }
        defer { freeifaddrs(head) }
        var found: [String] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            defer { cursor = entry.pointee.ifa_next }
            let name = String(cString: entry.pointee.ifa_name)
            let wanted = Int32(IFF_UP | IFF_RUNNING)
            guard isPhysical(name), name != wifi,
                  Int32(entry.pointee.ifa_flags) & wanted == wanted,
                  let address = entry.pointee.ifa_addr,
                  Int32(address.pointee.sa_family) == AF_INET else { continue }
            let ip = UnsafeRawPointer(address).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr.s_addr
            let octets = withUnsafeBytes(of: ip) { Array($0) }
            // Skip self-assigned link-local addresses (first two octets 169 and 254):
            // the cable is plugged in but there is no network behind it.
            if octets[0] == 169 && octets[1] == 254 { continue }
            found.append(name)
        }
        return found.sorted().first
    }
}

enum RateFormatter {
    /// "0.0 KB/s", "812.4 KB/s", "3.2 MB/s". Units step up at 1000.
    static func text(_ bytesPerSecond: Double) -> String {
        let kilobytes = bytesPerSecond / 1024
        if kilobytes < 1000 { return String(format: "%.1f KB/s", kilobytes) }
        let megabytes = kilobytes / 1024
        if megabytes < 1000 { return String(format: "%.1f MB/s", megabytes) }
        return String(format: "%.1f GB/s", megabytes / 1024)
    }
}

/// Draws the menu bar item: the two-tone shield, a red "!!" or dot when a
/// threat is active, and when the speed display is on, either two stacked rate
/// lines or a no-network symbol in their place.
enum MenuBarLabel {
    private static let height: CGFloat = 22
    private static let shieldWidth: CGFloat = 20
    private static let gap: CGFloat = 3
    private static let dotSize: CGFloat = 7
    private static let font = NSFont.monospacedDigitSystemFont(ofSize: 9.5, weight: .regular)
    private static let bangFont = NSFont.systemFont(ofSize: 15, weight: .heavy)

    /// Fixed width, so the item does not jitter as the digits change.
    private static let textWidth: CGFloat = {
        let widest = NSAttributedString(string: "\u{2191} 999.9 MB/s", attributes: [.font: font])
        return ceil(widest.size().width)
    }()

    private static let bangWidth: CGFloat = {
        ceil(NSAttributedString(string: "!!", attributes: [.font: bangFont]).size().width)
    }()

    static func image(
        shield: ShieldState,
        title: String,
        attention: AttentionMark,
        showRate: Bool,
        rate: NetworkRate?,
        noNetwork: Bool
    ) -> NSImage {
        let shieldImage = shield.menuBarImage(title: title)
        let markWidth: CGFloat
        switch attention {
        case .quiet: markWidth = 0
        case .bang: markWidth = bangWidth
        case .dot: markWidth = dotSize
        }
        if !showRate && markWidth == 0 { return shieldImage }

        var width = shieldWidth
        if markWidth > 0 { width += gap + markWidth }
        if showRate { width += gap + textWidth }

        let image = NSImage(size: NSSize(width: width, height: height), flipped: false) { rect in
            shieldImage.draw(in: NSRect(x: 0, y: (rect.height - 20) / 2, width: shieldWidth, height: 20))
            var x = shieldWidth
            switch attention {
            case .quiet:
                break
            case .bang(let bright):
                x += gap
                let color = NSColor.systemRed.withAlphaComponent(bright ? 1 : 0.3)
                NSAttributedString(string: "!!", attributes: [.font: bangFont, .foregroundColor: color])
                    .draw(at: NSPoint(x: x, y: (rect.height - bangFont.boundingRectForFont.height) / 2 + 1))
                x += bangWidth
            case .dot:
                x += gap
                NSColor.systemRed.setFill()
                NSBezierPath(ovalIn: NSRect(x: x, y: (rect.height - dotSize) / 2, width: dotSize, height: dotSize)).fill()
                x += dotSize
            }
            if showRate {
                let area = NSRect(x: x + gap, y: 0, width: textWidth, height: rect.height)
                if noNetwork {
                    drawNoNetwork(in: area)
                } else {
                    drawRates(rate ?? NetworkRate(up: 0, down: 0), in: area)
                }
            }
            return true
        }
        image.isTemplate = false
        var description = "NetGuard: \(title)"
        if attention != .quiet { description += ", threat alert" }
        if showRate && noNetwork { description += ", no network" }
        image.accessibilityDescription = description
        return image
    }

    private static func drawRates(_ rate: NetworkRate, in area: NSRect) {
        let style = NSMutableParagraphStyle()
        style.alignment = .right
        let attributes: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: NSColor.labelColor,
            .paragraphStyle: style,
        ]
        let lineHeight = area.height / 2
        NSAttributedString(string: "\u{2191} " + RateFormatter.text(rate.up), attributes: attributes)
            .draw(in: NSRect(x: area.minX, y: area.minY + lineHeight - 1, width: area.width, height: lineHeight))
        NSAttributedString(string: "\u{2193} " + RateFormatter.text(rate.down), attributes: attributes)
            .draw(in: NSRect(x: area.minX, y: area.minY, width: area.width, height: lineHeight))
    }

    private static func drawNoNetwork(in area: NSRect) {
        let size = NSImage.SymbolConfiguration(pointSize: 14, weight: .regular)
        let color = NSImage.SymbolConfiguration(paletteColors: [NSColor.labelColor])
        guard let symbol = NSImage(systemSymbolName: "network.slash", accessibilityDescription: nil)?
            .withSymbolConfiguration(size.applying(color)) else { return }
        let box = NSRect(
            x: area.minX + (area.width - symbol.size.width) / 2,
            y: area.minY + (area.height - symbol.size.height) / 2,
            width: symbol.size.width,
            height: symbol.size.height
        )
        symbol.draw(in: box)
    }
}

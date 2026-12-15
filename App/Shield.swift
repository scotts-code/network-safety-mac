// Shield.swift
// NetGuard: what the two halves of the menu bar shield mean.
//
//   Left half  = configuration: how safe the link itself is.
//   Right half = operations: whether NetGuard is watching and what it found.
//
// A red "!!" beside the shield is reserved for a threat that is happening now,
// never for a poor configuration.

import AppKit
import Foundation

enum HalfColor: Equatable {
    case green
    case yellow
    case orange
    case red
    case blue
    case grey

    /// How bad a configuration rating is. Blue and grey are not ratings.
    var severity: Int {
        switch self {
        case .green, .blue, .grey: return 0
        case .yellow: return 1
        case .orange: return 2
        case .red: return 3
        }
    }

    var nsColor: NSColor {
        switch self {
        case .green: return .systemGreen
        case .yellow: return .systemYellow
        case .orange: return .systemOrange
        case .red: return .systemRed
        case .blue: return .systemBlue
        case .grey: return .systemGray
        }
    }
}

struct ShieldState: Equatable {
    var left: HalfColor
    var right: HalfColor
    /// True when the right half reflects an older sweep rather than live watching.
    var rightDimmed = false

    static let off = ShieldState(left: .grey, right: .grey)
}

/// The result of the last sweep, kept so the shield can show it while no live
/// watching is possible (for example on a wired connection).
struct SweepOutcome: Equatable {
    var date: Date
    var foundThreat: Bool
}

enum AttentionPhase: Equatable {
    case quiet
    case on
    case off
}

enum AttentionMark: Equatable {
    case quiet
    case bang(bright: Bool)
    case dot
}

enum ShieldEvaluator {
    /// A sweep result fades to grey after this long.
    static let sweepResultLifetime: TimeInterval = 3600

    static func bandRating(_ band: WiFiBand) -> HalfColor {
        switch band {
        case .ghz6: return .green
        case .ghz5: return .yellow
        case .ghz2_4: return .orange
        case .unknown: return .yellow
        }
    }

    static func securityRating(_ security: SecurityKind) -> HalfColor {
        switch security {
        case .wpa3Personal: return .green
        case .wpa2Personal, .wpa3Transition: return .yellow
        case .wpa: return .orange
        case .open, .wep: return .red
        case .other, .unknown: return .yellow
        }
    }

    /// The left half: the worse of the band rating and the security rating.
    static func configuration(for snapshot: WiFiSnapshot) -> HalfColor {
        if !snapshot.poweredOn {
            return snapshot.wiredInterface != nil ? .blue : .grey
        }
        guard snapshot.connected else { return .grey }
        let band = bandRating(snapshot.band)
        let security = securityRating(snapshot.security)
        return band.severity >= security.severity ? band : security
    }

    static func colorName(_ color: HalfColor) -> String {
        switch color {
        case .green: return "green"
        case .yellow: return "yellow"
        case .orange: return "orange"
        case .red: return "red"
        case .blue: return "blue"
        case .grey: return "grey"
        }
    }

    /// Plain-words reason for the left half's color.
    static func configurationText(for snapshot: WiFiSnapshot) -> String {
        let color = configuration(for: snapshot)
        let head = "Left half (configuration) is \(colorName(color))"
        if !snapshot.poweredOn {
            return snapshot.wiredInterface != nil
                ? head + ": connected by cable only, with Wi-Fi turned off."
                : head + ": Wi-Fi is turned off and no cable connection was found."
        }
        guard snapshot.connected else { return head + ": Wi-Fi is on but not connected to a network." }

        let band: String
        switch snapshot.band {
        case .ghz6: band = "the 6 GHz band is the best available"
        case .ghz5: band = "the 5 GHz band is good, but 6 GHz is better"
        case .ghz2_4: band = "the 2.4 GHz band is slow and crowded, and 5 or 6 GHz is better"
        case .unknown: band = "the Wi-Fi band could not be read"
        }
        let security: String
        switch snapshot.security {
        case .wpa3Personal: security = "WPA3 encryption is the strongest available"
        case .wpa2Personal: security = "WPA2 encryption is good, but WPA3 is stronger"
        case .wpa3Transition: security = "WPA3 Transition also allows older WPA2 devices, and full WPA3 is stronger"
        case .wpa: security = "WPA encryption is outdated, and WPA2 or WPA3 is stronger"
        case .open: security = "this network has no encryption, so anyone nearby can read your traffic"
        case .wep: security = "WEP encryption is broken, so anyone nearby can read your traffic"
        case .other, .unknown: security = "the encryption type could not be read"
        }
        return head + ": " + band + "; " + security + "."
    }

    static func shield(
        for snapshot: WiFiSnapshot,
        activeThreat: Bool,
        bssidMismatch: Bool,
        watching: Bool,
        sweep: SweepOutcome?,
        now: Date = Date()
    ) -> ShieldState {
        let left = configuration(for: snapshot)
        if activeThreat || bssidMismatch {
            return ShieldState(left: left, right: .red)
        }
        if watching {
            return ShieldState(left: left, right: .green)
        }
        if let sweep, now.timeIntervalSince(sweep.date) < sweepResultLifetime {
            return ShieldState(left: left, right: sweep.foundThreat ? .red : .green, rightDimmed: true)
        }
        return ShieldState(left: left, right: .grey)
    }

    /// Plain-words reason for the right half's color.
    static func operationsText(for state: ShieldState, wired: Bool) -> String {
        let head = "Right half (threats) is "
        switch (state.right, state.rightDimmed) {
        case (.red, false):
            return head + "red: a threat is active. See the threat log."
        case (.red, true):
            return head + "red, faded: the last sweep found a threat. It fades to grey after an hour."
        case (.green, false):
            return head + "green: NetGuard is watching and has found no threats."
        case (.green, true):
            return head + "green, faded: the last sweep found no threats. It fades to grey after an hour."
        default:
            return wired
                ? head + "grey: NetGuard does not watch wired connections. Run a sweep to check the airwaves."
                : head + "grey: nothing is watching right now. Turn on LAN Guard or run a sweep."
        }
    }
}

// MARK: - Drawing

extension ShieldState {
    /// The two-tone shield: one shield shape in the right half's color, then
    /// the same shape in the left half's color clipped at its exact center, so
    /// the split is identical at every size. A non-template image keeps the
    /// colors in the menu bar.
    func menuBarImage(title: String, side: CGFloat = 20) -> NSImage {
        let rightColor = rightDimmed ? right.nsColor.withAlphaComponent(0.5) : right.nsColor
        let leftColor = left.nsColor
        let image = NSImage(size: NSSize(width: side, height: side), flipped: false) { rect in
            func shield(_ color: NSColor) -> NSImage? {
                let size = NSImage.SymbolConfiguration(pointSize: side * 0.8, weight: .regular)
                let palette = NSImage.SymbolConfiguration(paletteColors: [color])
                return NSImage(systemSymbolName: "shield.fill", accessibilityDescription: nil)?
                    .withSymbolConfiguration(size.applying(palette))
            }
            guard let full = shield(rightColor), let leftShape = shield(leftColor) else { return true }
            let box = NSRect(
                x: (rect.width - full.size.width) / 2,
                y: (rect.height - full.size.height) / 2,
                width: full.size.width,
                height: full.size.height
            )
            full.draw(in: box)
            NSGraphicsContext.saveGraphicsState()
            NSBezierPath(rect: NSRect(x: box.minX, y: box.minY, width: box.width / 2, height: box.height)).addClip()
            leftShape.draw(in: box)
            NSGraphicsContext.restoreGraphicsState()
            return true
        }
        image.isTemplate = false
        image.accessibilityDescription = "NetGuard: \(title)"
        return image
    }
}

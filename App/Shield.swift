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

    /// The left half: the worse of the band rating and the security rating.
    static func configuration(for snapshot: WiFiSnapshot) -> HalfColor {
        if !snapshot.poweredOn {
            return snapshot.wiredInterface != nil ? .blue : .grey
        }
        guard snapshot.connected else { return .grey }

        let band: HalfColor
        switch snapshot.band {
        case .ghz6: band = .green
        case .ghz5: band = .yellow
        case .ghz2_4: band = .orange
        case .unknown: band = .yellow
        }
        let security: HalfColor
        switch snapshot.security {
        case .wpa3Personal: security = .green
        case .wpa2Personal, .wpa3Transition: security = .yellow
        case .wpa: security = .orange
        case .open, .wep: security = .red
        case .other, .unknown: security = .yellow
        }
        return band.severity >= security.severity ? band : security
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

    /// One sentence about the right half, for the hover text.
    static func operationsText(for state: ShieldState, wired: Bool) -> String {
        switch (state.right, state.rightDimmed) {
        case (.red, false):
            return "Right half red: a threat is active. See the threat log."
        case (.red, true):
            return "Right half red, faded: the last sweep found a threat. It fades to grey after an hour."
        case (.green, false):
            return "Right half green: NetGuard is watching and has found nothing."
        case (.green, true):
            return "Right half green, faded: the last sweep found nothing. It fades to grey after an hour."
        default:
            return wired
                ? "Right half grey: NetGuard does not watch wired connections. Run a sweep to check the airwaves."
                : "Right half grey: nothing is watching right now. Turn on LAN Guard or run a sweep."
        }
    }
}

// MARK: - Drawing

extension ShieldState {
    /// The two-tone shield. `shield.lefthalf.filled` has a single color layer,
    /// so a palette cannot color its right half. Instead a full shield in the
    /// right color is drawn first and the left-half shield in the left color on
    /// top. A non-template image keeps the colors in the menu bar.
    func menuBarImage(title: String) -> NSImage {
        let rightColor = rightDimmed ? right.nsColor.withAlphaComponent(0.5) : right.nsColor
        let layers: [(String, NSColor)] = [("shield.fill", rightColor), ("shield.lefthalf.filled", left.nsColor)]
        let canvas = NSSize(width: 20, height: 20)
        let image = NSImage(size: canvas, flipped: false) { rect in
            for (name, color) in layers {
                let size = NSImage.SymbolConfiguration(pointSize: 16, weight: .regular)
                let palette = NSImage.SymbolConfiguration(paletteColors: [color])
                guard let symbol = NSImage(systemSymbolName: name, accessibilityDescription: nil)?
                    .withSymbolConfiguration(size.applying(palette)) else { continue }
                let box = NSRect(
                    x: (rect.width - symbol.size.width) / 2,
                    y: (rect.height - symbol.size.height) / 2,
                    width: symbol.size.width,
                    height: symbol.size.height
                )
                symbol.draw(in: box)
            }
            return true
        }
        image.isTemplate = false
        image.accessibilityDescription = "NetGuard: \(title)"
        return image
    }
}

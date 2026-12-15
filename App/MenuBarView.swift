// MenuBarView.swift
// NetGuard: the popover dashboard that opens from the menu bar shield.

import AppKit
import SwiftUI

struct MenuBarView: View {
    @EnvironmentObject private var model: AppModel
    @State private var confirmingSweep = false
    @State private var showingDetail = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            header
            Divider()
            statusSection
            Divider()
            controlsSection
            Divider()
            logSection
            Divider()
            HStack {
                Spacer()
                Button("Quit NetGuard") { NSApplication.shared.terminate(nil) }
            }
        }
        .padding(14)
        .frame(width: 340)
    }

    // MARK: Header

    private var header: some View {
        HStack(spacing: 10) {
            Image(nsImage: model.shield.menuBarImage(title: model.badge.title))
                .resizable()
                .scaledToFit()
                .frame(width: 26, height: 26)
            VStack(alignment: .leading, spacing: 2) {
                Text("NetGuard: \(model.badge.title)")
                    .font(.headline)
                Text(model.statusSummary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if showingDetail {
                    Text(model.statusDetail)
                        .font(.caption)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text(showingDetail ? "Click to hide details" : "Click for details")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
        .contentShape(Rectangle())
        .onTapGesture { showingDetail.toggle() }
        .help(model.statusDetail)
    }

    // MARK: Status

    private var statusSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            if !model.locationAuthorized {
                locationNotice
            }
            if !model.snapshot.poweredOn {
                if let wired = model.snapshot.wiredInterface {
                    StatusRow(label: "Connection", value: "Wired / USB (\(wired))")
                } else {
                    StatusRow(label: "Wi-Fi", value: "Off")
                }
            } else if !model.snapshot.connected {
                StatusRow(label: "Wi-Fi", value: "Not connected")
            } else {
                StatusRow(label: "Band", value: model.snapshot.band.label)
                StatusRow(label: "Channel", value: model.snapshot.channel.map(String.init) ?? "Unknown")
                StatusRow(label: "Security", value: model.snapshot.security.label)
                StatusRow(label: "SSID", value: model.snapshot.ssid ?? "Hidden (needs Location)")
                StatusRow(label: "BSSID", value: model.snapshot.bssid ?? "Hidden (needs Location)")
            }
            StatusRow(
                label: "DNS",
                value: model.snapshot.dnsServers.isEmpty ? "None" : model.snapshot.dnsServers.joined(separator: ", ")
            )
            if model.bssidMismatch {
                Label("This access point is not one you trusted for this network.", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            HStack {
                Button("Trust Current AP") { model.trustCurrentAP() }
                    .disabled(model.snapshot.ssid == nil || model.snapshot.bssid == nil)
                if model.isTrusted {
                    Label("Trusted", systemImage: "checkmark.seal.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            }
        }
    }

    private var locationNotice: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Location permission is needed so macOS shows the Wi-Fi name and address. NetGuard never reads your location.")
                .font(.caption)
                .foregroundStyle(.orange)
            Button("Open Location Settings") {
                if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices") {
                    NSWorkspace.shared.open(url)
                }
            }
            .font(.caption)
        }
    }

    // MARK: Controls

    private var controlsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle(
                "Continuous LAN Guard",
                isOn: Binding(get: { model.lanGuardOn }, set: { model.setLANGuard($0) })
            )
            .disabled(model.tsharkAvailability != .ready)
            if let notice = model.tsharkAvailability.notice {
                Text(notice).font(.caption).foregroundStyle(.secondary)
            }
            if let reason = model.lanGuardNotice {
                Text(reason).font(.caption).foregroundStyle(.orange)
            }

            sweepControl

            Divider()

            Toggle(
                "Flipper Zero 2.4 GHz Sensor",
                isOn: Binding(get: { model.flipperEnabled }, set: { model.setFlipperEnabled($0) })
            )
            if model.flipperEnabled {
                Text(model.flipperState.label)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Toggle(
                "Show network speed in menu bar",
                isOn: Binding(get: { model.showRates }, set: { model.setShowRates($0) })
            )
        }
    }

    @ViewBuilder
    private var sweepControl: some View {
        switch model.sweepState {
        case .running(let secondsLeft):
            VStack(alignment: .leading, spacing: 4) {
                ProgressView(value: Double(30 - secondsLeft), total: 30)
                Text("Sweeping the airwaves\u{2026} Wi-Fi is paused. \(secondsLeft) s left.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        case .restoring:
            VStack(alignment: .leading, spacing: 4) {
                ProgressView()
                    .controlSize(.small)
                Text("Sweep finished. Putting Wi-Fi back as it was\u{2026}")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        default:
            VStack(alignment: .leading, spacing: 6) {
                if confirmingSweep {
                    Text(
                        model.snapshot.poweredOn
                            ? "Wi-Fi will disconnect for 30 seconds while NetGuard listens. macOS may not rejoin on its own afterward, so be ready to choose your network again in the Wi-Fi menu."
                            : "Wi-Fi is off. NetGuard will switch it on for 30 seconds while it listens, then switch it off again."
                    )
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Button("Start Sweep") {
                            confirmingSweep = false
                            model.runSweep()
                        }
                        Button("Cancel") { confirmingSweep = false }
                    }
                } else {
                    Button("30-Second RF Airwave Sweep") { confirmingSweep = true }
                        .disabled(model.tsharkAvailability != .ready)
                }
                switch model.sweepState {
                case .finished(let summary):
                    Text(summary.message)
                        .font(.caption)
                        .foregroundStyle(summary.isThreat ? .red : .secondary)
                        .fixedSize(horizontal: false, vertical: true)
                case .failed(let problem):
                    Text(problem)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                default:
                    EmptyView()
                }
                if let notice = model.reconnectNotice {
                    Text(notice)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    // MARK: Threat log

    private var logSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Recent Threat Log").font(.subheadline.bold())
                Spacer()
                Button("Clear") { model.clearAlerts() }
                    .disabled(model.alerts.log.isEmpty)
            }
            if model.alerts.log.isEmpty {
                Text("No alerts.").font(.caption).foregroundStyle(.secondary)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(model.alerts.log) { alert in
                            VStack(alignment: .leading, spacing: 1) {
                                Text("\(alert.date.formatted(date: .omitted, time: .shortened))  \(alert.category.title)")
                                    .font(.caption.bold())
                                    .foregroundStyle(alert.category.isCritical ? .red : .primary)
                                Text(alert.message)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .frame(maxHeight: 220)
            }
        }
    }
}

/// One label and value line in the status banner.
private struct StatusRow: View {
    let label: String
    let value: String

    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(width: 70, alignment: .leading)
            Text(value)
                .font(.callout)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
    }
}

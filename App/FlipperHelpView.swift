// FlipperHelpView.swift
// NetGuard: setup steps and troubleshooting for the Flipper sensor.

import SwiftUI

struct FlipperHelpView: View {
    @EnvironmentObject private var model: AppModel
    @State private var showingHelp = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Button(showingHelp ? "Hide setup and help" : "Setup and help for the Flipper") {
                showingHelp.toggle()
            }
            .buttonStyle(.link)
            .font(.caption)

            if showingHelp {
                ScrollView {
                    VStack(alignment: .leading, spacing: 8) {
                        section(FlipperGuide.everyTimeTitle, FlipperGuide.everyTime)
                        section(FlipperGuide.troubleTitle, FlipperGuide.trouble)
                        testLines
                        section(FlipperGuide.installTitle, FlipperGuide.install)
                        Text(FlipperGuide.safetyNote)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: 280)
            }
        }
    }

    private func section(_ title: String, _ steps: [String]) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption).bold()
            ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
                Text("\(index + 1). \(step)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    @ViewBuilder
    private var testLines: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text("Test lines").font(.caption).bold()
            Toggle(
                "Show what the board is sending",
                isOn: Binding(get: { model.flipperTestLinesOn }, set: { model.setFlipperTestLines($0) })
            )
            .font(.caption)
            .disabled(!model.flipperEnabled)
            if !model.flipperEnabled {
                Text("Turn the Flipper sensor on first.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if model.flipperTestLinesOn {
                Text("Received so far: \(model.flipperDiagnostics.bytesReceived) bytes")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if model.flipperDiagnostics.sampleLines.isEmpty {
                    Text("No complete lines yet.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(model.flipperDiagnostics.sampleLines.enumerated()), id: \.offset) { _, line in
                        Text(line)
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Text(FlipperGuide.testLinesNote)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

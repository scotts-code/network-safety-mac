// NetGuardApp.swift
// NetGuard: menu bar app entry point and system permissions.
//
// NetGuard watches this Mac's own Wi-Fi connection. It makes no network
// connections of its own and sends nothing anywhere.

import AppKit
import CoreLocation
import SwiftUI
import UserNotifications

@main
struct NetGuardApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = AppModel.shared

    var body: some Scene {
        MenuBarExtra {
            MenuBarView()
                .environmentObject(model)
        } label: {
            // The two-tone shield, with live speed beside it when switched on.
            // See ShieldState.menuBarImage for why this is an NSImage.
            Image(nsImage: model.menuBarImage)
        }
        .menuBarExtraStyle(.window)
    }
}

/// Requests the permissions NetGuard needs and stops child processes on quit.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate, CLLocationManagerDelegate {
    private let locationManager = CLLocationManager()

    /// Unit tests load the app as a host; skip permissions and monitors there.
    private var isRunningTests: Bool {
        ProcessInfo.processInfo.environment["XCTestConfigurationFilePath"] != nil
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        guard !isRunningTests else { return }
        NSApp.setActivationPolicy(.accessory)

        // Banner and sound alerts.
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound]) { granted, _ in
            Task { @MainActor in
                AppModel.shared.notificationsAuthorized = granted
            }
        }

        // macOS hides the Wi-Fi name (SSID) and address (BSSID) until the app
        // has Location permission. NetGuard never reads coordinates.
        locationManager.delegate = self
        updateLocationStatus()
        if locationManager.authorizationStatus == .notDetermined {
            NSApp.activate(ignoringOtherApps: true)
            locationManager.requestWhenInUseAuthorization()
        }

        AppModel.shared.start()
    }

    /// Stops every tshark process and the serial reader.
    func applicationWillTerminate(_ notification: Notification) {
        guard !isRunningTests else { return }
        AppModel.shared.shutdown()
    }

    // MARK: Location

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        Task { @MainActor in
            self.updateLocationStatus()
            AppModel.shared.refreshNow()
        }
    }

    private func updateLocationStatus() {
        switch locationManager.authorizationStatus {
        case .denied, .restricted, .notDetermined:
            AppModel.shared.locationAuthorized = false
        default:
            AppModel.shared.locationAuthorized = true
        }
    }

    // MARK: Notifications

    /// Show banners even while NetGuard is the active app.
    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }
}

// MastercoinMenuBar.swift
// Mastercoin Menu Bar companion — pure AppKit / CoreGraphics / Foundation.
// Zero external packages; builds with swiftc alone (see build_menubar.sh).
// The generated bundle sets LSUIElement=true so the app is menu-bar only.

import AppKit
import Foundation
import Network

// MARK: - Services (loopback only — never connect anywhere else)

struct Service {
    let name: String
    let port: UInt16
}

let services: [Service] = [
    Service(name: "Shielded Pool", port: 18700),
    Service(name: "Zero-Fee Batcher", port: 18900),
    Service(name: "Desktop Bridge", port: 8080),
]

// MARK: - Template emblem (18x18pt, M+O geometric mark, template-tinted)

func makeTemplateImage() -> NSImage {
    let size = NSSize(width: 18, height: 18)
    let image = NSImage(size: size)
    image.lockFocus()
    defer { image.unlockFocus() }
    guard let ctx = NSGraphicsContext.current?.cgContext else { return image }
    ctx.setStrokeColor(NSColor.black.cgColor)
    ctx.setFillColor(NSColor.black.cgColor)
    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)

    // Thin outer ring.
    ctx.setLineWidth(1.0)
    ctx.strokeEllipse(in: CGRect(x: 1.5, y: 1.5, width: 15, height: 15))

    // Two angled M wings arching inward.
    ctx.setLineWidth(1.3)
    ctx.beginPath()
    ctx.move(to: CGPoint(x: 4.0, y: 12.5))
    ctx.addLine(to: CGPoint(x: 6.4, y: 6.8))
    ctx.addLine(to: CGPoint(x: 9.0, y: 10.2))
    ctx.addLine(to: CGPoint(x: 11.6, y: 6.8))
    ctx.addLine(to: CGPoint(x: 14.0, y: 12.5))
    ctx.strokePath()

    // Central O orb under the arch.
    ctx.fillEllipse(in: CGRect(x: 7.6, y: 3.4, width: 2.8, height: 2.8))

    image.isTemplate = true
    return image
}

func statusSymbol(online: Bool?) -> NSImage? {
    let img = NSImage(systemSymbolName: "circle.fill",
                      accessibilityDescription: online == true ? "Online" : "Offline")
    if let img = img {
        let cfg = NSImage.SymbolConfiguration(pointSize: 10, weight: .regular)
        let configured = img.withSymbolConfiguration(cfg) ?? img
        configured.isTemplate = false
        return configured
    }
    return nil
}

// MARK: - App delegate

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private var menu: NSMenu!
    private var statusItems: [NSMenuItem] = []
    private var timer: Timer?
    private let probeQueue = DispatchQueue(label: "org.mastercoin.menubar.probes",
                                           qos: .utility, attributes: .concurrent)

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem.button?.image = makeTemplateImage()
        statusItem.button?.toolTip = "Mastercoin Status (Experimental)"

        menu = NSMenu()
        menu.delegate = self
        menu.autoenablesItems = false

        let header = NSMenuItem(title: "Mastercoin Status (Experimental)", action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)
        menu.addItem(.separator())

        for service in services {
            let item = NSMenuItem(title: "\(service.name) (127.0.0.1:\(service.port)): Checking…",
                                  action: nil, keyEquivalent: "")
            item.isEnabled = false
            item.image = statusSymbol(online: nil)
            menu.addItem(item)
            statusItems.append(item)
        }

        menu.addItem(.separator())
        let refresh = NSMenuItem(title: "Refresh Now", action: #selector(refreshNow), keyEquivalent: "r")
        refresh.target = self
        menu.addItem(refresh)

        let wallet = NSMenuItem(title: "Open Mastercoin Wallet", action: #selector(openWallet), keyEquivalent: "")
        wallet.target = self
        menu.addItem(wallet)

        let logs = NSMenuItem(title: "Open Logs Folder", action: #selector(openLogs), keyEquivalent: "")
        logs.target = self
        menu.addItem(logs)

        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit Mastercoin Menu Bar", action: #selector(quitApp), keyEquivalent: "q")
        quit.target = self
        menu.addItem(quit)

        statusItem.menu = menu

        refreshStatuses()
        timer = Timer.scheduledTimer(withTimeInterval: 15.0, repeats: true) { [weak self] _ in
            self?.refreshStatuses()
        }
    }

    func menuWillOpen(_ menu: NSMenu) {
        refreshStatuses()
    }

    // MARK: Probes — non-blocking, loopback-only, 1s timeout, off main thread

    private func probe(port: UInt16, completion: @escaping (Bool) -> Void) {
        // Hard-coded loopback host: this app never probes non-loopback hosts.
        let host = NWEndpoint.Host("127.0.0.1")
        guard let endpointPort = NWEndpoint.Port(rawValue: port) else {
            completion(false)
            return
        }
        let connection = NWConnection(host: host, port: endpointPort, using: .tcp)
        var finished = false
        let finish: (Bool) -> Void = { online in
            if finished { return }
            finished = true
            connection.cancel()
            completion(online)
        }
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                finish(true)
            case .failed, .cancelled:
                finish(false)
            default:
                break
            }
        }
        connection.start(queue: probeQueue)
        probeQueue.asyncAfter(deadline: .now() + 1.0) {
            finish(false)
        }
    }

    private func refreshStatuses() {
        for (index, service) in services.enumerated() {
            probe(port: service.port) { [weak self] online in
                DispatchQueue.main.async {
                    guard let self = self, index < self.statusItems.count else { return }
                    let item = self.statusItems[index]
                    item.title = "\(service.name) (127.0.0.1:\(service.port)): \(online ? "Online" : "Offline")"
                    // Colour the dot green when online, gray when offline.
                    let colour: NSColor = online ? .systemGreen : .systemGray
                    if let sym = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil) {
                        let cfg = NSImage.SymbolConfiguration(pointSize: 10, weight: .regular)
                            .applying(NSImage.SymbolConfiguration(paletteColors: [colour]))
                        item.image = sym.withSymbolConfiguration(cfg) ?? sym
                    }
                }
            }
        }
    }

    // MARK: Actions

    @objc private func refreshNow() {
        refreshStatuses()
    }

    @objc private func openWallet() {
        let appPath = "/Applications/Mastercoin.app"
        if FileManager.default.fileExists(atPath: appPath) {
            NSWorkspace.shared.open(URL(fileURLWithPath: appPath))
        } else if let url = URL(string: "mastercoin://") {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func openLogs() {
        let logsURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/Mastercoin", isDirectory: true)
        try? FileManager.default.createDirectory(at: logsURL, withIntermediateDirectories: true)
        NSWorkspace.shared.open(logsURL)
    }

    @objc private func quitApp() {
        NSApp.terminate(nil)
    }
}

// MARK: - Entry point

let delegate = AppDelegate()
let app = NSApplication.shared
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()

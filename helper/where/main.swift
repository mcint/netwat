// netcheck-where: location fixes from CoreLocation, for `netcheck where`.
// Runs as its own app so the Location permission belongs to it and not to the
// terminal (docs/specs/cli.md § where).
//
// The launcher script writes a request file (one argument per line) and opens
// it with this app; the answer goes to REQUEST.out, then REQUEST.code. Deleting
// the request withdraws it. After a sign-off the app stays running, and open to
// further requests, for openFor seconds (settings.swift, written by build.sh).
// It is the running process that remembers, so there is no file to forge.

import AppKit
import CoreLocation
import CoreWLAN
import LocalAuthentication

struct Request {
    let path: String
    let args: [String]
    var json: Bool { args.contains("--json") }
    var statusOnly: Bool { args.contains("--status") }
    var timeout: Double {
        guard let i = args.firstIndex(of: "--timeout"), i + 1 < args.count else { return 15 }
        return Double(args[i + 1]) ?? 15
    }
    var withdrawn: Bool { !FileManager.default.fileExists(atPath: path) }

    func answer(_ fields: [String: Any], _ text: String, _ code: Int) {
        if withdrawn { return }
        var out = text + "\n"
        if json, let d = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys]) {
            out = String(decoding: d, as: UTF8.self) + "\n"
        }
        try? out.write(toFile: path + ".out", atomically: true, encoding: .utf8)
        try? "\(code)".write(toFile: path + ".code", atomically: true, encoding: .utf8)
    }
}

final class Helper: NSObject, NSApplicationDelegate, CLLocationManagerDelegate {
    var manager: CLLocationManager! // created once the app runs: it reports the permission right after
    var authorized: CLAuthorizationStatus? // nil until CoreLocation has told us
    var queue: [Request] = []
    var current: Request?
    var step = 0 // guards against answers to an earlier request
    var locating = -1 // the step whose approved request is waiting for a fix
    var asking: LAContext?
    var openUntil = Date.distantPast
    var idleSince = Date()

    func applicationDidFinishLaunching(_ n: Notification) {
        manager = CLLocationManager()
        manager.delegate = self
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { // never heard: ask
            if self.authorized == nil { self.authorized = self.manager.authorizationStatus; self.next() }
        }
        manager.desiredAccuracy = kCLLocationAccuracyHundredMeters
        // like ssh-agent: sleeping or locking the screen ends the open window
        let ws = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.screensDidSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            ws.addObserver(self, selector: #selector(lock), name: name, object: nil)
        }
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(lock), name: Notification.Name("com.apple.screenIsLocked"), object: nil)
        Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in self.tick() }
    }

    func application(_ app: NSApplication, open urls: [URL]) {
        for u in urls where u.isFileURL {
            guard let text = try? String(contentsOf: u, encoding: .utf8) else { continue }
            queue.append(Request(path: u.path, args: text.split(separator: "\n").map(String.init)))
        }
        next()
    }

    @objc func lock() { NSApp.terminate(nil) }

    func tick() {
        if let r = current {
            idleSince = Date()
            if r.withdrawn { done() }
        } else if queue.isEmpty, Date() > openUntil, Date().timeIntervalSince(idleSince) > 2 {
            NSApp.terminate(nil)
        }
    }

    func next() {
        guard current == nil, authorized != nil, !queue.isEmpty else { return }
        let r = queue.removeFirst()
        current = r
        step += 1
        begin(r)
    }

    func done() {
        asking?.invalidate() // takes a withdrawn prompt off the screen
        asking = nil
        if locating >= 0 { manager.stopUpdatingLocation() } // a late fix must not reach the next request
        locating = -1
        current = nil
        step += 1
        next()
    }

    func fail(_ why: String) {
        current?.answer(["error": why], "netcheck-where: " + why, 1)
        done()
    }

    func after(_ seconds: Double, _ f: @escaping () -> Void) {
        let s = step
        DispatchQueue.main.asyncAfter(deadline: .now() + seconds) { if s == self.step { f() } }
    }

    func begin(_ r: Request) {
        let names: [CLAuthorizationStatus: String] = [
            .notDetermined: "not asked yet", .restricted: "restricted", .denied: "denied", .authorizedAlways: "allowed",
        ]
        let status = authorized ?? .notDetermined
        let name = names[status] ?? "unknown"
        if r.statusOnly {
            let left = max(0, Int(openUntil.timeIntervalSinceNow))
            r.answer(["status": name, "open": left], left > 0 ? "\(name), open for \(left)s" : name, status == .authorizedAlways ? 0 : 1)
            return done()
        }
        switch status {
        case .notDetermined:
            NSApp.activate(ignoringOtherApps: true)
            manager.requestWhenInUseAuthorization() // the answer comes back through the delegate
            after(60) { self.fail("nobody answered the Location prompt") }
        case .authorizedAlways:
            signOff {
                self.locating = self.step
                self.manager.requestLocation()
                self.after(r.timeout) { self.fail("no fix within \(Int(r.timeout))s") }
            }
        default:
            fail("Location is \(name): System Settings > Privacy & Security > Location Services > netcheck-where")
        }
    }

    // Any program running as the user can start this app, so a person signs off.
    // The switch is compiled in: macOS enforces the signature on running code, but
    // does not re-check Info.plist at launch, so a key there could be edited.
    func signOff(_ then: @escaping () -> Void) {
#if NO_CONFIRM
        then()
#else
        if Date() < openUntil { return then() }
        let ctx = LAContext()
        ctx.touchIDAuthenticationAllowableReuseDuration = 0
        var why: NSError?
        guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &why) else {
            return fail("cannot ask for sign-off: \(why?.localizedDescription ?? "unavailable")")
        }
        asking = ctx
        let s = step
        let span = openFor >= 60 ? " for the next \(Int(openFor / 60)) min" : ""
        ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "give this Mac's location to command-line programs\(span)") { ok, err in
            DispatchQueue.main.async {
                guard s == self.step else { return } // withdrawn meanwhile: an approval must not carry over
                self.asking = nil
                guard ok else { return self.fail("not signed off: \(err?.localizedDescription ?? "cancelled")") }
                self.openUntil = Date().addingTimeInterval(openFor)
                then()
            }
        }
#endif
    }

    func locationManagerDidChangeAuthorization(_ m: CLLocationManager) {
        let was = authorized
        authorized = m.authorizationStatus
        if let r = current, was == .notDetermined, authorized != .notDetermined {
            step += 1
            begin(r) // the person has answered the Location prompt
        } else {
            next()
        }
    }

    func locationManager(_ m: CLLocationManager, didUpdateLocations ls: [CLLocation]) {
        guard let r = current, locating == step, let l = ls.last, l.horizontalAccuracy >= 0 else { return }
        var f: [String: Any] = [
            "lat": l.coordinate.latitude, "lon": l.coordinate.longitude, "acc": l.horizontalAccuracy.rounded(),
        ]
        // the same permission unlocks these two
        if let w = CWWiFiClient.shared().interface() {
            if let s = w.ssid() { f["ssid"] = s }
            if let b = w.bssid() { f["bssid"] = b }
        }
        r.answer(f, String(format: "%.5f %.5f ±%.0f", l.coordinate.latitude, l.coordinate.longitude, l.horizontalAccuracy), 0)
        done()
    }

    func locationManager(_ m: CLLocationManager, didFailWithError error: Error) {
        if (error as? CLError)?.code == .locationUnknown { return } // it keeps trying, up to the timeout
        if current != nil, locating == step { fail(error.localizedDescription) }
    }
}

let helper = Helper()
NSApplication.shared.delegate = helper
NSApplication.shared.setActivationPolicy(.accessory)
NSApplication.shared.run()

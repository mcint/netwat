// netcheck-where: one location fix from CoreLocation, for `netcheck where`.
// Runs as its own app so the Location permission belongs to it and not to the
// terminal (docs/specs/cli.md § where). The launcher script starts it with
// `open` and reads the result from --out; the exit code goes to --out.code.

import AppKit
import CoreLocation
import CoreWLAN
import LocalAuthentication

let args = CommandLine.arguments
func value(_ flag: String) -> String? {
    guard let i = args.firstIndex(of: flag), i + 1 < args.count else { return nil }
    return args[i + 1]
}
let json = args.contains("--json")
let statusOnly = args.contains("--status")
let timeout = Double(value("--timeout") ?? "") ?? 15

func finish(_ fields: [String: Any], _ text: String, _ code: Int32) -> Never {
    var out = text + "\n"
    if json, let d = try? JSONSerialization.data(withJSONObject: fields, options: [.sortedKeys]) {
        out = String(decoding: d, as: UTF8.self) + "\n"
    }
    if let path = value("--out") {
        try? out.write(toFile: path, atomically: true, encoding: .utf8)
        try? "\(code)".write(toFile: path + ".code", atomically: true, encoding: .utf8)
    } else {
        print(out, terminator: "")
    }
    exit(code)
}
func fail(_ why: String) -> Never { finish(["error": why], "netcheck-where: " + why, 1) }

// Any program running as the user can start this app, so a person signs off on
// each fix. The switch is compiled in: macOS enforces the signature on running
// code, but does not re-check Info.plist at launch, so a key there could be edited.
func signOff(_ then: @escaping () -> Void) {
#if NO_CONFIRM
    then()
#else
    let ctx = LAContext()
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    var why: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: &why) else {
        fail("cannot ask for sign-off: \(why?.localizedDescription ?? "unavailable")")
    }
    ctx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "give this Mac's location to a command-line program") { ok, err in
        DispatchQueue.main.async {
            if ok { then() } else { fail("not signed off: \(err?.localizedDescription ?? "cancelled")") }
        }
    }
#endif
}

final class Locator: NSObject, CLLocationManagerDelegate {
    let manager = CLLocationManager()
    var asked = false // authorization can be reported more than once

    func start() {
        manager.delegate = self // calls back with the current authorization
        manager.desiredAccuracy = kCLLocationAccuracyHundredMeters
    }

    func locationManagerDidChangeAuthorization(_ m: CLLocationManager) {
        let names: [CLAuthorizationStatus: String] = [
            .notDetermined: "not asked yet", .restricted: "restricted", .denied: "denied", .authorizedAlways: "allowed",
        ]
        let name = names[m.authorizationStatus] ?? "unknown"
        if statusOnly { finish(["status": name], name, m.authorizationStatus == .authorizedAlways ? 0 : 1) }
        switch m.authorizationStatus {
        case .notDetermined:
            NSApp.activate(ignoringOtherApps: true)
            m.requestWhenInUseAuthorization()
            // a person has to answer; don't hang forever if nobody does
            DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
                if m.authorizationStatus == .notDetermined { fail("nobody answered the Location prompt") }
            }
        case .authorizedAlways:
            if asked { return }
            asked = true
            signOff {
                m.requestLocation()
                DispatchQueue.main.asyncAfter(deadline: .now() + timeout) { fail("no fix within \(Int(timeout))s") }
            }
        default:
            fail("Location is \(name): System Settings > Privacy & Security > Location Services > netcheck-where")
        }
    }

    func locationManager(_ m: CLLocationManager, didUpdateLocations ls: [CLLocation]) {
        guard let l = ls.last, l.horizontalAccuracy >= 0 else { return }
        var f: [String: Any] = [
            "lat": l.coordinate.latitude, "lon": l.coordinate.longitude, "acc": l.horizontalAccuracy.rounded(),
        ]
        // the same permission unlocks these two
        if let w = CWWiFiClient.shared().interface() {
            if let s = w.ssid() { f["ssid"] = s }
            if let b = w.bssid() { f["bssid"] = b }
        }
        finish(f, String(format: "%.5f %.5f ±%.0f", l.coordinate.latitude, l.coordinate.longitude, l.horizontalAccuracy), 0)
    }

    func locationManager(_ m: CLLocationManager, didFailWithError error: Error) {
        if (error as? CLError)?.code == .locationUnknown { return } // it keeps trying, up to the timeout
        fail(error.localizedDescription)
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let locator = Locator()
locator.start()
app.run()

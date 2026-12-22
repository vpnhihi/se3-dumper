// DumperApp.swift — SE3 device-property dumper cho TikTok device_properties.
// Đọc đúng các giá trị TikTok hash (hash TRẦN, không salt) + in luôn hash cuối.
// Không cần jailbreak. sysctl/UIScreen/NSProcessInfo/NSFileManager đọc được từ sandbox.
// MGCopyAnswer là private API (dlsym) — sandbox iOS 17 có thể trả nil cho vài key.

import SwiftUI
import CryptoKit
import UIKit

func sysctlString(_ name: String) -> String {
    var size = 0
    guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return "<err>" }
    var buf = [CChar](repeating: 0, count: size)
    guard sysctlbyname(name, &buf, &size, nil, 0) == 0 else { return "<err>" }
    return String(cString: buf)
}
func sysctlU64(_ name: String) -> UInt64? {
    var v: UInt64 = 0; var size = MemoryLayout<UInt64>.size
    guard sysctlbyname(name, &v, &size, nil, 0) == 0 else { return nil }
    return v
}
func sha256(_ s: String) -> String { SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }
func md5(_ s: String) -> String { Insecure.MD5.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }

func mgAnswer(_ key: String) -> String {
    guard let h = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_NOW) ?? dlopen(nil, RTLD_NOW) else { return "<no lib>" }
    typealias MGFn = @convention(c) (CFString) -> Unmanaged<CFTypeRef>?
    guard let sym = dlsym(h, "MGCopyAnswer") else { return "<no sym>" }
    let fn = unsafeBitCast(sym, to: MGFn.self)
    guard let r = fn(key as CFString)?.takeRetainedValue() else { return "<nil>" }
    if let s = r as? String { return s }
    if let n = r as? NSNumber { return n.stringValue }
    return "\(r)"
}

struct Row: Identifiable { let id = UUID(); let k: String; let v: String }

func collect() -> (raw: [Row], props: [Row]) {
    let machine = sysctlString("hw.machine")
    let memsize = sysctlU64("hw.memsize").map(String.init) ?? "<err>"
    let phys    = String(ProcessInfo.processInfo.physicalMemory)
    let scale   = UIScreen.main.scale
    let nb      = UIScreen.main.nativeBounds
    let w = Int(nb.width), h = Int(nb.height)
    let resStr  = "\(w)*\(h)"
    var diskTotal = "<err>", diskFree = "<err>"
    if let a = try? FileManager.default.attributesOfFileSystem(forPath: NSHomeDirectory()) {
        if let t = a[.systemSize] as? NSNumber { diskTotal = t.stringValue }
        if let f = a[.systemFreeSize] as? NSNumber { diskFree = f.stringValue }
    }
    let osv = UIDevice.current.systemVersion
    let raw = [
        Row(k: "hw.machine", v: machine),
        Row(k: "hw.memsize", v: memsize),
        Row(k: "physicalMemory", v: phys),
        Row(k: "nativeBounds", v: "\(w) x \(h)"),
        Row(k: "resolution(W*H)", v: resStr),
        Row(k: "screen.scale", v: "\(scale)"),
        Row(k: "disk total bytes", v: diskTotal),
        Row(k: "disk free bytes", v: diskFree),
        Row(k: "systemVersion", v: osv),
        Row(k: "MG ProductType", v: mgAnswer("ProductType")),
        Row(k: "MG ChipID", v: mgAnswer("ChipID")),
        Row(k: "MG HasBaseband", v: mgAnswer("HasBaseband")),
        Row(k: "MG HasThinBezel", v: mgAnswer("HasThinBezel")),
        Row(k: "MG DeviceCornerRadius", v: mgAnswer("DeviceCornerRadius")),
        Row(k: "MG main-screen-scale", v: mgAnswer("main-screen-scale")),
        Row(k: "MG DeviceClassNumber", v: mgAnswer("DeviceClassNumber")),
    ]
    let props = [
        Row(k: "device_model  SHA256(hw.machine)", v: sha256(machine)),
        Row(k: "resolution    SHA256(W*H)",        v: sha256(resStr)),
        Row(k: "memory_size   SHA256(hw.memsize)", v: sha256(memsize)),
        Row(k: "disk_size     SHA256(diskTotal)",  v: sha256(diskTotal)),
        Row(k: "sl  MD5(lang-region)", v: md5(Locale.current.identifier.replacingOccurrences(of: "_", with: "-"))),
        Row(k: "stz MD5(TimeZone.id)", v: md5(TimeZone.current.identifier)),
    ]
    return (raw, props)
}

struct ContentView: View {
    let data = collect()
    var allText: String {
        (["== RAW =="] + data.raw.map { "\($0.k) = \($0.v)" }
         + ["", "== device_properties (hash) =="] + data.props.map { "\($0.k) = \($0.v)" })
        .joined(separator: "\n")
    }
    var body: some View {
        NavigationView {
            List {
                Section("Giá trị gốc (raw)") {
                    ForEach(data.raw) { r in
                        VStack(alignment: .leading) {
                            Text(r.k).font(.caption).foregroundColor(.secondary)
                            Text(r.v).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        }
                    }
                }
                Section("device_properties → hash") {
                    ForEach(data.props) { r in
                        VStack(alignment: .leading) {
                            Text(r.k).font(.caption).foregroundColor(.secondary)
                            Text(r.v).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        }
                    }
                }
                Section { Button("Copy tất cả") { UIPasteboard.general.string = allText } }
            }
            .navigationTitle("SE3 Dumper")
        }
    }
}

@main
struct DumperApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

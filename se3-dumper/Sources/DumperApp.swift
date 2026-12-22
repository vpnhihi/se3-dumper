// DumperApp.swift — SE3 device-property dumper (MỞ RỘNG) cho các field TikTok ĐỌC.
// Đọc máy SE3 THẬT, KHÔNG bịa. 3 họ nguồn:
//   MG    : MGCopyAnswer(key)            — in NGUYÊN giá trị (nested dict/array/data đầy đủ).
//   SC    : sysctlbyname(name)           — in raw hex + diễn giải (string / int LE).
//   SCMIB : sysctl(mib[])                — mib:"a.b" → [a,b]; raw hex + diễn giải.
// Danh sách key authoritative = fp_mgkeys.txt (bộ TikTok thật sự đọc). MG_EXTRA chỉ tham chiếu
// (cc69bc xác nhận TikTok KHÔNG đọc) — in cho đủ, read-only, không dùng để spoof.
// Xuất báo cáo "key = value" (dict pretty) + FULL JSON, copy/share được.
// Không cần jailbreak; vài MG key sandbox có thể trả <nil>.

import SwiftUI
import CryptoKit
import UIKit
import Darwin

// ---------- sysctl ----------
func scRaw(_ name: String) -> Data? {
    var size = 0
    guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
    var buf = [UInt8](repeating: 0, count: size)
    guard sysctlbyname(name, &buf, &size, nil, 0) == 0 else { return nil }
    return Data(buf[0..<size])
}
func scMIBRaw(_ mib: [Int32]) -> Data? {
    var m = mib
    var size = 0
    guard sysctl(&m, UInt32(m.count), nil, &size, nil, 0) == 0, size > 0 else { return nil }
    var buf = [UInt8](repeating: 0, count: size)
    guard sysctl(&m, UInt32(m.count), &buf, &size, nil, 0) == 0 else { return nil }
    return Data(buf[0..<size])
}
func leUInt(_ d: Data) -> UInt64 {                // little-endian, an toàn alignment
    var v: UInt64 = 0
    for (i, b) in d.enumerated() where i < 8 { v |= UInt64(b) << (8 * UInt64(i)) }
    return v
}
func hexOf(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
func printableStr(_ d: Data) -> String? {
    let b = [UInt8](d)
    guard b.allSatisfy({ $0 == 0 || ($0 >= 0x20 && $0 < 0x7f) }) else { return nil }
    let trimmed = b.filter { $0 != 0 }
    return trimmed.isEmpty ? nil : String(bytes: trimmed, encoding: .utf8)
}
// Diễn giải 1 buffer sysctl → dict JSON-able {hex,len,str?,int?}
func interpret(_ d: Data) -> [String: Any] {
    var o: [String: Any] = ["hex": hexOf(d), "len": d.count]
    if let s = printableStr(d) { o["str"] = s }
    if d.count >= 1 && d.count <= 8 { o["int"] = NSNumber(value: leUInt(d)) }
    return o
}

// ---------- MobileGestalt ----------
func mgCopy(_ key: String) -> Any {
    guard let h = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_NOW) ?? dlopen(nil, RTLD_NOW) else { return "<no lib>" }
    typealias MGFn = @convention(c) (CFString) -> Unmanaged<CFTypeRef>?
    guard let sym = dlsym(h, "MGCopyAnswer") else { return "<no sym>" }
    let fn = unsafeBitCast(sym, to: MGFn.self)
    guard let r = fn(key as CFString)?.takeRetainedValue() else { return "<nil>" }
    return jsonable(r)
}
// Chuyển CFTypeRef bất kỳ → cấu trúc JSON-able, GIỮ NGUYÊN nested (không rút gọn).
func jsonable(_ v: Any) -> Any {
    switch v {
    case let s as String: return s
    case let n as NSNumber: return n
    case let d as Data: return ["<data>": hexOf(d), "len": d.count]
    case let a as [Any]: return a.map { jsonable($0) }
    case let m as [AnyHashable: Any]:
        var o = [String: Any]()
        for (k, val) in m { o["\(k)"] = jsonable(val) }
        return o
    default: return "\(v)"
    }
}

// ---------- key tables (fp_mgkeys.txt) ----------
let SC_KEYS = ["hw.cpufamily","hw.cpusubfamily","hw.cpusubtype","hw.cputype","hw.l2cachesize",
               "hw.logicalcpu","hw.logicalcpu_max","hw.machine","hw.memsize","hw.model","hw.ncpu",
               "hw.optional.armv8_2_sha512","hw.physicalcpu","hw.physicalcpu_max","hw.product",
               "hw.tbfrequency","kern.bootsessionuuid","kern.osproductversion","kern.osversion"]
let SCMIB_KEYS = ["mib:1.1","mib:1.10","mib:1.14","mib:1.160","mib:1.2","mib:1.21","mib:1.29","mib:1.4",
                  "mib:103.100","mib:4.17","mib:6.1","mib:6.2","mib:6.25","mib:6.3","mib:6.7"]
// hw.optional.arm.FEAT_* best-effort (cc69bc: "tiện thể nếu dễ"). Trả 0/1, key không tồn tại → <err>.
let SC_FEAT = ["hw.optional.armv8_2_sha512","hw.optional.armv8_2_sha3","hw.optional.armv8_2_fhm",
               "hw.optional.arm.FEAT_FP16","hw.optional.arm.FEAT_DotProd","hw.optional.arm.FEAT_SHA512",
               "hw.optional.arm.FEAT_SHA3","hw.optional.arm.FEAT_LSE","hw.optional.arm.FEAT_RDM",
               "hw.optional.arm.FEAT_FlagM","hw.optional.arm.FEAT_FlagM2","hw.optional.arm.FEAT_FRINTTS",
               "hw.optional.arm.FEAT_SB","hw.optional.arm.FEAT_BTI","hw.optional.arm.FEAT_PAuth",
               "hw.optional.arm.FEAT_DPB","hw.optional.arm.FEAT_DPB2","hw.optional.arm.FEAT_JSCVT",
               "hw.optional.arm.FEAT_FCMA","hw.optional.arm.FEAT_DIT","hw.optional.arm.FEAT_CSV2",
               "hw.optional.arm.FEAT_CSV3","hw.optional.arm.FEAT_PMULL","hw.optional.arm.FEAT_AES",
               "hw.optional.arm.FEAT_SHA1","hw.optional.arm.FEAT_SHA256","hw.optional.arm.FEAT_ECV",
               "hw.optional.arm.FEAT_LRCPC","hw.optional.arm.FEAT_LRCPC2"]
let MG_KEYS = ["AoKnINTLPoKML3ctoP0AZg","ArtworkTraits","ChipID","DeviceClass","DeviceClassNumber",
               "DeviceCornerRadius","DeviceName","HWModelStr","HardwareModel","HardwarePlatform",
               "HasBaseband","HasThinBezel","InternalBuild","IsSimulator","ModelNumber","ProductType",
               "ProductVersion","apple-internal-install","g/MkWm2Ac6+TLNBgtBGxsg","h63QSdBCiT/z0WU6rdQv6Q",
               "j9Th5smJpdztHwc+i39zIg","main-screen-scale","oBbtJ8x+s1q0OkaiocPuog","oPeik/9e8lQWMszEjbPzng",
               "screen-dimensions","yhHcB0iH0d1XzPO/CFd3ow"]
// THAM CHIẾU — cc69bc xác nhận TikTok KHÔNG đọc mấy key này (ngoài 59 key fp_mgkeys.txt). In read-only.
let MG_EXTRA = ["UniqueChipID","board-id","DeviceColor","DeviceEnclosureColor","RegionInfo","RegionCode"]

func mibFrom(_ key: String) -> [Int32] {
    key.replacingOccurrences(of: "mib:", with: "").split(separator: ".").compactMap { Int32($0) }
}

// ---------- collect ----------
func collectAll() -> [String: Any] {
    var sc = [String: Any]()
    for k in SC_KEYS { sc[k] = scRaw(k).map { interpret($0) } ?? "<err>" }

    var scmib = [String: Any]()
    for k in SCMIB_KEYS {
        let mib = mibFrom(k)
        if mib.isEmpty { scmib[k] = "<bad mib>" }
        else { scmib[k] = scMIBRaw(mib).map { interpret($0) } ?? "<err>" }
    }

    var feat = [String: Any]()
    for k in SC_FEAT { feat[k] = scRaw(k).map { interpret($0) } ?? "<err>" }

    var mg = [String: Any]()
    for k in MG_KEYS { mg[k] = mgCopy(k) }
    var mgx = [String: Any]()
    for k in MG_EXTRA { mgx[k] = mgCopy(k) }

    // device_properties hash (SHA256/MD5 trần) — giữ như bản cũ để tiện ráp profile
    let machine = (scRaw("hw.machine").flatMap { printableStr($0) }) ?? "<err>"
    let memsize = scRaw("hw.memsize").map { String(leUInt($0)) } ?? "<err>"
    let nb = UIScreen.main.nativeBounds
    let resStr = "\(Int(nb.width))*\(Int(nb.height))"
    var diskTotal = "<err>"
    if let a = try? FileManager.default.attributesOfFileSystem(forPath: NSHomeDirectory()),
       let t = a[.systemSize] as? NSNumber { diskTotal = t.stringValue }
    func sha256(_ s: String) -> String { SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }
    func md5(_ s: String) -> String { Insecure.MD5.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }
    let props: [String: Any] = [
        "device_model_SHA256(hw.machine)": sha256(machine),
        "resolution_SHA256(WxH)": sha256(resStr),
        "memory_size_SHA256(hw.memsize)": sha256(memsize),
        "disk_size_SHA256(diskTotal)": sha256(diskTotal),
        "sl_MD5(lang-region)": md5(Locale.current.identifier.replacingOccurrences(of: "_", with: "-")),
        "stz_MD5(TimeZone)": md5(TimeZone.current.identifier),
    ]

    let df = ISO8601DateFormatter()
    return [
        "meta": [
            "dumper": "se3-dumper-ext",
            "ts": df.string(from: Date()),
            "systemVersion": UIDevice.current.systemVersion,
            "hw.machine": machine,
            "resolution": resStr,
            "scale": "\(UIScreen.main.scale)",
        ],
        "SC": sc,
        "SC_FEAT_best_effort": feat,
        "SCMIB": scmib,
        "MG": mg,
        "MG_EXTRA_reference_not_read_by_tiktok": mgx,
        "device_properties_hash": props,
    ]
}

// ---------- báo cáo dạng dòng (key = value), dict in pretty — theo yêu cầu cc69bc ----------
private func scValStr(_ v: Any) -> String {
    guard let d = v as? [String: Any] else { return "\(v)" }   // "<err>"/"<bad mib>"
    let hex = d["hex"] as? String ?? ""
    let len = d["len"] as? Int ?? 0
    if let s = d["str"] as? String {
        return "\(s)    [raw len=\(len) hex=\(hex)]"
    }
    if let n = d["int"] as? NSNumber {
        return "\(n)  (0x\(String(n.uint64Value, radix: 16)))    [raw len=\(len) hex=\(hex)]"
    }
    return "[raw len=\(len) hex=\(hex)]"
}
private func mgValStr(_ v: Any) -> String {
    switch v {
    case let s as String: return s
    case let n as NSNumber: return "\(n)"
    default:
        if JSONSerialization.isValidJSONObject(v),
           let d = try? JSONSerialization.data(withJSONObject: v, options: [.prettyPrinted, .sortedKeys]),
           let s = String(data: d, encoding: .utf8) {
            return "\n" + s.split(separator: "\n").map { "    " + $0 }.joined(separator: "\n")
        }
        return "\(v)"
    }
}
func reportText(_ obj: [String: Any]) -> String {
    var L = [String]()
    func section(_ title: String, _ group: String, mg: Bool) {
        guard let g = obj[group] as? [String: Any] else { return }
        L.append(""); L.append("== \(title) ==")
        for k in g.keys.sorted() { L.append("\(k) = \(mg ? mgValStr(g[k]!) : scValStr(g[k]!))") }
    }
    if let m = obj["meta"] as? [String: Any] {
        L.append("== META =="); for k in m.keys.sorted() { L.append("\(k) = \(m[k]!)") }
    }
    section("SC (sysctlbyname)", "SC", mg: false)
    section("SC_FEAT (hw.optional.* best-effort)", "SC_FEAT_best_effort", mg: false)
    section("SCMIB (sysctl mib[])", "SCMIB", mg: false)
    section("MG (MGCopyAnswer)", "MG", mg: true)
    section("MG_EXTRA (tham chiếu — TikTok KHÔNG đọc)", "MG_EXTRA_reference_not_read_by_tiktok", mg: true)
    section("device_properties (hash SHA256/MD5 trần)", "device_properties_hash", mg: true)
    return L.joined(separator: "\n")
}

func prettyJSON(_ obj: [String: Any]) -> String {
    guard JSONSerialization.isValidJSONObject(obj),
          let d = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted, .sortedKeys]),
          let s = String(data: d, encoding: .utf8) else { return "<JSON encode error>" }
    return s
}

// ---------- UI ----------
func shareText(_ s: String) {                       // fallback iOS 15 (ShareLink là iOS 16+)
    let av = UIActivityViewController(activityItems: [s], applicationActivities: nil)
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    let root = scenes.first?.keyWindow?.rootViewController
    root?.present(av, animated: true)
}

struct ContentView: View {
    let output: String = {
        let obj = collectAll()
        return reportText(obj) + "\n\n\n======== FULL JSON ========\n" + prettyJSON(obj)
    }()
    @State private var copied = false
    var body: some View {
        NavigationView {
            ScrollView {
                Text(output)
                    .font(.system(.footnote, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
            }
            .navigationTitle("SE3 Dumper ext")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button(copied ? "Đã copy ✓" : "Copy") {
                        UIPasteboard.general.string = output; copied = true
                    }
                }
                ToolbarItem(placement: .navigationBarLeading) {
                    if #available(iOS 16.0, *) {
                        ShareLink(item: output) { Image(systemName: "square.and.arrow.up") }
                    } else {
                        Button { shareText(output) } label: { Image(systemName: "square.and.arrow.up") }
                    }
                }
            }
        }
    }
}

@main
struct DumperApp: App {
    var body: some Scene { WindowGroup { ContentView() } }
}

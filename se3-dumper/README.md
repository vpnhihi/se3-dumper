# SE3 Dumper — đọc giá trị device_properties thật trên iPhone SE 3 (iOS 17.6.1)

In ra đúng các giá trị TikTok hash vào `/dsign/ device_properties`, **kèm luôn hash cuối** (SHA256/MD5 trần, không salt). Không cần jailbreak.

## Build + chạy (cần Xcode/macOS để tạo IPA — Windows không compile Swift được)
1. Xcode → New Project → **iOS App**, Interface **SwiftUI**, Language **Swift**. Deployment target ≤ 17.6.
2. Xoá file `ContentView.swift` + `*App.swift` mặc định, thêm `DumperApp.swift` này vào (nó đã có `@main`).
3. Ký bằng **Apple ID free** (Signing & Capabilities → Team = Personal Team). Bundle ID bất kỳ, vd `com.test.se3dump`.
4. Cắm SE3, chọn làm target, **Run**. (Lần đầu: Settings → General → VPN & Device Management → Trust cert.)

### Không có Mac?
- Build IPA bằng macOS runner trên GitHub Actions rồi tải IPA về, hoặc mượn máy Mac build một lần.
- Có IPA rồi thì sideload bằng **Sideloadly** (Windows) + Apple ID free.
- (TrollStore không hỗ trợ 17.6.1 nên không dùng được.)

## Lấy số
Mở app → đọc mục **device_properties → hash**, hoặc bấm **Copy tất cả** rồi gửi lại. Mình ráp vào profile SE3.

## Lưu ý
- `hw.memsize`, `disk total bytes`, `nativeBounds` đọc từ sandbox — chính xác, đúng số máy SE3 thật.
- `MG *` (ChipID, HasThinBezel...) best-effort; sandbox iOS 17 có thể trả `<nil>`. Không ảnh hưởng device_properties (các field đó không nằm trong hash), chỉ là thông tin TikTok đọc thêm.
- `sl`/`stz` in theo locale máy hiện tại để tham chiếu; khi spoof đặt theo profile muốn hiện.

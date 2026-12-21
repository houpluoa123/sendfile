# SendFile

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](./LICENSE)

**Tiếng Việt:** Ứng dụng web mã nguồn mở truyền file và văn bản **trực tiếp giữa hai thiết bị (WebRTC P2P)** qua mã 12 chữ số hoặc mã QR. Chạy được ngay trên **Vercel** với kiến trúc không database, không lưu file, tích hợp sẵn API `/api/ice` hỗ trợ **TURN vượt Symmetric NAT / tường lửa doanh nghiệp** và mã hóa đầu-cuối cấp độ cao **E2EE v3 (ECDH P-384 + HKDF-SHA-384 + AES-256-GCM + PBKDF2-SHA-512 600.000 vòng)**.

**English:** Open-source web app for streaming files and text **directly device-to-device (WebRTC P2P)** via a 12-digit code or QR scan. Deploys straight to **Vercel** with zero database, zero server file storage, built-in `/api/ice` ephemeral **TURN relay support for Symmetric NAT / strict corporate firewalls**, and **E2EE v3 (ECDH P-384 + HKDF-SHA-384 + AES-256-GCM + PBKDF2-SHA-512 600k)** end-to-end encryption.

---

## Kiến trúc & Bảo mật (E2EE v3) / Architecture & Security

- **Truyền thẳng thiết bị-tới-thiết bị (WebRTC P2P DataChannel):** Toàn bộ byte của file và văn bản đi thẳng giữa hai trình duyệt qua kênh DTLS của WebRTC — không lưu ổ cứng hay cơ sở dữ liệu. Giao diện giữ nguyên hai chế độ đơn giản: **Không mật khẩu** và **Đặt mật khẩu**.
- **Kéo giãn khóa mã phòng (`PBKDF2-SHA256`, 150.000 vòng lặp):** Mã 12 chữ số (~40 bit entropy) được kéo giãn `150.000` vòng `PBKDF2-HMAC-SHA256` trước khi tạo `info_hash` 20 ký tự, làm chậm nỗ lực dò mã ngoại tuyến trên public tracker.
- **ECDH P-384 tạm thời + HKDF-SHA-384 gắn toàn bộ transcript bắt tay (Mặc định cho mọi phiên):** Cả chế độ không mật khẩu lẫn có mật khẩu đều sinh cặp khóa `ECDH P-384` (192-bit CNSA/Suite-B) tạm thời cho mỗi phiên (Perfect Forward Secrecy). Toàn bộ dữ liệu bắt tay được băm `SHA-384` làm salt cho `HKDF-SHA-384` để tách 3 khóa độc lập (`chunkKey`, `metaKey`, `authKey`) cùng `baseIv` 96-bit, chống tấn công xen giữa (MITM) và đánh tráo tham số.
- **Mật khẩu chuẩn OWASP (`PBKDF2-HMAC-SHA-512`, 600.000 vòng + 256-bit salt) & Chứng thực hai chiều (`HMAC-SHA-384`):** Khi bật mật khẩu (có nút tạo mật khẩu mạnh 16 ký tự ~96-bit entropy), khóa phiên kết hợp `ECDH P-384` và `PBKDF2-SHA-512`. Máy nhận phải chứng minh biết mật khẩu qua `HMAC-SHA-384` trước khi máy gửi tiết lộ metadata hay phát đi bất kỳ byte dữ liệu nào (giới hạn tối đa 3 lần thử sai).
- **Ẩn hoàn toàn Metadata (`meta_sealed`):** Tên tệp thật, kích thước thật và định dạng MIME luôn được mã hóa riêng bằng `AES-256-GCM` (`metaKey` + transcript AAD) và chỉ giải mã sau khi xác thực xong — không lộ tên tệp qua relay hay trên màn hình nhập mật khẩu.
- **Chống cắt xén & Toàn vẹn toàn tệp (`XOR Counter IV` + `AAD` + Rolling `SHA-384` EOF Seal):** Mỗi mảnh `63 KB` dùng IV kiểu TLS 1.3 (`baseIv XOR chunkIndex`), AAD gắn chặt `(chunkIndex, totalChunks, isFinal, transcriptHash)` chống sắp xếp lại/cắt cụt mảnh, kèm dấu niêm phong `SHA-384` cuốn chiếu toàn luồng ở cuối phiên và chủ động xóa sạch bộ đệm khóa (`wipeBytes`) ngay khi xong hoặc hủy.
- **Vượt Symmetric NAT & tường lửa doanh nghiệp (`/api/ice` TURN):** Endpoint serverless `/api/ice` tự động cấp thông tin TURN tạm thời từ biến môi trường server-side (`Cloudflare Calls TURN`, `Metered TURN`, hoặc `Coturn` tự host) mà không bao giờ lộ API token xuống trình duyệt.

---

## Cấu trúc thư mục / Repository Structure

```text
├── LICENSE              # MIT License
├── README.md            # Tài liệu hướng dẫn & tổng hợp tính năng (VI + EN)
├── vercel.json          # Cấu hình Vercel (Vite static + Serverless Function /api/ice)
├── api/
│   └── ice.ts           # Vercel Serverless Function cấp STUN/TURN tạm thời (0 lưu trữ)
├── server.ts            # Optional Express + WebSocket signaling & /api/ice (chạy local/LAN)
├── src/                 # Giao diện React Dark Mode tối giản + WebRTC P2P, ECDH/AES Crypto, QR
└── sendfile/            # Bộ mã nguồn độc lập, không cần bước build
    ├── LICENSE
    ├── README.md
    ├── package.json
    ├── server/
    │   ├── server.js    # Optional Node.js + WebSocket relay & /api/ice
    │   └── worker.js    # Optional Cloudflare Workers + Durable Objects relay
    └── web/
        └── index.html   # Single-file Frontend (WebRTC P2P + Web Crypto + QR SVG nội bộ)
```

---

## Triển khai trên Vercel / Deploy on Vercel

1. Push repo lên GitHub và import vào **Vercel** (tự nhận `vercel.json`).
2. Dùng ngay trên mọi mạng Wi-Fi / 4G thông thường mà không cần cấu hình thêm.
3. **(Khuyên dùng để vượt Symmetric NAT / Wi-Fi công ty chặn UDP)** — Vào **Vercel Project Settings -> Environment Variables**, thêm một trong 3 tùy chọn TURN miễn phí/tự host sau (không lưu trữ, không database):
   - **Cloudflare Calls TURN (Khuyên dùng — miễn phí 1.000 GB/tháng):**
     - `CLOUDFLARE_TURN_KEY_ID`
     - `CLOUDFLARE_TURN_API_TOKEN`
   - **Metered.ca TURN API:**
     - `METERED_DOMAIN` (chỉ tên subdomain, ví dụ `myapp`)
     - `METERED_API_KEY`
   - **Coturn tự host:**
     - `TURN_URLS` (ví dụ `turn:turn.example.com:3478,turns:turn.example.com:443?transport=tcp`)
     - `TURN_USERNAME`
     - `TURN_CREDENTIAL`

---

## Chạy Local hoặc Tự Host / Local & Self-Hosting

### Chạy bản Workspace gốc

```bash
npm install
npm run dev
```

### Chạy bản độc lập (`sendfile/`, không cần build)

Yêu cầu / Requirements: **Node.js 18+**

```bash
cd sendfile
npm install
npm start
```

Mở `http://localhost:3000` (tự động hỗ trợ WebRTC P2P + `/api/ice` + fallback `/ws` Zero-Storage RAM khi mạng chặn UDP).

### Tùy chọn Cloudflare Workers + Durable Objects

Tạo `wrangler.toml` trong `sendfile/` với binding `RELAY_ROOM` trỏ vào `server/worker.js` rồi chạy `npx wrangler deploy`. Có thể truyền `?relay=wss://<your-worker>/ws` để ưu tiên relay riêng.

---

## Giấy phép / License

Phát hành theo giấy phép **MIT** — xem chi tiết trong [LICENSE](./LICENSE).

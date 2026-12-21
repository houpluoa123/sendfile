# SendFile

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](./LICENSE)

**Tiếng Việt:** Ứng dụng web mã nguồn mở truyền file và văn bản **trực tiếp giữa hai thiết bị (WebRTC P2P)** qua mã 12 chữ số hoặc mã QR — không cần đăng nhập, không database, không lưu file lên máy chủ.

**English:** Open-source web app for streaming files and text **directly device-to-device (WebRTC P2P)** via a 12-digit code or QR scan — zero login, zero database, zero server file storage.

---

## Kiến trúc & Bảo mật (E2EE v3) / Architecture & Security

- **Direct WebRTC P2P DataChannel:** File và văn bản chạy trực tiếp giữa hai trình duyệt qua kênh mã hóa DTLS (`63 KB/mảnh`), không lưu ổ cứng hay database. Giữ đúng hai lựa chọn tối giản: **Không mật khẩu** và **Đặt mật khẩu**.
- **PBKDF2 150k Room Hash:** Mã 12 chữ số (~40 bit entropy) được kéo giãn `150.000` vòng `PBKDF2-HMAC-SHA256` trước khi tạo `info_hash` 20 ký tự trên public signaling tracker.
- **ECDH P-384 + HKDF-SHA-384 + AES-256-GCM (Mọi phiên):** Cả gửi không mật khẩu lẫn có mật khẩu đều dùng `ECDH P-384` tạm thời gắn chặt transcript `SHA-384`, tách khóa `chunkKey`/`metaKey`/`authKey`, mã hóa ẩn hoàn toàn tên/kích thước tệp (`meta_sealed`), chứng thực hai chiều `HMAC-SHA-384`, chống cắt xén bằng `XOR Counter IV + AAD` và dấu niêm phong toàn tệp rolling `SHA-384`.
- **Mật khẩu chuẩn OWASP (`PBKDF2-HMAC-SHA-512`, 600.000 vòng + 256-bit salt):** Bảo vệ tối đa tệp nhạy cảm trước rủi ro dò mã 12 số hoặc mạng không tin cậy; xóa sạch khóa trong RAM sau phiên.
- **Hỗ trợ TURN vượt Symmetric NAT (`/api/ice`):** Tự động lấy cấu hình STUN/TURN từ biến môi trường server-side (`TURN_URLS`, `TURN_USERNAME`, `TURN_CREDENTIAL`, hoặc Cloudflare Calls / Metered trên bản Vercel gốc).

---

## Cấu trúc thư mục / Structure

```text
sendfile/
├── LICENSE              # MIT License
├── README.md            # Hướng dẫn (VI + EN)
├── package.json         # Script chạy server Node.js (`ws`)
├── server/
│   ├── server.js        # Optional Node.js + WebSocket signaling & /api/ice
│   └── worker.js        # Optional Cloudflare Workers + Durable Objects relay
└── web/
    └── index.html       # Single-file Frontend (WebRTC P2P + Web Crypto + QR SVG nội bộ)
```

---

## Chạy nhanh / Quick Start

Yêu cầu / Requirements: **Node.js 18+**

```bash
cd sendfile
npm install
npm start
```

Mở `http://localhost:3000`. Để hỗ trợ xuyên Symmetric NAT khi tự host, cấu hình thêm `TURN_URLS`, `TURN_USERNAME`, `TURN_CREDENTIAL` trước khi chạy `npm start`.

---

## Giấy phép / License

Phát hành theo giấy phép **MIT** — xem chi tiết trong [LICENSE](./LICENSE).

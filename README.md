# SendFile

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](./LICENSE)

**Tiếng Việt:** Ứng dụng web mã nguồn mở truyền file và văn bản **trực tiếp giữa hai thiết bị (WebRTC P2P)** qua mã 12 chữ số hoặc mã QR. Chạy được ngay trên **Vercel** mà không cần server WebSocket riêng, không dùng cơ sở dữ liệu, không lưu bất kỳ byte dữ liệu nào lên máy chủ.

**English:** Open-source web app for streaming files and text **directly device-to-device (WebRTC P2P)** via a 12-digit code or QR scan. Deploys straight to **Vercel** with zero backend server, zero database, and zero server storage.

---

## Kiến trúc & Bảo mật / Architecture & Security

- **Truyền thẳng thiết bị-tới-thiết bị (WebRTC P2P DataChannel):** Toàn bộ byte của file và văn bản chạy trực tiếp giữa hai trình duyệt qua kênh mã hóa DTLS của WebRTC — không đi qua máy chủ ứng dụng, không lưu ổ cứng hay cơ sở dữ liệu.
- **Tín hiệu bắt tay ẩn danh (Zero-Knowledge Signaling):** Mã 12 chữ số được băm một chiều bằng `SHA-256` trước khi trao đổi SDP bắt tay WebRTC qua cụm signaling WSS dự phòng (hoặc `/ws` nội bộ khi tự host). Ngay khi kênh P2P mở, mọi kết nối signaling tự đóng tức thì.
- **Mã hóa đầu-cuối tùy chọn (Client-side AES-256-GCM):** Nếu đặt mật khẩu, trình duyệt tự mã hóa từng mảnh dữ liệu bằng Web Crypto API (`PBKDF2-SHA256`, 210.000 vòng lặp, `salt` và `iv` ngẫu nhiên mỗi mảnh + xác thực thứ tự mảnh `AAD`) ngay trên thiết bị.
- **Tự hủy phiên & Dọn bộ nhớ:** Chia mảnh `63 KB` (an toàn dưới ngưỡng 64 KiB của WebRTC SCTP trên mọi trình duyệt), hiển thị phần trăm và tốc độ (`MB/s`), giải phóng bộ nhớ `Blob` sau khi tải về và hủy phiên ngay khi hoàn tất hoặc đóng tab.

---

## Cấu trúc thư mục / Repository Structure

```text
├── LICENSE              # MIT License
├── README.md            # Tài liệu hướng dẫn & tổng hợp tính năng (VI + EN)
├── vercel.json          # Cấu hình deploy thẳng lên Vercel (Zero-Config Static P2P)
├── server.ts            # Optional Express + WebSocket signaling server (chạy local / LAN)
├── src/                 # Giao diện React Dark Mode tối giản + module WebRTC P2P, Crypto, QR
└── sendfile/            # Bộ mã nguồn độc lập, không cần bước build
    ├── LICENSE
    ├── README.md
    ├── package.json
    ├── server/
    │   ├── server.js    # Optional Node.js + WebSocket signaling server
    │   └── worker.js    # Optional Cloudflare Workers + Durable Objects relay
    └── web/
        └── index.html   # Single-file Frontend (WebRTC P2P + Web Crypto + QR SVG nội bộ)
```

---

## Triển khai trên Vercel (Khuyên dùng — 0 cấu hình)

1. Push repo lên GitHub và import vào **Vercel**.
2. Vercel tự động đọc `vercel.json` (`npm run build` -> `dist/`).
3. Mở link `https://<ten-du-an>.vercel.app` trên 2 thiết bị bất kỳ (Wi-Fi hoặc 4G) để truyền file/văn bản trực tiếp qua WebRTC P2P.

> Không cần cấu hình database, không cần biến môi trường, không cần máy chủ WebSocket riêng.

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

Mở `http://localhost:3000` (hỗ trợ cả chạy mạng nội bộ LAN qua `/ws` lẫn xuyên mạng qua WebRTC P2P).

### Tùy chọn Cloudflare Workers + Durable Objects

Tạo `wrangler.toml` trong `sendfile/` với binding `RELAY_ROOM` trỏ vào `server/worker.js` rồi chạy `npx wrangler deploy`. Có thể truyền `?relay=wss://<your-worker>/ws` nếu muốn ưu tiên signaling riêng.

---

## Giấy phép / License

Phát hành theo giấy phép **MIT** — xem chi tiết trong [LICENSE](./LICENSE).

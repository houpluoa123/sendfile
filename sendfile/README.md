# SendFile

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](./LICENSE)

**Tiếng Việt:** Ứng dụng web mã nguồn mở truyền file và văn bản **trực tiếp giữa hai thiết bị (WebRTC P2P)** qua mã 12 chữ số hoặc mã QR. Hoạt động ngay trên **Vercel** / static hosting mà không cần database hay lưu trữ máy chủ.

**English:** Open-source web app for streaming files and text **directly device-to-device (WebRTC P2P)** via a 12-digit code or QR scan. Runs directly on **Vercel** or any static host with zero database and zero server storage.

---

## Tính năng chính / Key Features

- **Truyền thẳng P2P (WebRTC DataChannel):** Dữ liệu file và văn bản đi trực tiếp giữa hai trình duyệt qua kênh mã hóa DTLS — không đi qua máy chủ, không lưu ổ cứng hay cơ sở dữ liệu.
- **Chạy ngay trên Vercel (Zero Backend):** Tự động bắt tay WebRTC qua cụm signaling WSS dự phòng bằng mã băm `SHA-256` của mã 12 chữ số, sau đó đóng toàn bộ kết nối signaling ngay khi kênh P2P mở.
- **Mã 12 chữ số & QR nội bộ:** Sinh bằng `crypto.getRandomValues` (`XXXX-XXXX-XXXX`), kèm mã QR vẽ bằng SVG nội bộ không phụ thuộc CDN chứa link `?code=...`.
- **Mật khẩu tùy chọn (Client-side E2EE):** Mã hóa trực tiếp trên trình duyệt bằng Web Crypto API (`AES-256-GCM` + `PBKDF2-SHA256`, `salt` và `iv` ngẫu nhiên mỗi mảnh + xác thực thứ tự mảnh `AAD`).
- **Chia mảnh & Dọn bộ nhớ:** Truyền mảnh `63 KB` ổn định trên Chrome, Firefox và Safari, hiển thị tốc độ (`MB/s`), phần trăm, và giải phóng bộ nhớ `Blob` sau khi tải về.

---

## Cấu trúc thư mục / Project Structure

```text
sendfile/
├── LICENSE              # MIT License
├── README.md            # Hướng dẫn cài đặt & triển khai (VI + EN)
├── package.json         # Script chạy optional Node.js signaling server (ws)
├── server/
│   ├── server.js        # Optional Node.js + WebSocket server (cho mạng LAN / tự host)
│   └── worker.js        # Optional Cloudflare Workers + Durable Objects
└── web/
    └── index.html       # Single-file Frontend (chạy thẳng trên Vercel / static host)
```

---

## Triển khai trên Vercel / Deploy on Vercel

Chỉ cần deploy thư mục `web/` (chứa `index.html`) lên **Vercel**, **Cloudflare Pages**, hoặc **GitHub Pages** — không cần backend, không cần database.

---

## Chạy Local (Node.js) / Local Setup

Yêu cầu / Requirements: **Node.js 18+**

```bash
cd sendfile
npm install
npm start
```

Mở `http://localhost:3000` trên hai thiết bị hoặc hai tab trình duyệt.

---

## Giấy phép / License

Phát hành theo giấy phép **MIT** — xem chi tiết trong [LICENSE](./LICENSE).

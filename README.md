# SendFile

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](./LICENSE)

**Tiếng Việt:** Ứng dụng web mã nguồn mở truyền file và văn bản trực tiếp giữa hai thiết bị qua mã 12 chữ số hoặc mã QR. Không cần đăng nhập, không cần cùng mạng Wi-Fi, không lưu dữ liệu xuống ổ cứng hay cơ sở dữ liệu máy chủ.

**English:** Open-source web app for streaming files and text directly between two devices via a 12-digit code or QR scan. No login, no same-network requirement, and zero disk or database storage on the relay server.

---

## Tính năng chính / Key Features

- **Zero-Storage RAM Relay:** Máy chủ chỉ giữ một `Map` tạm trong RAM để nối hai kết nối WebSocket theo mã 12 chữ số và chuyển tiếp trực tiếp từng mảnh dữ liệu. Phiên tự hủy ngay khi truyền xong, đóng tab hoặc hết hạn chờ.
- **Mã 12 chữ số & QR nội bộ / 12-Digit Code & Inline QR:** Sinh bằng `crypto.getRandomValues` (`XXXX-XXXX-XXXX`, kiểm tra chống trùng trên server), kèm mã QR tạo bằng SVG nội bộ không phụ thuộc CDN chứa link `?code=...`.
- **File & Text:** Gửi tệp tin bất kỳ giữ nguyên dung lượng gốc hoặc dán văn bản/liên kết để đồng bộ nhanh.
- **Mật khẩu tùy chọn (Client-side E2EE):** Mã hóa trực tiếp trên trình duyệt bằng Web Crypto API (`AES-256-GCM` + `PBKDF2-SHA256`, `salt` và `iv` ngẫu nhiên, xác thực thứ tự mảnh `AAD`). Máy chủ không biết mật khẩu hay nội dung gốc.
- **Chia mảnh 64 KB & Dọn bộ nhớ:** Truyền theo từng mảnh `64 KB` có kiểm soát lưu lượng (`chunk_ack`), hiển thị phần trăm, tốc độ (`MB/s`), và giải phóng bộ nhớ `Blob` sau khi tải xong.
- **Giao diện tối giản:** Dark Mode sạch sẽ, chỉ gồm hai tab **Gửi / Nhận** và nút đổi ngôn ngữ **VI / EN**, tối ưu thao tác trên điện thoại và máy tính.

---

## Cấu trúc thư mục / Repository Structure

```text
├── LICENSE              # MIT License
├── README.md            # Tài liệu hướng dẫn & tổng hợp tính năng (VI + EN)
├── server.ts            # Express + WebSocket Relay Server (bản live workspace)
├── src/                 # Giao diện React + các module crypto, QR, protocol và unit test
└── sendfile/            # Bộ mã nguồn mở độc lập, không cần bước build
    ├── LICENSE
    ├── README.md
    ├── package.json
    ├── server/
    │   ├── server.js    # Relay Server bằng Node.js + WebSocket (ws)
    │   └── worker.js    # Bản tùy chọn cho Cloudflare Workers + Durable Objects
    └── web/
        └── index.html   # Single-file Frontend (HTML/CSS/JS thuần)
```

---

## Cài đặt & Chạy Local / Local Setup

### Chạy bản độc lập (`sendfile/`, không cần build)

Yêu cầu: **Node.js 18+**

```bash
cd sendfile
npm install
npm start
```

Mở `http://localhost:3000` trên hai tab hoặc hai thiết bị để sử dụng.

### Chạy bản Workspace gốc

```bash
npm install
npm run dev
```

---

## Triển khai Cloudflare Workers + Durable Objects

Tạo file `wrangler.toml` trong `sendfile/`:

```toml
name = "sendfile-relay"
main = "server/worker.js"
compatibility_date = "2025-01-01"

[durable_objects]
bindings = [
  { name = "RELAY_ROOM", class_name = "RelayRoom" }
]

[[migrations]]
tag = "v1"
new_sqlite_classes = ["RelayRoom"]
```

Chạy lệnh deploy:

```bash
cd sendfile
npx wrangler deploy
```

Để trỏ `web/index.html` về Worker hoặc domain riêng, cập nhật biến `WS_URL` trong `sendfile/web/index.html` hoặc mở kèm tham số `?relay=wss://<your-domain>/ws`.

---

## Giấy phép / License

Phát hành theo giấy phép **MIT** — xem chi tiết trong [LICENSE](./LICENSE).

# SendFile

[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](./LICENSE)

**Tiếng Việt:** Ứng dụng web mã nguồn mở truyền file và văn bản trực tiếp giữa hai thiết bị qua mã 12 chữ số hoặc mã QR. Không cần đăng nhập, không cần cùng mạng Wi-Fi, không lưu dữ liệu xuống ổ cứng hay cơ sở dữ liệu máy chủ.

**English:** Open-source web app for streaming files and text directly between two devices via a 12-digit code or QR scan. No login, no same-network requirement, and zero disk or database storage on the relay server.

---

## Tính năng chính / Key Features

- **Zero-Storage RAM Relay:** Máy chủ chỉ giữ một `Map` tạm trong RAM để nối hai kết nối WebSocket theo mã 12 chữ số và chuyển tiếp trực tiếp từng mảnh dữ liệu. Phiên tự hủy ngay khi truyền xong, đóng tab hoặc hết hạn chờ.
  *(The server only holds an in-memory `Map` linking sender and receiver WebSockets by 12-digit code. Sessions self-destruct on completion, disconnect, or timeout.)*
- **Mã 12 chữ số & QR nội bộ / 12-Digit Code & Inline QR:** Sinh bằng `crypto.getRandomValues` (định dạng `XXXX-XXXX-XXXX`, kiểm tra chống trùng trên server), đi kèm mã QR tạo bằng SVG nội bộ không phụ thuộc CDN chứa link `?code=...`.
- **File & Text:** Gửi tệp tin bất kỳ giữ nguyên dung lượng gốc hoặc đồng bộ nhanh văn bản/liên kết.
- **Mật khẩu tùy chọn (Client-side E2EE):** Mã hóa trực tiếp trên trình duyệt bằng Web Crypto API (`AES-256-GCM` + `PBKDF2-SHA256`, `salt` và `iv` ngẫu nhiên, xác thực thứ tự mảnh `AAD`). Máy chủ không biết mật khẩu hay nội dung gốc.
- **Chia mảnh 64 KB & Dọn bộ nhớ:** Truyền theo từng mảnh `64 KB` có kiểm soát lưu lượng (`chunk_ack`), hiển thị phần trăm, tốc độ (`MB/s`), và giải phóng bộ nhớ `Blob` sau khi tải xong.

---

## Cấu trúc thư mục / Project Structure

```text
sendfile/
├── LICENSE              # MIT License
├── README.md            # Hướng dẫn cài đặt & triển khai (VI + EN)
├── package.json         # Script chạy Node.js Relay Server (ws)
├── server/
│   ├── server.js        # Zero-Storage Relay Server (Node.js + WebSocket)
│   └── worker.js        # Bản tùy chọn cho Cloudflare Workers + Durable Objects
└── web/
    └── index.html       # Single-file Frontend (HTML/CSS/JS thuần, không cần build)
```

---

## Cài đặt & Chạy Local / Local Setup

Yêu cầu / Requirements: **Node.js 18+**

```bash
cd sendfile
npm install
npm start
```

Mở `http://localhost:3000` trên hai tab trình duyệt hoặc hai thiết bị để bắt đầu gửi và nhận.

> **Lưu ý về HTTPS / Note on HTTPS:** Trình duyệt chỉ cho phép Web Crypto API (tính năng đặt mật khẩu) trên `localhost` hoặc qua `HTTPS`. Khi triển khai lên tên miền thật, hãy đặt server sau reverse proxy có TLS (Nginx, Caddy hoặc Cloudflare).

### Biến môi trường tùy chọn / Optional Environment Variables

| Biến / Variable | Mặc định / Default | Mô tả / Description |
| :--- | :--- | :--- |
| `PORT` | `3000` | Cổng HTTP & WebSocket |
| `HOST` | `0.0.0.0` | Địa chỉ lắng nghe |
| `WAITING_TIMEOUT_MS` | `600000` | Tự hủy phiên chờ sau 10 phút |
| `TRANSFER_IDLE_TIMEOUT_MS` | `120000` | Tự hủy phiên treo khi truyền sau 2 phút |
| `MAX_SESSIONS` | `5000` | Số phiên đồng thời tối đa trong RAM |

---

## Triển khai trên Cloudflare Workers + Durable Objects

1. Tạo file `wrangler.toml` trong thư mục `sendfile/`:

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

2. Triển khai Worker:

```bash
npx wrangler deploy
```

3. Kết nối `web/index.html` tới Worker (hoặc domain riêng của bạn):
   - Cách 1: Chỉnh hằng số `WS_URL` trong `web/index.html` thành `wss://sendfile-relay.<account>.workers.dev/ws`.
   - Cách 2: Truyền trực tiếp qua query string: `?relay=wss://sendfile-relay.<account>.workers.dev/ws`.

---

## Giấy phép / License

Phát hành theo giấy phép **MIT** — xem chi tiết trong [LICENSE](./LICENSE).

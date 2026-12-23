<<<<<<< HEAD
# MitM IDPS v2.0 — Hệ thống Phát hiện & Ngăn chặn Tấn công Man-in-the-Middle Đa tầng


# MitM IDPS v2.0 — Hệ thống Phát hiện & Ngăn chặn Tấn công Man-in-the-Middle Mô Phỏng
>>>>>>> 05a3a1d8ef4d9fbcbf8d7875f3f73b431d94f205
[![Docker Compose](https://img.shields.io/badge/Docker-Compose%20v2-2496ED?logo=docker&logoColor=white)](./docker-compose.yml)
[![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](./idps/main.py)
[![FastAPI](https://img.shields.io/badge/FastAPI-REST%20%2B%20WebSocket-009688?logo=fastapi&logoColor=white)](./idps/api.py)
[![React](https://img.shields.io/badge/React-18%20%2B%20Vite%20%2B%20Tailwind-61DAFB?logo=react&logoColor=black)](./frontend-react/package.json)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)](./idps/storage.py)

Hệ thống **MitM IDPS (Intrusion Detection & Prevention System)** chạy trên cụm Docker cô lập đóng vai trò **Inline Gateway**, giúp giám sát lưu lượng mạng nội bộ theo thời gian thực, phát hiện chuỗi tấn công **Man-in-the-Middle (MitM)** đa tầng (L2/L3/L4/L7), tự động cô lập địa chỉ MAC qua `iptables`, lưu chứng cứ gói tin PCAP và cung cấp bảng điều khiển SOC trực quan.

---

> **Video Demo hệ thống:** [Xem trực tiếp trên GitHub (docs/videos/demo.mp4)](https://github.com/kairinavt/mitm-idps-v2/blob/main/docs/videos/demo.mp4) | [Tải xuống (.mp4 — 29,8 MB)](https://github.com/kairinavt/mitm-idps-v2/raw/main/docs/videos/demo.mp4)
---

## Mục lục

- [1. Tính năng nổi bật](#1-tính-năng-nổi-bật)
- [2. Kiến trúc hệ thống & Topology mạng](#2-kiến-trúc-hệ-thống--topology-mạng)
- [3. Yêu cầu hệ thống](#3-yêu-cầu-hệ-thống)
- [4. Cài đặt & Khởi chạy nhanh](#4-cài-đặt--khởi-chạy-nhanh)
- [5. Tài khoản RBAC mặc định](#5-tài-khoản-rbac-mặc-định)
- [6. Hướng dẫn sử dụng Dashboard SOC (9 Tab)](#6-hướng-dẫn-sử-dụng-dashboard-soc-9-tab)
- [7. Hướng dẫn Phát lại PCAP ngoại tuyến (Streaming Replay)](#7-hướng-dẫn-phát-lại-pcap-ngoại-tuyến-streaming-replay)
- [8. Biến môi trường cấu hình](#8-biến-môi-trường-cấu-hình)
- [9. Kiểm thử & Mô phỏng lưu lượng](#9-kiểm-thử--mô-phỏng-lưu-lượng)
- [10. Cấu trúc thư mục & API chính](#10-cấu-trúc-thư-mục--api-chính)
- [11. Xử lý sự cố thường gặp](#11-xử-lý-sự-cố-thường-gặp)
- [12. Lưu ý an toàn (Lab Disclaimer)](#12-lưu-ý-an-toàn-lab-disclaimer)

---

## 1. Tính năng nổi bật

- **Phát hiện đa tầng (4 Detectors — 8 loại cảnh báo):**
  - **Tầng 2 — ARP (`idps/detector.py`):** `ARP_IP_MAC_MISMATCH`, `ARP_HEADER_INCONSISTENCY`, `ARP_RATE_ANOMALY`.
  - **Tầng 3/4/LAN (`idps/lan_detector.py`):** `DHCP_ROGUE_SERVER`, `ICMP_REDIRECT`, `HTTP_DOWNGRADE` (SSL Strip).
  - **Tầng 7 — DNS (`idps/dns_detector.py`):** `DNS_SPOOF` (kiểm tra Baseline + xung đột Transaction ID).
  - **Tầng 7 — TLS (`idps/tls_detector.py`):** `CERT_MISMATCH` (trích xuất SNI từ `ClientHello`, ghép phân đoạn TCP gói `Certificate`, đối chiếu `SHA-256` với `baseline.json`).
- **Phòng thủ chủ động hai tầng (Hybrid Tiered IDS / IPS):**
  - Chế độ **IDS** chỉ ghi nhật ký và cảnh báo; chế độ **IPS** phân tách hai tầng xử lý để chống khóa nhầm người dùng:
    - **Luật chính xác tuyệt đối** (`ARP_*`, `DNS_SPOOF`, `CERT_MISMATCH`, `DHCP_ROGUE_SERVER`, `ICMP_REDIRECT`, `HTTP_DOWNGRADE`) hoặc **tấn công phối hợp đa giai đoạn**: tự động chèn rule `iptables DROP` chặn vĩnh viễn ngay lập tức.
    - **Cảnh báo Hành vi & Học máy đơn lẻ** (`ML_RF_CLASSIFICATION`, `ML_ISOLATION_ANOMALY`, `TRAFFIC_ZSCORE_ANOMALY`, `ENTROPY_*`): chỉ cảnh báo + cộng điểm rủi ro (`ALERT_ONLY`) khi điểm `< 90`; tự động **cô lập tạm thời `300s`** khi điểm tin cậy `>= 90`.
  - Cơ chế **Self-Lockout Protection (`ProtectedMacError`)**: không bao giờ tự chặn MAC của Gateway hoặc thiết bị nằm trong `trusted_hosts`.
- **Phát lại PCAP dạng luồng (Streaming PCAP Replay — tới 200 MB):**
  - Upload nhị phân dạng luồng (`application/octet-stream` / `multipart/form-data`) ra file tạm và đọc từng gói tin tuần tự bằng `scapy.utils.PcapReader` tốn **O(1) RAM**.
  - Chạy tác vụ nền qua `PcapReplayJobManager`, theo dõi tiến độ trực tiếp và hỗ trợ **Hủy (Cancel)** giữa chừng.
- **Điều tra chứng cứ & Quy trình SOC:**
  - Lưu gói tin vi phạm theo từng cảnh báo/MAC (`idps/pcap_store.py`), xem **Hexdump + giải mã tầng giao thức** ngay trên web hoặc tải file `.pcap`.
  - Hệ thống **Ticket & Trò chuyện SOC**, nhóm chat phòng ban, xuất báo cáo sự cố (`Markdown` / `JSON` / `CSV`) và thông báo Webhook.
- **Bảo mật & Lưu trữ:**
  - Xác thực HMAC-SHA256 Bearer token, mật khẩu băm PBKDF2 (100.000 vòng), phân quyền RBAC chi tiết 3 vai trò (`ADMIN`, `ANALYST`, `VIEWER`) + 8 cờ quyền.
  - Hỗ trợ **PostgreSQL 16** làm cơ sở dữ liệu chính trong Docker Compose (và SQLite cho test nội bộ).

---

## 2. Kiến trúc hệ thống & Topology mạng

```text
[Network Traffic (br-mitm / 10.10.0.0/24)]
         │
         ▼
1. Sensor Layer        (Scapy sniff store=False trên luồng nền riêng)
         │
         ▼
2. Detection Engine    (ARP / DNS / TLS / LAN + Correlation + Risk Scoring)
         │
         ├───► 3. Prevention Engine (iptables MAC DROP + TTL — chế độ IPS)
         │
         ▼
4. Backend & Storage   (FastAPI + WebSocket + PcapEvidenceStore + PostgreSQL 16)
         │
         ▼
5. React SOC Dashboard (9 Tabs, Song ngữ EN/VI, Dark/Light Mode)
```

| Container | Hostname | IP cố định | MAC cố định | Vai trò |
|---|---|---|---|---|
| `mitm_idps` | `idps-monitor` | `10.10.0.30` | `02:42:0a:0a:00:30` | Inline Gateway, chạy Sniffer, Detectors, `iptables`, API `:8000` |
| `mitm_victim` | `victim` | `10.10.0.10` | `02:42:0a:0a:00:10` | Máy trạm mẫu (`default route via 10.10.0.30`) tạo lưu lượng sạch |
| `mitm_attacker` | `attacker` | `10.10.0.20` | `02:42:0a:0a:00:20` | Nút kiểm thử trong mạng cô lập `br-mitm` |
| `mitm_postgres` | `mitm-postgres` | *(mạng `idps_backend`)* | — | Cơ sở dữ liệu PostgreSQL 16 (bind `127.0.0.1:5433:5432`) |

---

## 3. Yêu cầu hệ thống

- **Docker Desktop** (Windows/macOS) hoặc **Docker Engine + Docker Compose v2** (Linux).
- Trình duyệt web hiện đại (Chrome, Edge, Firefox) để truy cập Dashboard tại `http://localhost:8000`.
- *(Không bắt buộc cài Python hay Node.js trên máy host khi chạy qua Docker Compose; thư mục `frontend/dist` đã được build sẵn để chạy ngay và tự động build lại khi rebuild Docker).*

---

## 4. Cài đặt & Khởi chạy nhanh

```bash
# 1. Tải mã nguồn về máy
git clone https://github.com/kairinavt/mitm-idps-v2.git
cd mitm-idps-v2

# 2. (Linux/macOS) Cấp quyền thực thi cho entrypoint
chmod +x docker/idps-entrypoint.sh

# 3. Build và khởi chạy toàn bộ cụm 4 container
docker compose up -d --build

# 4. Kiểm tra trạng thái các container
docker compose ps
```

Sau khi `mitm_postgres` ở trạng thái **Healthy** và `mitm_idps` đang chạy:
- Mở trình duyệt truy cập: **`http://localhost:8000`**
- Kiểm tra nhanh API sức khỏe / job PCAP:
  ```bash
  curl http://localhost:8000/api/pcap/replay/jobs
  ```
- Dừng hệ thống khi không sử dụng:
  ```bash
  docker compose down
  ```

---

## 5. Tài khoản RBAC mặc định

Mặc định `docker-compose.yml` bật `IDPS_RBAC_ENFORCE=1` và tạo sẵn 3 tài khoản (có thể đổi qua biến môi trường `IDPS_USERS_JSON` hoặc đổi mật khẩu ngay trong giao diện):

| Tên đăng nhập | Mật khẩu | Vai trò (`Role`) | Quyền chính |
|---|---|---|---|
| `admin` | `admin123` | `ADMIN` | Toàn quyền: cấu hình Firewall/Baseline, phát lại PCAP, quản lý Ticket, quản lý người dùng & nhóm chat |
| `analyst` | `analyst123` | `ANALYST` | Phát lại PCAP, xử lý cảnh báo (`Resolve`), tạo/cập nhật Ticket, chat SOC |
| `viewer` | `viewer123` | `VIEWER` | Xem Dashboard, xem chi tiết gói tin/PCAP, xuất nhật ký, sửa hồ sơ cá nhân |

---

## 6. Hướng dẫn sử dụng Dashboard SOC (9 Tab)

Sau khi mở `http://localhost:8000`, bấm nút **Đăng nhập (RBAC)** / **Sign In (RBAC)** ở thanh banner trên cùng để đăng nhập (`admin` / `admin123` nếu muốn thao tác đầy đủ), sau đó sử dụng các tab bên thanh điều hướng trái:

1. **Tổng quan Trực tiếp (`Live Overview`):**
   - Quan sát trạng thái mạng 3 mức: **AN TOÀN (`SAFE`)**, **NGHI NGỜ (`SUSPICIOUS`)**, **NGHIÊM TRỌNG (`CRITICAL`)**.
   - Xem chỉ số gói tin/giây (ARP/DNS/TLS), số MAC đang bị chặn, biểu đồ thời gian thực và nút **Đánh dấu An toàn (`Mark Safe`)** trên banner.
2. **Luồng Cảnh báo (`Live Alert Feed`):**
   - Nhận cảnh báo real-time qua WebSocket; lọc theo từ khóa hoặc mức độ (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
   - Thanh **Phát lại PCAP ngoại tuyến**: chọn tùy chọn `Giữ mốc thời gian gốc`, tốc độ demo (`0ms`, `250ms/gói`, `500ms/gói`), rồi bấm **Phát lại PCAP (.pcap/.pcapng)** để tải file thật lên tới **200 MB** kèm nút **Hủy** tiến độ.
   - Trên từng dòng cảnh báo: bấm **Soi gói tin** để mở ngăn kéo Hexdump + cấu trúc từng tầng giao thức, bấm **PCAP** để tải gói tin vi phạm, hoặc **Chặn nhanh MAC / Tin cậy / Tạo Ticket**.
3. **Quản lý Ticket (`Ticket Management`):**
   - Quản lý sự cố dạng **Bảng (Table)** hoặc **Kanban**, gán mức ưu tiên (`P1`–`P4`), người phụ trách, cập nhật trạng thái (`OPEN` → `INVESTIGATING` → `CONTAINED` → `CLOSED`) hoặc thao tác hàng loạt.
4. **Ticket & Trò chuyện SOC (`Tickets & SOC Chat`):**
   - Phòng thảo luận điều tra theo từng kẻ tấn công (MAC), tải PCAP tổng hợp của attacker và xuất báo cáo sự cố định dạng **Markdown** hoặc **JSON**.
5. **Phòng thủ & Cấu hình (`Defense & Baseline`):**
   - Chuyển nhanh giữa chế độ **IDS** và **IPS**.
   - Xem/gỡ chặn các MAC trong `iptables`, chặn thủ công một MAC (kèm TTL tùy chọn), xem danh sách thiết bị phát hiện được (`Discovered Hosts`) và thêm vào vùng tin cậy (`Trust`), hoặc chỉnh sửa trực tiếp `baseline.json` & cấu hình Webhook.
6. **Nhật ký Sự cố (`Incident Logs`):**
   - Tra cứu lịch sử cảnh báo và Audit Log (mọi thao tác đăng nhập, chặn MAC, đổi mode, replay PCAP), xuất dữ liệu ra file **CSV** hoặc **JSON**.
7. **Cài đặt Quản trị (`Admin Settings`):** *(chỉ `ADMIN`)*
   - Tạo/xóa tài khoản thành viên, bật/tắt 8 quyền chi tiết từng người dùng (hoặc mute chat) và quản lý các nhóm chat nội bộ.
8. **Cài đặt Hồ sơ (`Profile Settings`):**
   - Tự đổi tên hiển thị, chức danh, email, tiểu sử, màu sắc, ảnh đại diện (upload ảnh PNG/JPEG/WebP/GIF hoặc chọn 6 icon SOC có sẵn) và đổi mật khẩu.
9. **Tài liệu Đặc tả (`Specification`):**
   - Tài liệu kiến trúc nội bộ tích hợp sẵn bộ lọc tìm kiếm và tạo báo cáo Markdown nhanh (hỗ trợ chuyển đổi **EN ↔ VI** và **Sáng ↔ Tối** ở góc trên).

---

## 7. Hướng dẫn Phát lại PCAP ngoại tuyến (Streaming Replay)

Hệ thống hỗ trợ đưa file `.pcap` / `.pcapng` / `.cap` (tối đa mặc định **200 MB** và **200.000 gói**) đi qua đúng 4 bộ phát hiện và IPS như gói tin mạng thật.

### Cách 1: Qua giao diện Web
Mở tab **Luồng Cảnh báo (`Live Alert Feed`)** → bấm **Phát lại PCAP (.pcap/.pcapng)** → chọn file PCAP (ví dụ `pcaps/arp-storm.pcap`).

### Cách 2: Qua PowerShell / CMD trên Windows
```powershell
# Chạy bằng PowerShell script (mặc định dùng tài khoản admin/admin123)
.\replay-pcap.ps1 .\pcaps\arp-storm.pcap -PaceMs 250

# Hoặc dùng file .cmd ngắn gọn với tài khoản analyst
.\replay-pcap.cmd .\pcaps\arp-storm.pcap -Username analyst -Password analyst123
```

### Cách 3: Qua CLI Python trong container `mitm_idps`
```bash
# Gửi luồng PCAP tới API đang chạy (streaming upload + poll tiến độ)
docker exec mitm_idps python3 /app/replay_pcap.py /app/pcaps/arp-storm.pcap --pace-ms 250

# Hoặc phân tích ngoại tuyến hoàn toàn trong process riêng (không đụng iptables/DB thật)
docker exec mitm_idps python3 /app/replay_pcap.py /app/pcaps/arp-storm.pcap --offline --json
```
*(Nếu chạy file từ thư mục `pcaps/` ở máy host, lưu ý copy file vào container hoặc mount volume; mặc định trong container `mitm_idps` chỉ mount `./idps:/app` và `./frontend:/frontend`.)*

### Cách 4: Gọi trực tiếp REST API Streaming
```bash
# 1. Lấy Bearer token
TOKEN=$(curl -s -X POST http://localhost:8000/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst","password":"analyst123"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

# 2. Upload binary stream (nhận HTTP 202 kèm job_id)
curl -X POST "http://localhost:8000/api/pcap/replay/upload?filename=arp-storm.pcap&pace_ms=0" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @./pcaps/arp-storm.pcap

# 3. Theo dõi tiến độ hoặc hủy job
curl http://localhost:8000/api/pcap/replay/jobs/<job_id>
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/pcap/replay/jobs/<job_id>/cancel
```
*(Endpoint cũ `POST /api/pcap/replay` dùng JSON Base64 tối đa 10 MB vẫn được giữ nguyên để tương thích ngược.)*

---

## 8. Biến môi trường cấu hình

| Biến môi trường | Mặc định | Mô tả |
|---|---|---|
| `AUTO_START_IDPS` | `1` (Compose) / `0` | Đặt `1` để tự khởi chạy dịch vụ lab nội bộ (`lab_services.py`) và tiến trình Sniffer + FastAPI |
| `IDPS_RBAC_ENFORCE` | `1` (Compose) / `0` | Bật/tắt bắt buộc xác thực Bearer token trên các API ghi/điều khiển |
| `IDPS_RBAC_STRICT_READS` | `0` | Đặt `1` nếu muốn cả API đọc (`GET`) và WebSocket cũng yêu cầu đăng nhập |
| `DATABASE_URL` | *(PostgreSQL trong Compose)* | Chuỗi kết nối PostgreSQL; nếu để trống sẽ dùng SQLite tại `idps/idps.db` |
| `IDPS_MAX_PCAP_UPLOAD_MB` | `200` | Giới hạn dung lượng file PCAP upload streaming tối đa (tối thiểu `10` MB) |
| `IDPS_MAX_PCAP_STREAM_PACKETS` | `200000` | Số gói tin tối đa xử lý trong một job streaming PCAP |
| `IDPS_ML_AUTO_BLOCK_SCORE` | `90` | Ngưỡng điểm rủi ro tối thiểu để cảnh báo ML đơn lẻ kích hoạt cô lập tạm thời trong chế độ IPS |
| `IDPS_ML_QUARANTINE_TTL` | `300` | Thời hạn (giây) tự động gỡ chặn cho MAC bị cô lập bởi cảnh báo ML độ tin cậy cao |
| `IDPS_AUTH_SECRET` | *(tự sinh & lưu DB)* | Khóa bí mật ký token HMAC-SHA256 |
| `IDPS_USERS_JSON` | *(seed `admin`/`analyst`/`viewer`)* | JSON khởi tạo danh sách tài khoản tùy chỉnh |

---

## 9. Kiểm thử & Mô phỏng lưu lượng

```bash
# 1. Chạy toàn bộ 57 unit & integration tests của Backend
docker exec -e IDPS_RBAC_ENFORCE=0 mitm_idps python3 -m unittest discover -s /app -p "test_*.py" -v

# 2. Chạy toàn bộ 12 test giao diện Frontend (Vitest) + kiểm tra build production
docker run --rm -v "${PWD}:/workspace" -w /workspace/frontend-react node:20-alpine sh -c "npm install --no-audit --no-fund && npm test && npm run build"

# 3. Phát lưu lượng sạch DNS/TLS định kỳ từ mitm_victim để test trạng thái bình thường
docker exec -it mitm_victim python3 /victim/traffic.py --interval 2

# 4. Kiểm tra định tuyến trên Victim và luật iptables trên IDPS
docker exec mitm_victim ip route
docker exec mitm_idps iptables -L FORWARD -n -v
```

---

## 10. Cấu trúc thư mục & API chính

```text
mitm-idps-v2/
├── README.md                     # Tài liệu & hướng dẫn sử dụng dự án
├── docker-compose.yml            # Định nghĩa 4 container (idps, victim, attacker, postgres)
├── replay-pcap.ps1 / .cmd        # Công cụ replay PCAP streaming trên Windows
├── docker/
│   ├── Dockerfile.nettools       # Multi-stage Node 20 (build React) + Python 3.11 + Scapy/iptables
│   └── idps-entrypoint.sh        # Thiết lập ip_forward, tắt ICMP redirect, NAT MASQUERADE
├── idps/
│   ├── main.py                   # Entrypoint chạy song song Scapy Sniffer & FastAPI/Uvicorn
│   ├── api.py                    # REST API, WebSocket broadcaster, PcapReplayJobManager
│   ├── engine.py                 # Bộ điều phối IDPSEngine, 4 Detectors, correlation & PCAP streaming
│   ├── detector.py               # ARPDetector (L2)
│   ├── dns_detector.py           # DNSDetector (L7 DNS)
│   ├── tls_detector.py           # TLSDetector (L7 TLS SNI + TCP reassembly + SHA-256)
│   ├── lan_detector.py           # LANMitMDetector (DHCP rogue, ICMP redirect, HTTP downgrade)
│   ├── firewall.py               # FirewallManager (iptables MAC DROP + Self-Lockout Protection)
│   ├── auth.py                   # Xác thực HMAC-SHA256 & phân quyền RBAC 8 cờ
│   ├── storage.py                # Lưu trữ PostgreSQL 16 / SQLite (11 bảng)
│   ├── pcap_store.py             # Lưu bằng chứng PCAP theo alert/MAC + decode hexdump
│   ├── replay_pcap.py            # CLI phát lại PCAP (hỗ trợ streaming & --offline)
│   ├── notifier.py               # Gửi cảnh báo Webhook
│   ├── lab_services.py           # Dịch vụ DNS/HTTPS nội bộ phục vụ lab
│   ├── migrate_sqlite_to_pg.py   # Công cụ chuyển dữ liệu SQLite sang PostgreSQL
│   ├── baseline.json             # Baseline mẫu (trusted_hosts, trusted_dns, trusted_tls_certs)
│   └── test_*.py                 # Bộ kiểm thử unit & integration (45 test)
├── frontend-react/               # Mã nguồn React 18 + Vite + Tailwind + Recharts + Vitest
├── frontend/dist/                # Bản build tĩnh được mount trực tiếp vào container IDPS
├── victim/traffic.py             # Script sinh lưu lượng sạch từ máy nạn nhân
├── attacker/README.md            # Hướng dẫn kịch bản demo & replay trong mạng lab cô lập
├── pcaps/arp-storm.pcap          # File PCAP mẫu phục vụ thử nghiệm phát lại
└── docs/figures/                 # Sơ đồ kiến trúc & lưu đồ kỹ thuật
```

### Tóm tắt Endpoint chính (`http://localhost:8000`)

| Nhóm | Method & Đường dẫn | Chức năng |
|---|---|---|
| Trạng thái & Chế độ | `GET /api/status`, `POST /api/mode` | Xem chỉ số hệ thống & chuyển chế độ `IDS` / `IPS` |
| Cảnh báo & Chứng cứ | `GET /api/alerts`, `POST /api/alerts/{id}/resolve`, `GET /api/alerts/{id}/packet`, `GET /api/alerts/{id}/pcap` | Lọc cảnh báo, xử lý cảnh báo, xem Hexdump & tải file PCAP |
| Phát lại PCAP | `POST /api/pcap/replay/upload`, `GET /api/pcap/replay/jobs`, `GET /api/pcap/replay/jobs/{job_id}`, `POST /api/pcap/replay/jobs/{job_id}/cancel` | Upload PCAP dạng luồng (200 MB), theo dõi/hủy tác vụ nền |
| Tường lửa & Baseline | `GET /api/firewall/blocked`, `POST /api/firewall/block`, `DELETE /api/firewall/block/{mac}`, `GET`/`PUT /api/baseline`, `GET /api/hosts`, `POST /api/hosts/trust` | Quản lý chặn MAC `iptables`, tin cậy host & cập nhật baseline |
| SOC Ticket & Chat | `GET`/`POST /api/tickets`, `PATCH /api/tickets/{id}`, `GET`/`POST /api/tickets/{id}/messages`, `GET /api/tickets/{id}/report` | Điều phối sự cố SOC, chat theo attacker & xuất báo cáo |
| Quản trị & Nhật ký | `POST /api/auth/login`, `GET /api/auth/me`, `GET`/`POST /api/auth/users`, `GET /api/audit`, `GET /api/export?format=csv\|json` | Đăng nhập RBAC, quản lý thành viên, Audit Log & xuất dữ liệu |
| Thời gian thực | `WS /ws/alerts` | Đẩy trực tiếp sự kiện `alert`, `status`, `metrics`, `pcap_job`, chat |

---

## 11. Xử lý sự cố thường gặp

- **Không kết nối được Docker daemon trên Windows:** Hãy mở **Docker Desktop** và đợi trạng thái *Engine running* rồi chạy lại `docker compose up -d --build`.
- **Upload file PCAP > 10 MB báo lỗi ở bản cũ:** Kiểm tra container đã được rebuild chưa (`docker compose up -d --build`) và đảm bảo gọi đúng nút trên giao diện mới hoặc endpoint `/api/pcap/replay/upload`.
- **Chạy test `unittest` bị lỗi `401 Unauthorized`:** Nhớ truyền `-e IDPS_RBAC_ENFORCE=0` khi chạy `unittest discover` (vì container Compose mặc định bật `IDPS_RBAC_ENFORCE=1`, còn một số test legacy không gửi Bearer token).
- **Cổng `8000` hoặc `5433` đã bị chiếm:** Kiểm tra và dừng dịch vụ đang dùng cổng hoặc chỉnh ánh xạ cổng trong `docker-compose.yml`.

---

## 12. Lưu ý an toàn (Lab Disclaimer)

Dự án được xây dựng phục vụ mục đích **nghiên cứu, học tập và kiểm thử phòng thủ trong mạng lab Docker cô lập (`br-mitm` `10.10.0.0/24`)**. Không triển khai các kịch bản mô phỏng tấn công vào hệ thống mạng sản xuất hoặc mạng không thuộc quyền quản lý của bạn.

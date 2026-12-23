# Lệnh Demo Nhanh — MitM IDPS v2.0 (Copy-Paste lúc diễn)

> Mở Dashboard trước: `http://localhost:8000` | Đăng nhập: `admin` / `admin123` | Chế độ: **`IPS`**  
> MAC nạn nhân: `02:42:0a:0a:00:10` (`.10`) | MAC tấn công: `02:42:0a:0a:00:20` (`.20`) | MAC Gateway IDPS: `02:42:0a:0a:00:30` (`.30`)

---

## 0. Chuẩn bị trước khi lên bục (kiểm tra sạch)

```powershell
# Khởi động cụm 4 container (nếu chưa chạy)
docker compose up -d --build

# Kiểm tra trạng thái (mitm_postgres phải healthy)
docker compose ps

# Xem rule iptables hiện tại (đảm bảo chưa bị chặn sẵn từ lần tập trước)
docker exec mitm_idps iptables -L FORWARD -n -v
```

---

## 1. Bước 1 — Tạo lưu lượng SẠCH (Baseline)

> Mở tab **Tổng quan trực tiếp (`Live Overview`)** → trạng thái **SAFE**

```powershell
docker exec mitm_victim python3 /victim/traffic.py --interval 2
```

*(Giữ cửa sổ Terminal 1 chạy lệnh này; mở Terminal 2 để gõ Bước 2.)*

---

## 2. Bước 2 — Bắn tấn công đa giai đoạn & Tự chặn

> Mở tab **Luồng cảnh báo (`Live Alert Feed`)** → chờ cảnh báo **CRITICAL** → mở **Phòng thủ & Cấu hình (`Defense & Baseline`)**

```powershell
# Lệnh chính: bắn multistage (ARP Spoof + DNS Spoof + HTTP Downgrade, cách nhau 0.5s)
docker exec mitm_attacker python3 /attacker/simulate_lab_attacks.py --scenario multistage
```

```powershell
# Chứng minh rule DROP đã được chèn thật dưới OS (iptables)
docker exec mitm_idps iptables -L FORWARD -n -v
```

### Kịch bản tấn công lẻ (nếu hội đồng yêu cầu thử thêm)

```powershell
# Giả mạo ARP đơn lẻ
docker exec mitm_attacker python3 /attacker/simulate_lab_attacks.py --scenario arp-spoof

# Bão ARP (ARP Flood / Scan)
docker exec mitm_attacker python3 /attacker/simulate_lab_attacks.py --scenario arp-storm

# Giả mạo DNS
docker exec mitm_attacker python3 /attacker/simulate_lab_attacks.py --scenario dns-spoof

# Rogue DHCP / ICMP Redirect / HTTP Downgrade
docker exec mitm_attacker python3 /attacker/simulate_lab_attacks.py --scenario dhcp-rogue
docker exec mitm_attacker python3 /attacker/simulate_lab_attacks.py --scenario icmp-redirect
docker exec mitm_attacker python3 /attacker/simulate_lab_attacks.py --scenario http-downgrade
```

---

## 3. Dự phòng Replay PCAP (nếu demo live trục trặc)

> Dùng `.cmd` (không dùng `.ps1` vì máy Windows đang chặn Execution Policy cho script PowerShell).

```powershell
# Replay demo multistage (nhảy từng gói 250ms cho dễ nhìn trên dashboard)
.\replay-pcap.cmd .\attacker\demo_multistage.pcap -PaceMs 250

# Hoặc replay bão ARP mẫu
.\replay-pcap.cmd .\pcaps\arp-storm.pcap -PaceMs 250
```

> Hoặc bấm trực tiếp trên giao diện: **Live Alert Feed** → chọn tốc độ `250ms/gói` → **Phát lại PCAP (.pcap/.pcapng)** → chọn `e:\Project\attacker\demo_multistage.pcap`.

---

## 4. Bước 3 & 4 — Thao tác nhanh trên Web Dashboard

- **Soi bằng chứng:** Live Alert Feed → **Soi gói tin** (xem Hexdump + tải `.pcap`).
- **Quy trình SOC:** Bấm **Tạo Ticket** → mở **Ticket & Trò chuyện SOC** → xuất báo cáo **Markdown / JSON**.
- **Chống tự khóa:** Phòng thủ & Cấu hình → thử chặn MAC Gateway `02:42:0a:0a:00:30` → báo lỗi `ProtectedMacError`.
- **Khôi phục sạch sau demo:** Gỡ chặn `02:42:0a:0a:00:20` → bấm **Đánh dấu An toàn (`Mark Safe`)**.

---

## 5. Kiểm tra bổ sung (nếu hội đồng hỏi test / DB / định tuyến)

```powershell
# Xác nhận victim đang định tuyến qua gateway IDPS 10.10.0.30
docker exec mitm_victim ip route

# Xác nhận toàn bộ iptables cả 2 chain INPUT và FORWARD
docker exec mitm_idps iptables -L INPUT -n -v; docker exec mitm_idps iptables -L FORWARD -n -v

# Chạy toàn bộ unit & integration test Backend
docker exec -e IDPS_RBAC_ENFORCE=0 mitm_idps python3 -m unittest discover -s /app -p "test_*.py" -v
```

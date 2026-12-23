# Hạn chế hiện tại & Hướng khắc phục — MitM IDPS v2.0

Tài liệu này tổng hợp các mặt hạn chế thực tế của hệ thống **MitM IDPS v2.0** (cả phần **mô phỏng tấn công** lẫn **phát hiện, phòng chống và đánh giá ML**) cùng lộ trình khắc phục cụ thể để nâng cấp cho đồ án và môi trường lab.

---

## 1. Hạn chế về mô phỏng tấn công thực tế (Live Attack Simulation)

### Hiện trạng
- Thư mục [`attacker/`](../attacker/README.md) hiện chỉ có tài liệu hướng dẫn phát lại file PCAP ngoại tuyến (`replay-pcap.cmd` / `replay_pcap.py`), **chưa có kịch bản tấn công chạy thật** từ container `mitm_attacker` (`10.10.0.20`) nhắm vào `mitm_victim` (`10.10.0.10`) và gateway `mitm_idps` (`10.10.0.30`).
- Hệ thống mới chứng minh khả năng xử lý gói tin từ file `.pcap` có sẵn chứ chưa cho thấy luồng nạn nhân bị đánh chặn trực tiếp (bảng ARP bị đầu độc, lưu lượng HTTP/DNS bị chuyển hướng qua attacker, rồi IDPS tự động cắt luồng).

### Cách khắc phục
Bổ sung các script Scapy chạy trực tiếp bên trong `mitm_attacker` (container đã cài sẵn `scapy`, `iproute2`, `iptables`):
1. **`attacker/arp_spoof.py`**: Gửi cặp gói ARP Reply giả mạo tới `10.10.0.10` (mạo danh gateway `10.10.0.30`) và tới `10.10.0.30` (mạo danh victim), bật `net.ipv4.ip_forward=1` để đứng giữa chuyển tiếp gói tin thật, và tự gửi ARP khôi phục khi dừng (`Ctrl+C`).
2. **`attacker/dns_spoof.py`**: Nghe truy vấn UDP/53 khi đang MitM và trả DNS Reply giả mạo IP đích.
3. **`attacker/rogue_dhcp.py` & `attacker/icmp_redirect.py`**: Phát `DHCP Offer` giả hoặc gói `ICMP Redirect (type=5)` để kiểm thử [`lan_detector.py`](../idps/lan_detector.py).
4. **`attacker/ssl_strip.py` / Rogue TLS**: Chặn chuyển hướng HTTPS xuống HTTP (`HTTP_DOWNGRADE`) hoặc dựng chứng chỉ tự ký giả mạo SNI (`CERT_MISMATCH`) để kiểm thử [`tls_detector.py`](../idps/tls_detector.py).
5. **`attacker/arp_scan.py` & `attacker/port_scan.py`**: Quét ARP dải `10.10.0.0/24` và TCP SYN scan các cổng để kiểm thử cả signature lẫn mô hình ML.

---

## 2. Hạn chế của cơ chế ngăn chặn qua `iptables` tại Gateway

### Hiện trạng
- [`FirewallManager`](../idps/firewall.py) chèn rule `iptables -A INPUT/FORWARD -m mac --mac-source <MAC> -j DROP` trên chính container `mitm_idps`.
- Trong mô hình bridge L2 Docker (`br-mitm` `10.10.0.0/24`), khi `mitm_attacker` đầu độc thành công bảng ARP của `mitm_victim`, victim sẽ gửi gói tin trực tiếp tới MAC của attacker qua Docker bridge mà **không đi qua IP stack của `mitm_idps`**. Khi đó rule `DROP` trên `mitm_idps` chỉ chặn được traffic đi tới/qua `mitm_idps`, chưa tự động sửa lại bảng ARP của victim.

### Cách khắc phục
1. **Bổ sung ARP Remediation chủ động (Gratuitous ARP Recovery)**: Khi phát hiện `ARP_IP_MAC_MISMATCH` hoặc `ARP_SPOOF_MITM`, IDPS tự động phát gói **Gratuitous ARP** với cặp `(IP, MAC)` chuẩn từ `baseline.json` tới `ff:ff:ff:ff:ff:ff` và unicast tới victim để ghi đè cache ARP bị đầu độc.
2. **Tích hợp kiểm soát ở tầng Bridge / Switch (tùy chọn nâng cao)**: Trong môi trường Linux bridge thật hoặc Open vSwitch, kết hợp `ebtables` / `nftables bridge` hoặc `DAI (Dynamic ARP Inspection)` để chặn frame giả mạo ngay tại cổng switch ảo.

---

## 3. Hạn chế về đánh giá & phân bố dữ liệu Machine Learning

### Hiện trạng
- [`train_ml.py`](../idps/train_ml.py) sử dụng `_stratified_split` chia ngẫu nhiên 80/20 theo từng **cửa sổ 2 giây**. Các cửa sổ cắt từ cùng một file PCAP có thể rơi vào cả tập train lẫn tập test, dễ làm chỉ số đánh giá (hiện tại `Accuracy 98.94%`, `ROC-AUC 99.98%`) cao hơn mức tổng quát thực tế trên mạng mới.
- Lớp `ARP_FLOOD_SCAN` hiện mới có **17 cửa sổ thực tế** từ 2 file (`wireshark_arp_storm.pcap`, `zeek_nmap_arp_sweep.pcap`) và vẫn phải bù bằng dữ liệu bootstrap tổng hợp (`samples_per_class=350`).
- Một số luồng web nhiều kết nối đồng thời (như `kbandla_http_espn.pcap`, `zeek_bro_org.pcap`) khi mở nhiều cổng đích cùng lúc có thể chạm ngưỡng cảnh báo tầng 1 `RECON_PORT_SCAN` (`~70–71%` confidence -> `ALERT_ONLY`).

### Cách khắc phục
1. **Đánh giá theo nhóm file (`GroupKFold` / Leave-One-PCAP-Out)**: Lưu kèm `source` khi nạp mẫu và chạy cross-validation tách theo file nguồn để có thước đo trung thực hơn cho báo cáo đồ án.
2. **Thu thập PCAP nội bộ từ lab**: Sau khi hoàn thiện các script ở Mục 1, bắt lưu lượng trực tiếp trên `br-mitm` bằng `tcpdump` cho cả 5 lớp (`BENIGN` từ `victim/traffic.py`, `ARP_SPOOF_MITM`, `ARP_FLOOD_SCAN`, `DNS_ANOMALY`, `RECON_PORT_SCAN`) và nạp qua [`ingest_real_pcaps.py`](../idps/ingest_real_pcaps.py) để giảm phụ thuộc vào dữ liệu bootstrap.
3. **Bổ sung đặc trưng phân biệt Web burst với Port Scan**: Trong [`ml_features.py`](../idps/ml_features.py), thêm tỷ lệ gói `TCP SYN` chưa hoàn tất handshake / `TCP RST` (hoặc tỷ lệ `unique_dst_ports / unique_dst_ips`), giúp phân biệt trình duyệt mở nhiều kết nối tới nhiều CDN với hành vi `nmap -sS` quét hàng trăm cổng trên 1 IP.

---

## 4. Hạn chế kỹ thuật & bảo mật đã phát hiện trong log/mã nguồn

### Hiện trạng
1. **Race condition khi tắt server (`_get_correlated_threats`)**: Log container `mitm_idps` ghi nhận `RuntimeError: dictionary changed size during iteration` tại [`idps/engine.py`](../idps/engine.py#L385) khi vòng lặp `_metrics_loop` trong [`api.py`](../idps/api.py) đọc `self._mac_stages.items()` trong lúc `self._mac_stages` bị chỉnh sửa đồng thời (hoặc xóa phần tử stale).
2. **Đọc API không cần xác thực khi tắt Strict Reads**: Trong [`docker-compose.yml`](../docker-compose.yml), `IDPS_RBAC_ENFORCE=1` đã bật cho các thao tác ghi, nhưng `IDPS_RBAC_STRICT_READS` mặc định là `0`, nên các endpoint `GET /api/status`, `GET /api/analytics` vẫn đọc được không cần Bearer token.
3. **Endpoint tạo cảnh báo giả (`create_mock_alert`)**: [`api.py`](../idps/api.py#L1018) vẫn mở `POST /api/debug/mock-alert` trong cấu hình chạy mặc định.
4. **Phạm vi giao thức mới dừng ở IPv4**: Các detector hiện tại xử lý ARP, DHCPv4, ICMPv4, DNS, TLS/HTTP trên IPv4; chưa bao phủ **IPv6 NDP Spoofing / Rogue RA** hoặc **LLMNR / NBT-NS Poisoning** trong mạng LAN Windows.

### Cách khắc phục
1. **Sửa thread-safety trong [`idps/engine.py`](../idps/engine.py)**: Bọc `_get_correlated_threats` và `_update_mac_correlation` bằng `with self._lock:` và duyệt trên `list(self._mac_stages.items())`, đồng thời tách vòng lặp xóa `for m in stale_macs: del self._mac_stages[m]` ra ngoài vòng `for mac, dq` (hiện tại vòng `for mac in stale_macs` đang thụt lề nằm bên trong vòng lặp cha ở dòng 394).
2. **Bật Strict Reads khi demo/triển khai**: Thêm `IDPS_RBAC_STRICT_READS=1` vào [`docker-compose.yml`](../docker-compose.yml) (đã hỗ trợ sẵn trong [`api.py`](../idps/api.py#L522)) để bắt buộc đăng nhập cho mọi API đọc.
3. **Khóa debug endpoint theo cờ môi trường**: Chỉ đăng ký `POST /api/debug/mock-alert` khi `IDPS_ENABLE_DEBUG_ENDPOINTS=1`.
4. **Mở rộng thực nghiệm & giao thức (nếu nâng cấp giai đoạn sau)**: Đo thêm **MTTD** (thời gian từ lúc tấn công đến lúc phát hiện), **MTTR** (thời gian tới lúc `iptables DROP`) và **FPR** (tỷ lệ báo động giả) theo từng kịch bản; bổ sung kiểm tra gói `ICMPv6 Neighbor Advertisement / Router Advertisement` cho IPv6.

---

## 5. Lộ trình nâng cấp đề xuất (theo thứ tự ưu tiên)

| Giai đoạn | Hạng mục | Tác động |
|---|---|---|
| **Ưu tiên 1** | Sửa lỗi concurrency `_get_correlated_threats` (tụt lề xóa `stale_macs` + lock) và bật `IDPS_RBAC_STRICT_READS=1` | Ổn định server, không lỗi shutdown, chặt chẽ RBAC |
| **Ưu tiên 2** | Viết bộ script tấn công thật trong `attacker/` (`arp_spoof.py`, `dns_spoof.py`, `port_scan.py`) | Hoàn thiện vế **"mô phỏng tấn công MitM"** thực chiến |
| **Ưu tiên 3** | Bổ sung **Gratuitous ARP Recovery** khi phát hiện spoof | Khắc phục giới hạn của `iptables` trên L2 bridge |
| **Ưu tiên 4** | Thêm đặc trưng SYN/RST vào `ml_features.py`, đánh giá `GroupKFold` theo file và train thêm PCAP thu từ lab | Báo cáo ML trung thực hơn, giảm cảnh báo giả web burst |

# Isolated Lab Testing & Offline PCAP Replay

This directory is mounted into `mitm_attacker` (`10.10.0.20` / `02:42:0a:0a:00:20`) inside the isolated `br-mitm` (`10.10.0.0/24`) Docker bridge network.

## Recommended Demo & Verification Flows

1. **Offline PCAP Replay (Real Detector & IPS Pipeline — Snort/Suricata `-r` style)**
   Replay `.pcap` / `.pcapng` captures directly through `ARPDetector`, `DNSDetector`, `TLSDetector`, `LANMitMDetector`, correlation, PCAP evidence capture, ticketing, and `iptables`:
   - **Windows PowerShell / CMD:**
     ```powershell
     .\replay-pcap.cmd .\path\to\capture.pcap -PaceMs 250
     ```
   - **Inside `mitm_idps` container:**
     ```bash
     docker exec mitm_idps python3 /app/replay_pcap.py /app/pcaps/capture.pcap --pace-ms 250
     ```
   - **Dashboard UI:** Open **Alerts → Replay PCAP (.pcap/.pcapng)** and choose a capture file.

2. **Live Clean DNS & TLS 1.2 Baseline Traffic (`mitm_victim`)**
   ```bash
   docker exec -it mitm_victim python3 /victim/traffic.py --interval 2
   ```

3. **In-memory Unit Tests** (using `FirewallManager(dry_run=True)` and crafted Scapy packets):
   ```bash
   docker exec mitm_idps python3 -m unittest discover -s /app -p "test_*.py" -v
   ```

4. **UI/WebSocket Quick Smoke Event** (via Debug Mock Alert endpoint):
   ```bash
   curl -X POST http://localhost:8000/api/debug/mock-alert \
     -H "Content-Type: application/json" \
     -d '{"type": "ARP_IP_MAC_MISMATCH", "severity": "CRITICAL", "source_mac": "02:42:0a:0a:00:20", "affected_ip": "10.10.0.30"}'
   ```

export const SPEC_SECTIONS = [
  { id: "overview", titleKey: "spec.sec.overview" },
  { id: "architecture", titleKey: "spec.sec.architecture" },
  { id: "detection", titleKey: "spec.sec.detection" },
  { id: "rbac", titleKey: "spec.sec.rbac" },
  { id: "database", titleKey: "spec.sec.database" },
  { id: "api", titleKey: "spec.sec.api" },
  { id: "frontend", titleKey: "spec.sec.frontend" },
  { id: "verification", titleKey: "spec.sec.verification" },
];

const SPEC_DATA = {
  en: {
    overview: {
      summary:
        "MitM IDPS v2.0 is a containerized Inline Gateway Intrusion Detection & Prevention System engineered for multi-layer Man-in-the-Middle detection (L2/L3/L4/L7), automated iptables MAC containment, live forensic PCAP inspection, team SOC triage & chat workflows, and isolated PostgreSQL persistence.",
      techStack: [
        {
          layer: "Packet Engine & Prevention",
          tech: "Python 3.11 + Scapy 2.6 + iptables (FORWARD/INPUT)",
          notes: "Real-time inline sniffing on br-mitm (10.10.0.30/eth0), correlation, self-lockout guard, TTL quarantine.",
        },
        {
          layer: "API & Real-Time Transport",
          tech: "FastAPI + Uvicorn + WebSockets (/ws/alerts)",
          notes: "REST API, RBAC token validation, live status/alert/ticket/group broadcasting.",
        },
        {
          layer: "Persistence & Isolation",
          tech: "PostgreSQL 16 (psycopg v3) + SQLite fallback",
          notes: "Dedicated mitm_postgres container on internal-only idps_backend bridge network.",
        },
        {
          layer: "SOC Web Dashboard",
          tech: "React 18 + Vite + Tailwind CSS + Recharts + Lucide",
          notes: "Code-split lazy tabs, EN/VI i18n, Dark/Light themes, Kanban/Table tickets, avatars.",
        },
      ],
    },
    architecture: {
      summary:
        "Traffic between mitm_victim and upstream routes inline through mitm_idps on br-mitm (10.10.0.0/24). Database traffic uses a separate internal Docker bridge network (idps_backend, internal: true) so attacker/victim containers have zero L2/L3 visibility or DNS resolution to mitm_postgres.",
      zones: [
        {
          zone: "LAN Data Plane — br-mitm (10.10.0.0/24)",
          accent: "cyan",
          nodes: [
            { name: "mitm_victim", addr: "10.10.0.10 • 02:42:0a:0a:00:10", desc: "Default route via 10.10.0.30" },
            { name: "mitm_idps (eth0)", addr: "10.10.0.30 • 02:42:0a:0a:00:30", desc: "IP forward + NAT MASQUERADE + Scapy inline sensor + iptables DROP" },
            { name: "mitm_attacker", addr: "10.10.0.20 • 02:42:0a:0a:00:20", desc: "Isolated attack simulation node (cannot resolve mitm_postgres)" },
          ],
        },
        {
          zone: "Isolated Data Store — idps_backend (internal: true)",
          accent: "emerald",
          nodes: [
            { name: "mitm_idps (eth1)", addr: "DATABASE_URL via psycopg", desc: "autocommit=True + explicit _tx() multi-statement transactions" },
            { name: "mitm_postgres", addr: "postgres:16-alpine :5432", desc: "No external host ports, no br-mitm NIC, persisted on mitm_pgdata" },
          ],
        },
      ],
      pipeline: [
        "1. Scapy Sniff (eth0)",
        "2. ARP / DNS / TLS / LAN Detectors",
        "3. Deduplication & Multi-Stage Correlation",
        "4. Risk Score + IPS iptables Quarantine",
        "5. PostgreSQL + PCAP Disk Evidence + Ticket Room",
        "6. WebSocket Broadcast + Webhook Dispatch",
      ],
    },
    detection: {
      summary:
        "Four specialized detectors evaluate packets in real time against trusted baselines (baseline.json) and track dynamic flows within sliding time windows.",
      rules: [
        {
          type: "ARP_IP_MAC_MISMATCH",
          layer: "L2 ARP",
          module: "detector.py",
          severity: "CRITICAL (95)",
          trigger: "ARP who-has/is-at claims a pinned IP with an untrusted source MAC or flipped MAC binding.",
        },
        {
          type: "ARP_HEADER_INCONSISTENCY",
          layer: "L2 Ethernet/ARP",
          module: "detector.py",
          severity: "HIGH (80)",
          trigger: "Ethernet src MAC disagrees with ARP hwsrc/psrc sender fields (classic spoof artifact).",
        },
        {
          type: "ARP_RATE_ANOMALY",
          layer: "L2 Flood",
          module: "detector.py",
          severity: "HIGH (75)",
          trigger: "Per-MAC ARP packet rate exceeds arp_rate_limit_per_sec threshold (default 15 pkt/s).",
        },
        {
          type: "DNS_SPOOF",
          layer: "L7 UDP/53",
          module: "dns_detector.py",
          severity: "CRITICAL (95)",
          trigger: "DNS reply IP mismatches trusted_dns baseline or conflicting transaction ID (TXID) replies arrive.",
        },
        {
          type: "CERT_MISMATCH",
          layer: "L7 TLS Handshake",
          module: "tls_detector.py",
          severity: "CRITICAL (95)",
          trigger: "Reassembled TLS ClientHello SNI + ServerHello leaf cert SHA-256 differs from trusted_tls_certs.",
        },
        {
          type: "DHCP_ROGUE_SERVER",
          layer: "L2/L7 BOOTP/DHCP",
          module: "lan_detector.py",
          severity: "CRITICAL (90)",
          trigger: "DHCP Offer/ACK originates from an IP not listed in trusted_dhcp_servers.",
        },
        {
          type: "ICMP_REDIRECT",
          layer: "L3 ICMP Type 5",
          module: "lan_detector.py",
          severity: "HIGH (85)",
          trigger: "ICMP Redirect emitted from a non-trusted source MAC attempting route hijacking.",
        },
        {
          type: "HTTP_DOWNGRADE",
          layer: "L7 TCP/80",
          module: "lan_detector.py",
          severity: "CRITICAL (90)",
          trigger: "Cleartext HTTP traffic or Location: http:// downgrade observed targeting a TLS-pinned domain.",
        },
        {
          type: "ML_RF_CLASSIFICATION",
          layer: "Supervised ML",
          module: "ml_classifier.py",
          severity: "HIGH/CRIT (70-98)",
          trigger: "scikit-learn RandomForestClassifier (100 trees, 10D flow features) predicts non-BENIGN class above alert_confidence; auto-quarantines or permanently blocks per 3-tier IPS policy.",
        },
        {
          type: "ML_ISOLATION_ANOMALY",
          layer: "Unsupervised ML",
          module: "ml_classifier.py",
          severity: "HIGH/CRIT (62-95)",
          trigger: "scikit-learn IsolationForest zero-day fallback outlier (predict == -1) when Random Forest predicts BENIGN/low confidence.",
        },
      ],
      notes: [
        "Multi-Stage MitM Correlation: If >= 2 distinct attack stages (L2_ARP, L7_DNS, L7_TLS, L2_DHCP, L3_ICMP, L7_HTTP) originate from one MAC within correlation_window_seconds (300s), alerts escalate to CRITICAL (risk_score=100) and record correlated_threats.",
        "IPS Containment & Self-Lockout Protection: In IPS mode, FirewallManager inserts iptables DROP rules in FORWARD and INPUT chains with optional TTL auto-expiration, while strictly rejecting protected baseline MACs (ProtectedMacError -> HTTP 403).",
      ],
    },
    rbac: {
      summary:
        "Authentication uses PBKDF2-HMAC-SHA256 (100,000 iterations + per-user random salt) and HMAC-SHA256 signed Bearer tokens persisted across restarts via config.auth_secret. Each member carries role defaults plus admin-configurable per-member boolean overrides and mute control.",
      roles: ["ADMIN", "ANALYST", "VIEWER"],
      permissions: [
        { key: "can_send_messages", desc: "Post chat messages in Attacker Ticket rooms & allowed Message Groups (unless muted)", vals: [true, true, false] },
        { key: "can_create_tickets", desc: "Open new attacker incident tickets manually", vals: [true, true, false] },
        { key: "can_change_ticket_status", desc: "Edit ticket status, priority, assignee, severity, tags, notes, or bulk update", vals: [true, true, false] },
        { key: "can_resolve_alerts", desc: "Acknowledge single alerts or mark all active alerts resolved (SAFE)", vals: [true, true, false] },
        { key: "can_firewall_commands", desc: "Execute iptables MAC block/unblock REST actions & /block /unblock slash commands", vals: [true, false, false] },
        { key: "can_manage_baseline", desc: "Switch IDS/IPS mode, edit trusted baseline JSON, trust hosts & edit webhooks", vals: [true, false, false] },
        { key: "can_manage_groups", desc: "Create/delete users, grant overrides, moderate message groups & delete tickets", vals: [true, false, false] },
        { key: "is_muted", desc: "Restrict member from posting chat messages while preserving read/profile access", vals: [false, false, false] },
      ],
      profileNote:
        "Self-Service Profile Settings (/api/auth/profile, /api/auth/change-password): Every role (ADMIN, ANALYST, VIEWER) can customize their own display_name, chat_role, job title, email, bio, accent color, uploaded image avatar (PNG/JPEG/WebP/GIF, validated server-side up to 280 KB base64) or 6 SOC presets, and password.",
    },
    database: {
      summary:
        "AlertStorage supports PostgreSQL 16 (psycopg v3, autocommit=True with explicit _tx() multi-statement transactions) when DATABASE_URL starts with postgresql://, and SQLite 3 for zero-dependency test suites. migrate_sqlite_to_pg.py provides idempotent migration across all 11 tables.",
      tables: [
        { name: "alerts", pk: "id (TEXT)", cols: "timestamp, type, severity, risk_score, source_mac, affected_ip, detail, action_taken", purpose: "Detected intrusion alerts with indexed timestamp, type, severity & source_mac" },
        { name: "resolved_alerts", pk: "alert_id (TEXT)", cols: "resolved_at", purpose: "Tracks resolved alert acknowledgments affecting SAFE/CRITICAL status calculation" },
        { name: "config", pk: "key (TEXT)", cols: "value (JSON TEXT)", purpose: "Persists auth_secret, operating mode, and external webhook notification config" },
        { name: "tickets", pk: "id (TEXT)", cols: "attacker_mac, title, status, severity, alert_count, assignee, priority, notes, tags_json, created_at, updated_at", purpose: "Attacker incident triage tickets (auto-opened or manual) with Kanban/table metadata" },
        { name: "ticket_messages", pk: "id (TEXT)", cols: "ticket_id, sender_name, sender_role, message, timestamp (+ seq BIGSERIAL)", purpose: "Per-ticket SOC chat history & SYSTEM command/triage audit messages" },
        { name: "audit_logs", pk: "id (TEXT)", cols: "timestamp, actor, role, action, target, detail (+ seq BIGSERIAL)", purpose: "Immutable operator & automation audit trail" },
        { name: "blocked_macs", pk: "mac (TEXT)", cols: "blocked_at, expires_at, reason", purpose: "Persisted iptables quarantine state with optional UTC expiration TTL" },
        { name: "users", pk: "username (TEXT)", cols: "role, salt, digest, created_at, permissions_json, profile_json", purpose: "RBAC credentials, granular permissions, and user profile/avatar metadata" },
        { name: "message_groups", pk: "id (TEXT)", cols: "name, description, is_locked, allowed_roles, created_by, created_at", purpose: "SOC team channels (seeded with GRP-GENERAL and GRP-WARROOM)" },
        { name: "group_members", pk: "(group_id, username)", cols: "can_post, is_moderator, added_at", purpose: "Per-member posting and room moderator overrides inside message groups" },
        { name: "group_messages", pk: "id (TEXT)", cols: "group_id, sender_name, sender_role, message, timestamp (+ seq BIGSERIAL)", purpose: "Persistent message history for SOC team chat groups" },
      ],
    },
    api: {
      summary:
        "FastAPI exposes REST endpoints on port 8000 plus a real-time WebSocket stream on /ws/alerts. All sensitive reads honor _require_read when strict_reads=True, and writes check granular RBAC permissions.",
      endpoints: [
        { method: "POST", path: "/api/auth/login", auth: "Public", desc: "Authenticate credentials & issue signed Bearer token + profile/permissions" },
        { method: "GET", path: "/api/auth/me", auth: "Optional Token", desc: "Inspect RBAC flags & active authenticated user session + profile" },
        { method: "PATCH", path: "/api/auth/profile", auth: "Any Signed-In User", desc: "Update own display_name, chat_role, title, email, bio, avatar_color, avatar_url" },
        { method: "POST", path: "/api/auth/change-password", auth: "Any Signed-In User", desc: "Self-service password update preserving role, permissions, and profile" },
        { method: "GET", path: "/api/auth/assignees", auth: "Read Guard", desc: "List team members (username, role, display_name, avatar) without secrets" },
        { method: "GET/POST/PATCH/DEL", path: "/api/auth/users", auth: "can_manage_groups", desc: "Full member directory CRUD, granular permission overrides & mute toggles" },
        { method: "GET", path: "/api/status", auth: "Public", desc: "Network health, IDS/IPS mode, database_backend, blocked MACs, pps metrics" },
        { method: "GET", path: "/api/alerts", auth: "Read Guard", desc: "Query historical/live alerts with type, severity, MAC, search & limit filters" },
        { method: "POST", path: "/api/alerts/{id}/resolve", auth: "can_resolve_alerts", desc: "Resolve single alert (or /api/status/resolve-all for all active alerts)" },
        { method: "GET", path: "/api/alerts/{id}/packet | /pcap", auth: "Read Guard", desc: "Decode protocol layers + hex dump JSON or download raw libpcap evidence" },
        { method: "GET/POST/DEL", path: "/api/firewall/block", auth: "Read / can_firewall_commands", desc: "List, manually quarantine (with optional TTL), or unblock MAC addresses" },
        { method: "GET/PUT", path: "/api/baseline", auth: "Read / can_manage_baseline", desc: "Read/update trusted hosts, DNS, TLS fingerprints & DHCP servers live" },
        { method: "GET/POST", path: "/api/tickets", auth: "Read / can_create_tickets", desc: "List/filter tickets & open manual tickets with priority, assignee, tags, notes" },
        { method: "PATCH", path: "/api/tickets/{id}", auth: "can_change_ticket_status", desc: "Update status, severity, priority, assignee, title, notes, or tags" },
        { method: "POST", path: "/api/tickets/bulk", auth: "can_change_ticket_status / admin", desc: "Bulk status/assignee/priority update or bulk ticket room deletion" },
        { method: "GET/POST/DEL", path: "/api/tickets/{id}/messages", auth: "Read / can_send_messages", desc: "Read/post chat & slash commands (/block, /unblock, /status, /close, /help)" },
        { method: "GET", path: "/api/tickets/{id}/report | /pcap", auth: "Read Guard", desc: "Download Markdown/JSON incident report or attacker libpcap trace" },
        { method: "GET/POST/PATCH/DEL", path: "/api/groups", auth: "Read / can_manage_groups", desc: "Manage SOC team message groups, role access, lock state, member overrides & chat" },
        { method: "GET", path: "/api/export?format=json|csv&limit=N", auth: "Read Guard", desc: "Export filtered alerts in JSON or RFC-4180 CSV respecting ?limit=" },
        { method: "GET", path: "/api/analytics", auth: "Read Guard", desc: "Inspect Hybrid RF/iForest evaluation metrics, 5-fold CV F1, ROC-AUC, custom dataset, policy & live MAC profiles" },
        { method: "POST", path: "/api/ml/retrain", auth: "can_manage_baseline", desc: "Retrain Random Forest + Isolation Forest on custom PCAP/CSV + synthetic bootstrap samples" },
        { method: "GET/PUT", path: "/api/ml/policy", auth: "Read / can_manage_baseline", desc: "Read or update 3-tier ML prevention thresholds (Alert -> TTL Quarantine -> Permanent Block)" },
        { method: "POST/DEL", path: "/api/ml/dataset/{pcap|csv}", auth: "can_manage_baseline", desc: "Ingest labeled PCAP flow windows or CSV rows into custom_samples.jsonl or clear custom samples" },
        { method: "WS", path: "/ws/alerts", auth: "Optional Query Token", desc: "Streams status, metrics (1s), alert, ticket_update, ticket_message, group_*, presence" },
      ],
    },
    frontend: {
      summary:
        "The React 18 SPA splits secondary views with React.lazy() for fast startup and adapts dynamically to RBAC permissions, EN/VI localization (428+ mirrored keys), and Dark/Light theme tokens.",
      modules: [
        { tab: "Live Overview", role: "All Roles", highlights: "KPI summary cards, Multi-Stage Correlation banner, Interactive Lab Topology, Real-Time PPS & Bar charts, Quick Block / Whitelist / Open Ticket" },
        { tab: "Live Alert Feed", role: "All (actions gated)", highlights: "WebSocket feed, Offline PCAP Replay (.pcap/.pcapng), severity/search filtering, Packet Inspector drawer + PCAP download" },
        { tab: "AI & Algorithms", role: "All (Train/Policy ADMIN)", highlights: "Dataset Training Studio (.pcap/.csv), 3-Tier ML Prevention Policy (Alert/Quarantine/Block), 5-Fold CV F1, ROC-AUC, Confusion Matrix & live MAC profiles" },
        { tab: "Ticket Management", role: "All (edit gated)", highlights: "6 clickable KPIs, Table + 4-column Kanban board, search/assignee/priority filters, bulk actions, Edit modal" },
        { tab: "Tickets & SOC Chat", role: "All Roles", highlights: "Attacker Ticket rooms + Message Groups, Left/Right/Center bubble alignment, user avatars, slash command autocomplete" },
        { tab: "Defense & Baseline", role: "All (edits gated)", highlights: "IDS/IPS mode switch, MAC Blacklist w/ TTL timers, JSON baseline editor, Discovered Hosts, Audit log, Webhook tester" },
        { tab: "Incident Logs", role: "All Roles", highlights: "Historical SQL/PostgreSQL query table with JSON & CSV forensics exports" },
        { tab: "Admin Settings", role: "ADMIN (ro for others)", highlights: "Member CRUD, 7 granular permissions matrix + Mute switch, Message Group management & chat moderation" },
        { tab: "Profile Settings", role: "Every Role + Guest", highlights: "Custom photo upload (auto square crop), 6 SOC presets, accent colors, display name, password change, permissions summary, local prefs" },
        { tab: "Specification", role: "Every Role + Guest", highlights: "Interactive searchable architecture & API reference, Print/PDF mode, and Markdown download" },
      ],
    },
    verification: {
      summary:
        "All behavioral contracts across detectors, storage backends, API routes, RBAC rules, and React UI flows are covered by automated regression suites and live Docker stack verification.",
      items: [
        { area: "Backend Unit & Integration Suite", command: "python -m unittest discover -s idps -p 'test_*.py' -v", scope: "43 tests covering ARP/DNS/TLS/LAN detectors, iptables firewall TTL/self-lockout, PostgreSQL/SQLite compat, migration helper, RBAC, groups, tickets, avatars, export limits, WebSockets" },
        { area: "Frontend Component & UI Suite", command: "npm test && npm run build (node:20-alpine)", scope: "9 Vitest + React Testing Library specs covering EN/VI toggle, Dark/Light theme, RBAC login, Admin permissions, Left/Right/Center chat bubbles, Profile avatar upload, TicketManagementTable/Kanban" },
        { area: "PostgreSQL & Container Isolation", command: "docker compose up -d && migrate_sqlite_to_pg.py", scope: "Verifies mitm_postgres resides only on internal idps_backend network, zero idle-in-transaction sessions, and idempotent migration of all 11 tables" },
      ],
    },
  },
  vi: {
    overview: {
      summary:
        "MitM IDPS v2.0 là Hệ thống Phát hiện & Ngăn chặn Xâm nhập Cổng Inline đóng gói Docker, chuyên phát hiện tấn công Man-in-the-Middle đa tầng (L2/L3/L4/L7), cô lập MAC tự động bằng iptables, phân tích gói tin PCAP, điều phối Ticket & Chat đội SOC và lưu trữ trên PostgreSQL cô lập.",
      techStack: [
        {
          layer: "Bộ máy Bắt gói & Ngăn chặn",
          tech: "Python 3.11 + Scapy 2.6 + iptables (FORWARD/INPUT)",
          notes: "Giám sát inline trực tiếp trên br-mitm (10.10.0.30/eth0), tương quan chuỗi tấn công, chống tự khóa MAC, cách ly theo TTL.",
        },
        {
          layer: "API & Truyền thông Thời gian thực",
          tech: "FastAPI + Uvicorn + WebSockets (/ws/alerts)",
          notes: "REST API, xác thực token RBAC, phát sóng trực tiếp trạng thái, cảnh báo, ticket và nhóm chat.",
        },
        {
          layer: "Lưu trữ & Cô lập Dữ liệu",
          tech: "PostgreSQL 16 (psycopg v3) + SQLite dự phòng",
          notes: "Container mitm_postgres riêng biệt trên mạng bridge nội bộ idps_backend.",
        },
        {
          layer: "Bảng điều khiển Web SOC",
          tech: "React 18 + Vite + Tailwind CSS + Recharts + Lucide",
          notes: "Chia nhỏ chunk theo tab, song ngữ EN/VI, Sáng/Tối, Kanban/Bảng ticket, ảnh đại diện.",
        },
      ],
    },
    architecture: {
      summary:
        "Lưu lượng giữa mitm_victim và bên ngoài đi xuyên qua mitm_idps trên br-mitm (10.10.0.0/24). Cơ sở dữ liệu nằm trên mạng Docker nội bộ tách biệt (idps_backend, internal: true) giúp mitm_attacker và mitm_victim hoàn toàn không thấy hay phân giải được mitm_postgres.",
      zones: [
        {
          zone: "Mặt phẳng Mạng LAN — br-mitm (10.10.0.0/24)",
          accent: "cyan",
          nodes: [
            { name: "mitm_victim", addr: "10.10.0.10 • 02:42:0a:0a:00:10", desc: "Cổng mặc định đi qua 10.10.0.30" },
            { name: "mitm_idps (eth0)", addr: "10.10.0.30 • 02:42:0a:0a:00:30", desc: "IP forward + NAT MASQUERADE + Cảm biến Scapy + chặn iptables DROP" },
            { name: "mitm_attacker", addr: "10.10.0.20 • 02:42:0a:0a:00:20", desc: "Nút mô phỏng tấn công cô lập (không thể ping hay phân giải mitm_postgres)" },
          ],
        },
        {
          zone: "Kho Dữ liệu Cô lập — idps_backend (internal: true)",
          accent: "emerald",
          nodes: [
            { name: "mitm_idps (eth1)", addr: "DATABASE_URL qua psycopg", desc: "autocommit=True + giao dịch tường minh _tx() cho thao tác đa câu lệnh" },
            { name: "mitm_postgres", addr: "postgres:16-alpine :5432", desc: "Không mở cổng ra host, không gắn NIC br-mitm, lưu bền trên volume mitm_pgdata" },
          ],
        },
      ],
      pipeline: [
        "1. Scapy Bắt gói (eth0)",
        "2. Bộ phát hiện ARP / DNS / TLS / LAN",
        "3. Khử trùng lặp & Tương quan Đa Giai đoạn",
        "4. Chấm điểm Rủi ro + Chặn iptables (IPS)",
        "5. Lưu PostgreSQL + Bằng chứng PCAP + Phòng Ticket",
        "6. Phát WebSocket + Gửi Webhook Bên ngoài",
      ],
    },
    detection: {
      summary:
        "Bốn bộ phát hiện chuyên biệt kiểm tra từng gói tin theo thời gian thực đối chiếu với baseline tin cậy (baseline.json) và theo dõi cửa sổ trượt.",
      rules: [
        {
          type: "ARP_IP_MAC_MISMATCH",
          layer: "L2 ARP",
          module: "detector.py",
          severity: "CRITICAL (95)",
          trigger: "Gói ARP who-has/is-at mạo danh IP tin cậy bằng MAC lạ hoặc đảo cặp IP-MAC bất thường.",
        },
        {
          type: "ARP_HEADER_INCONSISTENCY",
          layer: "L2 Ethernet/ARP",
          module: "detector.py",
          severity: "HIGH (80)",
          trigger: "Địa chỉ MAC nguồn ở khung Ethernet không khớp trường hwsrc/psrc trong phần tải ARP.",
        },
        {
          type: "ARP_RATE_ANOMALY",
          layer: "L2 Flood",
          module: "detector.py",
          severity: "HIGH (75)",
          trigger: "Tốc độ gói ARP từ một MAC vượt ngưỡng arp_rate_limit_per_sec (mặc định 15 gói/giây).",
        },
        {
          type: "DNS_SPOOF",
          layer: "L7 UDP/53",
          module: "dns_detector.py",
          severity: "CRITICAL (95)",
          trigger: "IP phản hồi DNS sai lệch khỏi baseline hoặc xuất hiện phản hồi xung đột Transaction ID (TXID).",
        },
        {
          type: "CERT_MISMATCH",
          layer: "L7 TLS Handshake",
          module: "tls_detector.py",
          severity: "CRITICAL (95)",
          trigger: "SHA-256 chứng chỉ lá TLS ServerHello cho tên miền SNI không khớp trusted_tls_certs.",
        },
        {
          type: "DHCP_ROGUE_SERVER",
          layer: "L2/L7 BOOTP/DHCP",
          module: "lan_detector.py",
          severity: "CRITICAL (90)",
          trigger: "Gói DHCP Offer/ACK phát ra từ địa chỉ IP không nằm trong trusted_dhcp_servers.",
        },
        {
          type: "ICMP_REDIRECT",
          layer: "L3 ICMP Type 5",
          module: "lan_detector.py",
          severity: "HIGH (85)",
          trigger: "Gói ICMP Redirect đến từ MAC không tin cậy nhằm bẻ hướng định tuyến nạn nhân.",
        },
        {
          type: "HTTP_DOWNGRADE",
          layer: "L7 TCP/80",
          module: "lan_detector.py",
          severity: "CRITICAL (90)",
          trigger: "Phát hiện lưu lượng HTTP thường hoặc chuyển hướng Location: http:// tới tên miền ghim TLS.",
        },
        {
          type: "ML_RF_CLASSIFICATION",
          layer: "Học máy Có giám sát",
          module: "ml_classifier.py",
          severity: "HIGH/CRIT (70-98)",
          trigger: "scikit-learn RandomForestClassifier (100 cây, 10 đặc trưng luồng) phân loại hành vi tấn công vượt ngưỡng alert_confidence; tự cách ly hoặc chặn theo chính sách 3 cấp.",
        },
        {
          type: "ML_ISOLATION_ANOMALY",
          layer: "Học máy Không giám sát",
          module: "ml_classifier.py",
          severity: "HIGH/CRIT (62-95)",
          trigger: "scikit-learn IsolationForest phát hiện dị thường zero-day (predict == -1) khi Random Forest không kích hoạt.",
        },
      ],
      notes: [
        "Tương quan Chuỗi MitM Đa Giai đoạn: Khi >= 2 giai đoạn khác nhau (L2_ARP, L7_DNS, L7_TLS, L2_DHCP, L3_ICMP, L7_HTTP) xuất phát từ cùng một MAC trong cửa sổ correlation_window_seconds (300s), hệ thống nâng mức lên CRITICAL (risk_score=100) và ghi nhận correlated_threats.",
        "Ngăn chặn IPS & Chống Tự Khóa: Ở chế độ IPS, FirewallManager chèn quy tắc iptables DROP trên FORWARD/INPUT kèm tùy chọn hết hạn TTL, đồng thời chặn tuyệt đối mọi lệnh khóa lên MAC tin cậy (ProtectedMacError -> HTTP 403).",
      ],
    },
    rbac: {
      summary:
        "Xác thực dùng PBKDF2-HMAC-SHA256 (100.000 vòng + salt ngẫu nhiên từng tài khoản) và Bearer token ký HMAC-SHA256 duy trì qua config.auth_secret. Mỗi tài khoản có quyền mặc định theo vai trò cộng thêm các cờ ghi đè chi tiết và trạng thái tắt tiếng (mute).",
      roles: ["ADMIN", "ANALYST", "VIEWER"],
      permissions: [
        { key: "can_send_messages", desc: "Gửi tin nhắn trong phòng Ticket & Nhóm Tin nhắn được phép (trừ khi bị tắt tiếng)", vals: [true, true, false] },
        { key: "can_create_tickets", desc: "Mở thủ công ticket sự cố cho MAC kẻ tấn công", vals: [true, true, false] },
        { key: "can_change_ticket_status", desc: "Sửa trạng thái, ưu tiên, người phụ trách, mức độ, thẻ, ghi chú hoặc cập nhật hàng loạt", vals: [true, true, false] },
        { key: "can_resolve_alerts", desc: "Xác nhận xử lý từng cảnh báo hoặc đánh dấu toàn bộ mạng AN TOÀN", vals: [true, true, false] },
        { key: "can_firewall_commands", desc: "Chặn/bỏ chặn MAC qua iptables bằng REST API hoặc lệnh /block /unblock trong chat", vals: [true, false, false] },
        { key: "can_manage_baseline", desc: "Chuyển chế độ IDS/IPS, sửa JSON baseline, tin cậy thiết bị & cấu hình webhook", vals: [true, false, false] },
        { key: "can_manage_groups", desc: "Tạo/xóa người dùng, cấp quyền chi tiết, điều phối nhóm chat & xóa phòng ticket", vals: [true, false, false] },
        { key: "is_muted", desc: "Khóa quyền gửi tin nhắn chat nhưng vẫn giữ quyền xem dữ liệu & hồ sơ cá nhân", vals: [false, false, false] },
      ],
      profileNote:
        "Cài đặt Hồ sơ Tự phục vụ (/api/auth/profile, /api/auth/change-password): Mọi vai trò (ADMIN, ANALYST, VIEWER) đều có thể đổi display_name, chat_role, chức danh, email, tiểu sử, màu viền, ảnh đại diện tải lên (PNG/JPEG/WebP/GIF tối đa 280 KB base64) hoặc 6 biểu tượng SOC và tự đổi mật khẩu.",
    },
    database: {
      summary:
        "AlertStorage hỗ trợ song song PostgreSQL 16 (psycopg v3, autocommit=True kèm _tx() cho giao dịch đa câu lệnh) khi DATABASE_URL bắt đầu bằng postgresql://, và SQLite 3 cho kiểm thử nhanh. Công cụ migrate_sqlite_to_pg.py chuyển dữ liệu bất biến cho cả 11 bảng.",
      tables: [
        { name: "alerts", pk: "id (TEXT)", cols: "timestamp, type, severity, risk_score, source_mac, affected_ip, detail, action_taken", purpose: "Lưu cảnh báo xâm nhập với chỉ mục theo thời gian, loại, mức độ và MAC nguồn" },
        { name: "resolved_alerts", pk: "alert_id (TEXT)", cols: "resolved_at", purpose: "Theo dõi các cảnh báo đã xử lý để tính trạng thái SAFE/CRITICAL" },
        { name: "config", pk: "key (TEXT)", cols: "value (JSON TEXT)", purpose: "Lưu khóa bí mật auth_secret, chế độ hoạt động và cấu hình webhook" },
        { name: "tickets", pk: "id (TEXT)", cols: "attacker_mac, title, status, severity, alert_count, assignee, priority, notes, tags_json, created_at, updated_at", purpose: "Ticket sự cố (tự động hoặc thủ công) hỗ trợ quản lý Bảng & Kanban" },
        { name: "ticket_messages", pk: "id (TEXT)", cols: "ticket_id, sender_name, sender_role, message, timestamp (+ seq BIGSERIAL)", purpose: "Lịch sử chat SOC và thông báo kiểm toán SYSTEM trong từng ticket" },
        { name: "audit_logs", pk: "id (TEXT)", cols: "timestamp, actor, role, action, target, detail (+ seq BIGSERIAL)", purpose: "Nhật ký kiểm toán mọi thao tác quản trị và hệ thống" },
        { name: "blocked_macs", pk: "mac (TEXT)", cols: "blocked_at, expires_at, reason", purpose: "Trạng thái chặn MAC trên iptables kèm thời điểm hết hạn TTL" },
        { name: "users", pk: "username (TEXT)", cols: "role, salt, digest, created_at, permissions_json, profile_json", purpose: "Tài khoản RBAC, quyền hạn chi tiết và hồ sơ/ảnh đại diện cá nhân" },
        { name: "message_groups", pk: "id (TEXT)", cols: "name, description, is_locked, allowed_roles, created_by, created_at", purpose: "Các nhóm trò chuyện đội SOC (khởi tạo sẵn GRP-GENERAL và GRP-WARROOM)" },
        { name: "group_members", pk: "(group_id, username)", cols: "can_post, is_moderator, added_at", purpose: "Quyền gửi bài hoặc điều phối viên (moderator) riêng từng thành viên trong nhóm" },
        { name: "group_messages", pk: "id (TEXT)", cols: "group_id, sender_name, sender_role, message, timestamp (+ seq BIGSERIAL)", purpose: "Lịch sử tin nhắn bền vững trong các nhóm trò chuyện" },
      ],
    },
    api: {
      summary:
        "FastAPI cung cấp toàn bộ REST API trên cổng 8000 cùng kênh WebSocket /ws/alerts. Mọi API đọc nhạy cảm đều hỗ trợ strict_reads và các API ghi đều kiểm tra quyền RBAC chi tiết.",
      endpoints: [
        { method: "POST", path: "/api/auth/login", auth: "Công khai", desc: "Xác thực tài khoản và cấp Bearer token kèm hồ sơ & quyền hạn" },
        { method: "GET", path: "/api/auth/me", auth: "Token (tùy chọn)", desc: "Kiểm tra cờ RBAC và thông tin phiên + hồ sơ đang đăng nhập" },
        { method: "PATCH", path: "/api/auth/profile", auth: "Mọi vai trò đăng nhập", desc: "Cập nhật display_name, chat_role, chức danh, email, tiểu sử, màu và avatar_url" },
        { method: "POST", path: "/api/auth/change-password", auth: "Mọi vai trò đăng nhập", desc: "Tự đổi mật khẩu giữ nguyên vai trò, quyền và hồ sơ" },
        { method: "GET", path: "/api/auth/assignees", auth: "Read Guard", desc: "Lấy danh sách nhân sự (username, role, display_name, avatar) phục vụ gán ticket & chat" },
        { method: "GET/POST/PATCH/DEL", path: "/api/auth/users", auth: "can_manage_groups", desc: "Quản trị thành viên, bật/tắt 7 quyền chi tiết và nút tắt tiếng (mute)" },
        { method: "GET", path: "/api/status", auth: "Công khai", desc: "Trạng thái mạng, chế độ IDS/IPS, database_backend, MAC đang chặn, tốc độ gói/giây" },
        { method: "GET", path: "/api/alerts", auth: "Read Guard", desc: "Truy vấn cảnh báo theo loại, mức độ, MAC, từ khóa và giới hạn số dòng" },
        { method: "POST", path: "/api/alerts/{id}/resolve", auth: "can_resolve_alerts", desc: "Đánh dấu xử lý một cảnh báo (hoặc /api/status/resolve-all để đưa về SAFE)" },
        { method: "GET", path: "/api/alerts/{id}/packet | /pcap", auth: "Read Guard", desc: "Xem chi tiết giải mã giao thức + hexdump JSON hoặc tải tệp PCAP gốc" },
        { method: "GET/POST/DEL", path: "/api/firewall/block", auth: "Read / can_firewall_commands", desc: "Xem danh sách chặn, cách ly MAC thủ công (kèm TTL) hoặc bỏ chặn MAC" },
        { method: "GET/PUT", path: "/api/baseline", auth: "Read / can_manage_baseline", desc: "Xem/cập nhật cấu hình baseline (máy tin cậy, DNS, TLS SHA-256, DHCP)" },
        { method: "GET/POST", path: "/api/tickets", auth: "Read / can_create_tickets", desc: "Liệt kê/lọc ticket và mở ticket mới kèm độ ưu tiên, người phụ trách, thẻ, ghi chú" },
        { method: "PATCH", path: "/api/tickets/{id}", auth: "can_change_ticket_status", desc: "Cập nhật trạng thái, mức độ, ưu tiên, người phụ trách, tiêu đề, ghi chú hoặc thẻ" },
        { method: "POST", path: "/api/tickets/bulk", auth: "can_change_ticket_status / admin", desc: "Cập nhật hàng loạt trạng thái/người phụ trách/ưu tiên hoặc xóa nhiều ticket" },
        { method: "GET/POST/DEL", path: "/api/tickets/{id}/messages", auth: "Read / can_send_messages", desc: "Đọc/gửi tin nhắn chat & lệnh nhanh (/block, /unblock, /status, /close, /help)" },
        { method: "GET", path: "/api/tickets/{id}/report | /pcap", auth: "Read Guard", desc: "Tải báo cáo sự cố Markdown/JSON hoặc tệp PCAP liên quan đến MAC kẻ tấn công" },
        { method: "GET/POST/PATCH/DEL", path: "/api/groups", auth: "Read / can_manage_groups", desc: "Quản lý nhóm tin nhắn, quyền theo vai trò, khóa phòng, ghi đè thành viên & dọn chat" },
        { method: "GET", path: "/api/export?format=json|csv&limit=N", auth: "Read Guard", desc: "Xuất cảnh báo đã lọc ra JSON hoặc CSV chuẩn RFC-4180 theo ?limit=" },
        { method: "GET", path: "/api/analytics", auth: "Read Guard", desc: "Xem chỉ số đánh giá Hybrid RF/iForest, 5-Fold CV F1, ROC-AUC, tập dữ liệu riêng, chính sách & bảng MAC" },
        { method: "POST", path: "/api/ml/retrain", auth: "can_manage_baseline", desc: "Huấn luyện lại Random Forest + Isolation Forest với dữ liệu PCAP/CSV thực và mẫu tổng hợp" },
        { method: "GET/PUT", path: "/api/ml/policy", auth: "Read / can_manage_baseline", desc: "Xem hoặc cấu hình chính sách ngăn chặn ML 3 cấp (Cảnh báo -> Cách ly TTL -> Chặn vĩnh viễn)" },
        { method: "POST/DEL", path: "/api/ml/dataset/{pcap|csv}", auth: "can_manage_baseline", desc: "Nạp cửa sổ PCAP gắn nhãn hoặc CSV vào custom_samples.jsonl hoặc xóa dữ liệu tùy chỉnh" },
        { method: "WS", path: "/ws/alerts", auth: "Token (tùy chọn)", desc: "Phát luồng status, metrics (1s), alert, ticket_update, ticket_message, group_*, presence" },
      ],
    },
    frontend: {
      summary:
        "Giao diện React 18 SPA tách nhỏ các tab bằng React.lazy(), tự thích ứng theo quyền RBAC, hỗ trợ đầy đủ song ngữ Anh/Việt (428+ khóa đối xứng) và giao diện Sáng/Tối.",
      modules: [
        { tab: "Tổng quan Trực tiếp", role: "Mọi vai trò", highlights: "Thẻ KPI, cảnh báo Chuỗi tấn công Đa giai đoạn, Sơ đồ mạng Lab tương tác, biểu đồ PPS & cột, Chặn / Tin cậy / Mở Ticket nhanh" },
        { tab: "Luồng Cảnh báo", role: "Mọi vai trò (nút theo quyền)", highlights: "Luồng WebSocket trực tiếp, Phát lại PCAP ngoại tuyến (.pcap/.pcapng), lọc tìm kiếm, hộp Soi gói tin (Hexdump & tầng) + tải PCAP" },
        { tab: "AI & Thuật toán", role: "Mọi vai trò (Huấn luyện ADMIN)", highlights: "Kho dữ liệu .pcap/.csv, Chính sách ngăn chặn ML 3 cấp (Cảnh báo/Cách ly/Chặn), 5-Fold CV F1, ROC-AUC, Ma trận nhầm lẫn & hồ sơ MAC" },
        { tab: "Quản lý Ticket", role: "Mọi vai trò (sửa theo quyền)", highlights: "6 thẻ KPI bấm lọc nhanh, chế độ Bảng & Kanban 4 cột, bộ lọc đa tiêu chí, thao tác hàng loạt & hộp Sửa chi tiết" },
        { tab: "Ticket & Trò chuyện SOC", role: "Mọi vai trò", highlights: "Phòng Ticket + Nhóm Tin nhắn, căn lề Trái (người khác) / Phải (bạn) / Giữa (SYSTEM), hiển thị avatar và gợi ý lệnh /" },
        { tab: "Phòng thủ & Cấu hình", role: "Mọi vai trò (sửa theo quyền)", highlights: "Chuyển chế độ IDS/IPS, Danh sách MAC chặn kèm đếm ngược TTL, sửa Baseline JSON, Máy phát hiện, Audit & Webhook" },
        { tab: "Nhật ký Sự cố", role: "Mọi vai trò", highlights: "Bảng tra cứu sự cố từ cơ sở dữ liệu kèm xuất JSON & CSV" },
        { tab: "Cài đặt Quản trị", role: "ADMIN (xem với vai trò khác)", highlights: "Quản lý thành viên, 7 quyền chi tiết + công tắc tắt tiếng (Mute), cấu hình nhóm chat & kiểm duyệt tin nhắn" },
        { tab: "Cài đặt Hồ sơ", role: "Mọi vai trò + Khách", highlights: "Tải ảnh đại diện (tự cắt vuông), 6 biểu tượng SOC, bảng màu, tên hiển thị, đổi mật khẩu, xem quyền hiệu lực & giao diện" },
        { tab: "Tài liệu Đặc tả", role: "Mọi vai trò + Khách", highlights: "Mục lục tương tác, tìm kiếm trực tiếp kiến trúc/API/CSDL, chế độ In PDF và tải file Markdown" },
      ],
    },
    verification: {
      summary:
        "Toàn bộ bộ phát hiện, lớp lưu trữ kép, API, phân quyền RBAC và giao diện React đều được kiểm chứng bằng bộ kiểm thử tự động và chạy thử trên Docker.",
      items: [
        { area: "Bộ Kiểm thử Đơn vị & Tích hợp Backend", command: "python -m unittest discover -s idps -p 'test_*.py' -v", scope: "43 ca kiểm thử cho bộ phát hiện ARP/DNS/TLS/LAN, tường lửa TTL/tự khóa, tương thích PostgreSQL/SQLite, chuyển dữ liệu, RBAC, nhóm chat, ticket, avatar, giới hạn export và WebSocket" },
        { area: "Bộ Kiểm thử Giao diện & Đóng gói Frontend", command: "npm test && npm run build (node:20-alpine)", scope: "9 ca Vitest + Testing Library kiểm chứng EN/VI, Sáng/Tối, đăng nhập RBAC, quyền Admin, căn lề chat Trái/Phải/Giữa, tải ảnh đại diện và Bảng/Kanban Ticket" },
        { area: "Cô lập PostgreSQL & Hạ tầng Docker", command: "docker compose up -d && migrate_sqlite_to_pg.py", scope: "Xác nhận mitm_postgres chỉ gắn mạng nội bộ idps_backend, không treo idle in transaction, và chuyển đủ 11 bảng bất biến từ SQLite" },
      ],
    },
  },
};

export function getSpecData(lang) {
  return lang === "vi" ? SPEC_DATA.vi : SPEC_DATA.en;
}

export function buildSpecMarkdown(lang, liveStatus) {
  const isVi = lang === "vi";
  const d = getSpecData(lang);
  const mode = liveStatus?.mode || "IPS";
  const db = liveStatus?.database_backend || "postgresql";
  const iface = liveStatus?.interface || "eth0";
  const netStatus = liveStatus?.network_status || "SAFE";

  const lines = [
    isVi
      ? "# MitM IDPS v2.0 — Tài liệu Đặc tả Hệ thống & Phần mềm"
      : "# MitM IDPS v2.0 — System & Software Specification",
    "",
    isVi
      ? `> **Trạng thái Trực tiếp:** Chế độ \`${mode}\` | Cơ sở dữ liệu \`${db}\` | Giao diện \`${iface}\` | Mạng \`${netStatus}\``
      : `> **Live Runtime Snapshot:** Mode \`${mode}\` | Database \`${db}\` | Interface \`${iface}\` | Network \`${netStatus}\``,
    "",
    `## 1. ${isVi ? "Tổng quan Hệ thống & Công nghệ" : "Executive Overview & Tech Stack"}`,
    d.overview.summary,
    "",
    `| ${isVi ? "Tầng" : "Layer"} | ${isVi ? "Công nghệ" : "Technology"} | ${isVi ? "Ghi chú" : "Notes"} |`,
    "|---|---|---|",
    ...d.overview.techStack.map((t) => `| ${t.layer} | ${t.tech} | ${t.notes} |`),
    "",
    `## 2. ${isVi ? "Kiến trúc Mạng & Cơ sở dữ liệu Cô lập" : "System & Isolated Network Architecture"}`,
    d.architecture.summary,
    "",
    ...d.architecture.zones.flatMap((z) => [
      `### ${z.zone}`,
      ...z.nodes.map((n) => `- **${n.name}** (\`${n.addr}\`): ${n.desc}`),
      "",
    ]),
    `### ${isVi ? "Luồng Xử lý Gói tin" : "Packet Processing Pipeline"}`,
    d.architecture.pipeline.join(" → "),
    "",
    `## 3. ${isVi ? "Bộ máy Phát hiện & Ma trận Mối đe dọa" : "Detection Engine & Threat Matrix"}`,
    d.detection.summary,
    "",
    `| ${isVi ? "Loại Cảnh báo" : "Alert Type"} | ${isVi ? "Tầng" : "Layer"} | ${isVi ? "Mô-đun" : "Module"} | ${isVi ? "Mức độ" : "Severity"} | ${isVi ? "Điều kiện Kích hoạt" : "Trigger Condition"} |`,
    "|---|---|---|---|---|",
    ...d.detection.rules.map((r) => `| \`${r.type}\` | ${r.layer} | \`${r.module}\` | ${r.severity} | ${r.trigger} |`),
    "",
    ...d.detection.notes.map((n) => `- ${n}`),
    "",
    `## 4. ${isVi ? "Mô hình Bảo mật & Ma trận Quyền RBAC" : "Security Model & RBAC Permissions Matrix"}`,
    d.rbac.summary,
    "",
    `| ${isVi ? "Quyền hạn" : "Permission Key"} | ADMIN | ANALYST | VIEWER | ${isVi ? "Mô tả" : "Description"} |`,
    "|---|---|---|---|---|",
    ...d.rbac.permissions.map(
      (p) =>
        `| \`${p.key}\` | ${p.vals[0] ? "YES" : "NO"} | ${p.vals[1] ? "YES" : "NO"} | ${p.vals[2] ? "YES" : "NO"} | ${p.desc} |`
    ),
    "",
    `- ${d.rbac.profileNote}`,
    "",
    `## 5. ${isVi ? "Lược đồ Cơ sở dữ liệu (11 Bảng)" : "Database Schema Specification (11 Tables)"}`,
    d.database.summary,
    "",
    `| ${isVi ? "Bảng" : "Table"} | ${isVi ? "Khóa chính" : "Primary Key"} | ${isVi ? "Các cột" : "Columns"} | ${isVi ? "Mục đích" : "Purpose"} |`,
    "|---|---|---|---|",
    ...d.database.tables.map((t) => `| \`${t.name}\` | \`${t.pk}\` | \`${t.cols}\` | ${t.purpose} |`),
    "",
    `## 6. ${isVi ? "Tham chiếu API REST & WebSocket" : "REST & WebSocket API Reference"}`,
    d.api.summary,
    "",
    `| Method | Endpoint | ${isVi ? "Quyền yêu cầu" : "Auth / Guard"} | ${isVi ? "Chức năng" : "Description"} |`,
    "|---|---|---|---|",
    ...d.api.endpoints.map((e) => `| \`${e.method}\` | \`${e.path}\` | ${e.auth} | ${e.desc} |`),
    "",
    `## 7. ${isVi ? "Mô-đun Giao diện & Trải nghiệm Người dùng" : "Frontend Modules & UX Specification"}`,
    d.frontend.summary,
    "",
    `| Tab | ${isVi ? "Vai trò" : "Access"} | ${isVi ? "Tính năng Chính" : "Key Capabilities"} |`,
    "|---|---|---|",
    ...d.frontend.modules.map((m) => `| **${m.tab}** | ${m.role} | ${m.highlights} |`),
    "",
    `## 8. ${isVi ? "Kiểm thử & Tiêu chuẩn Nghiệm thu" : "Verification & QA Criteria"}`,
    d.verification.summary,
    "",
    ...d.verification.items.map((v) => `- **${v.area}** (\`${v.command}\`): ${v.scope}`),
    "",
  ];

  return lines.join("\n");
}

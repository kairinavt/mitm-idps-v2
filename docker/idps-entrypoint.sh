#!/usr/bin/env bash
set -euo pipefail

# Enable IPv4 forwarding so mitm_idps acts as an inline gateway
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

# Disable ICMP redirects so victim traffic cannot bypass mitm_idps
sysctl -w net.ipv4.conf.all.send_redirects=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.send_redirects=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.accept_redirects=0 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.default.accept_redirects=0 >/dev/null 2>&1 || true

# Detect br-mitm interface dynamically so dual-homed backend DB networking never hijacks sniffing/NAT
MITM_IFACE="$(ip -o -4 addr show | awk '$4 ~ /^10\.10\.0\.30\// {print $2; exit}')"
MITM_IFACE="${MITM_IFACE:-eth0}"
export IDPS_INTERFACE="${IDPS_INTERFACE:-$MITM_IFACE}"

# Idempotently configure NAT MASQUERADE for 10.10.0.0/24
if ! iptables -t nat -C POSTROUTING -s 10.10.0.0/24 -o "$MITM_IFACE" -j MASQUERADE 2>/dev/null; then
    iptables -t nat -A POSTROUTING -s 10.10.0.0/24 -o "$MITM_IFACE" -j MASQUERADE
fi

if [ "${AUTO_START_IDPS:-0}" = "1" ]; then
    python3 /app/lab_services.py >/tmp/lab_services.log 2>&1 &
    for _ in 1 2 3 4 5; do
        if [ -f /app/certs/lab.internal.crt ]; then
            break
        fi
        sleep 1
    done
    exec python3 /app/main.py
fi

exec "$@"

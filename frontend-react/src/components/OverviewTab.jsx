import React, { useMemo } from "react";
import {
  Activity,
  Ban,
  BarChart3,
  Bell,
  CheckCircle2,
  Laptop,
  MessageSquare,
  Network,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useI18n } from "../i18n/I18nContext";
import { useTheme } from "../theme/ThemeContext";
import { severityBadgeClass } from "../utils/badges";

export default function OverviewTab({
  status,
  recentAlerts,
  trafficHistory,
  hosts,
  baseline,
  canAdmin,
  onQuickBlockMac,
  onQuickUnblockMac,
  onTrustHost,
  onOpenTicket,
}) {
  const { t } = useI18n();
  const { isLight } = useTheme();
  const net = String(status?.network_status || "SAFE").toUpperCase();
  const pps = status?.packets_per_sec || {};
  const correlated = status?.correlated_threats || [];
  const blockedSet = useMemo(() => new Set(status?.blocked_macs || []), [status]);

  const statusColor =
    net === "CRITICAL"
      ? "text-rose-400"
      : net === "SUSPICIOUS"
      ? "text-amber-400"
      : "text-emerald-400";

  // Dynamic topology nodes derived from /api/hosts + /api/baseline + fallback defaults
  const { trustedNodes, observedNodes } = useMemo(() => {
    const trustedMap = baseline?.trusted_hosts || { "10.10.0.10": "02:42:0a:0a:00:10" };
    const pktMap = new Map();
    (hosts || []).forEach((h) => pktMap.set(`${h.ip}-${h.mac}`, h));

    const trusted = [];
    Object.entries(trustedMap).forEach(([ip, mac]) => {
      if (ip === "10.10.0.30" || mac === "02:42:0a:0a:00:30") return;
      const obs = pktMap.get(`${ip}-${mac}`);
      trusted.push({ ip, mac, packets: obs?.packets ?? 0 });
    });

    const observed = [];
    (hosts || []).forEach((h) => {
      if (!h.trusted && h.mac !== "02:42:0a:0a:00:30") {
        observed.push(h);
      }
    });
    if (!observed.length) {
      observed.push({ ip: "10.10.0.20", mac: "02:42:0a:0a:00:20", packets: 0, trusted: false });
    }
    return { trustedNodes: trusted, observedNodes: observed };
  }, [hosts, baseline]);

  const hasBlockedNode = observedNodes.some((n) => blockedSet.has(n.mac));
  const attackerLinkStroke = hasBlockedNode || net === "CRITICAL"
    ? "#f43f5e"
    : net === "SUSPICIOUS"
    ? "#f59e0b"
    : "#10b981";

  const attackerLinkLabel = hasBlockedNode
    ? t("topo.isolated")
    : net === "CRITICAL"
    ? t("topo.mitm_alert")
    : net === "SUSPICIOUS"
    ? t("topo.suspicious")
    : t("topo.monitoring");

  const linkPillClass = hasBlockedNode || net === "CRITICAL"
    ? "border-rose-500/50 bg-rose-500/15 text-rose-300"
    : net === "SUSPICIOUS"
    ? "border-amber-500/50 bg-amber-500/15 text-amber-300"
    : "border-emerald-500/45 bg-emerald-500/15 text-emerald-300";

  // Analytics: Alerts Breakdown by Type + Top Offending MACs
  const { alertsByType, topAttackers } = useMemo(() => {
    const typeCounts = new Map();
    const macCounts = new Map();
    (recentAlerts || []).forEach((a) => {
      const tp = String(a.type || "UNKNOWN").replace(/_/g, " ");
      typeCounts.set(tp, (typeCounts.get(tp) || 0) + 1);
      if (a.source_mac && a.source_mac !== "00:00:00:00:00:00") {
        const cur = macCounts.get(a.source_mac) || { mac: a.source_mac, count: 0, maxScore: 0 };
        cur.count += 1;
        cur.maxScore = Math.max(cur.maxScore, Number(a.risk_score || 0));
        macCounts.set(a.source_mac, cur);
      }
    });
    const byType = Array.from(typeCounts.entries()).map(([name, count]) => ({ name, count }));
    const attackers = Array.from(macCounts.values()).sort((a, b) => b.count - a.count).slice(0, 5);
    return { alertsByType: byType, topAttackers: attackers };
  }, [recentAlerts]);

  return (
    <div className="space-y-5">
      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <article className="soc-card p-5">
          <div className="mb-3 flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.network_status")}
            </span>
            <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
              <Activity className="h-4 w-4" />
            </span>
          </div>
          <div id="kpi-status" className={`text-2xl font-bold tracking-tight ${statusColor}`}>
            {t(`status.${net}`)}
          </div>
          <p className="mt-1 text-xs text-slate-400">{t("kpi.risk_window")}</p>
        </article>

        <article className="soc-card p-5">
          <div className="mb-3 flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.active_mode")}
            </span>
            <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-500/15 text-indigo-400 ring-1 ring-indigo-500/30">
              <ShieldCheck className="h-4 w-4" />
            </span>
          </div>
          <div id="kpi-mode" className="text-2xl font-bold tracking-tight text-slate-100">
            {status?.mode || "IPS"}
          </div>
          <p id="kpi-mode-sub" className="mt-1 text-xs text-slate-400">
            {status?.mode === "IPS" ? t("kpi.mode_ips") : t("kpi.mode_ids")}
          </p>
        </article>

        <article className="soc-card p-5">
          <div className="mb-3 flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.blocked_macs")}
            </span>
            <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-rose-500/15 text-rose-400 ring-1 ring-rose-500/30">
              <Ban className="h-4 w-4" />
            </span>
          </div>
          <div id="kpi-blocked" className="text-2xl font-bold tracking-tight text-slate-100">
            {status?.blocked_mac_count ?? 0}
          </div>
          <p className="mt-1 text-xs text-slate-400">{t("kpi.drop_rules")}</p>
        </article>

        <article className="soc-card p-5">
          <div className="mb-3 flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {t("kpi.total_alerts")}
            </span>
            <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-amber-500/15 text-amber-400 ring-1 ring-amber-500/30">
              <Bell className="h-4 w-4" />
            </span>
          </div>
          <div id="kpi-alerts" className="text-2xl font-bold tracking-tight text-slate-100">
            {status?.total_alerts ?? 0}
          </div>
          <p id="kpi-pps-sub" className="mt-1 text-xs text-slate-400">
            {t("kpi.pps_total", { total: pps.total ?? 0 })}
          </p>
        </article>
      </div>

      {/* Multi-Stage Correlation Banner */}
      {correlated.length > 0 && (
        <div
          id="correlated-banner"
          className="flex flex-wrap items-center gap-2 rounded-2xl border border-rose-500/45 bg-rose-500/10 px-4 py-3 text-xs text-rose-200 shadow-lg shadow-rose-950/20"
        >
          <ShieldAlert className="h-4 w-4 shrink-0 text-rose-400" />
          <strong className="font-semibold text-rose-300">{t("corr.title")}</strong>
          <span id="correlated-text" className="font-mono">
            {correlated
              .map((item) => `${item.mac} (${(item.stages || []).join(" + ")})`)
              .join("; ")}
          </span>
        </div>
      )}

      {/* Dynamic Network Topology */}
      <div className="soc-card p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Network className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-100">
              {t("topo.title")}{" "}
              <code className="ml-1 rounded-md bg-slate-800/90 px-2 py-0.5 text-xs font-mono text-cyan-300">
                10.10.0.0/24
              </code>
            </h2>
          </div>
          <span id="topology-dedup-info" className="text-xs text-slate-400">
            {t("topo.dedup", { count: status?.suppressed_duplicates ?? 0 })}
          </span>
        </div>

        <div className="grid grid-cols-1 items-center gap-3 lg:grid-cols-[1fr_110px_220px_110px_1fr]">
          {/* Trusted Nodes Column */}
          <div className="space-y-2">
            <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
              {t("topo.trusted_hosts_col")} ({trustedNodes.length})
            </div>
            {!trustedNodes.length ? (
              <p className="rounded-xl border border-slate-800 bg-slate-950/60 p-4 text-center text-xs text-slate-500">
                {t("topo.no_trusted")}
              </p>
            ) : (
              trustedNodes.slice(0, 4).map((node) => (
                <div
                  key={`${node.ip}-${node.mac}`}
                  className="flex items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/60 p-3"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-sky-500/15 text-sky-300 ring-1 ring-sky-500/30">
                      <Laptop className="h-4 w-4" />
                    </span>
                    <div className="min-w-0">
                      <div className="truncate font-mono text-xs font-semibold text-white">
                        {node.ip}
                      </div>
                      <div className="truncate font-mono text-[10px] text-slate-400">
                        {node.mac}
                      </div>
                    </div>
                  </div>
                  <span className="shrink-0 rounded bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                    {t("topo.packets", { count: node.packets })}
                  </span>
                </div>
              ))
            )}
          </div>

          {/* Link 1 */}
          <div className="flex flex-col items-center justify-center gap-1.5 py-1">
            <svg className="hidden h-4 w-full lg:block" viewBox="0 0 110 12" fill="none">
              <line x1="0" y1="6" x2="110" y2="6" stroke="#10b981" strokeWidth="2.5" className="topo-flow-line" />
            </svg>
            <span className="rounded-full border border-emerald-500/45 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
              {t("topo.inline_route")}
            </span>
          </div>

          {/* Center Gateway */}
          <div className="flex flex-col items-center rounded-2xl border border-indigo-500/50 bg-indigo-950/25 p-4 text-center shadow-lg shadow-indigo-950/30">
            <div className="mb-2 flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/20 text-indigo-300 ring-1 ring-indigo-400/40">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <span className="text-[10px] font-bold uppercase tracking-wider text-indigo-300">
              {t("topo.gateway_col")}
            </span>
            <strong className="mt-0.5 text-sm text-white">mitm_idps</strong>
            <span className="mt-1 rounded bg-slate-900 px-2 py-0.5 font-mono text-xs text-indigo-200">
              10.10.0.30
            </span>
            <span className="mt-1 font-mono text-[11px] text-slate-400">02:42:0a:0a:00:30</span>
          </div>

          {/* Link 2 */}
          <div className="flex flex-col items-center justify-center gap-1.5 py-1">
            <svg className="hidden h-4 w-full lg:block" viewBox="0 0 110 12" fill="none">
              <line
                x1="0"
                y1="6"
                x2="110"
                y2="6"
                stroke={attackerLinkStroke}
                strokeWidth="2.5"
                className="topo-flow-line"
              />
            </svg>
            <span
              id="link-attacker-label"
              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${linkPillClass}`}
            >
              {attackerLinkLabel}
            </span>
          </div>

          {/* Discovered / Untrusted / Blocked Nodes Column */}
          <div className="space-y-2">
            <div className="text-[10px] font-bold uppercase tracking-wider text-slate-400">
              {t("topo.discovered_col")} ({observedNodes.length})
            </div>
            {observedNodes.slice(0, 4).map((node) => {
              const isBlocked = blockedSet.has(node.mac);
              return (
                <div
                  key={`${node.ip}-${node.mac}`}
                  className={`rounded-xl border p-3 transition ${
                    isBlocked
                      ? "border-rose-500/60 bg-rose-950/20"
                      : "border-slate-800 bg-slate-950/60"
                  }`}
                >
                  <div className="mb-2 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ring-1 ${
                          isBlocked
                            ? "bg-rose-500/20 text-rose-300 ring-rose-500/40"
                            : "bg-amber-500/15 text-amber-300 ring-amber-500/30"
                        }`}
                      >
                        <Terminal className="h-3.5 w-3.5" />
                      </span>
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-mono text-xs font-semibold text-white">
                            {node.ip}
                          </span>
                          {isBlocked && (
                            <span className="shrink-0 rounded-full border border-rose-500/50 bg-rose-500/20 px-1.5 py-0.5 text-[9px] font-bold uppercase text-rose-300">
                              {t("topo.blocked_badge")}
                            </span>
                          )}
                        </div>
                        <div className="truncate font-mono text-[10px] text-slate-400">
                          {node.mac}
                        </div>
                      </div>
                    </div>
                    <span className="shrink-0 rounded bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                      {t("topo.packets", { count: node.packets ?? 0 })}
                    </span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {isBlocked && onQuickUnblockMac ? (
                      <button
                        type="button"
                        disabled={!canAdmin}
                        title={!canAdmin ? t("rbac.admin_required") : ""}
                        onClick={() => onQuickUnblockMac(node.mac)}
                        className="btn btn-success btn-sm"
                      >
                        <ShieldCheck className="h-3 w-3" />
                        {t("defense.unblock")}
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={!canAdmin || isBlocked}
                        title={!canAdmin ? t("rbac.admin_required") : ""}
                        onClick={() => onQuickBlockMac(node.mac)}
                        className="btn btn-danger btn-sm"
                      >
                        <Ban className="h-3 w-3" />
                        {isBlocked ? t("topo.blocked_badge") : t("topo.quick_block")}
                      </button>
                    )}
                    {onTrustHost && !isBlocked && (
                      <button
                        type="button"
                        disabled={!canAdmin}
                        title={!canAdmin ? t("rbac.admin_required") : ""}
                        onClick={() => onTrustHost(node.ip, node.mac)}
                        className="btn btn-success btn-sm"
                      >
                        <CheckCircle2 className="h-3 w-3" />
                        {t("hosts.trust_btn")}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => onOpenTicket(node.mac)}
                      className="btn btn-warning btn-sm"
                    >
                      <MessageSquare className="h-3 w-3" />
                      {t("topo.quick_ticket")}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Traffic Chart + Recent Incidents */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <div className="soc-card p-5 xl:col-span-2">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-100">{t("chart.title")}</h2>
            <div className="flex items-center gap-4 text-xs text-slate-300">
              <span className="inline-flex items-center gap-1.5">
                <i className="h-2.5 w-2.5 rounded-full bg-sky-400" /> ARP
              </span>
              <span className="inline-flex items-center gap-1.5">
                <i className="h-2.5 w-2.5 rounded-full bg-amber-400" /> DNS
              </span>
              <span className="inline-flex items-center gap-1.5">
                <i className="h-2.5 w-2.5 rounded-full bg-emerald-400" /> TLS/TCP
              </span>
            </div>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trafficHistory} margin={{ top: 8, right: 10, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="gradArp" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={isLight ? "#0284c7" : "#38bdf8"} stopOpacity={isLight ? 0.28 : 0.35} />
                    <stop offset="95%" stopColor={isLight ? "#0284c7" : "#38bdf8"} stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradDns" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={isLight ? "#d97706" : "#f59e0b"} stopOpacity={isLight ? 0.26 : 0.32} />
                    <stop offset="95%" stopColor={isLight ? "#d97706" : "#f59e0b"} stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="gradTls" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={isLight ? "#059669" : "#10b981"} stopOpacity={isLight ? 0.26 : 0.32} />
                    <stop offset="95%" stopColor={isLight ? "#059669" : "#10b981"} stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  strokeDasharray="4 4"
                  stroke={isLight ? "rgba(100,116,139,0.22)" : "rgba(148,163,184,0.14)"}
                />
                <XAxis dataKey="time" hide />
                <YAxis stroke={isLight ? "#475569" : "#94a3b8"} fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: isLight ? "rgba(255, 255, 255, 0.98)" : "rgba(15, 23, 42, 0.95)",
                    borderColor: isLight ? "#cbd5e1" : "rgba(51, 65, 85, 0.9)",
                    borderRadius: "12px",
                    fontSize: "12px",
                    color: isLight ? "#0f172a" : "#f1f5f9",
                    boxShadow: isLight ? "0 10px 25px -5px rgba(15, 23, 42, 0.12)" : "0 10px 25px -5px rgba(0, 0, 0, 0.45)",
                  }}
                />
                <Area type="monotone" dataKey="arp" name="ARP" stroke={isLight ? "#0284c7" : "#38bdf8"} strokeWidth={2.2} fill="url(#gradArp)" isAnimationActive={false} />
                <Area type="monotone" dataKey="dns" name="DNS" stroke={isLight ? "#d97706" : "#f59e0b"} strokeWidth={2.2} fill="url(#gradDns)" isAnimationActive={false} />
                <Area type="monotone" dataKey="tls" name="TLS/TCP" stroke={isLight ? "#059669" : "#10b981"} strokeWidth={2.2} fill="url(#gradTls)" isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="soc-card p-5">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">{t("recent.title")}</h2>
            <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[10px] font-semibold text-slate-400">
              {t("recent.live")}
            </span>
          </div>

          <div id="overview-recent-list" className="space-y-2.5">
            {!recentAlerts.length ? (
              <p className="py-12 text-center text-xs text-slate-500">{t("recent.empty")}</p>
            ) : (
              recentAlerts.slice(0, 6).map((alert) => (
                <button
                  key={alert.id}
                  type="button"
                  onClick={() => onOpenTicket(alert.source_mac)}
                  className="block w-full rounded-xl border border-slate-800/90 bg-slate-950/60 p-3 text-left transition hover:border-indigo-500/45 hover:bg-slate-900/90"
                >
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-semibold text-slate-100">
                      {alert.type}
                    </span>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${severityBadgeClass(
                        alert.severity
                      )}`}
                    >
                      {alert.severity}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
                    <span className="truncate">{alert.detail}</span>
                    <code className="shrink-0 font-mono text-[10px] text-cyan-300">
                      {alert.source_mac}
                    </code>
                  </div>
                </button>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Analytics Row: Alerts by Type + Top Offenders */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
        <div className="soc-card p-5 xl:col-span-2">
          <div className="mb-4 flex items-center gap-2">
            <BarChart3 className="h-4 w-4 text-indigo-400" />
            <h2 className="text-sm font-semibold text-slate-100">{t("chart.alerts_by_type")}</h2>
          </div>

          {!alertsByType.length ? (
            <p className="py-12 text-center text-xs text-slate-500">{t("chart.no_alerts_yet")}</p>
          ) : (
            <div className="h-52 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={alertsByType} margin={{ top: 6, right: 12, left: -16, bottom: 0 }}>
                  <CartesianGrid
                    strokeDasharray="4 4"
                    stroke={isLight ? "rgba(100,116,139,0.22)" : "rgba(148,163,184,0.14)"}
                  />
                  <XAxis dataKey="name" stroke={isLight ? "#475569" : "#94a3b8"} fontSize={10} />
                  <YAxis stroke={isLight ? "#475569" : "#94a3b8"} fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: isLight ? "rgba(255, 255, 255, 0.98)" : "rgba(15, 23, 42, 0.95)",
                      borderColor: isLight ? "#cbd5e1" : "rgba(51, 65, 85, 0.9)",
                      borderRadius: "12px",
                      fontSize: "12px",
                      color: isLight ? "#0f172a" : "#f1f5f9",
                    }}
                  />
                  <Bar
                    dataKey="count"
                    fill={isLight ? "#4f46e5" : "#6366f1"}
                    radius={[6, 6, 0, 0]}
                    isAnimationActive={false}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="soc-card p-5">
          <h2 className="mb-3 text-sm font-semibold text-slate-100">{t("chart.top_attackers")}</h2>
          {!topAttackers.length ? (
            <p className="py-12 text-center text-xs text-slate-500">{t("chart.no_alerts_yet")}</p>
          ) : (
            <div className="space-y-2">
              {topAttackers.map((item) => (
                <button
                  key={item.mac}
                  type="button"
                  onClick={() => onOpenTicket(item.mac)}
                  className="flex w-full items-center justify-between rounded-xl border border-slate-800/80 bg-slate-950/60 px-3 py-2.5 text-left text-xs transition hover:border-indigo-500/45 hover:bg-slate-900/80"
                >
                  <code className="font-mono text-[11px] text-cyan-300">{item.mac}</code>
                  <div className="flex items-center gap-2">
                    <span className="rounded-full bg-rose-500/15 px-2 py-0.5 text-[10px] font-bold text-rose-300">
                      {item.count}
                    </span>
                    <span className="font-mono text-[10px] text-slate-400">
                      {item.maxScore}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

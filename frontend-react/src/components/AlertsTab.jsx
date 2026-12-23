import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Ban,
  Check,
  Download,
  Eye,
  FileCode2,
  MessageSquare,
  Search,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { api } from "../api/client";
import { useI18n } from "../i18n/I18nContext";
import { actionBadgeClass, formatTimestamp, severityBadgeClass } from "../utils/badges";

const SEVERITIES = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"];
const MAX_PCAP_BYTES = 200 * 1024 * 1024;
const PCAP_POLL_INTERVAL_MS = 400;

export default function AlertsTab({
  alerts,
  blockedMacs = [],
  canAdmin,
  canAnalyze,
  onQuickBlockMac,
  onQuickUnblockMac,
  onQuickWhitelist,
  onResolveAlert,
  onOpenTicket,
  onInspectAlert,
  onAfterReplay,
  onToast,
}) {
  const { t } = useI18n();
  const blockedSet = useMemo(
    () => new Set((blockedMacs || []).map((m) => String(m || "").toLowerCase())),
    [blockedMacs]
  );
  const [query, setQuery] = useState("");
  const [sevFilter, setSevFilter] = useState("ALL");
  const [paceMs, setPaceMs] = useState("0");
  const [preserveTimestamps, setPreserveTimestamps] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [activeJob, setActiveJob] = useState(null);
  const [cancellingJob, setCancellingJob] = useState(false);
  const [replaySummary, setReplaySummary] = useState(null);
  const fileInputRef = useRef(null);
  const pollTimerRef = useRef(null);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (pollTimerRef.current) {
        clearTimeout(pollTimerRef.current);
        pollTimerRef.current = null;
      }
    };
  }, []);

  const sleepPoll = (ms) =>
    new Promise((resolve) => {
      pollTimerRef.current = setTimeout(() => {
        pollTimerRef.current = null;
        resolve();
      }, ms);
    });

  const handleCancelJob = async () => {
    if (!activeJob?.job_id || cancellingJob) return;
    setCancellingJob(true);
    try {
      const updated = await api.cancelPcapReplayJob(activeJob.job_id);
      if (mountedRef.current && updated) {
        setActiveJob(updated);
      }
    } catch (err) {
      if (mountedRef.current) {
        onToast?.(err?.message || "Failed to cancel PCAP job", "error");
      }
    } finally {
      if (mountedRef.current) {
        setCancellingJob(false);
      }
    }
  };

  const handlePcapFileSelected = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_PCAP_BYTES) {
      onToast?.(t("alerts.pcap_too_large"), "error");
      e.target.value = "";
      return;
    }

    setReplaying(true);
    setActiveJob({ filename: file.name, status: "uploading", packets_processed: 0, alerts_triggered: 0 });
    try {
      let job = await api.uploadPcapReplay(file, {
        filename: file.name,
        pace_ms: Number(paceMs) || 0,
        preserve_timestamps: preserveTimestamps,
      });
      if (!mountedRef.current) return;
      setActiveJob(job);

      while (mountedRef.current && job?.job_id && (job.status === "queued" || job.status === "running")) {
        await sleepPoll(PCAP_POLL_INTERVAL_MS);
        if (!mountedRef.current) return;
        job = await api.getPcapReplayJob(job.job_id);
        if (!mountedRef.current) return;
        setActiveJob(job);
      }

      if (!mountedRef.current) return;

      if (job?.status === "failed") {
        throw new Error(job.error || "PCAP replay failed");
      }

      if (job?.status === "cancelled") {
        setReplaySummary(job);
        onToast?.(
          t("alerts.pcap_cancelled", {
            filename: job.filename || file.name,
            processed: job.packets_processed ?? 0,
          }),
          "info"
        );
        await onAfterReplay?.();
        return;
      }

      setReplaySummary(job);
      onToast?.(
        t("toast.pcap_replayed", {
          filename: job?.filename || file.name,
          processed: job?.packets_processed ?? 0,
          alerts: job?.alerts_triggered ?? 0,
        }),
        Number(job?.alerts_triggered) > 0 ? "info" : "success"
      );
      await onAfterReplay?.();
    } catch (err) {
      if (mountedRef.current) {
        onToast?.(err?.message || "PCAP replay failed", "error");
      }
    } finally {
      if (mountedRef.current) {
        setReplaying(false);
        setActiveJob(null);
        setCancellingJob(false);
      }
      e.target.value = "";
    }
  };

  const filteredAlerts = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (alerts || []).filter((a) => {
      if (sevFilter !== "ALL" && String(a.severity || "").toUpperCase() !== sevFilter) {
        return false;
      }
      if (!q) return true;
      const hay = `${a.type} ${a.source_mac} ${a.affected_ip} ${a.detail} ${a.action_taken}`.toLowerCase();
      return hay.includes(q);
    });
  }, [alerts, query, sevFilter]);

  return (
    <div className="soc-card p-5">
      <div className="mb-4 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-white">{t("alerts.title")}</h2>
          <p className="mt-0.5 text-xs text-slate-400">{t("alerts.subtitle")}</p>
        </div>
      </div>

      {/* Offline PCAP Replay Bar (Real Packet Pipeline) */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-cyan-500/25 bg-cyan-500/5 px-3.5 py-2.5">
        <div className="flex items-center gap-2 text-xs text-slate-300">
          <FileCode2 className="h-4 w-4 shrink-0 text-cyan-400" />
          <span>{t("alerts.pcap_hint")}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700/70 bg-slate-900/60 px-2.5 py-1.5 text-xs text-slate-300 select-none">
            <input
              id="pcap-preserve-ts"
              type="checkbox"
              checked={preserveTimestamps}
              onChange={(e) => setPreserveTimestamps(e.target.checked)}
              disabled={!canAnalyze || replaying}
              className="h-3.5 w-3.5 rounded border-slate-600 text-cyan-400 focus:ring-cyan-500"
            />
            <span>{t("alerts.pcap_preserve_ts")}</span>
          </label>

          <select
            id="pcap-pace-select"
            aria-label="PCAP Replay Pace"
            value={paceMs}
            onChange={(e) => setPaceMs(e.target.value)}
            disabled={!canAnalyze || replaying}
            className="soc-input !w-auto !py-1.5 text-xs"
          >
            <option value="0">{t("alerts.pcap_pace_instant")}</option>
            <option value="250">{t("alerts.pcap_pace_250")}</option>
            <option value="500">{t("alerts.pcap_pace_500")}</option>
          </select>

          <input
            ref={fileInputRef}
            id="pcap-file-input"
            type="file"
            accept=".pcap,.pcapng,.cap"
            className="hidden"
            onChange={handlePcapFileSelected}
          />
          <button
            id="btn-pcap-replay"
            type="button"
            disabled={!canAnalyze || replaying}
            title={!canAnalyze ? t("rbac.analyst_required") : t("alerts.pcap_hint")}
            onClick={() => fileInputRef.current?.click()}
            className="btn btn-info btn-sm"
          >
            <Upload className="h-3.5 w-3.5" />
            {replaying ? t("alerts.pcap_replaying") : t("alerts.pcap_replay")}
          </button>
        </div>

        {replaying && activeJob && (
          <div
            id="pcap-replay-progress"
            className="flex w-full flex-wrap items-center justify-between gap-2 border-t border-cyan-500/20 pt-2 text-xs font-medium text-cyan-200"
          >
            <span>
              {activeJob.status === "uploading"
                ? t("alerts.pcap_uploading")
                : t("alerts.pcap_running", {
                    filename: activeJob.filename || "capture.pcap",
                    processed: activeJob.packets_processed ?? 0,
                    alerts: activeJob.alerts_triggered ?? 0,
                  })}
            </span>
            {activeJob.job_id && (
              <button
                id="btn-pcap-cancel"
                type="button"
                disabled={cancellingJob}
                onClick={handleCancelJob}
                className="btn btn-danger btn-sm"
              >
                {t("alerts.pcap_cancel")}
              </button>
            )}
          </div>
        )}

        {replaySummary && (
          <div
            id="pcap-replay-summary"
            className="w-full border-t border-cyan-500/20 pt-2 text-xs font-medium text-cyan-200"
          >
            {replaySummary.status === "cancelled"
              ? t("alerts.pcap_cancelled", {
                  filename: replaySummary.filename,
                  processed: replaySummary.packets_processed,
                })
              : replaySummary.packets_total !== null && replaySummary.packets_total !== undefined
                ? t("alerts.pcap_result", {
                    filename: replaySummary.filename,
                    processed: replaySummary.packets_processed,
                    total: replaySummary.packets_total,
                    alerts: replaySummary.alerts_triggered,
                  })
                : t("alerts.pcap_result_stream", {
                    filename: replaySummary.filename,
                    processed: replaySummary.packets_processed,
                    alerts: replaySummary.alerts_triggered,
                  })}
            {replaySummary.alert_types?.length > 0 && (
              <span className="ml-2 font-mono text-[11px] text-amber-300">
                [{replaySummary.alert_types.join(", ")}]
              </span>
            )}
          </div>
        )}
      </div>

      {/* Filter Toolbar */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div className="relative min-w-[240px] flex-1 max-w-md">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("alerts.search_ph")}
            className="soc-input pl-9 text-xs"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {SEVERITIES.map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setSevFilter(sev)}
              className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                sevFilter === sev
                  ? "border-indigo-400/60 bg-indigo-500/25 text-indigo-100"
                  : "border-slate-800 bg-slate-900/70 text-slate-400 hover:border-slate-700 hover:text-slate-200"
              }`}
            >
              {sev === "ALL" ? t("alerts.all_sev") : sev}
            </button>
          ))}
        </div>
      </div>

      <div className="overflow-x-auto rounded-xl border border-slate-800/80">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-3.5 py-3">{t("col.time_utc")}</th>
              <th className="px-3.5 py-3">{t("col.severity")}</th>
              <th className="px-3.5 py-3">{t("col.type")}</th>
              <th className="px-3.5 py-3">{t("col.score")}</th>
              <th className="px-3.5 py-3">{t("col.source_mac")}</th>
              <th className="px-3.5 py-3">{t("col.affected_ip")}</th>
              <th className="px-3.5 py-3">{t("col.action")}</th>
              <th className="px-3.5 py-3">{t("col.evidence")}</th>
              <th className="px-3.5 py-3">{t("col.controls")}</th>
            </tr>
          </thead>
          <tbody id="live-alerts-tbody" className="divide-y divide-slate-800/70">
            {!filteredAlerts.length ? (
              <tr>
                <td colSpan={9} className="py-12 text-center text-slate-500">
                  {t("alerts.empty")}
                </td>
              </tr>
            ) : (
              filteredAlerts.map((alert) => (
                <tr key={alert.id} className="transition hover:bg-slate-900/70">
                  <td className="whitespace-nowrap px-3.5 py-3 font-mono text-[11px] text-slate-400">
                    {formatTimestamp(alert.timestamp)}
                  </td>
                  <td className="px-3.5 py-3">
                    <span
                      className={`inline-block rounded-full border px-2.5 py-0.5 text-[10px] font-bold ${severityBadgeClass(
                        alert.severity
                      )}`}
                    >
                      {alert.severity}
                    </span>
                  </td>
                  <td className="whitespace-nowrap px-3.5 py-3 font-medium text-slate-200">
                    {alert.type}
                  </td>
                  <td className="px-3.5 py-3 font-mono font-semibold text-slate-200">
                    {alert.risk_score}
                  </td>
                  <td className="px-3.5 py-3">
                    <code className="rounded bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                      {alert.source_mac}
                    </code>
                  </td>
                  <td className="whitespace-nowrap px-3.5 py-3 font-mono text-slate-300">
                    {alert.affected_ip || "-"}
                  </td>
                  <td className="px-3.5 py-3">
                    <span
                      className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold ${actionBadgeClass(
                        alert.action_taken
                      )}`}
                    >
                      {alert.action_taken}
                    </span>
                  </td>
                  <td className="max-w-xs px-3.5 py-3 text-slate-300">
                    {alert.detail}
                  </td>
                  <td className="px-3.5 py-3">
                    <div className="flex flex-wrap gap-1.5">
                      {blockedSet.has(String(alert.source_mac || "").toLowerCase()) && onQuickUnblockMac ? (
                        <button
                          type="button"
                          disabled={!canAdmin}
                          title={!canAdmin ? t("rbac.admin_required") : ""}
                          onClick={() => onQuickUnblockMac(alert.source_mac)}
                          className="btn btn-success btn-sm"
                        >
                          <ShieldCheck className="h-3 w-3" />
                          {t("defense.unblock")}
                        </button>
                      ) : (
                        <button
                          type="button"
                          disabled={!canAdmin}
                          title={!canAdmin ? t("rbac.admin_required") : ""}
                          onClick={() => onQuickBlockMac(alert.source_mac)}
                          className="btn btn-danger btn-sm"
                        >
                          <Ban className="h-3 w-3" />
                          {t("btn.block")}
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={!canAdmin || blockedSet.has(String(alert.source_mac || "").toLowerCase())}
                        title={
                          !canAdmin
                            ? t("rbac.admin_required")
                            : blockedSet.has(String(alert.source_mac || "").toLowerCase())
                            ? t("toast.cannot_trust_blocked", { mac: alert.source_mac })
                            : ""
                        }
                        onClick={() => onQuickWhitelist(alert.affected_ip, alert.source_mac)}
                        className="btn btn-success btn-sm"
                      >
                        <ShieldCheck className="h-3 w-3" />
                        {t("btn.whitelist")}
                      </button>
                      <button
                        type="button"
                        disabled={!canAnalyze}
                        title={!canAnalyze ? t("rbac.analyst_required") : ""}
                        onClick={() => onResolveAlert(alert.id)}
                        className="btn btn-primary btn-sm"
                      >
                        <Check className="h-3 w-3" />
                        {t("btn.resolve")}
                      </button>
                      <button
                        type="button"
                        onClick={() => onOpenTicket(alert.source_mac)}
                        className="btn btn-warning btn-sm"
                      >
                        <MessageSquare className="h-3 w-3" />
                        {t("btn.ticket_chat")}
                      </button>
                      <button
                        type="button"
                        onClick={() => onInspectAlert(alert)}
                        className="btn btn-secondary btn-sm"
                      >
                        <Eye className="h-3 w-3" />
                        {t("btn.inspect")}
                      </button>
                      <a
                        href={api.getAlertPcapUrl(alert.id)}
                        className="btn btn-info btn-sm"
                      >
                        <Download className="h-3 w-3" />
                        {t("btn.pcap")}
                      </a>
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

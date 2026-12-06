import React, { useEffect, useMemo, useState } from "react";
import {
  Ban,
  BellRing,
  CheckCircle2,
  RefreshCw,
  Save,
  Send,
  Shield,
  ShieldAlert,
  Unlock,
} from "lucide-react";
import { api } from "../api/client";
import { useI18n } from "../i18n/I18nContext";
import { formatTimestamp } from "../utils/badges";

export default function DefenseTab({
  mode,
  blockedMacs,
  baseline,
  hosts,
  auditLogs,
  notifications,
  canAdmin,
  onModeChanged,
  onRefreshDefense,
  onToast,
}) {
  const { t } = useI18n();

  const [macInput, setMacInput] = useState("");
  const [reasonInput, setReasonInput] = useState("");
  const [ttlSelect, setTtlSelect] = useState("0");

  const [baseIface, setBaseIface] = useState("eth0");
  const [baseArpLimit, setBaseArpLimit] = useState("15");
  const [baseHostsJson, setBaseHostsJson] = useState("{}");
  const [baseDnsJson, setBaseDnsJson] = useState("{}");
  const [baseCertsJson, setBaseCertsJson] = useState("{}");

  const [hookEnabled, setHookEnabled] = useState(false);
  const [hookUrl, setHookUrl] = useState("");
  const [hookMinSev, setHookMinSev] = useState("HIGH");
  const [hookCorrelatedOnly, setHookCorrelatedOnly] = useState(false);

  useEffect(() => {
    if (!baseline) return;
    setBaseIface(baseline.interface || "eth0");
    setBaseArpLimit(String(baseline.arp_rate_limit_per_sec || 15));
    setBaseHostsJson(JSON.stringify(baseline.trusted_hosts || {}, null, 2));
    setBaseDnsJson(JSON.stringify(baseline.trusted_dns || {}, null, 2));
    setBaseCertsJson(JSON.stringify(baseline.trusted_tls_certs || {}, null, 2));
  }, [baseline]);

  useEffect(() => {
    if (!notifications) return;
    setHookEnabled(Boolean(notifications.enabled));
    setHookUrl(notifications.webhook_url || "");
    setHookMinSev(notifications.min_severity || "HIGH");
    setHookCorrelatedOnly(Boolean(notifications.notify_correlated_only));
  }, [notifications]);

  const isJsonValid = useMemo(() => {
    try {
      JSON.parse(baseHostsJson);
      JSON.parse(baseDnsJson);
      JSON.parse(baseCertsJson);
      return true;
    } catch (_) {
      return false;
    }
  }, [baseHostsJson, baseDnsJson, baseCertsJson]);

  const handleSetMode = async (nextMode) => {
    try {
      const res = await api.setMode(nextMode);
      onModeChanged(res.status);
      onToast(t(nextMode === "IDS" ? "toast.mode_ids" : "toast.mode_ips"), "success");
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleManualBlock = async (e) => {
    e.preventDefault();
    const cleanMac = macInput.trim();
    const ttlVal = Number(ttlSelect || "0");
    try {
      await api.blockMac(cleanMac, reasonInput.trim(), ttlVal > 0 ? ttlVal : null);
      setMacInput("");
      setReasonInput("");
      onToast(t("toast.blocked_mac", { mac: cleanMac }), "success");
      await onRefreshDefense();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleUnblock = async (mac) => {
    try {
      await api.unblockMac(mac);
      onToast(t("toast.unblocked_mac", { mac }), "success");
      await onRefreshDefense();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleTrustHost = async (ip, mac) => {
    try {
      await api.trustHost(ip, mac);
      onToast(t("toast.trusted_host", { ip, mac }), "success");
      await onRefreshDefense();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleReloadBaseline = async () => {
    try {
      await onRefreshDefense();
      onToast(t("toast.baseline_reloaded"), "success");
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleSaveBaseline = async (e) => {
    e.preventDefault();
    try {
      const payload = {
        interface: baseIface.trim(),
        mode: mode || "IPS",
        arp_rate_limit_per_sec: Number(baseArpLimit),
        trusted_hosts: JSON.parse(baseHostsJson),
        trusted_dns: JSON.parse(baseDnsJson),
        trusted_tls_certs: JSON.parse(baseCertsJson),
      };
      await api.updateBaseline(payload);
      await onRefreshDefense();
      onToast(t("toast.baseline_saved"), "success");
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleSaveWebhook = async (e) => {
    e.preventDefault();
    try {
      await api.updateNotifications({
        enabled: hookEnabled,
        webhook_url: hookUrl.trim(),
        min_severity: hookMinSev,
        notify_correlated_only: hookCorrelatedOnly,
      });
      await onRefreshDefense();
      onToast(t("notify.saved"), "success");
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleTestWebhook = async () => {
    try {
      const res = await api.testNotification();
      if (res.ok) {
        onToast(t("notify.test_ok", { detail: res.detail }), "success");
      } else {
        onToast(t("notify.test_fail", { detail: res.detail }), "error");
      }
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
        {/* Enforcement Mode & Blacklist */}
        <div className="soc-card p-5">
          <h2 className="mb-4 text-base font-semibold text-white">{t("defense.title")}</h2>

          <div className="mb-4 rounded-xl border border-slate-800 bg-slate-950/60 p-4">
            <div className="mb-3">
              <strong className="text-xs font-semibold text-slate-200">{t("defense.engine")}</strong>
              <p className="mt-0.5 text-xs text-slate-400">{t("defense.engine_desc")}</p>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <button
                id="btn-mode-ids"
                type="button"
                disabled={!canAdmin}
                title={!canAdmin ? t("rbac.admin_required") : ""}
                onClick={() => handleSetMode("IDS")}
                className={`flex flex-col items-start rounded-xl border p-3 text-left transition disabled:opacity-50 ${
                  mode === "IDS"
                    ? "border-indigo-400/70 bg-indigo-500/20 text-white"
                    : "border-slate-800 bg-slate-900/70 text-slate-400 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center gap-1.5 text-xs font-bold">
                  <ShieldAlert className="h-3.5 w-3.5 text-amber-400" />
                  {t("defense.ids_mode")}
                </div>
                <span className="mt-1 text-[11px] text-slate-400">{t("defense.ids_desc")}</span>
              </button>

              <button
                id="btn-mode-ips"
                type="button"
                disabled={!canAdmin}
                title={!canAdmin ? t("rbac.admin_required") : ""}
                onClick={() => handleSetMode("IPS")}
                className={`flex flex-col items-start rounded-xl border p-3 text-left transition disabled:opacity-50 ${
                  mode === "IPS"
                    ? "border-indigo-400/70 bg-indigo-500/20 text-white"
                    : "border-slate-800 bg-slate-900/70 text-slate-400 hover:border-slate-700"
                }`}
              >
                <div className="flex items-center gap-1.5 text-xs font-bold">
                  <Shield className="h-3.5 w-3.5 text-emerald-400" />
                  {t("defense.ips_mode")}
                </div>
                <span className="mt-1 text-[11px] text-slate-400">{t("defense.ips_desc")}</span>
              </button>
            </div>
          </div>

          <form onSubmit={handleManualBlock} className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-4">
            <input
              id="manual-mac-input"
              type="text"
              value={macInput}
              onChange={(e) => setMacInput(e.target.value)}
              placeholder="02:42:0a:0a:00:20"
              className="soc-input font-mono text-xs"
              required
            />
            <input
              id="manual-reason-input"
              type="text"
              value={reasonInput}
              onChange={(e) => setReasonInput(e.target.value)}
              placeholder={t("defense.reason_placeholder")}
              className="soc-input text-xs"
            />
            <select
              id="manual-ttl-select"
              value={ttlSelect}
              onChange={(e) => setTtlSelect(e.target.value)}
              aria-label="Quarantine duration"
              className="soc-input text-xs"
            >
              <option value="0">{t("defense.ttl_perm")}</option>
              <option value="300">{t("defense.ttl_5m")}</option>
              <option value="900">{t("defense.ttl_15m")}</option>
              <option value="3600">{t("defense.ttl_1h")}</option>
            </select>
            <button
              type="submit"
              disabled={!canAdmin}
              title={!canAdmin ? t("rbac.admin_required") : ""}
              className="btn btn-danger"
            >
              <Ban className="h-3.5 w-3.5" />
              {t("defense.block_mac")}
            </button>
          </form>

          <div className="overflow-x-auto rounded-xl border border-slate-800/80">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">{t("col.blocked_mac")}</th>
                  <th className="px-3 py-2.5">{t("col.blocked_at")}</th>
                  <th className="px-3 py-2.5">{t("col.expires_ttl")}</th>
                  <th className="px-3 py-2.5">{t("col.reason")}</th>
                  <th className="px-3 py-2.5">{t("col.control")}</th>
                </tr>
              </thead>
              <tbody id="blocked-macs-tbody" className="divide-y divide-slate-800/70">
                {!blockedMacs.length ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-500">
                      {t("defense.empty_blocked")}
                    </td>
                  </tr>
                ) : (
                  blockedMacs.map((entry) => (
                    <tr key={entry.mac} className="hover:bg-slate-900/70">
                      <td className="px-3 py-2.5">
                        <code className="rounded bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                          {entry.mac}
                        </code>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-slate-400">
                        {formatTimestamp(entry.blocked_at)}
                      </td>
                      <td className="px-3 py-2.5 text-slate-300">
                        {entry.remaining_seconds !== null && entry.remaining_seconds !== undefined
                          ? t("defense.ttl_left", { s: entry.remaining_seconds })
                          : t("defense.ttl_permanent")}
                      </td>
                      <td className="px-3 py-2.5 text-slate-300">{entry.reason || "-"}</td>
                      <td className="px-3 py-2.5">
                        <button
                          type="button"
                          disabled={!canAdmin}
                          title={!canAdmin ? t("rbac.admin_required") : ""}
                          onClick={() => handleUnblock(entry.mac)}
                          className="btn btn-secondary btn-sm"
                        >
                          <Unlock className="h-3 w-3" />
                          {t("defense.unblock")}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Baseline Editor */}
        <div className="soc-card p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-white">{t("baseline.title")}</h2>
            <div className="flex items-center gap-2">
              <span
                className={`rounded-full border px-2.5 py-0.5 text-[10px] font-bold ${
                  isJsonValid
                    ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                }`}
              >
                {isJsonValid ? t("baseline.valid_json") : t("baseline.invalid_json")}
              </span>
              <button type="button" onClick={handleReloadBaseline} className="btn btn-secondary btn-sm">
                <RefreshCw className="h-3 w-3" />
                {t("baseline.reload")}
              </button>
            </div>
          </div>

          <form onSubmit={handleSaveBaseline} className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="base-interface" className="mb-1 block text-xs font-medium text-slate-300">
                  {t("baseline.iface")}
                </label>
                <input
                  id="base-interface"
                  type="text"
                  value={baseIface}
                  onChange={(e) => setBaseIface(e.target.value)}
                  className="soc-input font-mono text-xs"
                  required
                />
              </div>
              <div>
                <label htmlFor="base-arp-limit" className="mb-1 block text-xs font-medium text-slate-300">
                  {t("baseline.arp_limit")}
                </label>
                <input
                  id="base-arp-limit"
                  type="number"
                  min="1"
                  value={baseArpLimit}
                  onChange={(e) => setBaseArpLimit(e.target.value)}
                  className="soc-input font-mono text-xs"
                  required
                />
              </div>
            </div>

            <div>
              <label htmlFor="base-trusted-hosts" className="mb-1 block text-xs font-medium text-slate-300">
                {t("baseline.trusted_hosts")}
              </label>
              <textarea
                id="base-trusted-hosts"
                rows={4}
                value={baseHostsJson}
                onChange={(e) => setBaseHostsJson(e.target.value)}
                className="soc-input font-mono text-xs"
              />
            </div>

            <div>
              <label htmlFor="base-trusted-dns" className="mb-1 block text-xs font-medium text-slate-300">
                {t("baseline.trusted_dns")}
              </label>
              <textarea
                id="base-trusted-dns"
                rows={3}
                value={baseDnsJson}
                onChange={(e) => setBaseDnsJson(e.target.value)}
                className="soc-input font-mono text-xs"
              />
            </div>

            <div>
              <label htmlFor="base-trusted-certs" className="mb-1 block text-xs font-medium text-slate-300">
                {t("baseline.trusted_certs")}
              </label>
              <textarea
                id="base-trusted-certs"
                rows={3}
                value={baseCertsJson}
                onChange={(e) => setBaseCertsJson(e.target.value)}
                className="soc-input font-mono text-xs"
              />
            </div>

            <button
              type="submit"
              disabled={!isJsonValid || !canAdmin}
              title={!canAdmin ? t("rbac.admin_required") : ""}
              className="btn btn-primary w-full py-2.5"
            >
              <Save className="h-3.5 w-3.5" />
              {t("baseline.save")}
            </button>
          </form>
        </div>
      </div>

      {/* Hosts + Audit Logs */}
      <div className="grid grid-cols-1 gap-5 xl:grid-cols-2">
        <div className="soc-card p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-base font-semibold text-white">{t("hosts.title")}</h2>
            <span className="text-xs text-slate-400">{t("hosts.sub")}</span>
          </div>
          <div className="overflow-x-auto rounded-xl border border-slate-800/80">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">{t("col.ip")}</th>
                  <th className="px-3 py-2.5">{t("col.mac")}</th>
                  <th className="px-3 py-2.5">{t("col.packets")}</th>
                  <th className="px-3 py-2.5">{t("col.trust")}</th>
                  <th className="px-3 py-2.5">{t("col.action")}</th>
                </tr>
              </thead>
              <tbody id="discovered-hosts-tbody" className="divide-y divide-slate-800/70">
                {!hosts.length ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-500">
                      {t("hosts.empty")}
                    </td>
                  </tr>
                ) : (
                  hosts.map((h) => (
                    <tr key={`${h.ip}-${h.mac}`} className="hover:bg-slate-900/70">
                      <td className="px-3 py-2.5 font-mono text-slate-200">{h.ip}</td>
                      <td className="px-3 py-2.5">
                        <code className="rounded bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                          {h.mac}
                        </code>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-slate-300">{h.packets ?? 0}</td>
                      <td className="px-3 py-2.5">
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                            h.trusted
                              ? "border-emerald-500/45 bg-emerald-500/15 text-emerald-300"
                              : "border-amber-500/45 bg-amber-500/15 text-amber-300"
                          }`}
                        >
                          {h.trusted ? t("hosts.trusted") : t("hosts.untrusted")}
                        </span>
                      </td>
                      <td className="px-3 py-2.5">
                        {!h.trusted ? (
                          <button
                            type="button"
                            disabled={!canAdmin}
                            title={!canAdmin ? t("rbac.admin_required") : ""}
                            onClick={() => handleTrustHost(h.ip, h.mac)}
                            className="btn btn-success btn-sm"
                          >
                            <CheckCircle2 className="h-3 w-3" />
                            {t("hosts.trust_btn")}
                          </button>
                        ) : (
                          <span className="text-slate-500">-</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="soc-card p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-base font-semibold text-white">{t("audit.title")}</h2>
            <span className="text-xs text-slate-400">{t("audit.sub")}</span>
          </div>
          <div className="overflow-x-auto rounded-xl border border-slate-800/80">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">{t("col.time_utc")}</th>
                  <th className="px-3 py-2.5">{t("col.actor")}</th>
                  <th className="px-3 py-2.5">{t("col.action")}</th>
                  <th className="px-3 py-2.5">{t("col.target")}</th>
                  <th className="px-3 py-2.5">{t("col.detail")}</th>
                </tr>
              </thead>
              <tbody id="audit-logs-tbody" className="divide-y divide-slate-800/70">
                {!auditLogs.length ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-500">
                      {t("audit.empty")}
                    </td>
                  </tr>
                ) : (
                  auditLogs.slice(0, 30).map((entry, idx) => (
                    <tr key={`${entry.timestamp}-${idx}`} className="hover:bg-slate-900/70">
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-slate-400">
                        {formatTimestamp(entry.timestamp)}
                      </td>
                      <td className="px-3 py-2.5 text-slate-200">
                        {entry.actor} ({entry.role})
                      </td>
                      <td className="px-3 py-2.5 font-mono text-indigo-300">{entry.action}</td>
                      <td className="px-3 py-2.5 font-mono text-slate-300">{entry.target || "-"}</td>
                      <td className="px-3 py-2.5 text-slate-400">{entry.detail || "-"}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* External Webhook Alert Notifications */}
      <div className="soc-card p-5">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <BellRing className="h-4 w-4 text-amber-400" />
            <h2 className="text-base font-semibold text-white">{t("notify.title")}</h2>
          </div>
          <span className="text-xs text-slate-400">{t("notify.sub")}</span>
        </div>

        <form onSubmit={handleSaveWebhook} className="grid grid-cols-1 gap-4 lg:grid-cols-12 lg:items-end">
          <div className="lg:col-span-5">
            <label htmlFor="webhook-url" className="mb-1 block text-xs font-medium text-slate-300">
              {t("notify.url")}
            </label>
            <input
              id="webhook-url"
              type="url"
              value={hookUrl}
              onChange={(e) => setHookUrl(e.target.value)}
              placeholder={t("notify.url_ph")}
              className="soc-input font-mono text-xs"
            />
          </div>

          <div className="lg:col-span-2">
            <label htmlFor="webhook-min-sev" className="mb-1 block text-xs font-medium text-slate-300">
              {t("notify.min_sev")}
            </label>
            <select
              id="webhook-min-sev"
              value={hookMinSev}
              onChange={(e) => setHookMinSev(e.target.value)}
              className="soc-input text-xs"
            >
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
          </div>

          <div className="flex flex-col gap-2 text-xs text-slate-300 lg:col-span-3">
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={hookEnabled}
                onChange={(e) => setHookEnabled(e.target.checked)}
                className="h-4 w-4 rounded border-slate-700 bg-slate-950 text-indigo-500"
              />
              <span>{t("notify.enable")}</span>
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                type="checkbox"
                checked={hookCorrelatedOnly}
                onChange={(e) => setHookCorrelatedOnly(e.target.checked)}
                className="h-4 w-4 rounded border-slate-700 bg-slate-950 text-indigo-500"
              />
              <span>{t("notify.correlated_only")}</span>
            </label>
          </div>

          <div className="flex flex-wrap gap-2 lg:col-span-2 lg:justify-end">
            <button
              type="submit"
              disabled={!canAdmin}
              title={!canAdmin ? t("rbac.admin_required") : ""}
              className="btn btn-primary btn-sm"
            >
              <Save className="h-3.5 w-3.5" />
              {t("notify.save")}
            </button>
            <button
              type="button"
              disabled={!canAdmin || !hookUrl.trim()}
              title={!canAdmin ? t("rbac.admin_required") : ""}
              onClick={handleTestWebhook}
              className="btn btn-secondary btn-sm"
            >
              <Send className="h-3.5 w-3.5" />
              {t("notify.test")}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

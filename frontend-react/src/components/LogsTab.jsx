import React, { useCallback, useEffect, useState } from "react";
import { Download, Filter } from "lucide-react";
import { api } from "../api/client";
import { useI18n } from "../i18n/I18nContext";
import { actionBadgeClass, formatTimestamp, severityBadgeClass } from "../utils/badges";

export default function LogsTab({ active, onToast }) {
  const { t } = useI18n();
  const [filterType, setFilterType] = useState("");
  const [filterSeverity, setFilterSeverity] = useState("");
  const [filterMac, setFilterMac] = useState("");
  const [filterSearch, setFilterSearch] = useState("");
  const [filterLimit, setFilterLimit] = useState("100");
  const [rows, setRows] = useState([]);

  const buildFilters = useCallback(
    () => ({
      type: filterType,
      severity: filterSeverity,
      source_mac: filterMac.trim(),
      search: filterSearch.trim(),
      limit: filterLimit,
    }),
    [filterType, filterSeverity, filterMac, filterSearch, filterLimit]
  );

  const fetchLogs = useCallback(async () => {
    try {
      const data = await api.getAlerts(buildFilters());
      setRows(data.alerts || []);
    } catch (err) {
      onToast(err.message, "error");
    }
  }, [buildFilters, onToast]);

  useEffect(() => {
    if (active) {
      fetchLogs();
    }
  }, [active, fetchLogs]);

  const handleSubmit = (e) => {
    e.preventDefault();
    fetchLogs();
  };

  return (
    <div className="soc-card p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-base font-semibold text-white">{t("logs.title")}</h2>
        <div className="flex gap-2">
          <a href={api.getExportUrl("json", buildFilters())} className="btn btn-secondary btn-sm">
            <Download className="h-3.5 w-3.5" />
            {t("logs.export_json")}
          </a>
          <a href={api.getExportUrl("csv", buildFilters())} className="btn btn-secondary btn-sm">
            <Download className="h-3.5 w-3.5" />
            {t("logs.export_csv")}
          </a>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="mb-4 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-6">
        <select
          id="filter-type"
          value={filterType}
          onChange={(e) => setFilterType(e.target.value)}
          className="soc-input text-xs"
        >
          <option value="">{t("logs.all_types")}</option>
          <option value="ARP_IP_MAC_MISMATCH">ARP_IP_MAC_MISMATCH</option>
          <option value="ARP_HEADER_INCONSISTENCY">ARP_HEADER_INCONSISTENCY</option>
          <option value="ARP_RATE_ANOMALY">ARP_RATE_ANOMALY</option>
          <option value="DNS_SPOOF">DNS_SPOOF</option>
          <option value="CERT_MISMATCH">CERT_MISMATCH</option>
          <option value="DHCP_ROGUE_SERVER">DHCP_ROGUE_SERVER</option>
          <option value="ICMP_REDIRECT">ICMP_REDIRECT</option>
          <option value="HTTP_DOWNGRADE">HTTP_DOWNGRADE</option>
        </select>

        <select
          id="filter-severity"
          value={filterSeverity}
          onChange={(e) => setFilterSeverity(e.target.value)}
          className="soc-input text-xs"
        >
          <option value="">{t("logs.all_severities")}</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>

        <input
          id="filter-mac"
          type="text"
          value={filterMac}
          onChange={(e) => setFilterMac(e.target.value)}
          placeholder={t("logs.filter_mac_ph")}
          className="soc-input font-mono text-xs"
        />

        <input
          id="filter-search"
          type="text"
          value={filterSearch}
          onChange={(e) => setFilterSearch(e.target.value)}
          placeholder={t("logs.filter_search_ph")}
          className="soc-input text-xs"
        />

        <select
          id="filter-limit"
          value={filterLimit}
          onChange={(e) => setFilterLimit(e.target.value)}
          className="soc-input text-xs"
        >
          <option value="50">{t("logs.rows_50")}</option>
          <option value="100">{t("logs.rows_100")}</option>
          <option value="500">{t("logs.rows_500")}</option>
        </select>

        <button type="submit" className="btn btn-primary">
          <Filter className="h-3.5 w-3.5" />
          {t("logs.apply")}
        </button>
      </form>

      <div className="overflow-x-auto rounded-xl border border-slate-800/80">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
            <tr>
              <th className="px-3.5 py-3">{t("col.timestamp")}</th>
              <th className="px-3.5 py-3">{t("col.severity")}</th>
              <th className="px-3.5 py-3">{t("col.type")}</th>
              <th className="px-3.5 py-3">{t("col.score")}</th>
              <th className="px-3.5 py-3">{t("col.source_mac")}</th>
              <th className="px-3.5 py-3">{t("col.affected_ip")}</th>
              <th className="px-3.5 py-3">{t("col.action_taken")}</th>
              <th className="px-3.5 py-3">{t("col.detail")}</th>
            </tr>
          </thead>
          <tbody id="logs-tbody" className="divide-y divide-slate-800/70">
            {!rows.length ? (
              <tr>
                <td colSpan={8} className="py-12 text-center text-slate-500">
                  {t("logs.empty_match")}
                </td>
              </tr>
            ) : (
              rows.map((alert) => (
                <tr key={alert.id} className="hover:bg-slate-900/70">
                  <td className="whitespace-nowrap px-3.5 py-2.5 font-mono text-[11px] text-slate-400">
                    {formatTimestamp(alert.timestamp)}
                  </td>
                  <td className="px-3.5 py-2.5">
                    <span
                      className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-bold ${severityBadgeClass(
                        alert.severity
                      )}`}
                    >
                      {alert.severity}
                    </span>
                  </td>
                  <td className="px-3.5 py-2.5 font-medium text-slate-200">{alert.type}</td>
                  <td className="px-3.5 py-2.5 font-mono text-slate-200">{alert.risk_score}</td>
                  <td className="px-3.5 py-2.5">
                    <code className="rounded bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                      {alert.source_mac}
                    </code>
                  </td>
                  <td className="px-3.5 py-2.5 font-mono text-slate-300">
                    {alert.affected_ip || "-"}
                  </td>
                  <td className="px-3.5 py-2.5">
                    <span
                      className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold ${actionBadgeClass(
                        alert.action_taken
                      )}`}
                    >
                      {alert.action_taken}
                    </span>
                  </td>
                  <td className="px-3.5 py-2.5 text-slate-300">{alert.detail}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

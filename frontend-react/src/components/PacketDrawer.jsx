import React, { useEffect, useState } from "react";
import {
  Ban,
  Check,
  Download,
  FileCode2,
  Layers,
  MessageSquare,
  ShieldCheck,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { useI18n } from "../i18n/I18nContext";
import { formatTimestamp, severityBadgeClass } from "../utils/badges";

export default function PacketDrawer({
  alert,
  onClose,
  canAdmin,
  canAnalyze,
  onQuickBlockMac,
  onQuickWhitelist,
  onResolveAlert,
  onOpenTicket,
}) {
  const { t } = useI18n();
  const [packetData, setPacketData] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!alert?.id) return;
    let cancelled = false;
    setLoading(true);
    setError("");
    setPacketData(null);
    api
      .getAlertPacket(alert.id)
      .then((res) => {
        if (!cancelled) setPacketData(res);
      })
      .catch((err) => {
        if (!cancelled) setError(err.message || t("packet.unavailable"));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [alert?.id, t]);

  if (!alert) return null;

  return (
    <div
      className="modal-overlay fixed inset-0 z-50 flex justify-end bg-slate-950/75 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
    >
      <div
        className="soc-card flex h-full w-full max-w-2xl flex-col rounded-none border-y-0 border-r-0 p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="mb-4 flex items-start justify-between gap-3 border-b border-slate-800/80 pb-4">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <FileCode2 className="h-4 w-4 text-cyan-400" />
              <h2 className="text-base font-bold text-white">{t("packet.title")}</h2>
              <span
                className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${severityBadgeClass(
                  alert.severity
                )}`}
              >
                {alert.severity}
              </span>
            </div>
            <p className="mt-1 font-mono text-xs text-slate-400">
              {alert.type} &bull; {formatTimestamp(alert.timestamp)} &bull; {alert.source_mac}
            </p>
          </div>
          <button type="button" onClick={onClose} className="btn btn-secondary btn-sm">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>

        <div className="mb-4 flex flex-wrap gap-2">
          <a href={api.getAlertPcapUrl(alert.id)} className="btn btn-info btn-sm">
            <Download className="h-3 w-3" />
            {t("btn.pcap")}
          </a>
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
          <button
            type="button"
            disabled={!canAdmin}
            title={!canAdmin ? t("rbac.admin_required") : ""}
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
            onClick={() => {
              onClose();
              onOpenTicket(alert.source_mac);
            }}
            className="btn btn-warning btn-sm"
          >
            <MessageSquare className="h-3 w-3" />
            {t("btn.ticket_chat")}
          </button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto pr-1 text-xs">
          <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3 text-slate-200">
            {alert.detail}
          </div>

          {loading ? (
            <p className="py-10 text-center text-slate-400">{t("packet.loading")}</p>
          ) : error || !packetData ? (
            <p className="rounded-xl border border-slate-800/80 bg-slate-950/50 p-6 text-center text-slate-400">
              {error || t("packet.unavailable")}
            </p>
          ) : (
            <>
              <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3.5">
                <div className="mb-1 flex items-center justify-between text-[11px] text-slate-400">
                  <strong className="uppercase tracking-wider">{t("packet.summary")}</strong>
                  <span>
                    {t("packet.packets_count", {
                      count: packetData.packet_count,
                      len: packetData.length,
                    })}
                  </span>
                </div>
                <p className="font-mono text-xs text-cyan-300">{packetData.summary}</p>
              </div>

              <div>
                <h3 className="mb-2 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  <Layers className="h-3.5 w-3.5 text-indigo-400" />
                  {t("packet.layers")}
                </h3>
                <div className="space-y-2">
                  {(packetData.layers || []).map((layer, idx) => (
                    <div
                      key={`${layer.name}-${idx}`}
                      className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3"
                    >
                      <div className="mb-1.5 font-mono text-xs font-bold text-indigo-300">
                        {layer.name}
                      </div>
                      <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                        {Object.entries(layer.fields || {}).map(([k, v]) => (
                          <div key={k} className="flex gap-2 font-mono text-[11px]">
                            <span className="text-slate-400">{k}:</span>
                            <span className="truncate text-slate-200">{String(v)}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  {t("packet.hexdump")}
                </h3>
                <pre className="overflow-x-auto rounded-xl border border-slate-800/80 bg-slate-950/80 p-3 font-mono text-[11px] leading-relaxed text-emerald-300">
                  {packetData.hexdump}
                </pre>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

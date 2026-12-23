import React from "react";
import {
  Activity,
  AlertTriangle,
  BookOpen,
  ClipboardList,
  Cpu,
  FileText,
  MessageSquare,
  Radio,
  Settings,
  Shield,
  ShieldCheck,
  UserCircle2,
  X,
} from "lucide-react";
import { useI18n } from "../i18n/I18nContext";

export default function Sidebar({
  activeTab,
  onSelectTab,
  status,
  alertCount,
  openTicketCount,
  ticketCount,
  wsState,
  mobileOpen,
  onCloseMobile,
}) {
  const { t } = useI18n();

  const navItems = [
    { id: "overview", label: t("tab.overview"), icon: Activity },
    { id: "alerts", label: t("tab.alerts"), icon: AlertTriangle, count: alertCount, countId: "tab-alert-count" },
    { id: "algorithms", label: t("tab.algorithms"), icon: Cpu },
    {
      id: "ticket_mgmt",
      label: t("tab.ticket_mgmt"),
      icon: ClipboardList,
      count: openTicketCount ?? ticketCount,
      countId: "tab-open-ticket-count",
    },
    { id: "tickets", label: t("tab.tickets"), icon: MessageSquare, count: ticketCount, countId: "tab-ticket-count" },
    { id: "defense", label: t("tab.defense"), icon: Shield },
    { id: "logs", label: t("tab.logs"), icon: FileText },
    { id: "admin", label: t("tab.admin"), icon: Settings },
    { id: "profile", label: t("tab.profile"), icon: UserCircle2 },
    { id: "spec", label: t("tab.spec"), icon: BookOpen },
  ];

  const net = String(status?.network_status || "SAFE").toUpperCase();
  const wsBadgeText =
    wsState === "connected"
      ? t("ws.live")
      : wsState === "connecting"
      ? t("ws.connecting")
      : t("ws.reconnecting");

  const wsDotColor =
    wsState === "connected"
      ? "bg-emerald-400"
      : wsState === "connecting"
      ? "bg-amber-400"
      : "bg-rose-400";

  const statusRing =
    net === "CRITICAL"
      ? "from-rose-500 to-red-600 shadow-rose-500/30"
      : net === "SUSPICIOUS"
      ? "from-amber-500 to-orange-500 shadow-amber-500/30"
      : "from-indigo-500 via-blue-500 to-cyan-500 shadow-indigo-500/30";

  return (
    <>
      {mobileOpen && (
        <div
          className="modal-overlay fixed inset-0 z-30 bg-slate-950/70 backdrop-blur-sm lg:hidden"
          onClick={onCloseMobile}
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-slate-800/80 bg-slate-950/90 backdrop-blur-xl transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-4">
          <div className="flex items-center gap-3">
            <div
              className={`brand-emblem flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br text-white shadow-lg ${statusRing}`}
            >
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-tight text-white">{t("brand.name")}</div>
              <div className="text-[11px] font-medium text-slate-400">{t("brand.subtitle")}</div>
            </div>
          </div>
          <button
            type="button"
            onClick={onCloseMobile}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-3 py-4">
          <div className="mb-2 px-3 text-[10px] font-bold uppercase tracking-widest text-slate-500">
            {t("sidebar.nav_label")}
          </div>
          <nav className="space-y-1.5" aria-label="Dashboard sections">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelectTab(item.id);
                    onCloseMobile();
                  }}
                  className={`flex w-full items-center justify-between rounded-xl px-3 py-2.5 text-left text-xs font-semibold transition-all ${
                    isActive
                      ? "bg-gradient-to-r from-indigo-500/25 via-blue-500/15 to-cyan-500/10 text-white ring-1 ring-indigo-400/40 shadow-md shadow-indigo-950/40"
                      : "text-slate-400 hover:bg-slate-900/80 hover:text-slate-100"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <Icon className={`h-4 w-4 ${isActive ? "text-cyan-300" : "text-slate-500"}`} />
                    <span>{item.label}</span>
                  </span>
                  {item.count !== undefined && (
                    <span
                      id={item.countId}
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                        isActive
                          ? "bg-indigo-500/35 text-indigo-100"
                          : "bg-slate-800 text-slate-300"
                      }`}
                    >
                      {item.count}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="border-t border-slate-800/80 p-4">
          <div className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-3 text-xs">
            <div className="mb-2 flex items-center justify-between text-[11px] font-semibold text-slate-400">
              <span>{t("sidebar.sensor_health")}</span>
              <Radio className="h-3.5 w-3.5 text-cyan-400" />
            </div>
            <div className="space-y-1.5 text-[11px]">
              <div className="flex items-center justify-between">
                <span className="text-slate-400">{t("banner.mode")}</span>
                <span id="banner-mode" className="rounded bg-indigo-500/20 px-1.5 py-0.5 font-mono font-bold text-indigo-300">
                  {status?.mode || "IPS"}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">NIC</span>
                <span id="banner-interface" className="font-mono text-slate-200">
                  {status?.interface || "eth0"}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">{t("banner.ws")}</span>
                <span id="ws-indicator" className="inline-flex items-center gap-1.5 font-medium text-slate-200">
                  <span className={`h-2 w-2 rounded-full ${wsDotColor}`} />
                  {wsBadgeText}
                </span>
              </div>
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}

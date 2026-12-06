import React, { useMemo, useState } from "react";
import {
  Activity,
  BookOpen,
  CheckCircle2,
  Database,
  Download,
  FileCode2,
  FlaskConical,
  Layout,
  Network,
  Printer,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { buildSpecMarkdown, getSpecData, SPEC_SECTIONS } from "../data/specContent";
import { useI18n } from "../i18n/I18nContext";

const SECTION_ICONS = {
  overview: BookOpen,
  architecture: Network,
  detection: ShieldAlert,
  rbac: ShieldCheck,
  database: Database,
  api: FileCode2,
  frontend: Layout,
  verification: FlaskConical,
};

function methodBadgeClass(method) {
  const m = String(method || "").toUpperCase();
  if (m.includes("DELETE") || m.includes("DEL")) {
    return "border-rose-500/45 bg-rose-500/15 text-rose-300";
  }
  if (m.includes("POST") || m.includes("PATCH") || m.includes("PUT")) {
    return "border-amber-500/45 bg-amber-500/15 text-amber-300";
  }
  if (m === "WS") {
    return "border-cyan-500/45 bg-cyan-500/15 text-cyan-300";
  }
  return "border-emerald-500/45 bg-emerald-500/15 text-emerald-300";
}

function sectionMatchesQuery(secId, data, query) {
  if (!query) return true;
  const hay = JSON.stringify(data[secId] || {}).toLowerCase();
  return hay.includes(query);
}

export default function SpecificationTab({ status, onToast }) {
  const { lang, t } = useI18n();
  const [search, setSearch] = useState("");
  const [activeSection, setActiveSection] = useState("overview");

  const data = useMemo(() => getSpecData(lang), [lang]);
  const normQuery = search.trim().toLowerCase();

  const visibleSections = useMemo(
    () =>
      SPEC_SECTIONS.filter(
        (sec) =>
          !normQuery ||
          t(sec.titleKey).toLowerCase().includes(normQuery) ||
          sectionMatchesQuery(sec.id, data, normQuery)
      ),
    [data, normQuery, t]
  );

  const handleJump = (id) => {
    setActiveSection(id);
    const el = document.getElementById(`spec-section-${id}`);
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  };

  const handleDownloadMarkdown = () => {
    const md = buildSpecMarkdown(lang, status);
    const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `mitm_idps_specification_${lang}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    onToast?.(t("spec.downloaded_toast"), "success");
  };

  return (
    <div id="tab-spec" className="space-y-4">
      {/* Header & Actions */}
      <div className="soc-card p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-indigo-500/40 bg-indigo-500/15 text-indigo-300">
              <BookOpen className="h-5 w-5" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-bold text-white">{t("spec.title")}</h2>
                <span className="rounded-full border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-0.5 text-[10px] font-bold text-indigo-300">
                  {t("spec.version_badge")}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-400">{t("spec.subtitle")}</p>

              <div className="mt-2.5 flex flex-wrap items-center gap-2 text-[11px]">
                <span className="inline-flex items-center gap-1 rounded-full border border-slate-700/80 bg-slate-900/60 px-2.5 py-0.5 font-mono text-slate-300">
                  <Activity className="h-3 w-3 text-emerald-400" />
                  {t("spec.live_runtime")}: {status?.network_status || "SAFE"}
                </span>
                <span className="rounded-full border border-indigo-500/35 bg-indigo-500/15 px-2.5 py-0.5 font-mono text-indigo-300">
                  mode={status?.mode || "IPS"}
                </span>
                <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/35 bg-cyan-500/15 px-2.5 py-0.5 font-mono text-cyan-300">
                  <Database className="h-3 w-3" />
                  db={status?.database_backend || "postgresql"}
                </span>
                <span className="inline-flex items-center gap-1 rounded-full border border-slate-700/80 bg-slate-900/60 px-2.5 py-0.5 font-mono text-slate-300">
                  <Server className="h-3 w-3" />
                  iface={status?.interface || "eth0"}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 print:hidden">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                id="spec-search"
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t("spec.search_ph")}
                className="soc-input w-64 pl-8"
              />
            </div>

            <button
              id="spec-download-md"
              type="button"
              onClick={handleDownloadMarkdown}
              className="btn btn-primary btn-sm"
            >
              <Download className="h-3.5 w-3.5" />
              {t("spec.download_md")}
            </button>

            <button
              id="spec-print-btn"
              type="button"
              onClick={() => window.print()}
              className="btn btn-secondary btn-sm"
            >
              <Printer className="h-3.5 w-3.5" />
              {t("spec.print_pdf")}
            </button>
          </div>
        </div>
      </div>

      {/* Main Layout: Sticky TOC + Spec Sections */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        <aside className="lg:col-span-3 print:hidden">
          <div className="soc-card sticky top-20 space-y-2 p-4">
            <div className="px-2 text-[10px] font-bold uppercase tracking-widest text-slate-400">
              {t("spec.toc_title")}
            </div>
            <nav className="space-y-1" aria-label="Specification Table of Contents">
              {SPEC_SECTIONS.map((sec) => {
                const Icon = SECTION_ICONS[sec.id] || BookOpen;
                const matches = visibleSections.some((v) => v.id === sec.id);
                const isSelected = activeSection === sec.id;
                return (
                  <button
                    key={sec.id}
                    type="button"
                    data-testid={`spec-toc-${sec.id}`}
                    disabled={!matches}
                    onClick={() => handleJump(sec.id)}
                    className={`flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs font-medium transition ${
                      !matches
                        ? "opacity-40 cursor-not-allowed text-slate-500"
                        : isSelected
                        ? "bg-indigo-500/20 text-indigo-200 border border-indigo-500/40"
                        : "text-slate-300 hover:bg-slate-900/60"
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5 shrink-0" />
                    <span className="truncate">{t(sec.titleKey)}</span>
                  </button>
                );
              })}
            </nav>
          </div>
        </aside>

        <div className="space-y-4 lg:col-span-9">
          {visibleSections.length === 0 ? (
            <div className="soc-card p-8 text-center text-xs text-slate-400">
              <p>{t("spec.no_matches", { query: search })}</p>
              <button
                type="button"
                onClick={() => setSearch("")}
                className="btn btn-secondary btn-sm mt-3"
              >
                {t("spec.clear_search")}
              </button>
            </div>
          ) : (
            visibleSections.map((sec) => {
              const Icon = SECTION_ICONS[sec.id] || BookOpen;
              return (
                <section
                  key={sec.id}
                  id={`spec-section-${sec.id}`}
                  className="soc-card space-y-4 p-5 scroll-mt-20"
                >
                  <div className="flex items-center gap-2 border-b border-slate-800/80 pb-3">
                    <Icon className="h-4 w-4 text-indigo-400" />
                    <h3 className="text-sm font-bold text-white">{t(sec.titleKey)}</h3>
                  </div>

                  {/* 1. Overview & Tech Stack */}
                  {sec.id === "overview" && (
                    <>
                      <p className="text-xs leading-relaxed text-slate-300">{data.overview.summary}</p>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="border-b border-slate-800/80 bg-slate-900/50 text-[11px] uppercase text-slate-400">
                            <tr>
                              <th className="px-3 py-2">{t("spec.col.layer")}</th>
                              <th className="px-3 py-2">{t("spec.col.tech")}</th>
                              <th className="px-3 py-2">{t("spec.col.notes")}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {data.overview.techStack.map((row) => (
                              <tr key={row.layer}>
                                <td className="px-3 py-2.5 font-semibold text-white">{row.layer}</td>
                                <td className="px-3 py-2.5 font-mono text-[11px] text-cyan-300">{row.tech}</td>
                                <td className="px-3 py-2.5 text-slate-300">{row.notes}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  )}

                  {/* 2. Architecture */}
                  {sec.id === "architecture" && (
                    <>
                      <p className="text-xs leading-relaxed text-slate-300">{data.architecture.summary}</p>
                      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                        {data.architecture.zones.map((z) => (
                          <div
                            key={z.zone}
                            className={`rounded-xl border p-3.5 space-y-2 ${
                              z.accent === "emerald"
                                ? "border-emerald-500/40 bg-emerald-500/10"
                                : "border-cyan-500/40 bg-cyan-500/10"
                            }`}
                          >
                            <div className="text-xs font-bold text-white">{z.zone}</div>
                            {z.nodes.map((node) => (
                              <div
                                key={node.name}
                                className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-2.5 text-xs"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-1">
                                  <span className="font-semibold text-white">{node.name}</span>
                                  <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                                    {node.addr}
                                  </code>
                                </div>
                                <div className="mt-1 text-[11px] text-slate-300">{node.desc}</div>
                              </div>
                            ))}
                          </div>
                        ))}
                      </div>
                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        {data.architecture.pipeline.map((step) => (
                          <span
                            key={step}
                            className="rounded-lg border border-indigo-500/35 bg-indigo-500/15 px-2.5 py-1 text-[11px] font-medium text-indigo-200"
                          >
                            {step}
                          </span>
                        ))}
                      </div>
                    </>
                  )}

                  {/* 3. Detection Matrix */}
                  {sec.id === "detection" && (
                    <>
                      <p className="text-xs leading-relaxed text-slate-300">{data.detection.summary}</p>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="border-b border-slate-800/80 bg-slate-900/50 text-[11px] uppercase text-slate-400">
                            <tr>
                              <th className="px-3 py-2">{t("spec.col.alert_type")}</th>
                              <th className="px-3 py-2">{t("spec.col.layer")}</th>
                              <th className="px-3 py-2">{t("spec.col.module")}</th>
                              <th className="px-3 py-2">{t("spec.col.severity")}</th>
                              <th className="px-3 py-2">{t("spec.col.trigger")}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {data.detection.rules.map((r) => (
                              <tr key={r.type}>
                                <td className="px-3 py-2 font-mono text-[11px] font-semibold text-rose-300">
                                  {r.type}
                                </td>
                                <td className="px-3 py-2 text-slate-300">{r.layer}</td>
                                <td className="px-3 py-2 font-mono text-[11px] text-cyan-300">{r.module}</td>
                                <td className="px-3 py-2 font-semibold text-amber-300">{r.severity}</td>
                                <td className="px-3 py-2 text-slate-300">{r.trigger}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      <ul className="space-y-1.5 rounded-xl border border-slate-800/80 bg-slate-900/40 p-3 text-xs text-slate-300">
                        {data.detection.notes.map((n) => (
                          <li key={n}>&bull; {n}</li>
                        ))}
                      </ul>
                    </>
                  )}

                  {/* 4. RBAC Matrix */}
                  {sec.id === "rbac" && (
                    <>
                      <p className="text-xs leading-relaxed text-slate-300">{data.rbac.summary}</p>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="border-b border-slate-800/80 bg-slate-900/50 text-[11px] uppercase text-slate-400">
                            <tr>
                              <th className="px-3 py-2">{t("spec.col.perm_key")}</th>
                              {data.rbac.roles.map((r) => (
                                <th key={r} className="px-3 py-2 text-center">{r}</th>
                              ))}
                              <th className="px-3 py-2">{t("spec.col.desc")}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {data.rbac.permissions.map((p) => (
                              <tr key={p.key}>
                                <td className="px-3 py-2 font-mono text-[11px] text-indigo-300">{p.key}</td>
                                {p.vals.map((v, idx) => (
                                  <td key={idx} className="px-3 py-2 text-center">
                                    {v ? (
                                      <CheckCircle2 className="mx-auto h-4 w-4 text-emerald-400" />
                                    ) : (
                                      <XCircle className="mx-auto h-4 w-4 text-slate-500" />
                                    )}
                                  </td>
                                ))}
                                <td className="px-3 py-2 text-slate-300">{p.desc}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      <div className="rounded-xl border border-indigo-500/35 bg-indigo-500/15 p-3 text-xs text-indigo-200">
                        {data.rbac.profileNote}
                      </div>
                    </>
                  )}

                  {/* 5. Database Schema */}
                  {sec.id === "database" && (
                    <>
                      <p className="text-xs leading-relaxed text-slate-300">{data.database.summary}</p>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="border-b border-slate-800/80 bg-slate-900/50 text-[11px] uppercase text-slate-400">
                            <tr>
                              <th className="px-3 py-2">{t("spec.col.table")}</th>
                              <th className="px-3 py-2">{t("spec.col.pk")}</th>
                              <th className="px-3 py-2">{t("spec.col.cols")}</th>
                              <th className="px-3 py-2">{t("spec.col.purpose")}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {data.database.tables.map((tb) => (
                              <tr key={tb.name}>
                                <td className="px-3 py-2 font-mono text-[11px] font-semibold text-cyan-300">
                                  {tb.name}
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] text-amber-300">{tb.pk}</td>
                                <td className="px-3 py-2 font-mono text-[10px] text-slate-300">{tb.cols}</td>
                                <td className="px-3 py-2 text-slate-300">{tb.purpose}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  )}

                  {/* 6. API Reference */}
                  {sec.id === "api" && (
                    <>
                      <p className="text-xs leading-relaxed text-slate-300">{data.api.summary}</p>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="border-b border-slate-800/80 bg-slate-900/50 text-[11px] uppercase text-slate-400">
                            <tr>
                              <th className="px-3 py-2">{t("spec.col.method")}</th>
                              <th className="px-3 py-2">{t("spec.col.endpoint")}</th>
                              <th className="px-3 py-2">{t("spec.col.auth")}</th>
                              <th className="px-3 py-2">{t("spec.col.desc")}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {data.api.endpoints.map((ep) => (
                              <tr key={`${ep.method}-${ep.path}`}>
                                <td className="px-3 py-2">
                                  <span
                                    className={`inline-block rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${methodBadgeClass(
                                      ep.method
                                    )}`}
                                  >
                                    {ep.method}
                                  </span>
                                </td>
                                <td className="px-3 py-2 font-mono text-[11px] text-cyan-300">{ep.path}</td>
                                <td className="px-3 py-2 text-[11px] text-slate-300">{ep.auth}</td>
                                <td className="px-3 py-2 text-slate-300">{ep.desc}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  )}

                  {/* 7. Frontend Modules */}
                  {sec.id === "frontend" && (
                    <>
                      <p className="text-xs leading-relaxed text-slate-300">{data.frontend.summary}</p>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left text-xs">
                          <thead className="border-b border-slate-800/80 bg-slate-900/50 text-[11px] uppercase text-slate-400">
                            <tr>
                              <th className="px-3 py-2">{t("spec.col.tab")}</th>
                              <th className="px-3 py-2">{t("spec.col.access")}</th>
                              <th className="px-3 py-2">{t("spec.col.highlights")}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-800/70">
                            {data.frontend.modules.map((m) => (
                              <tr key={m.tab}>
                                <td className="px-3 py-2 font-semibold text-white">{m.tab}</td>
                                <td className="px-3 py-2 text-[11px] text-indigo-300">{m.role}</td>
                                <td className="px-3 py-2 text-slate-300">{m.highlights}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  )}

                  {/* 8. Verification */}
                  {sec.id === "verification" && (
                    <>
                      <p className="text-xs leading-relaxed text-slate-300">{data.verification.summary}</p>
                      <div className="grid grid-cols-1 gap-3">
                        {data.verification.items.map((item) => (
                          <div
                            key={item.area}
                            className="rounded-xl border border-slate-800/80 bg-slate-900/40 p-3.5 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-semibold text-white">{item.area}</span>
                              <code className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                                {item.command}
                              </code>
                            </div>
                            <p className="mt-1.5 text-slate-300">{item.scope}</p>
                          </div>
                        ))}
                      </div>
                    </>
                  )}
                </section>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}

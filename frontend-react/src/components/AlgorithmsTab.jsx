import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Ban,
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  FileSpreadsheet,
  Layers,
  MessageSquare,
  RefreshCw,
  Save,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  TreePine,
  Upload,
} from "lucide-react";
import {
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

const ML_CLASSES = [
  "BENIGN",
  "ARP_SPOOF_MITM",
  "ARP_FLOOD_SCAN",
  "DNS_ANOMALY",
  "RECON_PORT_SCAN",
];

const SHORT_CLASS_LABEL = {
  BENIGN: "BENIGN",
  ARP_SPOOF_MITM: "ARP SPOOF",
  ARP_FLOOD_SCAN: "ARP FLOOD",
  DNS_ANOMALY: "DNS",
  RECON_PORT_SCAN: "PORT SCAN",
};

function shortLabel(cls) {
  return SHORT_CLASS_LABEL[cls] || String(cls || "").replace(/_/g, " ");
}

function riskBadgeClass(level) {
  const up = String(level || "NORMAL").toUpperCase();
  if (up === "CRITICAL") return severityBadgeClass("CRITICAL");
  if (up === "HIGH") return severityBadgeClass("HIGH");
  if (up === "ELEVATED") return severityBadgeClass("MEDIUM");
  return "border-emerald-500/35 bg-emerald-500/15 text-emerald-300";
}

export default function AlgorithmsTab({
  analytics,
  canAdmin,
  onRefreshAnalytics,
  onRetrainMl,
  onSaveMlPolicy,
  onUploadMlPcap,
  onUploadMlCsv,
  onClearMlDataset,
  onQuickBlockMac,
  onOpenTicket,
}) {
  const { t } = useI18n();
  const { isLight } = useTheme();
  const [retraining, setRetraining] = useState(false);
  const [savingPolicy, setSavingPolicy] = useState(false);
  const [showTechDetails, setShowTechDetails] = useState(false);
  const [selectedLabel, setSelectedLabel] = useState("ARP_FLOOD_SCAN");
  const pcapInputRef = useRef(null);
  const csvInputRef = useRef(null);

  const summary = analytics?.summary || {};
  const model = analytics?.model || analytics?.algorithms?.supervised_rf || {};
  const rfMetrics = model.metrics || {};
  const tuning = model.tuning || {};
  const realEval = tuning.real_only_eval || {};
  const ifEval = tuning.iforest_eval || {};
  const featImp = model.feature_importance || [];
  const confMatrix = model.confusion_matrix || { labels: [], matrix: [] };
  const dataset = analytics?.dataset || { total_samples: 0, by_class: {}, sources: [] };
  const profiles = analytics?.mac_profiles || [];
  const remotePolicy = analytics?.ml_policy || {};

  const [policyForm, setPolicyForm] = useState({
    enabled: true,
    auto_prevent: true,
    alert_confidence: 0.7,
    quarantine_confidence: 0.8,
    block_confidence: 0.92,
    quarantine_ttl_seconds: 300,
  });

  useEffect(() => {
    if (remotePolicy && Object.keys(remotePolicy).length > 0) {
      setPolicyForm({
        enabled: remotePolicy.enabled ?? true,
        auto_prevent: remotePolicy.auto_prevent ?? true,
        alert_confidence: Number(remotePolicy.alert_confidence ?? 0.7),
        quarantine_confidence: Number(remotePolicy.quarantine_confidence ?? 0.8),
        block_confidence: Number(remotePolicy.block_confidence ?? 0.92),
        quarantine_ttl_seconds: Number(remotePolicy.quarantine_ttl_seconds ?? 300),
      });
    }
  }, [remotePolicy]);

  const featImpData = useMemo(
    () =>
      featImp.slice(0, 10).map((item) => ({
        feature: item.feature,
        pct: Number((Number(item.importance || 0) * 100).toFixed(1)),
      })),
    [featImp]
  );

  const handleRetrain = async (opts = {}) => {
    if (!onRetrainMl || retraining) return;
    setRetraining(true);
    try {
      await onRetrainMl(opts);
    } finally {
      setRetraining(false);
    }
  };

  const handleSavePolicy = async (e) => {
    e.preventDefault();
    if (!onSaveMlPolicy || savingPolicy) return;
    setSavingPolicy(true);
    try {
      await onSaveMlPolicy({
        enabled: Boolean(policyForm.enabled),
        auto_prevent: Boolean(policyForm.auto_prevent),
        alert_confidence: Number(policyForm.alert_confidence),
        quarantine_confidence: Number(policyForm.quarantine_confidence),
        block_confidence: Number(policyForm.block_confidence),
        quarantine_ttl_seconds: Number(policyForm.quarantine_ttl_seconds),
      });
    } finally {
      setSavingPolicy(false);
    }
  };

  const handlePcapChosen = async (e) => {
    const file = e.target.files?.[0];
    if (!file || !onUploadMlPcap) return;
    setRetraining(true);
    try {
      const dataUrl = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ""));
        reader.onerror = () => reject(new Error("Failed to read PCAP file"));
        reader.readAsDataURL(file);
      });
      const b64 = dataUrl.includes(",") ? dataUrl.split(",", 2)[1] : dataUrl;
      await onUploadMlPcap({
        label: selectedLabel,
        filename: file.name,
        pcap_base64: b64,
        retrain: true,
      });
    } finally {
      setRetraining(false);
      e.target.value = "";
    }
  };

  const handleCsvChosen = async (e) => {
    const file = e.target.files?.[0];
    if (!file || !onUploadMlCsv) return;
    setRetraining(true);
    try {
      const text = await file.text();
      await onUploadMlCsv({
        filename: file.name,
        csv_text: text,
        retrain: true,
      });
    } finally {
      setRetraining(false);
      e.target.value = "";
    }
  };

  const trees = tuning.best_params?.n_estimators ?? model.n_estimators ?? 100;
  const depth = tuning.best_params?.max_depth ?? model.max_depth ?? 10;

  return (
    <div className="space-y-4">
      {/* Compact Header */}
      <div className="soc-card flex flex-wrap items-center justify-between gap-3 px-5 py-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <h2 className="flex items-center gap-2 text-base font-semibold text-white">
            <Cpu className="h-4 w-4 text-cyan-400" />
            <span>{t("algo.title")}</span>
          </h2>
          <span className="rounded-full border border-indigo-500/35 bg-indigo-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-indigo-300">
            RF {trees} • depth {depth === null ? "∞" : depth} • {dataset.total_samples ?? 0} PCAP
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            id="btn-analytics-refresh"
            type="button"
            onClick={() => onRefreshAnalytics?.()}
            className="btn btn-secondary btn-sm"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {t("algo.refresh")}
          </button>
          <button
            id="btn-ml-retrain"
            type="button"
            disabled={!canAdmin || retraining}
            title={!canAdmin ? t("rbac.admin_required") : ""}
            onClick={() => handleRetrain({ include_synthetic: true })}
            className="btn btn-info btn-sm"
          >
            <TreePine className="h-3.5 w-3.5" />
            {retraining ? t("algo.retraining") : t("algo.retrain_btn")}
          </button>
          <button
            id="btn-ml-autotune"
            type="button"
            disabled={!canAdmin || retraining}
            title={!canAdmin ? t("rbac.admin_required") : ""}
            onClick={() =>
              handleRetrain({ include_synthetic: true, tune_hyperparameters: true })
            }
            className="btn btn-primary btn-sm"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            {retraining ? t("algo.retraining") : t("algo.autotune_btn")}
          </button>
        </div>
      </div>

      {/* 1. Live Per-MAC AI Monitoring (Top Priority) */}
      <div className="soc-card p-5">
        <div className="mb-3 flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-100">{t("algo.table_title")}</h3>
          <span className="font-mono text-[11px] text-slate-400">
            RF: {model.rf_alerts_emitted ?? summary.rf_alerts ?? 0} • IF:{" "}
            {model.iforest_alerts_emitted ?? summary.iforest_alerts ?? 0}
          </span>
        </div>
        <div className="overflow-x-auto rounded-xl border border-slate-800/80">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-3.5 py-2.5">{t("algo.col_mac")}</th>
                <th className="px-3.5 py-2.5">{t("algo.col_ml_class")}</th>
                <th className="px-3.5 py-2.5">{t("algo.col_threat")}</th>
                <th className="px-3.5 py-2.5">{t("algo.col_level")}</th>
                <th className="px-3.5 py-2.5 text-right">{t("algo.col_actions")}</th>
              </tr>
            </thead>
            <tbody id="algo-mac-tbody" className="divide-y divide-slate-800/70">
              {!profiles.length ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-500">
                    {t("algo.empty")}
                  </td>
                </tr>
              ) : (
                profiles.map((row) => {
                  const isBenign = String(row.rf_predicted_class || "BENIGN") === "BENIGN";
                  return (
                    <tr key={row.mac} className="transition hover:bg-slate-900/70">
                      <td className="px-3.5 py-2.5">
                        <code className="rounded bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                          {row.mac}
                        </code>
                      </td>
                      <td className="px-3.5 py-2.5 font-mono text-[11px]">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`inline-block rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                              isBenign
                                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                                : "border-rose-500/40 bg-rose-500/15 text-rose-300"
                            }`}
                          >
                            {row.rf_predicted_class || "BENIGN"} (
                            {(Number(row.rf_confidence || 0) * 100).toFixed(0)}%)
                          </span>
                          <span className="text-[10px] text-slate-400">
                            {row.packets} pkt • IF {Number(row.iforest_max_score || 0).toFixed(2)}
                          </span>
                        </div>
                      </td>
                      <td className="px-3.5 py-2.5 font-mono font-bold text-white">
                        {Number(row.threat_score || 0).toFixed(1)}
                      </td>
                      <td className="px-3.5 py-2.5">
                        <span
                          className={`inline-block rounded-full border px-2.5 py-0.5 text-[10px] font-bold ${riskBadgeClass(
                            row.risk_level
                          )}`}
                        >
                          {t(`algo.risk_${String(row.risk_level || "NORMAL").toUpperCase()}`)}
                        </span>
                      </td>
                      <td className="px-3.5 py-2.5">
                        <div className="flex flex-wrap justify-end gap-1.5">
                          <button
                            type="button"
                            disabled={!canAdmin}
                            title={!canAdmin ? t("rbac.admin_required") : ""}
                            onClick={() => onQuickBlockMac?.(row.mac)}
                            className="btn btn-danger btn-sm"
                          >
                            <Ban className="h-3 w-3" />
                            {t("btn.block")}
                          </button>
                          <button
                            type="button"
                            onClick={() => onOpenTicket?.(row.mac)}
                            className="btn btn-warning btn-sm"
                          >
                            <MessageSquare className="h-3 w-3" />
                            {t("btn.ticket_chat")}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* 2. Essential Model Evaluation (4 KPIs + 2 Visual Charts + Collapsible Technical Details) */}
      <section id="ml-rf-panel" className="soc-card space-y-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <Layers className="h-4 w-4 text-indigo-400" />
            <span>{t("algo.rf_panel_title")}</span>
          </h3>
          <button
            type="button"
            onClick={() => setShowTechDetails((prev) => !prev)}
            className="btn btn-secondary btn-sm"
          >
            {showTechDetails ? (
              <ChevronUp className="h-3.5 w-3.5" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5" />
            )}
            {showTechDetails ? t("algo.details_hide") : t("algo.details_show")}
          </button>
        </div>

        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {t("algo.kpi_accuracy")}
            </div>
            <div className="mt-1 font-mono text-xl font-bold text-emerald-400">
              {(Number(rfMetrics.accuracy ?? summary.rf_accuracy ?? 0) * 100).toFixed(2)}%
            </div>
          </div>
          <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {t("algo.kpi_f1")}
            </div>
            <div className="mt-1 font-mono text-xl font-bold text-indigo-400">
              {(Number(rfMetrics.macro_f1 ?? summary.rf_macro_f1 ?? 0) * 100).toFixed(2)}%
            </div>
          </div>
          <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {t("algo.kpi_cv_auc")}
            </div>
            <div className="mt-1 font-mono text-lg font-bold text-cyan-300">
              {(Number(rfMetrics.cv_f1_mean ?? summary.cv_f1_mean ?? 0) * 100).toFixed(1)}% /{" "}
              {(Number(rfMetrics.roc_auc_macro ?? summary.roc_auc_macro ?? 0) * 100).toFixed(1)}%
            </div>
          </div>
          <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              {t("algo.kpi_real_group")}
            </div>
            <div className="mt-1 font-mono text-lg font-bold text-amber-400">
              {realEval.grouped_cv_f1_mean
                ? `${(Number(realEval.grouped_cv_f1_mean) * 100).toFixed(1)}%`
                : `${model.train_samples ?? 0} / ${model.test_samples ?? 0}`}
            </div>
          </div>
        </div>

        {showTechDetails && (
          <div className="space-y-1.5 rounded-xl border border-slate-800/80 bg-slate-950/60 px-3.5 py-2.5 font-mono text-[11px]">
            <div className="text-slate-300">
              Precision {(Number(rfMetrics.macro_precision || 0) * 100).toFixed(2)}% • Recall{" "}
              {(Number(rfMetrics.macro_recall || 0) * 100).toFixed(2)}% • Train{" "}
              {model.train_samples ?? 0} / Test {model.test_samples ?? 0}
            </div>
            {tuning.best_params && (
              <div className="text-indigo-300">
                {t("algo.tuning_badge", {
                  trees,
                  depth: depth === null || depth === undefined ? "None" : depth,
                  leaf: tuning.best_params.min_samples_leaf ?? model.min_samples_leaf ?? 1,
                  feat: String(tuning.best_params.max_features ?? model.max_features ?? "sqrt"),
                  cont: tuning.best_params.iforest_contamination ?? model.iforest_contamination ?? 0.08,
                })}
                {tuning.enabled && tuning.candidates_evaluated > 1
                  ? ` • GridSearchCV (${tuning.candidates_evaluated} configs)`
                  : ""}
              </div>
            )}
            {realEval.real_samples > 0 && (
              <div className="text-cyan-300">
                {t("algo.tuning_real_cv", {
                  count: realEval.real_samples,
                  files: realEval.unique_sources ?? 0,
                  strat: (Number(realEval.stratified_cv_f1_mean || 0) * 100).toFixed(2),
                  group: (Number(realEval.grouped_cv_f1_mean || 0) * 100).toFixed(2),
                })}
              </div>
            )}
            {ifEval.test_roc_auc > 0 && (
              <div className="text-slate-400">
                {t("algo.tuning_iforest", {
                  recall: (Number(ifEval.test_attack_recall || 0) * 100).toFixed(1),
                  fpr: (Number(ifEval.test_benign_fpr || 0) * 100).toFixed(1),
                  auc: (Number(ifEval.test_roc_auc || 0) * 100).toFixed(2),
                })}
              </div>
            )}
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
          {featImpData.length > 0 && (
            <div
              id="ml-feature-importance"
              className="rounded-xl border border-slate-800/80 bg-slate-950/50 p-4"
            >
              <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                {t("algo.feat_imp_title")}
              </h4>
              <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={featImpData}
                    layout="vertical"
                    margin={{ top: 4, right: 16, left: 24, bottom: 0 }}
                  >
                    <CartesianGrid
                      strokeDasharray="4 4"
                      stroke={isLight ? "rgba(100,116,139,0.22)" : "rgba(148,163,184,0.14)"}
                    />
                    <XAxis
                      type="number"
                      unit="%"
                      stroke={isLight ? "#475569" : "#94a3b8"}
                      fontSize={10}
                    />
                    <YAxis
                      type="category"
                      dataKey="feature"
                      width={112}
                      stroke={isLight ? "#475569" : "#cbd5e1"}
                      fontSize={10}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: isLight
                          ? "rgba(255, 255, 255, 0.98)"
                          : "rgba(15, 23, 42, 0.95)",
                        borderColor: isLight ? "#cbd5e1" : "rgba(51, 65, 85, 0.9)",
                        borderRadius: "12px",
                        fontSize: "12px",
                        color: isLight ? "#0f172a" : "#f1f5f9",
                      }}
                    />
                    <Bar
                      dataKey="pct"
                      name="Importance %"
                      fill={isLight ? "#4f46e5" : "#818cf8"}
                      radius={[0, 6, 6, 0]}
                      isAnimationActive={false}
                    />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}

          {confMatrix.labels?.length > 0 && confMatrix.matrix?.length > 0 && (
            <div
              id="ml-confusion-matrix"
              className="rounded-xl border border-slate-800/80 bg-slate-950/50 p-4"
            >
              <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                {t("algo.cm_title")}
              </h4>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-center font-mono text-[11px]">
                  <thead>
                    <tr className="text-slate-400">
                      <th className="border border-slate-800 px-2 py-1.5 text-left">True \ Pred</th>
                      {confMatrix.labels.map((lbl) => (
                        <th key={lbl} className="border border-slate-800 px-2 py-1.5 text-[10px]">
                          {shortLabel(lbl)}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {confMatrix.matrix.map((row, rIdx) => (
                      <tr key={confMatrix.labels[rIdx] || rIdx}>
                        <td className="border border-slate-800 px-2 py-1.5 text-left text-[10px] font-semibold text-slate-300">
                          {shortLabel(confMatrix.labels[rIdx])}
                        </td>
                        {row.map((val, cIdx) => {
                          const isDiag = rIdx === cIdx;
                          const cellCls = isDiag
                            ? "bg-emerald-500/20 font-bold text-emerald-300"
                            : val > 0
                            ? "bg-rose-500/20 text-rose-300"
                            : "text-slate-500";
                          return (
                            <td
                              key={cIdx}
                              className={`border border-slate-800 px-2 py-1.5 ${cellCls}`}
                            >
                              {val}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* 3. Compact Admin Controls: 3-Tier IPS Policy + Dataset Management */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <form id="ml-policy-panel" onSubmit={handleSavePolicy} className="soc-card space-y-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <ShieldCheck className="h-4 w-4 text-cyan-400" />
              <span>{t("algo.policy_title")}</span>
            </h3>
            <button
              id="btn-ml-policy-save"
              type="submit"
              disabled={!canAdmin || savingPolicy}
              title={!canAdmin ? t("rbac.admin_required") : ""}
              className="btn btn-primary btn-sm"
            >
              <Save className="h-3.5 w-3.5" />
              {t("algo.policy_save")}
            </button>
          </div>

          <div className="flex flex-wrap gap-4 text-xs text-slate-200">
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                id="ml-policy-enabled"
                type="checkbox"
                checked={Boolean(policyForm.enabled)}
                onChange={(e) => setPolicyForm((p) => ({ ...p, enabled: e.target.checked }))}
                disabled={!canAdmin}
                className="h-3.5 w-3.5 rounded border-slate-600 text-cyan-400"
              />
              <span>{t("algo.policy_enabled")}</span>
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2">
              <input
                id="ml-policy-autoprevent"
                type="checkbox"
                checked={Boolean(policyForm.auto_prevent)}
                onChange={(e) => setPolicyForm((p) => ({ ...p, auto_prevent: e.target.checked }))}
                disabled={!canAdmin}
                className="h-3.5 w-3.5 rounded border-slate-600 text-cyan-400"
              />
              <span>{t("algo.policy_autoprevent")}</span>
            </label>
          </div>

          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <label className="space-y-1 text-[11px] text-slate-400">
              <span>{t("algo.policy_alert_conf")}</span>
              <input
                id="ml-alert-conf"
                type="number"
                step="0.01"
                min="0.50"
                max="1.00"
                disabled={!canAdmin}
                value={policyForm.alert_confidence}
                onChange={(e) => setPolicyForm((p) => ({ ...p, alert_confidence: e.target.value }))}
                className="soc-input font-mono text-xs"
              />
            </label>
            <label className="space-y-1 text-[11px] text-slate-400">
              <span>{t("algo.policy_quarantine_conf")}</span>
              <input
                id="ml-quarantine-conf"
                type="number"
                step="0.01"
                min="0.50"
                max="1.00"
                disabled={!canAdmin}
                value={policyForm.quarantine_confidence}
                onChange={(e) =>
                  setPolicyForm((p) => ({ ...p, quarantine_confidence: e.target.value }))
                }
                className="soc-input font-mono text-xs"
              />
            </label>
            <label className="space-y-1 text-[11px] text-slate-400">
              <span>{t("algo.policy_block_conf")}</span>
              <input
                id="ml-block-conf"
                type="number"
                step="0.01"
                min="0.50"
                max="1.00"
                disabled={!canAdmin}
                value={policyForm.block_confidence}
                onChange={(e) => setPolicyForm((p) => ({ ...p, block_confidence: e.target.value }))}
                className="soc-input font-mono text-xs"
              />
            </label>
            <label className="space-y-1 text-[11px] text-slate-400">
              <span>{t("algo.policy_ttl")}</span>
              <input
                id="ml-quarantine-ttl"
                type="number"
                min="10"
                max="86400"
                disabled={!canAdmin}
                value={policyForm.quarantine_ttl_seconds}
                onChange={(e) =>
                  setPolicyForm((p) => ({ ...p, quarantine_ttl_seconds: e.target.value }))
                }
                className="soc-input font-mono text-xs"
              />
            </label>
          </div>
        </form>

        <section id="ml-train-panel" className="soc-card space-y-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
              <Database className="h-4 w-4 text-emerald-400" />
              <span>{t("algo.train_title")}</span>
            </h3>
            <span className="rounded-full border border-emerald-500/35 bg-emerald-500/15 px-2.5 py-0.5 font-mono text-[11px] font-bold text-emerald-300">
              {t("algo.custom_samples", { count: dataset.total_samples ?? 0 })}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              id="ml-pcap-label"
              value={selectedLabel}
              onChange={(e) => setSelectedLabel(e.target.value)}
              disabled={!canAdmin || retraining}
              className="soc-input !w-auto !py-1.5 text-xs"
            >
              {ML_CLASSES.map((cls) => (
                <option key={cls} value={cls}>
                  {cls}
                </option>
              ))}
            </select>

            <input
              ref={pcapInputRef}
              id="ml-pcap-input"
              type="file"
              accept=".pcap,.pcapng,.cap"
              className="hidden"
              onChange={handlePcapChosen}
            />
            <button
              id="btn-ml-upload-pcap"
              type="button"
              disabled={!canAdmin || retraining}
              title={!canAdmin ? t("rbac.admin_required") : ""}
              onClick={() => pcapInputRef.current?.click()}
              className="btn btn-primary btn-sm"
            >
              <Upload className="h-3.5 w-3.5" />
              PCAP
            </button>

            <input
              ref={csvInputRef}
              id="ml-csv-input"
              type="file"
              accept=".csv,text/csv"
              className="hidden"
              onChange={handleCsvChosen}
            />
            <button
              id="btn-ml-upload-csv"
              type="button"
              disabled={!canAdmin || retraining}
              title={!canAdmin ? t("rbac.admin_required") : ""}
              onClick={() => csvInputRef.current?.click()}
              className="btn btn-secondary btn-sm"
            >
              <FileSpreadsheet className="h-3.5 w-3.5" />
              CSV
            </button>

            <button
              id="btn-ml-clear-data"
              type="button"
              disabled={!canAdmin || retraining || !dataset.total_samples}
              title={!canAdmin ? t("rbac.admin_required") : ""}
              onClick={() => onClearMlDataset?.()}
              className="btn btn-danger btn-sm"
            >
              <Trash2 className="h-3.5 w-3.5" />
              {t("algo.clear_data")}
            </button>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {ML_CLASSES.map((cls) => (
              <span
                key={cls}
                className="rounded-md border border-slate-800/80 bg-slate-950/60 px-2 py-1 font-mono text-[10px] text-slate-300"
              >
                {shortLabel(cls)}:{" "}
                <strong className="text-slate-100">{dataset.by_class?.[cls] ?? 0}</strong>
              </span>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}

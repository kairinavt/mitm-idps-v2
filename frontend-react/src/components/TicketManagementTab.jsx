import React, { useMemo, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Ban,
  CheckSquare,
  ClipboardList,
  Download,
  Edit3,
  FileJson,
  FileText,
  Kanban,
  Layers,
  MessageSquare,
  Plus,
  Search,
  Table2,
  Trash2,
  UserCheck,
  X,
} from "lucide-react";
import { api } from "../api/client";
import { useI18n } from "../i18n/I18nContext";
import {
  formatTimestamp,
  priorityBadgeClass,
  severityBadgeClass,
  ticketStatusBadgeClass,
} from "../utils/badges";

const STATUS_ORDER = ["OPEN", "INVESTIGATING", "CONTAINED", "CLOSED"];
const PRIORITIES = ["P1", "P2", "P3", "P4"];
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

function parseTagsInput(raw) {
  return String(raw || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 12);
}

export default function TicketManagementTab({
  tickets = [],
  assignees = [],
  authUser,
  canCreateTickets = true,
  canChangeTicketStatus = true,
  canDeleteTickets = false,
  canFirewall = false,
  onUpsertTicket,
  onRemoveTickets,
  onOpenTicketChat,
  onQuickBlockMac,
  onRefreshTickets,
  onToast,
}) {
  const { t } = useI18n();
  const [viewMode, setViewMode] = useState("table");
  const [createOpen, setCreateOpen] = useState(false);

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [priorityFilter, setPriorityFilter] = useState("ALL");
  const [assigneeFilter, setAssigneeFilter] = useState("ALL");

  const [selectedIds, setSelectedIds] = useState([]);
  const [bulkStatus, setBulkStatus] = useState("");
  const [bulkAssignee, setBulkAssignee] = useState("");

  const [newMac, setNewMac] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newSeverity, setNewSeverity] = useState("HIGH");
  const [newPriority, setNewPriority] = useState("P2");
  const [newAssignee, setNewAssignee] = useState("");
  const [newTags, setNewTags] = useState("");
  const [newNotes, setNewNotes] = useState("");
  const [creating, setCreating] = useState(false);

  const [editingTicket, setEditingTicket] = useState(null);
  const [editTitle, setEditTitle] = useState("");
  const [editStatus, setEditStatus] = useState("OPEN");
  const [editSeverity, setEditSeverity] = useState("HIGH");
  const [editPriority, setEditPriority] = useState("P2");
  const [editAssignee, setEditAssignee] = useState("");
  const [editTags, setEditTags] = useState("");
  const [editNotes, setEditNotes] = useState("");
  const [savingEdit, setSavingEdit] = useState(false);

  const actorName = authUser?.profile?.display_name || authUser?.username || "SOC Member";
  const currentUsername = String(authUser?.username || "").trim().toLowerCase();

  const kpis = useMemo(() => {
    const counts = {
      total: tickets.length,
      OPEN: 0,
      INVESTIGATING: 0,
      CONTAINED: 0,
      CLOSED: 0,
      unassigned: 0,
    };
    tickets.forEach((tk) => {
      const st = String(tk.status || "OPEN").toUpperCase();
      if (counts[st] !== undefined) counts[st] += 1;
      if (!tk.assignee) counts.unassigned += 1;
    });
    return counts;
  }, [tickets]);

  const filteredTickets = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (tickets || []).filter((tk) => {
      if (statusFilter !== "ALL" && tk.status !== statusFilter) return false;
      if (severityFilter !== "ALL" && tk.severity !== severityFilter) return false;
      if (priorityFilter !== "ALL" && (tk.priority || "P2") !== priorityFilter) return false;
      if (assigneeFilter === "UNASSIGNED" && tk.assignee) return false;
      if (assigneeFilter === "ME" && String(tk.assignee || "").toLowerCase() !== currentUsername) {
        return false;
      }
      if (
        assigneeFilter !== "ALL" &&
        assigneeFilter !== "UNASSIGNED" &&
        assigneeFilter !== "ME" &&
        String(tk.assignee || "").toLowerCase() !== assigneeFilter.toLowerCase()
      ) {
        return false;
      }
      if (!q) return true;
      const tagsText = Array.isArray(tk.tags) ? tk.tags.join(" ").toLowerCase() : "";
      return (
        String(tk.id || "").toLowerCase().includes(q) ||
        String(tk.attacker_mac || "").toLowerCase().includes(q) ||
        String(tk.title || "").toLowerCase().includes(q) ||
        String(tk.assignee || "").toLowerCase().includes(q) ||
        tagsText.includes(q)
      );
    });
  }, [tickets, search, statusFilter, severityFilter, priorityFilter, assigneeFilter, currentUsername]);

  const groupedByStatus = useMemo(() => {
    const map = { OPEN: [], INVESTIGATING: [], CONTAINED: [], CLOSED: [] };
    filteredTickets.forEach((tk) => {
      const st = STATUS_ORDER.includes(tk.status) ? tk.status : "OPEN";
      map[st].push(tk);
    });
    return map;
  }, [filteredTickets]);

  const openEditModal = (tk) => {
    setEditingTicket(tk);
    setEditTitle(tk.title || "");
    setEditStatus(tk.status || "OPEN");
    setEditSeverity(tk.severity || "HIGH");
    setEditPriority(tk.priority || "P2");
    setEditAssignee(tk.assignee || "");
    setEditTags(Array.isArray(tk.tags) ? tk.tags.join(", ") : "");
    setEditNotes(tk.notes || "");
  };

  const handleCreateTicket = async (e) => {
    e.preventDefault();
    if (!newMac.trim() || !newTitle.trim()) {
      onToast?.(t("tm.err_mac_title"), "error");
      return;
    }
    setCreating(true);
    try {
      const created = await api.createTicket({
        attacker_mac: newMac.trim(),
        title: newTitle.trim(),
        severity: newSeverity,
        priority: newPriority,
        assignee: newAssignee,
        notes: newNotes.trim(),
        tags: parseTagsInput(newTags),
      });
      onUpsertTicket?.(created);
      onToast?.(t("tm.toast_created", { id: created.id }), "success");
      setNewMac("");
      setNewTitle("");
      setNewNotes("");
      setNewTags("");
      setCreateOpen(false);
    } catch (err) {
      onToast?.(err.message, "error");
    } finally {
      setCreating(false);
    }
  };

  const handleInlinePatch = async (ticketId, patch) => {
    try {
      const updated = await api.updateTicket(ticketId, {
        ...patch,
        actor_name: actorName,
      });
      onUpsertTicket?.(updated);
      onToast?.(t("tm.toast_updated", { id: ticketId }), "success");
    } catch (err) {
      onToast?.(err.message, "error");
    }
  };

  const handleSaveEditModal = async (e) => {
    e.preventDefault();
    if (!editingTicket) return;
    setSavingEdit(true);
    try {
      const updated = await api.updateTicket(editingTicket.id, {
        title: editTitle.trim(),
        status: editStatus,
        severity: editSeverity,
        priority: editPriority,
        assignee: editAssignee,
        tags: parseTagsInput(editTags),
        notes: editNotes,
        actor_name: actorName,
      });
      onUpsertTicket?.(updated);
      onToast?.(t("tm.toast_updated", { id: editingTicket.id }), "success");
      setEditingTicket(null);
    } catch (err) {
      onToast?.(err.message, "error");
    } finally {
      setSavingEdit(false);
    }
  };

  const handleDeleteOne = async (ticketId) => {
    try {
      await api.deleteTicket(ticketId);
      onRemoveTickets?.([ticketId]);
      setSelectedIds((prev) => prev.filter((id) => id !== ticketId));
      onToast?.(t("tm.toast_deleted", { id: ticketId }), "info");
    } catch (err) {
      onToast?.(err.message, "error");
    }
  };

  const handleBulkApply = async () => {
    if (selectedIds.length === 0) return;
    if (!bulkStatus && bulkAssignee === "") return;
    const payload = { ticket_ids: selectedIds, actor_name: actorName };
    if (bulkStatus) payload.status = bulkStatus;
    if (bulkAssignee !== "") {
      payload.assignee = bulkAssignee === "__UNASSIGNED__" ? "" : bulkAssignee;
    }
    try {
      const res = await api.bulkUpdateTickets(payload);
      (res.updated || []).forEach((tk) => onUpsertTicket?.(tk));
      onToast?.(t("tm.toast_bulk_updated", { count: (res.updated || []).length }), "success");
      setSelectedIds([]);
      setBulkStatus("");
      setBulkAssignee("");
      onRefreshTickets?.();
    } catch (err) {
      onToast?.(err.message, "error");
    }
  };

  const handleBulkDelete = async () => {
    if (selectedIds.length === 0) return;
    try {
      const res = await api.bulkUpdateTickets({
        ticket_ids: selectedIds,
        delete: true,
        actor_name: actorName,
      });
      const removed = res.deleted_ids || [];
      onRemoveTickets?.(removed);
      onToast?.(t("tm.toast_bulk_deleted", { count: removed.length }), "info");
      setSelectedIds([]);
    } catch (err) {
      onToast?.(err.message, "error");
    }
  };

  const toggleSelectAll = () => {
    if (filteredTickets.length > 0 && selectedIds.length === filteredTickets.length) {
      setSelectedIds([]);
    } else {
      setSelectedIds(filteredTickets.map((tk) => tk.id));
    }
  };

  const toggleSelectRow = (id) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const resetFilters = () => {
    setSearch("");
    setStatusFilter("ALL");
    setSeverityFilter("ALL");
    setPriorityFilter("ALL");
    setAssigneeFilter("ALL");
  };

  const assigneeDisplay = (username) => {
    if (!username) return t("tm.unassigned");
    const match = (assignees || []).find((a) => a.username === username);
    return match?.display_name ? `${match.display_name} (@${match.username})` : username;
  };

  return (
    <div id="tab-ticket-mgmt" className="space-y-4">
      {/* Header */}
      <div className="soc-card flex flex-wrap items-center justify-between gap-3 p-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-indigo-500/40 bg-indigo-500/15 text-indigo-300">
            <ClipboardList className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-white">{t("tm.title")}</h2>
            <p className="text-xs text-slate-400">{t("tm.subtitle")}</p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-700/80 bg-slate-900/70 p-0.5">
            <button
              id="tm-view-table"
              type="button"
              onClick={() => setViewMode("table")}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-semibold transition ${
                viewMode === "table"
                  ? "bg-indigo-500/25 text-indigo-200 border border-indigo-500/40"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Table2 className="h-3.5 w-3.5" />
              {t("tm.view_table")}
            </button>
            <button
              id="tm-view-kanban"
              type="button"
              onClick={() => setViewMode("kanban")}
              className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-semibold transition ${
                viewMode === "kanban"
                  ? "bg-indigo-500/25 text-indigo-200 border border-indigo-500/40"
                  : "text-slate-400 hover:text-slate-200"
              }`}
            >
              <Kanban className="h-3.5 w-3.5" />
              {t("tm.view_kanban")}
            </button>
          </div>

          <button
            id="tm-new-ticket-btn"
            type="button"
            disabled={!canCreateTickets}
            title={!canCreateTickets ? t("rbac.analyst_required") : t("tm.create_title")}
            onClick={() => setCreateOpen((v) => !v)}
            className="btn btn-primary btn-sm"
          >
            <Plus className="h-3.5 w-3.5" />
            {createOpen ? t("tm.cancel_new") : t("tm.new_ticket")}
          </button>
        </div>
      </div>

      {!canChangeTicketStatus && !canCreateTickets && (
        <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
          {t("tm.readonly_notice")}
        </div>
      )}

      {/* Clickable KPI Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        <button
          type="button"
          onClick={resetFilters}
          className="soc-card p-3.5 text-left transition hover:border-indigo-500/50"
        >
          <div className="text-[11px] font-medium text-slate-400">{t("tm.kpi_total")}</div>
          <div id="tm-kpi-total" className="mt-1 text-xl font-bold text-white">{kpis.total}</div>
        </button>
        <button
          type="button"
          onClick={() => setStatusFilter(statusFilter === "OPEN" ? "ALL" : "OPEN")}
          className="soc-card p-3.5 text-left transition hover:border-rose-500/50"
        >
          <div className="text-[11px] font-medium text-rose-300">{t("tm.kpi_open")}</div>
          <div id="tm-kpi-open" className="mt-1 text-xl font-bold text-rose-300">{kpis.OPEN}</div>
        </button>
        <button
          type="button"
          onClick={() => setStatusFilter(statusFilter === "INVESTIGATING" ? "ALL" : "INVESTIGATING")}
          className="soc-card p-3.5 text-left transition hover:border-amber-500/50"
        >
          <div className="text-[11px] font-medium text-amber-300">{t("tm.kpi_investigating")}</div>
          <div id="tm-kpi-investigating" className="mt-1 text-xl font-bold text-amber-300">{kpis.INVESTIGATING}</div>
        </button>
        <button
          type="button"
          onClick={() => setStatusFilter(statusFilter === "CONTAINED" ? "ALL" : "CONTAINED")}
          className="soc-card p-3.5 text-left transition hover:border-indigo-500/50"
        >
          <div className="text-[11px] font-medium text-indigo-300">{t("tm.kpi_contained")}</div>
          <div id="tm-kpi-contained" className="mt-1 text-xl font-bold text-indigo-300">{kpis.CONTAINED}</div>
        </button>
        <button
          type="button"
          onClick={() => setStatusFilter(statusFilter === "CLOSED" ? "ALL" : "CLOSED")}
          className="soc-card p-3.5 text-left transition hover:border-emerald-500/50"
        >
          <div className="text-[11px] font-medium text-emerald-300">{t("tm.kpi_closed")}</div>
          <div id="tm-kpi-closed" className="mt-1 text-xl font-bold text-emerald-300">{kpis.CLOSED}</div>
        </button>
        <button
          type="button"
          onClick={() => setAssigneeFilter(assigneeFilter === "UNASSIGNED" ? "ALL" : "UNASSIGNED")}
          className="soc-card p-3.5 text-left transition hover:border-cyan-500/50"
        >
          <div className="text-[11px] font-medium text-cyan-300">{t("tm.kpi_unassigned")}</div>
          <div id="tm-kpi-unassigned" className="mt-1 text-xl font-bold text-cyan-300">{kpis.unassigned}</div>
        </button>
      </div>

      {/* Collapsible Create Ticket Form */}
      {createOpen && (
        <form onSubmit={handleCreateTicket} className="soc-card space-y-3 p-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-white">{t("tm.create_title")}</h3>
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="text-xs text-slate-400 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label className="mb-1 block text-[11px] font-medium text-slate-300">
                {t("tm.mac_label")}
              </label>
              <input
                id="tm-new-mac"
                type="text"
                required
                value={newMac}
                onChange={(e) => setNewMac(e.target.value)}
                placeholder={t("tm.mac_ph")}
                className="soc-input w-full font-mono"
              />
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-[11px] font-medium text-slate-300">
                {t("tm.title_label")}
              </label>
              <input
                id="tm-new-title"
                type="text"
                required
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder={t("tm.title_ph")}
                className="soc-input w-full"
              />
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-medium text-slate-300">
                {t("tm.assignee_label")}
              </label>
              <select
                id="tm-new-assignee"
                value={newAssignee}
                onChange={(e) => setNewAssignee(e.target.value)}
                className="soc-input w-full"
              >
                <option value="">{t("tm.unassigned")}</option>
                {(assignees || []).map((a) => (
                  <option key={a.username} value={a.username}>
                    {a.display_name || a.username} (@{a.username})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-medium text-slate-300">
                {t("tm.severity_label")}
              </label>
              <select
                id="tm-new-severity"
                value={newSeverity}
                onChange={(e) => setNewSeverity(e.target.value)}
                className="soc-input w-full"
              >
                {SEVERITIES.map((s) => (
                  <option key={s} value={s}>{s}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-[11px] font-medium text-slate-300">
                {t("tm.priority_label")}
              </label>
              <select
                id="tm-new-priority"
                value={newPriority}
                onChange={(e) => setNewPriority(e.target.value)}
                className="soc-input w-full"
              >
                {PRIORITIES.map((p) => (
                  <option key={p} value={p}>{p}</option>
                ))}
              </select>
            </div>
            <div className="sm:col-span-2">
              <label className="mb-1 block text-[11px] font-medium text-slate-300">
                {t("tm.tags_label")}
              </label>
              <input
                id="tm-new-tags"
                type="text"
                value={newTags}
                onChange={(e) => setNewTags(e.target.value)}
                placeholder={t("tm.tags_ph")}
                className="soc-input w-full"
              />
            </div>
          </div>
          <div>
            <label className="mb-1 block text-[11px] font-medium text-slate-300">
              {t("tm.notes_label")}
            </label>
            <textarea
              id="tm-new-notes"
              rows={2}
              value={newNotes}
              onChange={(e) => setNewNotes(e.target.value)}
              placeholder={t("tm.notes_ph")}
              className="soc-input w-full"
            />
          </div>
          <div className="flex justify-end">
            <button
              id="tm-create-submit"
              type="submit"
              disabled={creating}
              className="btn btn-primary btn-sm"
            >
              <Plus className="h-3.5 w-3.5" />
              {t("tm.create_submit")}
            </button>
          </div>
        </form>
      )}

      {/* Filter Bar */}
      <div className="soc-card flex flex-wrap items-center gap-2.5 p-3.5">
        <div className="relative min-w-[210px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            id="tm-search"
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("tm.search_ph")}
            className="soc-input w-full pl-8"
          />
        </div>

        <select
          id="tm-filter-status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="soc-input"
        >
          <option value="ALL">{t("tm.all_statuses")}</option>
          {STATUS_ORDER.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>

        <select
          id="tm-filter-severity"
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="soc-input"
        >
          <option value="ALL">{t("tm.all_severities")}</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>

        <select
          id="tm-filter-priority"
          value={priorityFilter}
          onChange={(e) => setPriorityFilter(e.target.value)}
          className="soc-input"
        >
          <option value="ALL">{t("tm.all_priorities")}</option>
          {PRIORITIES.map((p) => (
            <option key={p} value={p}>{p}</option>
          ))}
        </select>

        <select
          id="tm-filter-assignee"
          value={assigneeFilter}
          onChange={(e) => setAssigneeFilter(e.target.value)}
          className="soc-input"
        >
          <option value="ALL">{t("tm.all_assignees")}</option>
          <option value="UNASSIGNED">{t("tm.filter_unassigned")}</option>
          {currentUsername && <option value="ME">{t("tm.filter_mine")}</option>}
          {(assignees || []).map((a) => (
            <option key={a.username} value={a.username}>
              {a.display_name || a.username} (@{a.username})
            </option>
          ))}
        </select>

        <button
          type="button"
          onClick={resetFilters}
          className="btn btn-secondary btn-sm"
        >
          {t("tm.clear_filters")}
        </button>
      </div>

      {/* Bulk Action Bar */}
      {selectedIds.length > 0 && viewMode === "table" && (
        <div
          id="tm-bulk-bar"
          className="soc-card flex flex-wrap items-center justify-between gap-3 border-indigo-500/40 bg-indigo-950/20 p-3"
        >
          <div className="flex items-center gap-2 text-xs font-semibold text-indigo-200">
            <CheckSquare className="h-4 w-4 text-indigo-400" />
            <span>{t("tm.selected_count", { count: selectedIds.length })}</span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              id="tm-bulk-status"
              value={bulkStatus}
              disabled={!canChangeTicketStatus}
              onChange={(e) => setBulkStatus(e.target.value)}
              className="soc-input"
            >
              <option value="">{t("tm.bulk_status_ph")}</option>
              {STATUS_ORDER.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </select>

            <select
              id="tm-bulk-assignee"
              value={bulkAssignee}
              disabled={!canChangeTicketStatus}
              onChange={(e) => setBulkAssignee(e.target.value)}
              className="soc-input"
            >
              <option value="">{t("tm.bulk_assignee_ph")}</option>
              <option value="__UNASSIGNED__">{t("tm.unassigned")}</option>
              {(assignees || []).map((a) => (
                <option key={a.username} value={a.username}>
                  {a.display_name || a.username} (@{a.username})
                </option>
              ))}
            </select>

            <button
              id="tm-bulk-apply"
              type="button"
              disabled={!canChangeTicketStatus || (!bulkStatus && bulkAssignee === "")}
              onClick={handleBulkApply}
              className="btn btn-primary btn-sm"
            >
              {t("tm.bulk_apply")}
            </button>

            {canDeleteTickets && (
              <button
                id="tm-bulk-delete"
                type="button"
                onClick={handleBulkDelete}
                className="btn btn-danger btn-sm"
              >
                <Trash2 className="h-3.5 w-3.5" />
                {t("tm.bulk_delete")}
              </button>
            )}

            <button
              type="button"
              onClick={() => setSelectedIds([])}
              className="btn btn-secondary btn-sm"
            >
              {t("tm.bulk_clear")}
            </button>
          </div>
        </div>
      )}

      {/* Main Content: Table View vs Kanban View */}
      {viewMode === "table" ? (
        <div className="soc-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800/80 bg-slate-900/50 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="w-9 px-3 py-3">
                    <input
                      type="checkbox"
                      aria-label="Select all filtered tickets"
                      checked={
                        filteredTickets.length > 0 &&
                        selectedIds.length === filteredTickets.length
                      }
                      onChange={toggleSelectAll}
                    />
                  </th>
                  <th className="px-3 py-3">{t("tm.col_ticket")}</th>
                  <th className="px-3 py-3">{t("tm.col_mac")}</th>
                  <th className="px-3 py-3">{t("tm.col_priority")}</th>
                  <th className="px-3 py-3">{t("tm.col_status")}</th>
                  <th className="px-3 py-3">{t("tm.col_assignee")}</th>
                  <th className="px-3 py-3">{t("tm.col_activity")}</th>
                  <th className="px-3 py-3">{t("tm.col_updated")}</th>
                  <th className="px-3 py-3 text-right">{t("tm.col_actions")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredTickets.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="px-4 py-10 text-center text-xs text-slate-400">
                      {t("tm.empty_filtered")}
                    </td>
                  </tr>
                ) : (
                  filteredTickets.map((tk) => (
                    <tr key={tk.id} className="transition hover:bg-slate-900/35">
                      <td className="px-3 py-3 align-top">
                        <input
                          type="checkbox"
                          aria-label={`Select ticket ${tk.id}`}
                          checked={selectedIds.includes(tk.id)}
                          onChange={() => toggleSelectRow(tk.id)}
                        />
                      </td>
                      <td className="px-3 py-3 align-top">
                        <div className="font-mono text-[11px] font-semibold text-indigo-300">
                          {tk.id}
                        </div>
                        <div className="mt-0.5 font-medium text-white">{tk.title}</div>
                        {Array.isArray(tk.tags) && tk.tags.length > 0 && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {tk.tags.map((tag) => (
                              <span
                                key={tag}
                                className="rounded border border-slate-700/80 bg-slate-800/70 px-1.5 py-0.5 text-[10px] text-slate-300"
                              >
                                #{tag}
                              </span>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-3 align-top font-mono text-[11px] text-slate-300">
                        {tk.attacker_mac}
                      </td>
                      <td className="px-3 py-3 align-top">
                        <div className="flex flex-wrap gap-1">
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${priorityBadgeClass(
                              tk.priority
                            )}`}
                          >
                            {tk.priority || "P2"}
                          </span>
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${severityBadgeClass(
                              tk.severity
                            )}`}
                          >
                            {tk.severity}
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-3 align-top">
                        <select
                          aria-label={`Status for ${tk.id}`}
                          value={tk.status}
                          disabled={!canChangeTicketStatus}
                          onChange={(e) => handleInlinePatch(tk.id, { status: e.target.value })}
                          className="soc-input py-1 text-[11px]"
                        >
                          {STATUS_ORDER.map((s) => (
                            <option key={s} value={s}>{s}</option>
                          ))}
                        </select>
                      </td>
                      <td className="px-3 py-3 align-top">
                        <select
                          aria-label={`Assignee for ${tk.id}`}
                          value={tk.assignee || ""}
                          disabled={!canChangeTicketStatus}
                          onChange={(e) => handleInlinePatch(tk.id, { assignee: e.target.value })}
                          className="soc-input py-1 text-[11px]"
                        >
                          <option value="">{t("tm.unassigned")}</option>
                          {(assignees || []).map((a) => (
                            <option key={a.username} value={a.username}>
                              {a.display_name || a.username}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="px-3 py-3 align-top text-[11px] text-slate-300">
                        <div>{t("tm.alerts_badge", { count: tk.alert_count || 0 })}</div>
                        <div className="text-slate-400">
                          {t("tm.msgs_badge", { count: tk.message_count || 0 })}
                        </div>
                      </td>
                      <td className="px-3 py-3 align-top font-mono text-[11px] text-slate-400">
                        {formatTimestamp(tk.updated_at)}
                      </td>
                      <td className="px-3 py-3 align-top text-right">
                        <div className="inline-flex flex-wrap justify-end gap-1">
                          <button
                            type="button"
                            onClick={() => onOpenTicketChat?.(tk.id)}
                            className="btn btn-info btn-sm"
                            title={t("tm.open_chat")}
                          >
                            <MessageSquare className="h-3 w-3" />
                            {t("tm.open_chat")}
                          </button>
                          <button
                            type="button"
                            onClick={() => openEditModal(tk)}
                            className="btn btn-secondary btn-sm"
                            title={t("tm.edit_btn")}
                          >
                            <Edit3 className="h-3 w-3" />
                            {t("tm.edit_btn")}
                          </button>
                          <a
                            href={api.getTicketReportUrl(tk.id, "md")}
                            className="btn btn-secondary btn-sm"
                            download
                            title={t("chat.export_md")}
                          >
                            <FileText className="h-3 w-3" />
                          </a>
                          <a
                            href={api.getTicketReportUrl(tk.id, "json")}
                            className="btn btn-secondary btn-sm"
                            download
                            title={t("chat.export_json")}
                          >
                            <FileJson className="h-3 w-3" />
                          </a>
                          <a
                            href={api.getTicketPcapUrl(tk.id)}
                            className="btn btn-secondary btn-sm"
                            download
                            title={t("chat.download_pcap")}
                          >
                            <Download className="h-3 w-3" />
                          </a>
                          {canDeleteTickets && (
                            <button
                              type="button"
                              onClick={() => handleDeleteOne(tk.id)}
                              className="btn btn-danger btn-sm"
                              title={t("tm.delete_btn")}
                            >
                              <Trash2 className="h-3 w-3" />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        /* Kanban Board View */
        <div id="tm-kanban-board" className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
          {STATUS_ORDER.map((statusCol, colIdx) => {
            const colItems = groupedByStatus[statusCol] || [];
            return (
              <div key={statusCol} className="soc-card flex flex-col gap-3 p-3.5">
                <div className="flex items-center justify-between border-b border-slate-800/80 pb-2.5">
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${ticketStatusBadgeClass(
                      statusCol
                    )}`}
                  >
                    {statusCol}
                  </span>
                  <span className="rounded-full bg-slate-800 px-2 py-0.5 text-[11px] font-semibold text-slate-300">
                    {colItems.length}
                  </span>
                </div>

                {colItems.length === 0 ? (
                  <div className="rounded-xl border border-dashed border-slate-800 py-8 text-center text-xs text-slate-500">
                    {t("tm.empty_column")}
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {colItems.map((tk) => (
                      <div
                        key={tk.id}
                        className="rounded-xl border border-slate-800/90 bg-slate-900/60 p-3 text-xs space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[11px] font-semibold text-indigo-300">
                            {tk.id}
                          </span>
                          <div className="flex items-center gap-1">
                            <span
                              className={`rounded-full border px-1.5 py-0.5 text-[10px] font-bold ${priorityBadgeClass(
                                tk.priority
                              )}`}
                            >
                              {tk.priority || "P2"}
                            </span>
                            <span
                              className={`rounded-full border px-1.5 py-0.5 text-[10px] font-bold ${severityBadgeClass(
                                tk.severity
                              )}`}
                            >
                              {tk.severity}
                            </span>
                          </div>
                        </div>

                        <div className="font-semibold text-white">{tk.title}</div>
                        <div className="font-mono text-[11px] text-slate-400">{tk.attacker_mac}</div>

                        <div className="flex flex-wrap items-center justify-between gap-1 text-[11px] text-slate-300">
                          <span className="inline-flex items-center gap-1">
                            <UserCheck className="h-3 w-3 text-cyan-400" />
                            {assigneeDisplay(tk.assignee)}
                          </span>
                          <span className="text-slate-400">
                            {tk.alert_count || 0}A / {tk.message_count || 0}M
                          </span>
                        </div>

                        {Array.isArray(tk.tags) && tk.tags.length > 0 && (
                          <div className="flex flex-wrap gap-1">
                            {tk.tags.map((tag) => (
                              <span
                                key={tag}
                                className="rounded border border-slate-700/80 bg-slate-800/70 px-1.5 py-0.5 text-[10px] text-slate-300"
                              >
                                #{tag}
                              </span>
                            ))}
                          </div>
                        )}

                        <div className="flex flex-wrap items-center justify-between gap-1 border-t border-slate-800/80 pt-2">
                          <div className="flex items-center gap-1">
                            {canChangeTicketStatus && colIdx > 0 && (
                              <button
                                type="button"
                                onClick={() =>
                                  handleInlinePatch(tk.id, { status: STATUS_ORDER[colIdx - 1] })
                                }
                                className="btn btn-secondary btn-sm"
                                title={`Move to ${STATUS_ORDER[colIdx - 1]}`}
                              >
                                <ArrowLeft className="h-3 w-3" />
                              </button>
                            )}
                            {canChangeTicketStatus && colIdx < STATUS_ORDER.length - 1 && (
                              <button
                                type="button"
                                onClick={() =>
                                  handleInlinePatch(tk.id, { status: STATUS_ORDER[colIdx + 1] })
                                }
                                className="btn btn-secondary btn-sm"
                                title={`Move to ${STATUS_ORDER[colIdx + 1]}`}
                              >
                                <ArrowRight className="h-3 w-3" />
                              </button>
                            )}
                          </div>

                          <div className="flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => onOpenTicketChat?.(tk.id)}
                              className="btn btn-info btn-sm"
                            >
                              <MessageSquare className="h-3 w-3" />
                            </button>
                            <button
                              type="button"
                              onClick={() => openEditModal(tk)}
                              className="btn btn-secondary btn-sm"
                            >
                              <Edit3 className="h-3 w-3" />
                            </button>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Edit / Details Modal */}
      {editingTicket && (
        <div
          id="tm-edit-modal"
          className="modal-overlay fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 p-4 backdrop-blur-sm"
        >
          <form
            onSubmit={handleSaveEditModal}
            className="soc-card w-full max-w-2xl space-y-4 p-5"
          >
            <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
              <div className="flex items-center gap-2">
                <Layers className="h-4 w-4 text-indigo-400" />
                <div>
                  <h3 className="text-sm font-bold text-white">{t("tm.modal_title")}</h3>
                  <p className="font-mono text-[11px] text-slate-400">
                    {editingTicket.id} &bull; {editingTicket.attacker_mac}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setEditingTicket(null)}
                className="btn btn-secondary btn-sm"
                aria-label={t("tm.close_modal")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("tm.title_label")}
                </label>
                <input
                  id="tm-edit-title"
                  type="text"
                  required
                  disabled={!canChangeTicketStatus}
                  value={editTitle}
                  onChange={(e) => setEditTitle(e.target.value)}
                  className="soc-input w-full"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("tm.col_status")}
                </label>
                <select
                  id="tm-edit-status"
                  disabled={!canChangeTicketStatus}
                  value={editStatus}
                  onChange={(e) => setEditStatus(e.target.value)}
                  className="soc-input w-full"
                >
                  {STATUS_ORDER.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("tm.severity_label")}
                </label>
                <select
                  id="tm-edit-severity"
                  disabled={!canChangeTicketStatus}
                  value={editSeverity}
                  onChange={(e) => setEditSeverity(e.target.value)}
                  className="soc-input w-full"
                >
                  {SEVERITIES.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("tm.priority_label")}
                </label>
                <select
                  id="tm-edit-priority"
                  disabled={!canChangeTicketStatus}
                  value={editPriority}
                  onChange={(e) => setEditPriority(e.target.value)}
                  className="soc-input w-full"
                >
                  {PRIORITIES.map((p) => (
                    <option key={p} value={p}>{p}</option>
                  ))}
                </select>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("tm.assignee_label")}
                </label>
                <select
                  id="tm-edit-assignee"
                  disabled={!canChangeTicketStatus}
                  value={editAssignee}
                  onChange={(e) => setEditAssignee(e.target.value)}
                  className="soc-input w-full"
                >
                  <option value="">{t("tm.unassigned")}</option>
                  {(assignees || []).map((a) => (
                    <option key={a.username} value={a.username}>
                      {a.display_name || a.username} (@{a.username})
                    </option>
                  ))}
                </select>
              </div>

              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("tm.tags_label")}
                </label>
                <input
                  id="tm-edit-tags"
                  type="text"
                  disabled={!canChangeTicketStatus}
                  value={editTags}
                  onChange={(e) => setEditTags(e.target.value)}
                  placeholder={t("tm.tags_ph")}
                  className="soc-input w-full"
                />
              </div>

              <div className="sm:col-span-2">
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("tm.notes_label")}
                </label>
                <textarea
                  id="tm-edit-notes"
                  rows={3}
                  disabled={!canChangeTicketStatus}
                  value={editNotes}
                  onChange={(e) => setEditNotes(e.target.value)}
                  placeholder={t("tm.notes_ph")}
                  className="soc-input w-full"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3">
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    const id = editingTicket.id;
                    setEditingTicket(null);
                    onOpenTicketChat?.(id);
                  }}
                  className="btn btn-info btn-sm"
                >
                  <MessageSquare className="h-3.5 w-3.5" />
                  {t("tm.open_chat")}
                </button>
                {canFirewall && (
                  <button
                    type="button"
                    onClick={() => onQuickBlockMac?.(editingTicket.attacker_mac)}
                    className="btn btn-danger btn-sm"
                  >
                    <Ban className="h-3.5 w-3.5" />
                    {t("tm.block_mac")}
                  </button>
                )}
                <a
                  href={api.getTicketReportUrl(editingTicket.id, "md")}
                  className="btn btn-secondary btn-sm"
                  download
                >
                  <FileText className="h-3.5 w-3.5" />
                  {t("chat.export_md")}
                </a>
                <a
                  href={api.getTicketReportUrl(editingTicket.id, "json")}
                  className="btn btn-secondary btn-sm"
                  download
                >
                  <FileJson className="h-3.5 w-3.5" />
                  {t("chat.export_json")}
                </a>
                <a
                  href={api.getTicketPcapUrl(editingTicket.id)}
                  className="btn btn-secondary btn-sm"
                  download
                >
                  <Download className="h-3.5 w-3.5" />
                  {t("chat.download_pcap")}
                </a>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setEditingTicket(null)}
                  className="btn btn-secondary btn-sm"
                >
                  {t("tm.close_modal")}
                </button>
                {canChangeTicketStatus && (
                  <button
                    id="tm-edit-save"
                    type="submit"
                    disabled={savingEdit}
                    className="btn btn-primary btn-sm"
                  >
                    {savingEdit ? t("tm.saving") : t("tm.save_changes")}
                  </button>
                )}
              </div>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  Ban,
  Download,
  FileJson,
  FileText,
  Lock,
  Plus,
  Search,
  Send,
  Unlock,
  Users,
} from "lucide-react";
import { api } from "../api/client";
import { useI18n } from "../i18n/I18nContext";
import {
  formatTimestamp,
  roleBadgeClass,
  ticketStatusBadgeClass,
} from "../utils/badges";
import UserAvatar from "./UserAvatar";

const SLASH_COMMANDS = [
  {
    cmd: "/unblock",
    insert: "/unblock",
    aliases: ["ub", "unb", "unblock", "unlock"],
    descKey: "cmd.unblock",
  },
  {
    cmd: "/block",
    insert: "/block ",
    aliases: ["bl", "blk", "ban", "block"],
    descKey: "cmd.block",
  },
  {
    cmd: "/status investigating",
    insert: "/status investigating",
    aliases: ["inv", "si", "investigating", "status"],
    descKey: "cmd.status_inv",
  },
  {
    cmd: "/status open",
    insert: "/status open",
    aliases: ["so", "open"],
    descKey: "cmd.status_open",
  },
  {
    cmd: "/status contained",
    insert: "/status contained",
    aliases: ["sc", "con", "contained"],
    descKey: "cmd.status_contained",
  },
  {
    cmd: "/close",
    insert: "/close",
    aliases: ["cl", "close"],
    descKey: "cmd.close",
  },
  {
    cmd: "/help",
    insert: "/help",
    aliases: ["he", "help"],
    descKey: "cmd.help",
  },
];

function isSubsequence(needle, haystack) {
  let i = 0;
  for (let j = 0; j < haystack.length && i < needle.length; j += 1) {
    if (haystack[j] === needle[i]) i += 1;
  }
  return i === needle.length;
}

function matchCommandSuggestions(inputText) {
  const trimmed = String(inputText || "").trimStart();
  if (!trimmed) return [];

  if (trimmed.startsWith("/")) {
    const q = trimmed.replace(/^\/\s*/, "").toLowerCase();
    if (!q) return SLASH_COMMANDS;
    if (/\s/.test(q) && !q.startsWith("status")) return [];
    return SLASH_COMMANDS.filter((item) => {
      const bare = item.cmd.slice(1).toLowerCase();
      return (
        bare.startsWith(q) ||
        item.aliases.some((a) => a.startsWith(q)) ||
        isSubsequence(q, bare)
      );
    });
  }

  if (trimmed.length >= 2 && !/\s/.test(trimmed)) {
    const q = trimmed.toLowerCase();
    return SLASH_COMMANDS.filter((item) => {
      const bare = item.cmd.slice(1).toLowerCase();
      return bare.startsWith(q) || item.aliases.some((a) => a.startsWith(q));
    });
  }

  return [];
}

export default function TicketsTab({
  tickets = [],
  selectedTicketId,
  onSelectTicket,
  onUpsertTicket,
  activeMessages = [],
  linkedAlerts = [],
  onAppendMessage,
  groups = [],
  selectedGroupId,
  onSelectGroup,
  activeGroupMessages = [],
  onAppendGroupMessage,
  presence,
  memberName,
  memberRole,
  authUsername,
  authRole,
  authProfile,
  assignees = [],
  canAdmin = true,
  canAnalyze = true,
  canSendMessages = true,
  isMuted = false,
  onChangeIdentity,
  onQuickBlockMac,
  onRefreshAfterCommand,
  onToast,
}) {
  const { t } = useI18n();
  const [roomMode, setRoomMode] = useState("tickets");
  const [searchQuery, setSearchQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");

  const [newMac, setNewMac] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newSeverity, setNewSeverity] = useState("HIGH");

  const [messageInput, setMessageInput] = useState("");
  const [selectedSuggestionIdx, setSelectedSuggestionIdx] = useState(0);
  const [suggestHidden, setSuggestHidden] = useState(false);

  const messagesEndRef = useRef(null);
  const msgInputRef = useRef(null);

  const selectedTicket = useMemo(
    () => (tickets || []).find((tk) => tk.id === selectedTicketId) || null,
    [tickets, selectedTicketId]
  );

  const selectedGroup = useMemo(
    () => (groups || []).find((g) => g.id === selectedGroupId) || null,
    [groups, selectedGroupId]
  );

  const groupPostingBlockedReason = useMemo(() => {
    if (isMuted) return t("chat.muted_notice");
    if (!selectedGroup) return "";
    const uname = (authUsername || memberName || "").toLowerCase();
    const effRole = (authRole || memberRole || "").toUpperCase();
    if (effRole === "ADMIN" || canAdmin) return "";
    const override = (selectedGroup.members || []).find((m) => m.username === uname);
    const isMod = Boolean(override && override.is_moderator);
    if (selectedGroup.is_locked && !isMod) return t("chat.locked_notice");
    return "";
  }, [isMuted, selectedGroup, authUsername, memberName, authRole, memberRole, canAdmin, t]);

  const avatarLookup = useMemo(() => {
    const map = {};
    (assignees || []).forEach((a) => {
      if (a?.username) map[String(a.username).trim().toLowerCase()] = a;
      if (a?.display_name) map[String(a.display_name).trim().toLowerCase()] = a;
    });
    if (authUsername && authProfile) {
      map[String(authUsername).trim().toLowerCase()] = authProfile;
      if (authProfile.display_name) {
        map[String(authProfile.display_name).trim().toLowerCase()] = authProfile;
      }
    }
    if (memberName && authProfile) {
      map[String(memberName).trim().toLowerCase()] = authProfile;
    }
    return map;
  }, [assignees, authUsername, authProfile, memberName]);

  const currentSelfNames = useMemo(() => {
    const names = new Set();
    if (memberName && memberName.trim()) names.add(memberName.trim().toLowerCase());
    if (authUsername && authUsername.trim()) names.add(authUsername.trim().toLowerCase());
    return names;
  }, [memberName, authUsername]);

  const renderMessageBubble = (msg) => {
    const isSystem = msg.sender_role === "SYSTEM";
    if (isSystem) {
      return (
        <div key={msg.id} data-message-side="center" className="flex justify-center">
          <div className="max-w-[88%] rounded-xl border border-cyan-500/30 bg-cyan-950/20 px-3.5 py-2 text-xs text-cyan-100">
            <div className="mb-0.5 flex items-center justify-center gap-2">
              <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${roleBadgeClass(msg.sender_role)}`}>
                {msg.sender_role}
              </span>
              <strong className="text-slate-100">{msg.sender_name}</strong>
              <span className="font-mono text-[10px] text-slate-400">
                {formatTimestamp(msg.timestamp)}
              </span>
            </div>
            <div className="whitespace-pre-wrap text-center leading-relaxed">{msg.message}</div>
          </div>
        </div>
      );
    }

    const senderLower = String(msg.sender_name || "").trim().toLowerCase();
    const isOwn = Boolean(senderLower && currentSelfNames.has(senderLower));
    const matchedProfile = avatarLookup[senderLower] || null;
    const avatarUrl = matchedProfile?.avatar_url || "";
    const avatarColor = matchedProfile?.avatar_color || (isOwn ? "indigo" : "cyan");

    if (isOwn) {
      return (
        <div key={msg.id} data-message-side="right" className="flex items-end justify-end gap-2">
          <div className="chat-bubble-own max-w-[78%] rounded-2xl rounded-br-sm border px-3.5 py-2.5 text-xs">
            <div className="mb-1 flex flex-wrap items-center justify-end gap-2">
              <span className="font-mono text-[10px] text-white/75">
                {formatTimestamp(msg.timestamp)}
              </span>
              <span className="rounded-full border border-white/30 bg-white/15 px-2 py-0.5 text-[10px] font-bold text-white">
                {msg.sender_role}
              </span>
              <strong className="text-white">{msg.sender_name}</strong>
            </div>
            <div className="whitespace-pre-wrap leading-relaxed text-white">{msg.message}</div>
          </div>
          <UserAvatar
            name={msg.sender_name}
            avatarUrl={avatarUrl}
            avatarColor={avatarColor}
            size="sm"
          />
        </div>
      );
    }

    return (
      <div key={msg.id} data-message-side="left" className="flex items-end justify-start gap-2">
        <UserAvatar
          name={msg.sender_name}
          avatarUrl={avatarUrl}
          avatarColor={avatarColor}
          size="sm"
        />
        <div className="chat-bubble-other max-w-[78%] rounded-2xl rounded-bl-sm border px-3.5 py-2.5 text-xs">
          <div className="mb-1 flex flex-wrap items-center gap-2">
            <span className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${roleBadgeClass(msg.sender_role)}`}>
              {msg.sender_role}
            </span>
            <strong className="text-slate-100">{msg.sender_name}</strong>
            <span className="font-mono text-[10px] text-slate-500">
              {formatTimestamp(msg.timestamp)}
            </span>
          </div>
          <div className="whitespace-pre-wrap leading-relaxed">{msg.message}</div>
        </div>
      </div>
    );
  };

  const filteredTickets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (tickets || []).filter((tk) => {
      if (statusFilter !== "ALL" && tk.status !== statusFilter) return false;
      if (!q) return true;
      return `${tk.id} ${tk.attacker_mac} ${tk.title}`.toLowerCase().includes(q);
    });
  }, [tickets, searchQuery, statusFilter]);

  const suggestions = useMemo(() => {
    if (roomMode !== "tickets" || !selectedTicket || suggestHidden) return [];
    return matchCommandSuggestions(messageInput);
  }, [roomMode, messageInput, selectedTicket, suggestHidden]);

  useEffect(() => {
    if (messagesEndRef.current) {
      messagesEndRef.current.scrollIntoView({ behavior: "smooth" });
    }
  }, [activeMessages, activeGroupMessages, selectedTicketId, selectedGroupId, roomMode]);

  const applySuggestion = (idx) => {
    const item = suggestions[idx];
    if (!item) return;
    setMessageInput(item.insert);
    setSuggestHidden(true);
    setSelectedSuggestionIdx(0);
    if (msgInputRef.current) {
      msgInputRef.current.focus();
    }
  };

  const handleCreateTicket = async (e) => {
    e.preventDefault();
    try {
      const created = await api.createTicket({
        attacker_mac: newMac.trim(),
        title: newTitle.trim(),
        severity: newSeverity,
      });
      setNewMac("");
      setNewTitle("");
      onUpsertTicket(created);
      await onSelectTicket(created.id);
      onToast(t("toast.opened_ticket", { id: created.id }), "success");
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleStatusChange = async (e) => {
    if (!selectedTicketId) return;
    const nextStatus = e.target.value;
    try {
      const updated = await api.updateTicketStatus(
        selectedTicketId,
        nextStatus,
        memberName || "Analyst-1"
      );
      onUpsertTicket(updated);
      onToast(t("toast.ticket_status", { id: selectedTicketId, status: updated.status }), "success");
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const sendChatMessage = async (text) => {
    if (!selectedTicketId) return;
    const clean = String(text || "").trim();
    if (!clean) return;
    try {
      const posted = await api.postTicketMessage(selectedTicketId, {
        sender_name: memberName || "Analyst-1",
        sender_role: memberRole || "ANALYST",
        message: clean,
      });
      onAppendMessage(posted);
      if (clean.startsWith("/")) {
        await onSelectTicket(selectedTicketId);
        await onRefreshAfterCommand();
      }
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleChatSubmit = async (e) => {
    e.preventDefault();
    const clean = messageInput.trim();
    if (!clean) return;
    setMessageInput("");
    setSuggestHidden(true);
    if (roomMode === "groups") {
      if (!selectedGroupId) return;
      try {
        const posted = await api.postGroupMessage(selectedGroupId, {
          sender_name: memberName || "Analyst-1",
          sender_role: memberRole || "ANALYST",
          message: clean,
        });
        if (onAppendGroupMessage) onAppendGroupMessage(posted);
      } catch (err) {
        onToast(err.message, "error");
      }
      return;
    }
    await sendChatMessage(clean);
  };

  const handleInputKeyDown = (e) => {
    if (!suggestions.length) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setSelectedSuggestionIdx((prev) => (prev + 1) % suggestions.length);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setSelectedSuggestionIdx((prev) => (prev - 1 + suggestions.length) % suggestions.length);
    } else if (e.key === "Tab") {
      e.preventDefault();
      const idx = selectedSuggestionIdx < suggestions.length ? selectedSuggestionIdx : 0;
      applySuggestion(idx);
    } else if (e.key === "Escape") {
      setSuggestHidden(true);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-[380px_1fr]">
      {/* Left Pane: Attacker Tickets or Message Groups */}
      <div className="soc-card flex flex-col p-5">
        <div className="mb-3 grid grid-cols-2 gap-1.5 rounded-xl border border-slate-800/80 bg-slate-950/60 p-1">
          <button
            type="button"
            onClick={() => setRoomMode("tickets")}
            className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${
              roomMode === "tickets"
                ? "bg-indigo-500/25 text-white ring-1 ring-indigo-400/50"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            {t("tickets.mode_tickets")} ({tickets.length})
          </button>
          <button
            type="button"
            onClick={() => setRoomMode("groups")}
            className={`rounded-lg px-2.5 py-1.5 text-xs font-semibold transition ${
              roomMode === "groups"
                ? "bg-indigo-500/25 text-white ring-1 ring-indigo-400/50"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            {t("tickets.mode_groups")} ({groups.length})
          </button>
        </div>

        {roomMode === "groups" ? (
          <div className="flex max-h-[560px] flex-1 flex-col gap-2 overflow-y-auto pr-1">
            {!groups.length ? (
              <p className="py-10 text-center text-xs text-slate-500">{t("admin.no_groups")}</p>
            ) : (
              groups.map((grp) => (
                <button
                  key={grp.id}
                  type="button"
                  onClick={() => onSelectGroup && onSelectGroup(grp.id)}
                  className={`w-full rounded-xl border p-3 text-left transition ${
                    grp.id === selectedGroupId
                      ? "border-indigo-400/70 bg-indigo-950/35 shadow-md shadow-indigo-950/40"
                      : "border-slate-800/80 bg-slate-950/55 hover:border-slate-700 hover:bg-slate-900/80"
                  }`}
                >
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <strong className="text-xs text-white">{grp.name}</strong>
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                        grp.is_locked
                          ? "border-rose-500/45 bg-rose-500/15 text-rose-300"
                          : "border-emerald-500/45 bg-emerald-500/15 text-emerald-300"
                      }`}
                    >
                      {grp.is_locked ? <Lock className="h-2.5 w-2.5" /> : <Unlock className="h-2.5 w-2.5" />}
                      {grp.is_locked ? "LOCKED" : "OPEN"}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">{grp.description || grp.id}</div>
                  <div className="mt-1.5 flex items-center justify-between text-[10px] text-slate-500">
                    <span>{(grp.allowed_roles || []).join(", ")}</span>
                    <span>{grp.message_count} msgs</span>
                  </div>
                </button>
              ))
            )}
          </div>
        ) : (
          <>
            <div className="mb-3 flex items-center justify-between">
              <div>
                <h2 className="text-base font-semibold text-white">{t("tickets.title")}</h2>
                <p className="text-xs text-slate-400">{t("tickets.sub")}</p>
              </div>
              <span className="rounded-full bg-indigo-500/20 px-2.5 py-0.5 text-xs font-bold text-indigo-300">
                {tickets.length}
              </span>
            </div>

        <form onSubmit={handleCreateTicket} className="mb-4 space-y-2 rounded-xl border border-slate-800/80 bg-slate-950/60 p-3">
          <input
            id="ticket-mac-input"
            type="text"
            value={newMac}
            onChange={(e) => setNewMac(e.target.value)}
            placeholder="02:42:0a:0a:00:20"
            className="soc-input text-xs font-mono"
            required
          />
          <input
            id="ticket-title-input"
            type="text"
            value={newTitle}
            onChange={(e) => setNewTitle(e.target.value)}
            placeholder={t("tickets.title_ph")}
            className="soc-input text-xs"
            required
          />
          <div className="flex gap-2">
            <select
              id="ticket-sev-input"
              value={newSeverity}
              onChange={(e) => setNewSeverity(e.target.value)}
              className="soc-input flex-1 text-xs"
            >
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <button
              type="submit"
              disabled={!canAnalyze}
              title={!canAnalyze ? t("rbac.analyst_required") : ""}
              className="btn btn-primary btn-sm whitespace-nowrap"
            >
              <Plus className="h-3.5 w-3.5" />
              {t("tickets.open_btn")}
            </button>
          </div>
        </form>

        <div className="mb-3 space-y-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={t("tickets.search_ph")}
              className="soc-input pl-8 text-xs"
            />
          </div>
          <div className="flex flex-wrap gap-1">
            {["ALL", "OPEN", "INVESTIGATING", "CONTAINED", "CLOSED"].map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`rounded-lg border px-2 py-1 text-[10px] font-semibold transition ${
                  statusFilter === st
                    ? "border-indigo-400/60 bg-indigo-500/25 text-indigo-100"
                    : "border-slate-800 bg-slate-900/60 text-slate-400 hover:text-slate-200"
                }`}
              >
                {st === "ALL" ? t("tickets.all_status") : st}
              </button>
            ))}
          </div>
        </div>

        <div id="tickets-list" className="flex max-h-[460px] flex-1 flex-col gap-2 overflow-y-auto pr-1">
          {!filteredTickets.length ? (
            <p className="py-10 text-center text-xs text-slate-500">{t("tickets.empty_detail")}</p>
            ) : (
              filteredTickets.map((tk) => (
                <button
                  key={tk.id}
                  type="button"
                  onClick={() => onSelectTicket(tk.id)}
                  className={`w-full rounded-xl border p-3 text-left transition ${
                    tk.id === selectedTicketId
                      ? "border-indigo-400/70 bg-indigo-950/35 shadow-md shadow-indigo-950/40"
                      : "border-slate-800/80 bg-slate-950/55 hover:border-slate-700 hover:bg-slate-900/80"
                  }`}
                >
                  <div className="mb-1 flex items-center justify-between gap-2">
                    <strong className="font-mono text-xs text-white">{tk.id}</strong>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${ticketStatusBadgeClass(
                        tk.status
                      )}`}
                    >
                      {tk.status}
                    </span>
                  </div>
                  <div className="truncate text-xs font-medium text-slate-200">{tk.title}</div>
                  <div className="mt-1.5 flex items-center justify-between gap-2 text-[11px]">
                    <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                      {tk.attacker_mac}
                    </code>
                    <span className="truncate text-slate-400">
                      {t("tickets.card_meta", {
                        severity: tk.severity,
                        alerts: tk.alert_count,
                        msgs: tk.message_count,
                      })}
                    </span>
                  </div>
                </button>
              ))
            )}
          </div>
          </>
        )}
      </div>

      {/* Right Pane: Group Chat Room */}
      <div className="soc-card flex min-h-[620px] flex-col p-5">
        {/* Top Member Presence + Identity */}
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
          <div>
            <h2 className="text-base font-semibold text-white">{t("chat.title")}</h2>
            <div id="chat-presence-bar" className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-slate-400">
              <Users className="h-3.5 w-3.5 text-emerald-400" />
              <span>{t("chat.online_label", { count: presence?.online_count ?? 0 })}</span>
              {(presence?.members || []).map((m, idx) => (
                <span
                  key={`${m.name}-${m.role}-${idx}`}
                  className="rounded-full border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-semibold text-emerald-300"
                >
                  {m.name} ({m.role})
                </span>
              ))}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <input
              id="chat-member-name"
              type="text"
              value={memberName}
              onChange={(e) => onChangeIdentity(e.target.value, memberRole)}
              placeholder={t("chat.name_ph")}
              aria-label="Member name"
              className="soc-input w-36 text-xs"
            />
            <select
              id="chat-member-role"
              value={memberRole}
              onChange={(e) => onChangeIdentity(memberName, e.target.value)}
              aria-label="Member role"
              className="soc-input w-32 text-xs"
            >
              <option value="ADMIN">ADMIN</option>
              <option value="ANALYST">ANALYST</option>
              <option value="VIEWER">VIEWER</option>
              <option value="NETOPS">NETOPS</option>
              <option value="LEAD">LEAD</option>
              <option value="MEMBER">MEMBER</option>
            </select>
          </div>
        </div>

        {/* Selected Room Content */}
        {roomMode === "groups" ? (
          selectedGroup ? (
            <>
              <div className="mb-3 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/65 px-3.5 py-2.5 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <strong className="text-white">{selectedGroup.name}</strong>
                  <code className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                    {selectedGroup.id}
                  </code>
                  <span className="text-slate-400">{selectedGroup.description}</span>
                </div>
                <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 text-[10px] font-semibold text-slate-300">
                  {(selectedGroup.allowed_roles || []).join(", ")}
                </span>
              </div>

              <div className="mb-3 flex-1 space-y-3 overflow-y-auto rounded-xl border border-slate-800/80 bg-slate-950/50 p-3.5 max-h-[400px]">
                {!activeGroupMessages.length ? (
                  <p className="py-12 text-center text-xs text-slate-500">{t("chat.no_messages")}</p>
                ) : (
                  activeGroupMessages.map(renderMessageBubble)
                )}
                <div ref={messagesEndRef} />
              </div>

              {groupPostingBlockedReason && (
                <p className="mb-2 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs text-rose-300">
                  {groupPostingBlockedReason}
                </p>
              )}

              <form onSubmit={handleChatSubmit} className="flex gap-2">
                <input
                  type="text"
                  autoComplete="off"
                  value={messageInput}
                  disabled={!canSendMessages || isMuted || Boolean(groupPostingBlockedReason)}
                  onChange={(e) => setMessageInput(e.target.value)}
                  placeholder={t("chat.group_input_ph")}
                  className="soc-input flex-1 text-xs"
                  required
                />
                <button
                  type="submit"
                  disabled={!canSendMessages || isMuted || Boolean(groupPostingBlockedReason)}
                  className="btn btn-primary whitespace-nowrap"
                >
                  <Send className="h-3.5 w-3.5" />
                  {t("chat.send")}
                </button>
              </form>
            </>
          ) : (
            <div className="flex flex-1 items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-950/35 p-8 text-center text-xs text-slate-500">
              {t("chat.group_empty_hint")}
            </div>
          )
        ) : selectedTicket ? (
          <>
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-950/65 px-3.5 py-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <strong className="font-mono text-indigo-300">{selectedTicket.id}</strong>
                <span className="text-slate-500">&mdash;</span>
                <span className="font-medium text-white">{selectedTicket.title}</span>
                <code className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                  {selectedTicket.attacker_mac}
                </code>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <select
                  id="chat-ticket-status"
                  disabled={!canAnalyze}
                  value={selectedTicket.status}
                  onChange={handleStatusChange}
                  aria-label="Ticket status"
                  className="soc-input w-auto py-1 text-[11px]"
                >
                  <option value="OPEN">OPEN</option>
                  <option value="INVESTIGATING">INVESTIGATING</option>
                  <option value="CONTAINED">CONTAINED</option>
                  <option value="CLOSED">CLOSED</option>
                </select>
                <button
                  type="button"
                  disabled={!canAdmin}
                  title={!canAdmin ? t("rbac.admin_required") : ""}
                  onClick={() => onQuickBlockMac(selectedTicket.attacker_mac)}
                  className="btn btn-danger btn-sm"
                >
                  <Ban className="h-3 w-3" />
                  {t("defense.block_mac")}
                </button>
                <a
                  href={api.getTicketPcapUrl(selectedTicket.id)}
                  className="btn btn-info btn-sm"
                >
                  <Download className="h-3 w-3" />
                  {t("chat.download_pcap")}
                </a>
                <a
                  href={api.getTicketReportUrl(selectedTicket.id, "md")}
                  className="btn btn-secondary btn-sm"
                >
                  <FileText className="h-3 w-3" />
                  {t("chat.export_md")}
                </a>
                <a
                  href={api.getTicketReportUrl(selectedTicket.id, "json")}
                  className="btn btn-secondary btn-sm"
                >
                  <FileJson className="h-3 w-3" />
                  {t("chat.export_json")}
                </a>
              </div>
            </div>

            {/* Linked Alerts */}
            {linkedAlerts && linkedAlerts.length > 0 && (
              <div className="mb-3 max-h-28 space-y-1.5 overflow-y-auto rounded-xl border border-slate-800/80 bg-slate-950/50 p-2.5">
                {linkedAlerts.slice(0, 10).map((a) => (
                  <div
                    key={a.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-900/70 px-2.5 py-1.5 text-[11px] text-slate-300"
                  >
                    <span>
                      <strong className="text-slate-100">[{a.severity}]</strong> {a.type} &rarr;{" "}
                      {a.affected_ip || "-"} ({a.action_taken})
                    </span>
                    <a href={api.getAlertPcapUrl(a.id)} className="btn btn-info btn-sm">
                      {t("btn.pcap")}
                    </a>
                  </div>
                ))}
              </div>
            )}

            {/* Chat Feed */}
            <div
              id="ticket-chat-messages"
              className="mb-3 flex-1 space-y-3 overflow-y-auto rounded-xl border border-slate-800/80 bg-slate-950/50 p-3.5 max-h-[340px]"
            >
              {!activeMessages.length ? (
                <p className="py-12 text-center text-xs text-slate-500">{t("chat.no_messages")}</p>
              ) : (
                activeMessages.map(renderMessageBubble)
              )}
              <div ref={messagesEndRef} />
            </div>

            {/* Quick Slash Command Bar */}
            <div className="mb-2.5 flex flex-wrap items-center gap-1.5 text-xs">
              <span className="text-[11px] font-medium text-slate-400">{t("chat.commands")}</span>
              {["/block", "/unblock", "/status investigating", "/close", "/help"].map((cmd) => (
                <button
                  key={cmd}
                  type="button"
                  onClick={() => sendChatMessage(cmd)}
                  className="btn btn-secondary btn-sm font-mono"
                >
                  {cmd}
                </button>
              ))}
            </div>

            {/* Composer + Tab Autocomplete */}
            <div className="relative">
              {suggestions.length > 0 && (
                <div
                  id="chat-suggest-popup"
                  role="listbox"
                  className="absolute bottom-full left-0 right-0 z-20 mb-2 overflow-hidden rounded-xl border border-indigo-500/40 bg-slate-900/95 shadow-2xl backdrop-blur-xl"
                >
                  {suggestions.map((item, idx) => (
                    <button
                      key={item.cmd}
                      type="button"
                      role="option"
                      aria-selected={idx === selectedSuggestionIdx}
                      onMouseDown={(e) => {
                        e.preventDefault();
                        applySuggestion(idx);
                      }}
                      className={`flex w-full items-center justify-between gap-3 px-3.5 py-2 text-left text-xs transition ${
                        idx === selectedSuggestionIdx
                          ? "bg-indigo-500/25 text-white"
                          : "text-slate-300 hover:bg-slate-800/80"
                      }`}
                    >
                      <div className="flex items-center gap-3 overflow-hidden">
                        <span className="shrink-0 font-mono font-bold text-cyan-300">
                          {item.cmd}
                        </span>
                        <span className="truncate text-slate-400">{t(item.descKey)}</span>
                      </div>
                      <kbd className="shrink-0 rounded border border-slate-700 bg-slate-950 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                        Tab
                      </kbd>
                    </button>
                  ))}
                </div>
              )}

              <form onSubmit={handleChatSubmit} className="flex gap-2">
                <input
                  ref={msgInputRef}
                  id="chat-message-input"
                  type="text"
                  autoComplete="off"
                  value={messageInput}
                  onChange={(e) => {
                    setMessageInput(e.target.value);
                    setSuggestHidden(false);
                    setSelectedSuggestionIdx(0);
                  }}
                  onKeyDown={handleInputKeyDown}
                  onBlur={() => setTimeout(() => setSuggestHidden(true), 120)}
                  placeholder={t("chat.input_ph")}
                  className="soc-input flex-1 text-xs"
                  required
                />
                <button
                  type="submit"
                  disabled={!canAnalyze}
                  title={!canAnalyze ? t("rbac.analyst_required") : ""}
                  className="btn btn-primary whitespace-nowrap"
                >
                  <Send className="h-3.5 w-3.5" />
                  {t("chat.send")}
                </button>
              </form>
            </div>
          </>
        ) : (
          <div className="flex flex-1 items-center justify-center rounded-xl border border-dashed border-slate-800 bg-slate-950/35 p-8 text-center text-xs text-slate-500">
            {t("chat.empty_hint")}
          </div>
        )}
      </div>
    </div>
  );
}

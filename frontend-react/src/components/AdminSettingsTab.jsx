import React, { useEffect, useMemo, useState } from "react";
import {
  Lock,
  MessageSquare,
  Plus,
  Save,
  Settings,
  ShieldAlert,
  Trash2,
  Unlock,
  UserCheck,
  UserPlus,
  Users,
  VolumeX,
} from "lucide-react";
import { api } from "../api/client";
import { useI18n } from "../i18n/I18nContext";
import { ticketStatusBadgeClass } from "../utils/badges";

const TOGGLEABLE_PERMS = [
  "can_send_messages",
  "can_create_tickets",
  "can_change_ticket_status",
  "can_resolve_alerts",
  "can_firewall_commands",
  "can_manage_baseline",
  "can_manage_groups",
];

const ROLES = ["ADMIN", "ANALYST", "VIEWER"];

export default function AdminSettingsTab({
  users,
  groups,
  tickets,
  currentUsername,
  canManageGroups,
  onRefreshAdminData,
  onUpdateUserOverride,
  onToast,
}) {
  const { t } = useI18n();
  const [subTab, setSubTab] = useState("members");

  // Add Member form state
  const [newUsername, setNewUsername] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [newRole, setNewRole] = useState("ANALYST");

  // Create Group form state
  const [newGroupName, setNewGroupName] = useState("");
  const [newGroupDesc, setNewGroupDesc] = useState("");
  const [newGroupRoles, setNewGroupRoles] = useState(["ADMIN", "ANALYST"]);

  // Selected Group Editor state
  const [selectedGroupId, setSelectedGroupId] = useState("");
  const [editGroupName, setEditGroupName] = useState("");
  const [editGroupDesc, setEditGroupDesc] = useState("");
  const [editGroupRoles, setEditGroupRoles] = useState([]);
  const [editGroupLocked, setEditGroupLocked] = useState(false);

  // Member Override form inside selected group
  const [overrideUser, setOverrideUser] = useState("");
  const [overrideCanPost, setOverrideCanPost] = useState(true);
  const [overrideModerator, setOverrideModerator] = useState(false);

  useEffect(() => {
    if (!groups || !groups.length) {
      setSelectedGroupId("");
      return;
    }
    if (!selectedGroupId || !groups.some((g) => g.id === selectedGroupId)) {
      setSelectedGroupId(groups[0].id);
    }
  }, [groups, selectedGroupId]);

  const selectedGroup = useMemo(
    () => (groups || []).find((g) => g.id === selectedGroupId) || null,
    [groups, selectedGroupId]
  );

  useEffect(() => {
    if (!selectedGroup) return;
    setEditGroupName(selectedGroup.name || "");
    setEditGroupDesc(selectedGroup.description || "");
    setEditGroupRoles(selectedGroup.allowed_roles || []);
    setEditGroupLocked(Boolean(selectedGroup.is_locked));
  }, [selectedGroup]);

  useEffect(() => {
    if (users && users.length && !overrideUser) {
      setOverrideUser(users[0].username);
    }
  }, [users, overrideUser]);

  const handleCreateUser = async (e) => {
    e.preventDefault();
    try {
      await api.createUser({
        username: newUsername.trim(),
        password: newPassword,
        role: newRole,
      });
      onToast(t("admin.member_saved", { username: newUsername.trim() }), "success");
      setNewUsername("");
      setNewPassword("");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleRoleChange = async (username, nextRole) => {
    try {
      if (onUpdateUserOverride) {
        await onUpdateUserOverride(username, { role: nextRole });
      } else {
        await api.updateUserAccess(username, { role: nextRole });
      }
      onToast(t("admin.member_updated", { username }), "success");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleTogglePerm = async (member, permKey) => {
    const curVal = Boolean(member.permissions?.[permKey]);
    const nextPerms = { ...(member.permissions || {}), [permKey]: !curVal };
    try {
      if (onUpdateUserOverride) {
        await onUpdateUserOverride(member.username, { permissions: nextPerms });
      } else {
        await api.updateUserAccess(member.username, { permissions: nextPerms });
      }
      onToast(t("admin.member_updated", { username: member.username }), "success");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleDeleteUser = async (username) => {
    try {
      await api.deleteUser(username);
      onToast(t("admin.member_deleted", { username }), "info");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const toggleRoleInList = (list, role, setter) => {
    setter(list.includes(role) ? list.filter((r) => r !== role) : [...list, role]);
  };

  const handleCreateGroup = async (e) => {
    e.preventDefault();
    try {
      const created = await api.createGroup({
        name: newGroupName.trim(),
        description: newGroupDesc.trim(),
        allowed_roles: newGroupRoles,
        is_locked: false,
      });
      setNewGroupName("");
      setNewGroupDesc("");
      setSelectedGroupId(created.id);
      onToast(t("admin.group_created", { name: created.name }), "success");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleSaveGroup = async (e) => {
    e.preventDefault();
    if (!selectedGroup) return;
    try {
      const updated = await api.updateGroup(selectedGroup.id, {
        name: editGroupName.trim(),
        description: editGroupDesc.trim(),
        allowed_roles: editGroupRoles,
        is_locked: editGroupLocked,
      });
      onToast(t("admin.group_updated", { name: updated.name }), "success");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleClearGroup = async (groupId) => {
    try {
      const res = await api.clearGroupMessages(groupId);
      onToast(t("admin.group_cleared", { count: res.cleared ?? 0 }), "info");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleDeleteGroup = async (groupId) => {
    try {
      await api.deleteGroup(groupId);
      onToast(t("admin.group_deleted"), "info");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleSetGroupMember = async (e) => {
    e.preventDefault();
    if (!selectedGroup || !overrideUser.trim()) return;
    try {
      await api.setGroupMember(selectedGroup.id, overrideUser.trim(), {
        can_post: overrideCanPost,
        is_moderator: overrideModerator,
      });
      onToast(t("admin.member_updated", { username: overrideUser.trim() }), "success");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleToggleGroupMemberFlag = async (member, field) => {
    if (!selectedGroup) return;
    try {
      await api.setGroupMember(selectedGroup.id, member.username, {
        can_post: field === "can_post" ? !member.can_post : member.can_post,
        is_moderator: field === "is_moderator" ? !member.is_moderator : member.is_moderator,
      });
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleRemoveGroupMember = async (username) => {
    if (!selectedGroup) return;
    try {
      await api.removeGroupMember(selectedGroup.id, username);
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleTicketStatus = async (ticketId, nextStatus) => {
    try {
      await api.updateTicketStatus(ticketId, nextStatus, currentUsername || "admin");
      onToast(t("toast.ticket_status", { id: ticketId, status: nextStatus }), "success");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleClearTicketChat = async (ticketId) => {
    try {
      const res = await api.clearTicketMessages(ticketId);
      onToast(t("admin.ticket_cleared", { id: ticketId, count: res.cleared ?? 0 }), "info");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  const handleDeleteTicket = async (ticketId) => {
    try {
      await api.deleteTicket(ticketId);
      onToast(t("admin.ticket_deleted", { id: ticketId }), "info");
      await onRefreshAdminData();
    } catch (err) {
      onToast(err.message, "error");
    }
  };

  return (
    <div className="space-y-5">
      {/* Header + Section Switcher */}
      <div className="soc-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/20 text-indigo-300 ring-1 ring-indigo-500/35">
              <Settings className="h-5 w-5" />
            </span>
            <div>
              <h2 className="text-base font-semibold text-white">{t("admin.title")}</h2>
              <p className="text-xs text-slate-400">{t("admin.subtitle")}</p>
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setSubTab("members")}
              className={`btn btn-sm ${subTab === "members" ? "btn-primary" : "btn-secondary"}`}
            >
              <Users className="h-3.5 w-3.5" />
              {t("admin.tab_members")}
            </button>
            <button
              type="button"
              onClick={() => setSubTab("groups")}
              className={`btn btn-sm ${subTab === "groups" ? "btn-primary" : "btn-secondary"}`}
            >
              <MessageSquare className="h-3.5 w-3.5" />
              {t("admin.tab_groups")}
            </button>
          </div>
        </div>

        {!canManageGroups && (
          <div className="mt-4 flex items-center gap-2 rounded-xl border border-amber-500/45 bg-amber-500/15 px-3.5 py-2.5 text-xs text-amber-200">
            <ShieldAlert className="h-4 w-4 shrink-0 text-amber-400" />
            <span>{t("admin.locked_banner")}</span>
          </div>
        )}
      </div>

      {/* Sub-tab 1: Member Permissions Matrix */}
      {subTab === "members" && (
        <div className="space-y-5">
          <div className="soc-card p-5">
            <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
              <UserPlus className="h-4 w-4 text-cyan-400" />
              {t("admin.add_member")}
            </h3>
            <form onSubmit={handleCreateUser} className="grid grid-cols-1 gap-2.5 sm:grid-cols-4">
              <input
                type="text"
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                placeholder={t("admin.username_ph")}
                className="soc-input text-xs"
                required
              />
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder={t("admin.password_ph")}
                minLength={4}
                className="soc-input text-xs"
                required
              />
              <select
                value={newRole}
                onChange={(e) => setNewRole(e.target.value)}
                className="soc-input text-xs"
              >
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                disabled={!canManageGroups}
                title={!canManageGroups ? t("rbac.admin_required") : ""}
                className="btn btn-primary"
              >
                <Plus className="h-3.5 w-3.5" />
                {t("admin.create_member_btn")}
              </button>
            </form>
          </div>

          <div className="soc-card overflow-hidden p-5">
            <div className="overflow-x-auto rounded-xl border border-slate-800/80">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-3.5 py-3">{t("admin.member_col")}</th>
                    <th className="px-3.5 py-3">{t("admin.role_col")}</th>
                    <th className="px-3.5 py-3">{t("admin.perms_col")}</th>
                    <th className="px-3.5 py-3">{t("admin.mute_col")}</th>
                    <th className="px-3.5 py-3">{t("admin.actions_col")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {(users || []).map((member) => {
                    const isSelf =
                      currentUsername &&
                      member.username.toLowerCase() === currentUsername.toLowerCase();
                    const isMuted = Boolean(member.permissions?.is_muted);
                    return (
                      <tr key={member.username} className="hover:bg-slate-900/70">
                        <td className="px-3.5 py-3 font-semibold text-white">
                          <span className="inline-flex items-center gap-1.5">
                            <UserCheck className="h-3.5 w-3.5 text-indigo-400" />
                            {member.username}
                            {isSelf && (
                              <span className="rounded bg-indigo-500/20 px-1.5 py-0.5 text-[10px] text-indigo-300">
                                you
                              </span>
                            )}
                          </span>
                        </td>
                        <td className="px-3.5 py-3">
                          <select
                            disabled={!canManageGroups}
                            value={member.role}
                            onChange={(e) => handleRoleChange(member.username, e.target.value)}
                            className="soc-input w-28 py-1 text-[11px]"
                            aria-label={`Role for ${member.username}`}
                          >
                            {ROLES.map((r) => (
                              <option key={r} value={r}>
                                {r}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td className="px-3.5 py-3">
                          <div className="flex flex-wrap gap-1.5">
                            {TOGGLEABLE_PERMS.map((permKey) => {
                              const enabled = Boolean(member.permissions?.[permKey]);
                              return (
                                <button
                                  key={permKey}
                                  type="button"
                                  disabled={!canManageGroups}
                                  aria-pressed={enabled}
                                  onClick={() => handleTogglePerm(member, permKey)}
                                  className={`rounded-lg border px-2 py-1 text-[10px] font-semibold transition ${
                                    enabled
                                      ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                                      : "border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700"
                                  }`}
                                >
                                  {t(`admin.perm.${permKey}`)}
                                </button>
                              );
                            })}
                          </div>
                        </td>
                        <td className="px-3.5 py-3">
                          <button
                            type="button"
                            disabled={!canManageGroups}
                            onClick={() => handleTogglePerm(member, "is_muted")}
                            className={`btn btn-sm ${isMuted ? "btn-danger" : "btn-secondary"}`}
                          >
                            <VolumeX className="h-3 w-3" />
                            {isMuted ? t("admin.muted") : t("admin.active")}
                          </button>
                        </td>
                        <td className="px-3.5 py-3">
                          <button
                            type="button"
                            disabled={!canManageGroups || isSelf}
                            onClick={() => handleDeleteUser(member.username)}
                            className="btn btn-danger btn-sm"
                          >
                            <Trash2 className="h-3 w-3" />
                            {t("admin.delete")}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* Sub-tab 2: Message Groups & Ticket Rooms Moderation */}
      {subTab === "groups" && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-[360px_1fr]">
            {/* Left: Create Group + Groups List */}
            <div className="soc-card p-5 space-y-4">
              <h3 className="text-sm font-semibold text-white">{t("admin.create_group")}</h3>
              <form
                onSubmit={handleCreateGroup}
                className="space-y-2.5 rounded-xl border border-slate-800/80 bg-slate-950/60 p-3"
              >
                <input
                  type="text"
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  placeholder={t("admin.group_name_ph")}
                  className="soc-input text-xs"
                  required
                />
                <input
                  type="text"
                  value={newGroupDesc}
                  onChange={(e) => setNewGroupDesc(e.target.value)}
                  placeholder={t("admin.group_desc_ph")}
                  className="soc-input text-xs"
                />
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-300">
                  {ROLES.map((r) => (
                    <label key={r} className="inline-flex cursor-pointer items-center gap-1.5">
                      <input
                        type="checkbox"
                        checked={newGroupRoles.includes(r)}
                        onChange={() => toggleRoleInList(newGroupRoles, r, setNewGroupRoles)}
                        className="rounded border-slate-700 bg-slate-950 text-indigo-500"
                      />
                      {r}
                    </label>
                  ))}
                </div>
                <button
                  type="submit"
                  disabled={!canManageGroups}
                  className="btn btn-primary btn-sm w-full"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {t("admin.create_group_btn")}
                </button>
              </form>

              <div>
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  {t("admin.groups_list")} ({(groups || []).length})
                </h4>
                <div className="space-y-2">
                  {!(groups || []).length ? (
                    <p className="py-6 text-center text-xs text-slate-500">{t("admin.no_groups")}</p>
                  ) : (
                    groups.map((grp) => (
                      <button
                        key={grp.id}
                        type="button"
                        onClick={() => setSelectedGroupId(grp.id)}
                        className={`w-full rounded-xl border p-3 text-left text-xs transition ${
                          grp.id === selectedGroupId
                            ? "border-indigo-400/70 bg-indigo-950/35"
                            : "border-slate-800/80 bg-slate-950/55 hover:border-slate-700"
                        }`}
                      >
                        <div className="mb-1 flex items-center justify-between gap-2">
                          <strong className="text-white">{grp.name}</strong>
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
                        <div className="text-[11px] text-slate-400">
                          {grp.description || grp.id} &bull; {grp.message_count} msgs
                        </div>
                      </button>
                    ))
                  )}
                </div>
              </div>
            </div>

            {/* Right: Group Config & Per-Member Overrides */}
            <div className="soc-card p-5 space-y-5">
              {!selectedGroup ? (
                <p className="py-16 text-center text-xs text-slate-500">{t("admin.select_group")}</p>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-3">
                    <div>
                      <h3 className="text-sm font-semibold text-white">{t("admin.group_settings")}</h3>
                      <code className="text-[11px] font-mono text-cyan-300">{selectedGroup.id}</code>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <button
                        type="button"
                        disabled={!canManageGroups}
                        onClick={() => handleClearGroup(selectedGroup.id)}
                        className="btn btn-warning btn-sm"
                      >
                        {t("admin.clear_messages")}
                      </button>
                      <button
                        type="button"
                        disabled={!canManageGroups}
                        onClick={() => handleDeleteGroup(selectedGroup.id)}
                        className="btn btn-danger btn-sm"
                      >
                        <Trash2 className="h-3 w-3" />
                        {t("admin.delete_group")}
                      </button>
                    </div>
                  </div>

                  <form onSubmit={handleSaveGroup} className="space-y-3">
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="mb-1 block text-xs font-medium text-slate-300">
                          {t("admin.group_name_ph")}
                        </label>
                        <input
                          type="text"
                          value={editGroupName}
                          onChange={(e) => setEditGroupName(e.target.value)}
                          className="soc-input text-xs"
                          required
                        />
                      </div>
                      <div>
                        <label className="mb-1 block text-xs font-medium text-slate-300">
                          {t("admin.group_desc_ph")}
                        </label>
                        <input
                          type="text"
                          value={editGroupDesc}
                          onChange={(e) => setEditGroupDesc(e.target.value)}
                          className="soc-input text-xs"
                        />
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/80 bg-slate-950/55 p-3 text-xs">
                      <div className="flex flex-wrap items-center gap-3">
                        <span className="font-semibold text-slate-300">{t("admin.allowed_roles")}:</span>
                        {ROLES.map((r) => (
                          <label key={r} className="inline-flex cursor-pointer items-center gap-1.5 text-slate-200">
                            <input
                              type="checkbox"
                              checked={editGroupRoles.includes(r)}
                              onChange={() => toggleRoleInList(editGroupRoles, r, setEditGroupRoles)}
                              className="rounded border-slate-700 bg-slate-950 text-indigo-500"
                            />
                            {r}
                          </label>
                        ))}
                      </div>

                      <label className="inline-flex cursor-pointer items-center gap-2 font-medium text-rose-300">
                        <input
                          type="checkbox"
                          checked={editGroupLocked}
                          onChange={(e) => setEditGroupLocked(e.target.checked)}
                          className="rounded border-slate-700 bg-slate-950 text-rose-500"
                        />
                        {t("admin.group_locked")}
                      </label>
                    </div>

                    <button
                      type="submit"
                      disabled={!canManageGroups}
                      className="btn btn-primary btn-sm"
                    >
                      <Save className="h-3.5 w-3.5" />
                      {t("admin.save_group")}
                    </button>
                  </form>

                  {/* Member Overrides */}
                  <div className="border-t border-slate-800/80 pt-4">
                    <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                      {t("admin.member_overrides")}
                    </h4>

                    <form onSubmit={handleSetGroupMember} className="mb-3 flex flex-wrap items-center gap-2 text-xs">
                      <select
                        value={overrideUser}
                        onChange={(e) => setOverrideUser(e.target.value)}
                        className="soc-input w-44 text-xs"
                      >
                        {(users || []).map((u) => (
                          <option key={u.username} value={u.username}>
                            {u.username} ({u.role})
                          </option>
                        ))}
                      </select>

                      <label className="inline-flex cursor-pointer items-center gap-1.5 text-slate-200">
                        <input
                          type="checkbox"
                          checked={overrideCanPost}
                          onChange={(e) => setOverrideCanPost(e.target.checked)}
                          className="rounded border-slate-700 bg-slate-950 text-indigo-500"
                        />
                        {t("admin.can_post")}
                      </label>

                      <label className="inline-flex cursor-pointer items-center gap-1.5 text-slate-200">
                        <input
                          type="checkbox"
                          checked={overrideModerator}
                          onChange={(e) => setOverrideModerator(e.target.checked)}
                          className="rounded border-slate-700 bg-slate-950 text-indigo-500"
                        />
                        {t("admin.moderator")}
                      </label>

                      <button
                        type="submit"
                        disabled={!canManageGroups}
                        className="btn btn-success btn-sm"
                      >
                        <Plus className="h-3 w-3" />
                        {t("admin.add_override_btn")}
                      </button>
                    </form>

                    {!(selectedGroup.members || []).length ? (
                      <p className="text-xs text-slate-500">{t("admin.no_overrides")}</p>
                    ) : (
                      <div className="space-y-2">
                        {selectedGroup.members.map((m) => (
                          <div
                            key={m.username}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-800/80 bg-slate-950/60 px-3 py-2 text-xs"
                          >
                            <strong className="text-white">{m.username}</strong>
                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                type="button"
                                disabled={!canManageGroups}
                                onClick={() => handleToggleGroupMemberFlag(m, "can_post")}
                                className={`btn btn-sm ${m.can_post ? "btn-success" : "btn-secondary"}`}
                              >
                                {t("admin.can_post")}
                              </button>
                              <button
                                type="button"
                                disabled={!canManageGroups}
                                onClick={() => handleToggleGroupMemberFlag(m, "is_moderator")}
                                className={`btn btn-sm ${m.is_moderator ? "btn-primary" : "btn-secondary"}`}
                              >
                                {t("admin.moderator")}
                              </button>
                              <button
                                type="button"
                                disabled={!canManageGroups}
                                onClick={() => handleRemoveGroupMember(m.username)}
                                className="btn btn-danger btn-sm"
                              >
                                <Trash2 className="h-3 w-3" />
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </>
              )}
            </div>
          </div>

          {/* Ticket Chat Rooms Moderation */}
          <div className="soc-card p-5">
            <h3 className="mb-3 text-sm font-semibold text-white">{t("admin.ticket_rooms")}</h3>
            <div className="overflow-x-auto rounded-xl border border-slate-800/80">
              <table className="w-full border-collapse text-left text-xs">
                <thead className="bg-slate-950/80 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="px-3.5 py-2.5">ID</th>
                    <th className="px-3.5 py-2.5">{t("admin.group_name_ph")}</th>
                    <th className="px-3.5 py-2.5">MAC</th>
                    <th className="px-3.5 py-2.5">{t("admin.perm.can_change_ticket_status")}</th>
                    <th className="px-3.5 py-2.5">{t("admin.actions_col")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {!(tickets || []).length ? (
                    <tr>
                      <td colSpan={5} className="py-8 text-center text-slate-500">
                        {t("tickets.empty_detail")}
                      </td>
                    </tr>
                  ) : (
                    tickets.map((tk) => (
                      <tr key={tk.id} className="hover:bg-slate-900/70">
                        <td className="px-3.5 py-2.5 font-mono text-indigo-300">{tk.id}</td>
                        <td className="px-3.5 py-2.5 text-slate-200">{tk.title}</td>
                        <td className="px-3.5 py-2.5">
                          <code className="rounded bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                            {tk.attacker_mac}
                          </code>
                        </td>
                        <td className="px-3.5 py-2.5">
                          <span
                            className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${ticketStatusBadgeClass(
                              tk.status
                            )}`}
                          >
                            {tk.status}
                          </span>
                        </td>
                        <td className="px-3.5 py-2.5">
                          <div className="flex flex-wrap gap-1.5">
                            {tk.status === "CLOSED" ? (
                              <button
                                type="button"
                                disabled={!canManageGroups}
                                onClick={() => handleTicketStatus(tk.id, "OPEN")}
                                className="btn btn-success btn-sm"
                              >
                                {t("admin.reopen")}
                              </button>
                            ) : (
                              <button
                                type="button"
                                disabled={!canManageGroups}
                                onClick={() => handleTicketStatus(tk.id, "CLOSED")}
                                className="btn btn-secondary btn-sm"
                              >
                                {t("admin.close_room")}
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={!canManageGroups}
                              onClick={() => handleClearTicketChat(tk.id)}
                              className="btn btn-warning btn-sm"
                            >
                              {t("admin.clear_messages")}
                            </button>
                            <button
                              type="button"
                              disabled={!canManageGroups}
                              onClick={() => handleDeleteTicket(tk.id)}
                              className="btn btn-danger btn-sm"
                            >
                              <Trash2 className="h-3 w-3" />
                              {t("admin.delete")}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

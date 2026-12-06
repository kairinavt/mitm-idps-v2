import React, { useEffect, useRef, useState } from "react";
import {
  Camera,
  Check,
  Globe,
  KeyRound,
  LogIn,
  LogOut,
  Moon,
  RotateCcw,
  Save,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Upload,
  UserCircle2,
  Volume2,
  VolumeX,
} from "lucide-react";
import { api } from "../api/client";
import { useI18n } from "../i18n/I18nContext";
import { useTheme } from "../theme/ThemeContext";
import UserAvatar, { AVATAR_PRESETS, SWATCH_DOTS, processAvatarFile } from "./UserAvatar";

const ROLE_BADGE_CLASSES = {
  ADMIN: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  ANALYST: "border-indigo-500/40 bg-indigo-500/15 text-indigo-300",
  VIEWER: "border-slate-500/40 bg-slate-500/15 text-slate-300",
};

const PERMISSION_KEYS = [
  "can_send_messages",
  "can_create_tickets",
  "can_change_ticket_status",
  "can_resolve_alerts",
  "can_firewall_commands",
  "can_manage_baseline",
  "can_manage_groups",
];

function fallbackPermsForRole(role) {
  const norm = String(role || "VIEWER").toUpperCase();
  if (norm === "ADMIN") {
    return {
      can_send_messages: true,
      can_create_tickets: true,
      can_change_ticket_status: true,
      can_resolve_alerts: true,
      can_firewall_commands: true,
      can_manage_baseline: true,
      can_manage_groups: true,
      is_muted: false,
    };
  }
  if (norm === "ANALYST") {
    return {
      can_send_messages: true,
      can_create_tickets: true,
      can_change_ticket_status: true,
      can_resolve_alerts: true,
      can_firewall_commands: false,
      can_manage_baseline: false,
      can_manage_groups: false,
      is_muted: false,
    };
  }
  return {
    can_send_messages: false,
    can_create_tickets: false,
    can_change_ticket_status: false,
    can_resolve_alerts: false,
    can_firewall_commands: false,
    can_manage_baseline: false,
    can_manage_groups: false,
    is_muted: false,
  };
}

export default function ProfileTab({
  authUser,
  soundEnabled,
  onToggleSound,
  onOpenLogin,
  onLogout,
  onProfileUpdated,
  onToast,
}) {
  const { lang, setLang, t } = useI18n();
  const { theme, setTheme } = useTheme();

  const initialProfile = authUser?.profile || {};
  const [displayName, setDisplayName] = useState(
    initialProfile.display_name || authUser?.username || ""
  );
  const [chatRole, setChatRole] = useState(
    initialProfile.chat_role || authUser?.role || "VIEWER"
  );
  const [title, setTitle] = useState(initialProfile.title || "");
  const [email, setEmail] = useState(initialProfile.email || "");
  const [bio, setBio] = useState(initialProfile.bio || "");
  const [avatarColor, setAvatarColor] = useState(initialProfile.avatar_color || "cyan");
  const [avatarUrl, setAvatarUrl] = useState(initialProfile.avatar_url || "");
  const [savingProfile, setSavingProfile] = useState(false);
  const fileInputRef = useRef(null);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [savingPassword, setSavingPassword] = useState(false);

  useEffect(() => {
    const p = authUser?.profile || {};
    setDisplayName(p.display_name || authUser?.username || "");
    setChatRole(p.chat_role || authUser?.role || "VIEWER");
    setTitle(p.title || "");
    setEmail(p.email || "");
    setBio(p.bio || "");
    setAvatarColor(p.avatar_color || "cyan");
    setAvatarUrl(p.avatar_url || "");
  }, [authUser]);

  const handleAvatarFileChange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const dataUrl = await processAvatarFile(file);
      setAvatarUrl(dataUrl);
      if (onToast) onToast(t("profile.avatar_ready"), "info");
    } catch (err) {
      if (onToast) {
        const msgKey =
          err.message === "TOO_LARGE"
            ? "profile.avatar_too_large"
            : "profile.avatar_invalid_type";
        onToast(t(msgKey), "error");
      }
    } finally {
      e.target.value = "";
    }
  };

  const effectivePerms = {
    ...fallbackPermsForRole(authUser?.role),
    ...(authUser?.permissions || {}),
  };

  const handleSaveProfile = async (e) => {
    e.preventDefault();
    if (!authUser) return;
    setSavingProfile(true);
    try {
      const updated = await api.updateProfile({
        display_name: displayName.trim() || authUser.username,
        chat_role: chatRole,
        title: title.trim(),
        email: email.trim(),
        bio: bio.trim(),
        avatar_color: avatarColor,
        avatar_url: avatarUrl,
      });
      if (onProfileUpdated) {
        onProfileUpdated(updated);
      }
      if (onToast) {
        onToast(t("profile.saved"), "success");
      }
    } catch (err) {
      if (onToast) {
        onToast(err.message, "error");
      }
    } finally {
      setSavingProfile(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    if (!authUser) return;
    if (newPassword.length < 4) {
      if (onToast) onToast(t("profile.pw_too_short"), "error");
      return;
    }
    if (newPassword !== confirmPassword) {
      if (onToast) onToast(t("profile.pw_mismatch"), "error");
      return;
    }
    setSavingPassword(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      if (onToast) {
        onToast(t("profile.pw_updated"), "success");
      }
    } catch (err) {
      if (onToast) {
        onToast(err.message, "error");
      }
    } finally {
      setSavingPassword(false);
    }
  };

  const roleBadgeClass = ROLE_BADGE_CLASSES[authUser?.role] || ROLE_BADGE_CLASSES.VIEWER;

  return (
    <div id="tab-profile" className="space-y-4">
      {/* Header & Account Banner */}
      <div className="soc-card p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-4">
            <div className="relative">
              <UserAvatar
                name={displayName || authUser?.username || "G"}
                avatarUrl={authUser ? avatarUrl : ""}
                avatarColor={avatarColor}
                size="lg"
                guest={!authUser}
              />
              {authUser && (
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  title={t("profile.upload_avatar")}
                  className="absolute -bottom-1 -right-1 flex h-6 w-6 items-center justify-center rounded-full border border-slate-700 bg-slate-900 text-cyan-300 shadow hover:bg-slate-800"
                >
                  <Camera className="h-3 w-3" />
                </button>
              )}
            </div>
            <div>
              <h2 className="text-base font-bold text-white">{t("profile.title")}</h2>
              {authUser ? (
                <div className="mt-1 flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-slate-200">
                    {displayName || authUser.username}
                  </span>
                  <span className="font-mono text-xs text-slate-400">@{authUser.username}</span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider ${roleBadgeClass}`}
                  >
                    {authUser.role}
                  </span>
                  <span className="rounded-full border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                    {t("profile.chat_role_badge", { role: chatRole })}
                  </span>
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold ${
                      effectivePerms.is_muted
                        ? "border-amber-500/40 bg-amber-500/15 text-amber-300"
                        : "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                    }`}
                  >
                    {effectivePerms.is_muted ? t("profile.status_muted") : t("profile.status_active")}
                  </span>
                </div>
              ) : (
                <div className="mt-1">
                  <p className="text-xs font-semibold text-slate-300">{t("profile.guest_title")}</p>
                  <p className="text-xs text-slate-400">{t("profile.guest_desc")}</p>
                </div>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {authUser ? (
              <>
                <button
                  id="profile-switch-account-btn"
                  type="button"
                  onClick={onOpenLogin}
                  className="btn btn-secondary btn-sm"
                >
                  <LogIn className="h-3.5 w-3.5" />
                  {t("profile.switch_account")}
                </button>
                <button
                  id="profile-logout-btn"
                  type="button"
                  onClick={onLogout}
                  className="btn btn-secondary btn-sm"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  {t("banner.logout")}
                </button>
              </>
            ) : (
              <button
                id="profile-signin-btn"
                type="button"
                onClick={onOpenLogin}
                className="btn btn-primary btn-sm"
              >
                <LogIn className="h-3.5 w-3.5" />
                {t("banner.sign_in")}
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left Column: Profile Form & Effective Permissions */}
        <div className="space-y-4 lg:col-span-7">
          {authUser && (
            <form onSubmit={handleSaveProfile} className="soc-card space-y-4 p-5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <UserCircle2 className="h-4 w-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-white">{t("profile.identity_title")}</h3>
                </div>
                <button
                  id="profile-save-btn"
                  type="submit"
                  disabled={savingProfile}
                  className="btn btn-primary btn-sm"
                >
                  <Save className="h-3.5 w-3.5" />
                  {savingProfile ? t("profile.saving") : t("profile.save_btn")}
                </button>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">
                    {t("profile.display_name")}
                  </label>
                  <input
                    id="profile-display-name"
                    type="text"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder={t("profile.display_name_ph")}
                    maxLength={60}
                    className="soc-input w-full"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">
                    {t("profile.chat_role")}
                  </label>
                  <select
                    id="profile-chat-role"
                    value={chatRole}
                    onChange={(e) => setChatRole(e.target.value)}
                    className="soc-input w-full"
                  >
                    <option value="ADMIN">ADMIN</option>
                    <option value="ANALYST">ANALYST</option>
                    <option value="VIEWER">VIEWER</option>
                  </select>
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">
                    {t("profile.job_title")}
                  </label>
                  <input
                    id="profile-job-title"
                    type="text"
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder={t("profile.job_title_ph")}
                    maxLength={80}
                    className="soc-input w-full"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300">
                    {t("profile.email")}
                  </label>
                  <input
                    id="profile-email"
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder={t("profile.email_ph")}
                    maxLength={120}
                    className="soc-input w-full"
                  />
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("profile.bio")}
                </label>
                <textarea
                  id="profile-bio"
                  rows={3}
                  value={bio}
                  onChange={(e) => setBio(e.target.value)}
                  placeholder={t("profile.bio_ph")}
                  maxLength={240}
                  className="soc-input w-full"
                />
              </div>

              <div className="rounded-xl border border-slate-800/80 bg-slate-900/40 p-3.5 space-y-3">
                <div className="flex flex-wrap items-center gap-4">
                  <UserAvatar
                    name={displayName || authUser.username}
                    avatarUrl={avatarUrl}
                    avatarColor={avatarColor}
                    size="lg"
                  />
                  <div className="flex-1 space-y-2">
                    <div className="text-xs font-medium text-slate-200">
                      {t("profile.avatar_section")}
                    </div>
                    <input
                      ref={fileInputRef}
                      id="profile-avatar-file-input"
                      type="file"
                      accept="image/png,image/jpeg,image/webp,image/gif"
                      onChange={handleAvatarFileChange}
                      className="hidden"
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        id="profile-avatar-upload-btn"
                        type="button"
                        onClick={() => fileInputRef.current?.click()}
                        className="btn btn-secondary btn-sm"
                      >
                        <Upload className="h-3.5 w-3.5" />
                        {t("profile.upload_avatar")}
                      </button>
                      <button
                        id="profile-avatar-remove-btn"
                        type="button"
                        disabled={!avatarUrl}
                        onClick={() => setAvatarUrl("")}
                        className="btn btn-secondary btn-sm"
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        {t("profile.remove_avatar")}
                      </button>
                    </div>
                    <p className="text-[11px] text-slate-400">{t("profile.avatar_hint")}</p>
                  </div>
                </div>

                <div>
                  <span className="mb-1.5 block text-[11px] font-medium text-slate-300">
                    {t("profile.avatar_presets")}
                  </span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {AVATAR_PRESETS.map((preset) => {
                      const PresetIcon = preset.Icon;
                      const presetVal = `preset:${preset.id}`;
                      const selected = avatarUrl === presetVal;
                      return (
                        <button
                          key={preset.id}
                          type="button"
                          data-testid={`avatar-preset-${preset.id}`}
                          onClick={() => setAvatarUrl(presetVal)}
                          className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                            selected
                              ? "border-cyan-400 bg-cyan-500/15 text-white"
                              : "border-slate-700/80 bg-slate-900/60 text-slate-400 hover:border-slate-600"
                          }`}
                        >
                          <PresetIcon className="h-3.5 w-3.5" />
                          {preset.label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div>
                <span className="mb-2 block text-xs font-medium text-slate-300">
                  {t("profile.avatar_color")}
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  {Object.keys(SWATCH_DOTS).map((color) => {
                    const selected = avatarColor === color;
                    return (
                      <button
                        key={color}
                        type="button"
                        data-testid={`avatar-color-${color}`}
                        onClick={() => setAvatarColor(color)}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium capitalize transition ${
                          selected
                            ? "border-cyan-400 bg-cyan-500/15 text-white"
                            : "border-slate-700/80 bg-slate-900/60 text-slate-400 hover:border-slate-600"
                        }`}
                      >
                        <span className={`h-2.5 w-2.5 rounded-full ${SWATCH_DOTS[color]}`} />
                        {color}
                        {selected && <Check className="h-3 w-3 text-cyan-400" />}
                      </button>
                    );
                  })}
                </div>
              </div>
            </form>
          )}

          {authUser && (
            <div className="soc-card space-y-3 p-5">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
                <div>
                  <h3 className="text-sm font-semibold text-white">{t("profile.perms_title")}</h3>
                  <p className="text-xs text-slate-400">{t("profile.perms_desc")}</p>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                {PERMISSION_KEYS.map((key) => {
                  const allowed = Boolean(effectivePerms[key]);
                  return (
                    <div
                      key={key}
                      data-testid={`perm-${key}`}
                      className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-900/50 px-3 py-2 text-xs"
                    >
                      <span className="font-medium text-slate-200">{t(`admin.perm.${key}`)}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-semibold ${
                          allowed
                            ? "bg-emerald-500/15 text-emerald-300"
                            : "bg-slate-800 text-slate-400"
                        }`}
                      >
                        {allowed ? t("profile.perm_allowed") : t("profile.perm_denied")}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* Right Column: Workspace Preferences + Security Password Change */}
        <div className="space-y-4 lg:col-span-5">
          <div className="soc-card space-y-4 p-5">
            <div className="flex items-center gap-2">
              <SlidersHorizontal className="h-4 w-4 text-indigo-400" />
              <div>
                <h3 className="text-sm font-semibold text-white">{t("profile.prefs_title")}</h3>
                <p className="text-xs text-slate-400">{t("profile.prefs_desc")}</p>
              </div>
            </div>

            <div className="space-y-3 text-xs">
              <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/50 p-3">
                <div className="flex items-center gap-2 text-slate-200">
                  <Globe className="h-4 w-4 text-cyan-400" />
                  <span className="font-medium">{t("profile.pref_language")}</span>
                </div>
                <div className="flex items-center gap-1">
                  <button
                    id="profile-lang-en"
                    type="button"
                    onClick={() => setLang("en")}
                    className={`rounded-md px-2.5 py-1 font-semibold transition ${
                      lang === "en"
                        ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                        : "text-slate-400 hover:bg-slate-800"
                    }`}
                  >
                    EN
                  </button>
                  <button
                    id="profile-lang-vi"
                    type="button"
                    onClick={() => setLang("vi")}
                    className={`rounded-md px-2.5 py-1 font-semibold transition ${
                      lang === "vi"
                        ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                        : "text-slate-400 hover:bg-slate-800"
                    }`}
                  >
                    VI
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/50 p-3">
                <div className="flex items-center gap-2 text-slate-200">
                  {theme === "light" ? (
                    <Sun className="h-4 w-4 text-amber-400" />
                  ) : (
                    <Moon className="h-4 w-4 text-indigo-400" />
                  )}
                  <span className="font-medium">{t("profile.pref_theme")}</span>
                </div>
                <div className="flex items-center gap-1">
                  <button
                    id="profile-theme-dark"
                    type="button"
                    onClick={() => setTheme("dark")}
                    className={`rounded-md px-2.5 py-1 font-semibold transition ${
                      theme === "dark"
                        ? "bg-indigo-500/20 text-indigo-300 border border-indigo-500/40"
                        : "text-slate-400 hover:bg-slate-800"
                    }`}
                  >
                    {t("profile.theme_dark")}
                  </button>
                  <button
                    id="profile-theme-light"
                    type="button"
                    onClick={() => setTheme("light")}
                    className={`rounded-md px-2.5 py-1 font-semibold transition ${
                      theme === "light"
                        ? "bg-amber-500/20 text-amber-300 border border-amber-500/40"
                        : "text-slate-400 hover:bg-slate-800"
                    }`}
                  >
                    {t("profile.theme_light")}
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/50 p-3">
                <div className="flex items-center gap-2 text-slate-200">
                  {soundEnabled ? (
                    <Volume2 className="h-4 w-4 text-emerald-400" />
                  ) : (
                    <VolumeX className="h-4 w-4 text-slate-400" />
                  )}
                  <span className="font-medium">{t("profile.pref_sound")}</span>
                </div>
                <button
                  id="profile-sound-toggle"
                  type="button"
                  onClick={onToggleSound}
                  className={`rounded-md border px-3 py-1 font-semibold transition ${
                    soundEnabled
                      ? "border-emerald-500/40 bg-emerald-500/20 text-emerald-300"
                      : "border-slate-700 bg-slate-800/70 text-slate-300"
                  }`}
                >
                  {soundEnabled ? t("profile.sound_enabled") : t("profile.sound_muted")}
                </button>
              </div>
            </div>
          </div>

          {authUser && (
            <form onSubmit={handleChangePassword} className="soc-card space-y-3 p-5">
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-amber-400" />
                <div>
                  <h3 className="text-sm font-semibold text-white">{t("profile.security_title")}</h3>
                  <p className="text-xs text-slate-400">{t("profile.security_desc")}</p>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("profile.current_pw")}
                </label>
                <input
                  id="profile-current-password"
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="soc-input w-full"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("profile.new_pw")}
                </label>
                <input
                  id="profile-new-password"
                  type="password"
                  required
                  minLength={4}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="soc-input w-full"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300">
                  {t("profile.confirm_pw")}
                </label>
                <input
                  id="profile-confirm-password"
                  type="password"
                  required
                  minLength={4}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="soc-input w-full"
                />
              </div>

              <button
                id="profile-change-pw-btn"
                type="submit"
                disabled={savingPassword}
                className="btn btn-warning btn-sm w-full justify-center"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {t("profile.change_pw_btn")}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}

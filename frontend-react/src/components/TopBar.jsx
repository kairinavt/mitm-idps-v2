import React from "react";
import {
  CheckCircle2,
  Globe,
  LogIn,
  LogOut,
  Menu,
  Moon,
  Sun,
  Volume2,
  VolumeX,
} from "lucide-react";
import { useI18n } from "../i18n/I18nContext";
import { useTheme } from "../theme/ThemeContext";
import UserAvatar from "./UserAvatar";

export default function TopBar({
  status,
  soundEnabled,
  onToggleSound,
  onResolveAll,
  authUser,
  enforceRbac,
  canAdmin,
  canAnalyze,
  onOpenLogin,
  onOpenProfile,
  onLogout,
  onToggleMobileNav,
  onToast,
}) {
  const { t, toggleLang } = useI18n();
  const { isLight, toggleTheme } = useTheme();
  const net = String(status?.network_status || "SAFE").toUpperCase();

  const pillClasses =
    net === "CRITICAL"
      ? "border-rose-500/50 bg-rose-500/15 text-rose-200"
      : net === "SUSPICIOUS"
      ? "border-amber-500/50 bg-amber-500/15 text-amber-200"
      : "border-emerald-500/45 bg-emerald-500/15 text-emerald-200";

  const dotClass =
    net === "CRITICAL"
      ? "bg-rose-400"
      : net === "SUSPICIOUS"
      ? "bg-amber-400"
      : "bg-emerald-400";

  const statusPillText =
    net === "CRITICAL"
      ? t("status.critical_pill")
      : net === "SUSPICIOUS"
      ? t("status.suspicious_pill")
      : t("status.safe_pill");

  const handleLangClick = () => {
    const next = toggleLang();
    if (onToast) {
      onToast(
        next === "vi" ? "Đã chuyển ngôn ngữ sang Tiếng Việt" : "Language switched to English",
        "info"
      );
    }
  };

  const handleThemeClick = () => {
    const next = toggleTheme();
    if (onToast) {
      onToast(next === "light" ? t("toast.theme_light") : t("toast.theme_dark"), "info");
    }
  };

  return (
    <header
      id="status-banner"
      className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-slate-950/80 px-4 py-3 backdrop-blur-xl lg:px-6"
    >
      <div className="flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={onToggleMobileNav}
          className="btn btn-secondary btn-sm lg:hidden"
          aria-label="Open menu"
        >
          <Menu className="h-4 w-4" />
        </button>

        <div>
          <h1 className="text-sm font-bold tracking-tight text-white sm:text-base">
            {t("banner.title")}
          </h1>
          <p className="text-[11px] text-slate-400">
            {t("banner.subtitle_prefix")} &bull;{" "}
            <span className="font-mono text-slate-300">{status?.interface || "eth0"}</span>
          </p>
        </div>

        <div
          id="banner-status-pill"
          className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-semibold ${pillClasses}`}
        >
          <span className={`h-2 w-2 animate-pulse rounded-full ${dotClass}`} />
          <span id="banner-status-text">{statusPillText}</span>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {net !== "SAFE" && (
          <button
            id="btn-resolve-all"
            type="button"
            disabled={!canAnalyze}
            title={!canAnalyze ? t("rbac.analyst_required") : t("banner.mark_safe_title")}
            onClick={onResolveAll}
            className="btn btn-success btn-sm"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            {t("banner.mark_safe")}
          </button>
        )}

        <button
          id="btn-sound-toggle"
          type="button"
          onClick={onToggleSound}
          className="btn btn-secondary btn-sm"
          title={t("banner.sound_title")}
        >
          {soundEnabled ? <Volume2 className="h-3.5 w-3.5 text-emerald-400" /> : <VolumeX className="h-3.5 w-3.5 text-slate-400" />}
          {soundEnabled ? t("banner.sound_on") : t("banner.sound_off")}
        </button>

        <button
          id="btn-lang-toggle"
          type="button"
          onClick={handleLangClick}
          className="btn btn-info btn-sm whitespace-nowrap"
          title={t("lang.toggle_title")}
        >
          <Globe className="h-3.5 w-3.5" />
          <span id="lang-toggle-label">{t("lang.toggle_label")}</span>
        </button>

        <button
          id="btn-theme-toggle"
          type="button"
          onClick={handleThemeClick}
          className="btn btn-secondary btn-sm whitespace-nowrap"
          title={isLight ? t("theme.to_dark_title") : t("theme.to_light_title")}
        >
          {isLight ? (
            <Moon className="h-3.5 w-3.5 text-indigo-500" />
          ) : (
            <Sun className="h-3.5 w-3.5 text-amber-400" />
          )}
          <span id="theme-toggle-label">{isLight ? t("theme.to_dark") : t("theme.to_light")}</span>
        </button>

        {authUser ? (
          <>
            <button
              id="auth-status-btn"
              type="button"
              onClick={onOpenProfile || onOpenLogin}
              className="btn btn-secondary btn-sm"
              title={t("banner.profile_title")}
            >
              <UserAvatar
                name={authUser.profile?.display_name || authUser.username}
                avatarUrl={authUser.profile?.avatar_url}
                avatarColor={authUser.profile?.avatar_color}
                size="xs"
              />
              <span>
                {authUser.profile?.display_name || authUser.username} ({authUser.role})
              </span>
            </button>
            <button
              id="auth-logout-btn"
              type="button"
              onClick={onLogout}
              className="btn btn-secondary btn-sm"
              title={t("banner.logout_title")}
            >
              <LogOut className="h-3.5 w-3.5" />
              {t("banner.logout")}
            </button>
          </>
        ) : (
          <button
            id="auth-status-btn"
            type="button"
            onClick={onOpenLogin}
            className="btn btn-primary btn-sm"
            title={t("banner.sign_in_title")}
          >
            <LogIn className="h-3.5 w-3.5" />
            {enforceRbac ? t("banner.sign_in_rbac") : t("banner.sign_in")}
          </button>
        )}
      </div>
    </header>
  );
}

import React, { useState } from "react";
import { KeyRound, ShieldCheck, X } from "lucide-react";
import { useI18n } from "../i18n/I18nContext";

export default function LoginModal({ open, onClose, onLogin }) {
  const { t } = useI18n();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);

  if (!open) return null;

  const fillDemo = (u, p) => {
    setUsername(u);
    setPassword(p);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const ok = await onLogin(username.trim(), password);
      if (ok) {
        setPassword("");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      id="login-modal"
      className="modal-overlay fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-md"
      role="dialog"
      aria-modal="true"
    >
      <div className="soc-card w-full max-w-md p-6">
        <div className="mb-4 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-500/20 text-indigo-300 ring-1 ring-indigo-500/40">
              <KeyRound className="h-4 w-4" />
            </div>
            <h2 className="text-base font-semibold text-slate-100">{t("login.title")}</h2>
          </div>
          <button type="button" onClick={onClose} className="btn btn-secondary btn-sm">
            <X className="h-3.5 w-3.5" />
            {t("login.close")}
          </button>
        </div>

        <p className="mb-4 rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-xs leading-relaxed text-slate-400">
          <ShieldCheck className="mr-1.5 inline h-3.5 w-3.5 text-indigo-400" />
          {t("login.rbac_note")}
        </p>

        <div className="mb-4 flex flex-wrap gap-2">
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => fillDemo("admin", "admin123")}
          >
            {t("login.fill_admin")}
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => fillDemo("analyst", "analyst123")}
          >
            {t("login.fill_analyst")}
          </button>
          <button
            type="button"
            className="btn btn-secondary btn-sm"
            onClick={() => fillDemo("viewer", "viewer123")}
          >
            {t("login.fill_viewer")}
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3.5">
          <div>
            <label htmlFor="login-username" className="mb-1.5 block text-xs font-medium text-slate-300">
              {t("login.username")}
            </label>
            <input
              id="login-username"
              type="text"
              className="soc-input"
              placeholder="admin"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </div>
          <div>
            <label htmlFor="login-password" className="mb-1.5 block text-xs font-medium text-slate-300">
              {t("login.password")}
            </label>
            <input
              id="login-password"
              type="password"
              className="soc-input"
              placeholder="admin123"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          <button type="submit" disabled={submitting} className="btn btn-primary w-full py-2.5">
            {t("login.submit")}
          </button>
        </form>
      </div>
    </div>
  );
}

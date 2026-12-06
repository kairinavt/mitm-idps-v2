import React from "react";
import { AlertCircle, CheckCircle2, Info, X } from "lucide-react";

export default function ToastContainer({ toasts, onDismiss }) {
  if (!toasts.length) return null;

  return (
    <div
      id="toast-container"
      className="fixed bottom-5 right-5 z-50 flex max-w-sm flex-col gap-2.5"
      aria-live="polite"
    >
      {toasts.map((toast) => {
        const isSuccess = toast.kind === "success";
        const isError = toast.kind === "error";
        const palette = isSuccess
          ? "border-emerald-500/45 bg-slate-900/95 text-emerald-200"
          : isError
          ? "border-rose-500/45 bg-slate-900/95 text-rose-200"
          : "border-sky-500/45 bg-slate-900/95 text-sky-200";
        const Icon = isSuccess ? CheckCircle2 : isError ? AlertCircle : Info;

        return (
          <div
            key={toast.id}
            className={`flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs font-medium shadow-2xl shadow-black/50 backdrop-blur-xl transition-all ${palette}`}
          >
            <Icon className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="flex-1 leading-relaxed">{toast.message}</span>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              className="rounded p-0.5 text-slate-400 transition hover:bg-slate-800 hover:text-slate-100"
              aria-label="Dismiss"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}

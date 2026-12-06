import React from "react";
import { Bot, Eye, Lock, Radar, Shield, Terminal, UserCircle2 } from "lucide-react";

export const AVATAR_SWATCHES = {
  cyan: "bg-cyan-500/20 text-cyan-300 border-cyan-500/50",
  indigo: "bg-indigo-500/20 text-indigo-300 border-indigo-500/50",
  emerald: "bg-emerald-500/20 text-emerald-300 border-emerald-500/50",
  amber: "bg-amber-500/20 text-amber-300 border-amber-500/50",
  rose: "bg-rose-500/20 text-rose-300 border-rose-500/50",
};

export const SWATCH_DOTS = {
  cyan: "bg-cyan-500",
  indigo: "bg-indigo-500",
  emerald: "bg-emerald-500",
  amber: "bg-amber-500",
  rose: "bg-rose-500",
};

export const AVATAR_PRESETS = [
  { id: "shield", label: "Shield", Icon: Shield },
  { id: "radar", label: "Radar", Icon: Radar },
  { id: "terminal", label: "Terminal", Icon: Terminal },
  { id: "bot", label: "Bot", Icon: Bot },
  { id: "lock", label: "Lock", Icon: Lock },
  { id: "eye", label: "Eye", Icon: Eye },
];

const PRESET_MAP = Object.fromEntries(AVATAR_PRESETS.map((p) => [p.id, p]));

const ACCEPTED_MIME_TYPES = new Set(["image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif"]);
export const MAX_RAW_AVATAR_BYTES = 2 * 1024 * 1024;

export function processAvatarFile(file) {
  return new Promise((resolve, reject) => {
    if (!file) {
      reject(new Error("NO_FILE"));
      return;
    }
    const mime = String(file.type || "").toLowerCase();
    if (!ACCEPTED_MIME_TYPES.has(mime)) {
      reject(new Error("INVALID_TYPE"));
      return;
    }
    if (file.size > MAX_RAW_AVATAR_BYTES) {
      reject(new Error("TOO_LARGE"));
      return;
    }

    const reader = new FileReader();
    reader.onerror = () => reject(new Error("READ_FAILED"));
    reader.onload = () => {
      const rawDataUrl = String(reader.result || "");
      if (!rawDataUrl.startsWith("data:image/")) {
        reject(new Error("INVALID_TYPE"));
        return;
      }

      // Skip canvas cropping cleanly in headless/jsdom environments without 2D canvas
      const isJsdom = typeof navigator !== "undefined" && /jsdom/i.test(navigator.userAgent || "");
      if (isJsdom || typeof Image === "undefined" || typeof document === "undefined") {
        resolve(rawDataUrl);
        return;
      }

      try {
        const probeCanvas = document.createElement("canvas");
        const ctx = probeCanvas.getContext && probeCanvas.getContext("2d");
        if (!ctx) {
          resolve(rawDataUrl);
          return;
        }

        const img = new Image();
        img.onload = () => {
          try {
            const size = 160;
            probeCanvas.width = size;
            probeCanvas.height = size;
            const side = Math.min(img.width || size, img.height || size);
            const sx = Math.max(0, Math.floor(((img.width || size) - side) / 2));
            const sy = Math.max(0, Math.floor(((img.height || size) - side) / 2));
            ctx.drawImage(img, sx, sy, side, side, 0, 0, size, size);
            const outType = mime === "image/png" ? "image/png" : "image/jpeg";
            const compressed = probeCanvas.toDataURL(outType, 0.85);
            resolve(compressed.length <= 270000 ? compressed : rawDataUrl);
          } catch (_) {
            resolve(rawDataUrl);
          }
        };
        img.onerror = () => resolve(rawDataUrl);
        img.src = rawDataUrl;
      } catch (_) {
        resolve(rawDataUrl);
      }
    };
    reader.readAsDataURL(file);
  });
}

const SIZE_CLASSES = {
  xs: { box: "h-5 w-5 rounded-full text-[10px]", icon: "h-3 w-3" },
  sm: { box: "h-7 w-7 rounded-full text-[11px]", icon: "h-3.5 w-3.5" },
  md: { box: "h-10 w-10 rounded-xl text-sm", icon: "h-5 w-5" },
  lg: { box: "h-16 w-16 rounded-2xl text-xl", icon: "h-7 w-7" },
};

export default function UserAvatar({
  name,
  avatarUrl,
  avatarColor = "cyan",
  size = "md",
  guest = false,
  className = "",
}) {
  const dims = SIZE_CLASSES[size] || SIZE_CLASSES.md;
  const swatchClass = guest
    ? "border-slate-700 bg-slate-800/70 text-slate-300"
    : AVATAR_SWATCHES[avatarColor] || AVATAR_SWATCHES.cyan;

  const cleanUrl = String(avatarUrl || "").trim();

  if (cleanUrl.startsWith("data:image/")) {
    return (
      <div
        className={`flex shrink-0 items-center justify-center overflow-hidden border border-slate-700/80 bg-slate-900 ${dims.box} ${className}`}
      >
        <img src={cleanUrl} alt={name || "Avatar"} className="h-full w-full object-cover" />
      </div>
    );
  }

  if (cleanUrl.startsWith("preset:")) {
    const presetKey = cleanUrl.slice("preset:".length).toLowerCase();
    const preset = PRESET_MAP[presetKey];
    if (preset) {
      const PresetIcon = preset.Icon;
      return (
        <div
          className={`flex shrink-0 items-center justify-center border font-bold ${dims.box} ${swatchClass} ${className}`}
          aria-label={name || preset.label}
        >
          <PresetIcon className={dims.icon} />
        </div>
      );
    }
  }

  const initial = (name || "?").trim().charAt(0).toUpperCase() || "?";
  return (
    <div
      className={`flex shrink-0 items-center justify-center border font-bold ${dims.box} ${swatchClass} ${className}`}
      aria-label={name || "Avatar"}
    >
      {guest ? <UserCircle2 className={dims.icon} /> : initial}
    </div>
  );
}

export function formatTimestamp(ts) {
  if (!ts) return "";
  return String(ts).replace("T", " ").slice(0, 19);
}

export function severityBadgeClass(severity) {
  const s = String(severity || "").toUpperCase();
  if (s === "CRITICAL") {
    return "border-rose-500/45 bg-rose-500/15 text-rose-300";
  }
  if (s === "HIGH") {
    return "border-amber-500/45 bg-amber-500/15 text-amber-300";
  }
  if (s === "MEDIUM") {
    return "border-sky-500/45 bg-sky-500/15 text-sky-300";
  }
  return "border-emerald-500/45 bg-emerald-500/15 text-emerald-300";
}

export function actionBadgeClass(action) {
  const a = String(action || "").toUpperCase();
  if (a.includes("BLOCKED")) {
    return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  }
  if (a === "RESOLVED") {
    return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
  }
  return "border-amber-500/40 bg-amber-500/15 text-amber-300";
}

export function ticketStatusBadgeClass(status) {
  const s = String(status || "").toUpperCase();
  if (s === "OPEN") {
    return "border-rose-500/45 bg-rose-500/15 text-rose-300";
  }
  if (s === "INVESTIGATING") {
    return "border-amber-500/45 bg-amber-500/15 text-amber-300";
  }
  if (s === "CONTAINED") {
    return "border-indigo-500/45 bg-indigo-500/15 text-indigo-300";
  }
  return "border-emerald-500/45 bg-emerald-500/15 text-emerald-300";
}

export function priorityBadgeClass(priority) {
  const p = String(priority || "P2").toUpperCase();
  if (p === "P1") {
    return "border-rose-500/50 bg-rose-500/15 text-rose-300";
  }
  if (p === "P2") {
    return "border-amber-500/50 bg-amber-500/15 text-amber-300";
  }
  if (p === "P3") {
    return "border-sky-500/50 bg-sky-500/15 text-sky-300";
  }
  return "border-slate-500/45 bg-slate-500/15 text-slate-300";
}

export function roleBadgeClass(role) {
  const r = String(role || "").toUpperCase();
  if (r === "SYSTEM") {
    return "border-cyan-500/45 bg-cyan-500/15 text-cyan-300";
  }
  if (r === "ADMIN") {
    return "border-rose-500/45 bg-rose-500/15 text-rose-300";
  }
  if (r === "VIEWER") {
    return "border-slate-500/45 bg-slate-500/15 text-slate-300";
  }
  if (r === "LEAD") {
    return "border-purple-500/45 bg-purple-500/15 text-purple-300";
  }
  if (r === "NETOPS") {
    return "border-amber-500/45 bg-amber-500/15 text-amber-300";
  }
  return "border-indigo-500/45 bg-indigo-500/15 text-indigo-300";
}

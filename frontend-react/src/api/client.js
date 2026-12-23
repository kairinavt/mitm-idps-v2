let unauthorizedHandler = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

async function request(path, options = {}) {
  const token = localStorage.getItem("idps_auth_token");
  const authHeaders = token ? { Authorization: `Bearer ${token}` } : {};
  const resp = await fetch(path, {
    headers: {
      "Content-Type": "application/json",
      ...authHeaders,
      ...(options.headers || {}),
    },
    ...options,
  });

  const text = await resp.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch (_) {
      data = text;
    }
  }

  if (!resp.ok) {
    if (resp.status === 401 && unauthorizedHandler && path !== "/api/auth/login") {
      unauthorizedHandler();
    }
    const detail = (data && data.detail) || resp.statusText || "Request failed";
    throw new Error(detail);
  }
  return data;
}

function buildQuery(params) {
  const qs = new URLSearchParams();
  Object.entries(params || {}).forEach(([k, v]) => {
    if (v !== undefined && v !== null && String(v).trim() !== "") {
      qs.set(k, String(v).trim());
    }
  });
  const str = qs.toString();
  return str ? `?${str}` : "";
}

function appendAuthToken(url) {
  const token = localStorage.getItem("idps_auth_token");
  if (!token) return url;
  const sep = url.includes("?") ? "&" : "?";
  return `${url}${sep}token=${encodeURIComponent(token)}`;
}

export const api = {
  login: (username, password) =>
    request("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  getMe: () => request("/api/auth/me"),
  getStatus: () => request("/api/status"),
  setMode: (mode) => request("/api/mode", { method: "POST", body: JSON.stringify({ mode }) }),
  getAlerts: (filters) => request(`/api/alerts${buildQuery(filters)}`),
  getBlockedMacs: () => request("/api/firewall/blocked"),
  blockMac: (mac, reason, ttlSeconds) =>
    request("/api/firewall/block", {
      method: "POST",
      body: JSON.stringify({
        mac,
        reason: reason || "Dashboard manual block",
        ttl_seconds: ttlSeconds ? Number(ttlSeconds) : null,
      }),
    }),
  unblockMac: (mac) =>
    request(`/api/firewall/block/${encodeURIComponent(mac)}`, { method: "DELETE" }),
  getHosts: () => request("/api/hosts"),
  trustHost: (ip, mac) =>
    request("/api/hosts/trust", { method: "POST", body: JSON.stringify({ ip, mac }) }),
  getAuditLogs: (limit) => request(`/api/audit${buildQuery({ limit })}`),
  getBaseline: () => request("/api/baseline"),
  updateBaseline: (baseline) =>
    request("/api/baseline", { method: "PUT", body: JSON.stringify(baseline) }),
  replayPcap: (payload) =>
    request("/api/pcap/replay", {
      method: "POST",
      body: JSON.stringify(payload || {}),
    }),
  uploadPcapReplay: async (file, options = {}) => {
    const token = localStorage.getItem("idps_auth_token");
    const authHeaders = token ? { Authorization: `Bearer ${token}` } : {};
    const qs = buildQuery({
      filename: options.filename || file?.name || "capture.pcap",
      pace_ms: options.pace_ms ?? 0,
      max_packets: options.max_packets ?? 0,
      preserve_timestamps: Boolean(options.preserve_timestamps),
    });
    const resp = await fetch(`/api/pcap/replay/upload${qs}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/octet-stream",
        ...authHeaders,
      },
      body: file,
    });
    const text = await resp.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = text;
      }
    }
    if (!resp.ok) {
      if (resp.status === 401 && unauthorizedHandler) {
        unauthorizedHandler();
      }
      const detail = (data && data.detail) || resp.statusText || "Request failed";
      throw new Error(detail);
    }
    return data;
  },
  getPcapReplayJob: (jobId) =>
    request(`/api/pcap/replay/jobs/${encodeURIComponent(jobId)}`),
  listPcapReplayJobs: () => request("/api/pcap/replay/jobs"),
  cancelPcapReplayJob: (jobId) =>
    request(`/api/pcap/replay/jobs/${encodeURIComponent(jobId)}/cancel`, { method: "POST" }),
  resolveAlert: (alertId) =>
    request(`/api/alerts/${encodeURIComponent(alertId)}/resolve`, { method: "POST" }),
  resolveAllAlerts: () => request("/api/status/resolve-all", { method: "POST" }),
  getTickets: (filters) => request(`/api/tickets${buildQuery(filters)}`),
  createTicket: (payload) =>
    request("/api/tickets", { method: "POST", body: JSON.stringify(payload) }),
  updateTicketStatus: (ticketId, status, actorName) =>
    request(`/api/tickets/${encodeURIComponent(ticketId)}`, {
      method: "PATCH",
      body: JSON.stringify({ status, actor_name: actorName || "SOC Member" }),
    }),
  getTicketMessages: (ticketId) =>
    request(`/api/tickets/${encodeURIComponent(ticketId)}/messages`),
  postTicketMessage: (ticketId, payload) =>
    request(`/api/tickets/${encodeURIComponent(ticketId)}/messages`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getAlertPacket: (alertId) =>
    request(`/api/alerts/${encodeURIComponent(alertId)}/packet`),
  getNotifications: () => request("/api/notifications"),
  updateNotifications: (cfg) =>
    request("/api/notifications", {
      method: "PUT",
      body: JSON.stringify(cfg),
    }),
  testNotification: () =>
    request("/api/notifications/test", { method: "POST" }),
  getUsers: () => request("/api/auth/users"),
  updateProfile: (payload) =>
    request("/api/auth/profile", {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  changePassword: async (currentPassword, newPassword) => {
    const res = await request("/api/auth/change-password", {
      method: "POST",
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    });
    if (res && res.token) {
      localStorage.setItem("idps_auth_token", res.token);
    }
    return res;
  },
  createUser: (payload) =>
    request("/api/auth/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateUserAccess: (username, payload) =>
    request(`/api/auth/users/${encodeURIComponent(username)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteUser: (username) =>
    request(`/api/auth/users/${encodeURIComponent(username)}`, {
      method: "DELETE",
    }),
  getGroups: () => request("/api/groups"),
  createGroup: (payload) =>
    request("/api/groups", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateGroup: (groupId, payload) =>
    request(`/api/groups/${encodeURIComponent(groupId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteGroup: (groupId) =>
    request(`/api/groups/${encodeURIComponent(groupId)}`, {
      method: "DELETE",
    }),
  setGroupMember: (groupId, username, payload) =>
    request(`/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(username)}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  removeGroupMember: (groupId, username) =>
    request(`/api/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(username)}`, {
      method: "DELETE",
    }),
  getGroupMessages: (groupId) =>
    request(`/api/groups/${encodeURIComponent(groupId)}/messages`),
  postGroupMessage: (groupId, payload) =>
    request(`/api/groups/${encodeURIComponent(groupId)}/messages`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  clearGroupMessages: (groupId) =>
    request(`/api/groups/${encodeURIComponent(groupId)}/messages`, {
      method: "DELETE",
    }),
  clearTicketMessages: (ticketId) =>
    request(`/api/tickets/${encodeURIComponent(ticketId)}/messages`, {
      method: "DELETE",
    }),
  deleteTicket: (ticketId) =>
    request(`/api/tickets/${encodeURIComponent(ticketId)}`, {
      method: "DELETE",
    }),
  getTicketReportUrl: (ticketId, format) =>
    appendAuthToken(
      `/api/tickets/${encodeURIComponent(ticketId)}/report?format=${encodeURIComponent(format || "md")}`
    ),
  getAssignees: () => request("/api/auth/assignees"),
  updateTicket: (ticketId, payload) =>
    request(`/api/tickets/${encodeURIComponent(ticketId)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  bulkUpdateTickets: (payload) =>
    request("/api/tickets/bulk", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getTicketPcapUrl: (ticketId) =>
    appendAuthToken(`/api/tickets/${encodeURIComponent(ticketId)}/pcap`),
  getAlertPcapUrl: (alertId) =>
    appendAuthToken(`/api/alerts/${encodeURIComponent(alertId)}/pcap`),
  getExportUrl: (format, filters) =>
    appendAuthToken(`/api/export${buildQuery({ format, ...(filters || {}) })}`),
  getAnalytics: () => request("/api/analytics"),
  retrainMl: (payload = {}) =>
    request("/api/ml/retrain", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getMlPolicy: () => request("/api/ml/policy"),
  updateMlPolicy: (payload) =>
    request("/api/ml/policy", {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  uploadMlPcapDataset: (payload) =>
    request("/api/ml/dataset/pcap", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  uploadMlCsvDataset: (payload) =>
    request("/api/ml/dataset/csv", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  clearMlDataset: (retrain = true) =>
    request(`/api/ml/dataset?retrain=${retrain ? "true" : "false"}`, {
      method: "DELETE",
    }),
};

export class IDPSWebSocket {
  constructor(onEvent, onStateChange) {
    this.onEvent = onEvent;
    this.onStateChange = onStateChange;
    this.socket = null;
    this.attempt = 0;
    this.timer = null;
    this.closedByClient = false;
    this.lastIdentity = null;
  }

  sendJson(obj) {
    if (this.socket && this.socket.readyState === WebSocket.OPEN) {
      this.socket.send(JSON.stringify(obj));
      return true;
    }
    return false;
  }

  setIdentity(name, role) {
    this.lastIdentity = { action: "identify", name, role };
    this.sendJson(this.lastIdentity);
  }

  connect() {
    this.closedByClient = false;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const baseUrl = `${proto}//${window.location.host}/ws/alerts`;
    const url = appendAuthToken(baseUrl);
    this.onStateChange("connecting");

    try {
      this.socket = new WebSocket(url);
    } catch (_) {
      this._scheduleReconnect();
      return;
    }

    this.socket.onopen = () => {
      this.attempt = 0;
      this.onStateChange("connected");
      if (this.lastIdentity) {
        this.sendJson(this.lastIdentity);
      }
    };

    this.socket.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        this.onEvent(msg);
      } catch (_) {
        // Ignore malformed frame
      }
    };

    this.socket.onclose = () => {
      this.onStateChange("disconnected");
      if (!this.closedByClient) {
        this._scheduleReconnect();
      }
    };

    this.socket.onerror = () => {
      if (this.socket && this.socket.readyState === WebSocket.OPEN) {
        this.socket.close();
      }
    };
  }

  _scheduleReconnect() {
    if (this.timer) {
      clearTimeout(this.timer);
    }
    const delay = Math.min(15000, 1000 * Math.pow(1.6, this.attempt));
    this.attempt += 1;
    this.timer = setTimeout(() => this.connect(), delay);
  }

  close() {
    this.closedByClient = true;
    if (this.timer) {
      clearTimeout(this.timer);
    }
    if (this.socket) {
      this.socket.close();
    }
  }
}

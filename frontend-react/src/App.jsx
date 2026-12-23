import React, { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { api, IDPSWebSocket, setUnauthorizedHandler } from "./api/client";
import { I18nProvider, useI18n } from "./i18n/I18nContext";
import { ThemeProvider } from "./theme/ThemeContext";
import Sidebar from "./components/Sidebar";
import TopBar from "./components/TopBar";
import OverviewTab from "./components/OverviewTab";
import PacketDrawer from "./components/PacketDrawer";
import LoginModal from "./components/LoginModal";
import ToastContainer from "./components/ToastContainer";

const AlertsTab = lazy(() => import("./components/AlertsTab"));
const AlgorithmsTab = lazy(() => import("./components/AlgorithmsTab"));
const TicketsTab = lazy(() => import("./components/TicketsTab"));
const DefenseTab = lazy(() => import("./components/DefenseTab"));
const LogsTab = lazy(() => import("./components/LogsTab"));
const AdminSettingsTab = lazy(() => import("./components/AdminSettingsTab"));
const ProfileTab = lazy(() => import("./components/ProfileTab"));
const TicketManagementTab = lazy(() => import("./components/TicketManagementTab"));
const SpecificationTab = lazy(() => import("./components/SpecificationTab"));

const TOKEN_KEY = "idps_auth_token";
const USER_KEY = "idps_auth_user";
const MEMBER_NAME_KEY = "idps_member_name";
const MEMBER_ROLE_KEY = "idps_member_role";

function DashboardShell() {
  const { t } = useI18n();
  const [activeTab, setActiveTab] = useState("overview");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [status, setStatus] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [trafficHistory, setTrafficHistory] = useState(() =>
    Array.from({ length: 24 }, (_, idx) => ({ time: idx, arp: 0, dns: 0, tls: 0 }))
  );
  const [blockedMacs, setBlockedMacs] = useState([]);
  const [baseline, setBaseline] = useState(null);
  const [hosts, setHosts] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [notifications, setNotifications] = useState(null);

  const [tickets, setTickets] = useState([]);
  const [selectedTicketId, setSelectedTicketId] = useState(null);
  const [activeMessages, setActiveMessages] = useState([]);
  const [linkedAlerts, setLinkedAlerts] = useState([]);

  const [groups, setGroups] = useState([]);
  const [selectedGroupId, setSelectedGroupId] = useState(null);
  const [activeGroupMessages, setActiveGroupMessages] = useState([]);
  const [users, setUsers] = useState([]);
  const [assignees, setAssignees] = useState([]);

  const [presence, setPresence] = useState({ online_count: 0, members: [] });
  const [inspectedAlert, setInspectedAlert] = useState(null);

  const [memberName, setMemberName] = useState(
    () => localStorage.getItem(MEMBER_NAME_KEY) || "Analyst-1"
  );
  const [memberRole, setMemberRole] = useState(
    () => localStorage.getItem(MEMBER_ROLE_KEY) || "ANALYST"
  );

  const [wsState, setWsState] = useState("connecting");
  const [soundEnabled, setSoundEnabled] = useState(false);
  const [loginOpen, setLoginOpen] = useState(false);
  const [enforceRbac, setEnforceRbac] = useState(false);
  const [authUser, setAuthUser] = useState(() => {
    try {
      const raw = localStorage.getItem(USER_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (_) {
      return null;
    }
  });
  const [toasts, setToasts] = useState([]);

  const perms = authUser?.permissions || {};
  const isMuted = enforceRbac && Boolean(perms.is_muted);
  const canAdmin = !enforceRbac || authUser?.role === "ADMIN";
  const canAnalyze = !enforceRbac || authUser?.role === "ADMIN" || authUser?.role === "ANALYST";
  const canFirewall = !enforceRbac || Boolean(perms.can_firewall_commands ?? (authUser?.role === "ADMIN"));
  const canManageBaseline = !enforceRbac || Boolean(perms.can_manage_baseline ?? (authUser?.role === "ADMIN"));
  const canManageGroups = !enforceRbac || Boolean(perms.can_manage_groups ?? (authUser?.role === "ADMIN"));
  const canCreateTickets = !enforceRbac || Boolean(perms.can_create_tickets ?? canAnalyze);
  const canChangeTicketStatus = !enforceRbac || Boolean(perms.can_change_ticket_status ?? canAnalyze);
  const canResolveAlerts = !enforceRbac || Boolean(perms.can_resolve_alerts ?? canAnalyze);
  const canSendMessages = !enforceRbac || (!isMuted && Boolean(perms.can_send_messages ?? canAnalyze));

  const wsRef = useRef(null);
  const tRef = useRef(t);
  tRef.current = t;
  const soundEnabledRef = useRef(soundEnabled);
  const selectedTicketIdRef = useRef(selectedTicketId);
  const selectedGroupIdRef = useRef(selectedGroupId);

  useEffect(() => {
    soundEnabledRef.current = soundEnabled;
  }, [soundEnabled]);

  useEffect(() => {
    selectedTicketIdRef.current = selectedTicketId;
  }, [selectedTicketId]);

  useEffect(() => {
    selectedGroupIdRef.current = selectedGroupId;
  }, [selectedGroupId]);

  const dismissToast = useCallback((id) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const addToast = useCallback((message, kind = "info") => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-4), { id, message, kind }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3600);
  }, []);

  const playChime = useCallback(() => {
    if (!soundEnabledRef.current) return;
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "triangle";
      osc.frequency.value = 880;
      gain.gain.value = 0.08;
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.16);
    } catch (_) {
      // Ignore autoplay restriction errors
    }
  }, []);

  const pushMetricPoint = useCallback((nextStatus) => {
    if (!nextStatus) return;
    const pps = nextStatus.packets_per_sec || {};
    setTrafficHistory((prev) => {
      const next = [
        ...prev,
        {
          time: new Date().toLocaleTimeString(),
          arp: Number(pps.arp || 0),
          dns: Number(pps.dns || 0),
          tls: Number(pps.tls || 0),
        },
      ];
      return next.slice(-60);
    });
  }, []);

  const refreshDefense = useCallback(async () => {
    try {
      const [blockedData, baseData, st, hostsData, auditData, notifyData] = await Promise.all([
        api.getBlockedMacs(),
        api.getBaseline(),
        api.getStatus(),
        api.getHosts(),
        api.getAuditLogs(30),
        api.getNotifications().catch(() => null),
      ]);
      setBlockedMacs(blockedData.blocked || []);
      setBaseline(baseData);
      setStatus(st);
      setHosts(hostsData.hosts || []);
      setAuditLogs(auditData.logs || []);
      if (notifyData) setNotifications(notifyData);
    } catch (err) {
      addToast(err.message, "error");
    }
  }, [addToast]);

  const selectTicket = useCallback(
    async (ticketId) => {
      setSelectedTicketId(ticketId);
      try {
        const data = await api.getTicketMessages(ticketId);
        setLinkedAlerts(data.alerts || []);
        setActiveMessages(data.messages || []);
      } catch (err) {
        addToast(err.message, "error");
      }
    },
    [addToast]
  );

  const upsertTicket = useCallback((ticket) => {
    if (!ticket || !ticket.id) return;
    if (ticket.deleted) {
      setTickets((prev) => prev.filter((tk) => tk.id !== ticket.id));
      if (selectedTicketIdRef.current === ticket.id) {
        setSelectedTicketId(null);
        setActiveMessages([]);
        setLinkedAlerts([]);
      }
      return;
    }
    setTickets((prev) => {
      const next = [ticket, ...prev.filter((tk) => tk.id !== ticket.id)];
      next.sort((a, b) => String(b.updated_at || "").localeCompare(String(a.updated_at || "")));
      return next;
    });
  }, []);

  const handleRemoveTickets = useCallback((ids) => {
    const idSet = new Set(ids || []);
    if (idSet.size === 0) return;
    setTickets((prev) => prev.filter((tk) => !idSet.has(tk.id)));
    if (selectedTicketIdRef.current && idSet.has(selectedTicketIdRef.current)) {
      setSelectedTicketId(null);
      setActiveMessages([]);
      setLinkedAlerts([]);
    }
  }, []);

  const handleOpenTicketChat = useCallback(
    (ticketId) => {
      if (!ticketId) return;
      setActiveTab("tickets");
      selectTicket(ticketId);
    },
    [selectTicket]
  );

  const appendIncomingMessage = useCallback((msg) => {
    if (!msg || !msg.ticket_id) return;
    if (msg.ticket_id === selectedTicketIdRef.current) {
      setActiveMessages((prev) =>
        prev.some((m) => m.id === msg.id) ? prev : [...prev, msg]
      );
    }
  }, []);

  const selectGroup = useCallback(
    async (groupId) => {
      setSelectedGroupId(groupId);
      try {
        const data = await api.getGroupMessages(groupId);
        setActiveGroupMessages(data.messages || []);
      } catch (err) {
        addToast(err.message, "error");
      }
    },
    [addToast]
  );

  const upsertGroup = useCallback((grp) => {
    if (!grp || !grp.id) return;
    if (grp.deleted) {
      setGroups((prev) => prev.filter((g) => g.id !== grp.id));
      return;
    }
    setGroups((prev) => {
      const exists = prev.some((g) => g.id === grp.id);
      return exists ? prev.map((g) => (g.id === grp.id ? grp : g)) : [...prev, grp];
    });
  }, []);

  const appendIncomingGroupMessage = useCallback((msg) => {
    if (!msg || !msg.group_id) return;
    if (msg.group_id === selectedGroupIdRef.current) {
      setActiveGroupMessages((prev) =>
        prev.some((m) => m.id === msg.id) ? prev : [...prev, msg]
      );
    }
  }, []);

  const refreshAdminData = useCallback(async () => {
    try {
      const [groupsData, ticketsData, usersData] = await Promise.all([
        api.getGroups(),
        api.getTickets(),
        api.getUsers().catch(() => null),
      ]);
      const gList = groupsData.groups || [];
      setGroups(gList);
      if (!selectedGroupIdRef.current && gList.length > 0) {
        selectGroup(gList[0].id);
      } else if (selectedGroupIdRef.current) {
        api
          .getGroupMessages(selectedGroupIdRef.current)
          .then((d) => setActiveGroupMessages(d.messages || []))
          .catch(() => {});
      }
      setTickets(ticketsData.tickets || []);
      if (usersData && usersData.users) {
        setUsers(usersData.users);
      }
    } catch (err) {
      addToast(err.message, "error");
    }
  }, [addToast, selectGroup]);

  const refreshAnalytics = useCallback(async () => {
    try {
      const data = await api.getAnalytics();
      if (data) setAnalytics(data);
    } catch (_) {
      // Non-critical telemetry poll
    }
  }, []);

  useEffect(() => {
    if (activeTab === "algorithms") {
      refreshAnalytics();
    }
  }, [activeTab, refreshAnalytics]);

  const refreshAll = useCallback(async () => {
    try {
      const [st, alertsData, blockedData, baseData, ticketsData, hostsData, auditData, notifyData, groupsData, usersData, assigneesData, analyticsData] =
        await Promise.all([
          api.getStatus(),
          api.getAlerts({ limit: 100 }),
          api.getBlockedMacs(),
          api.getBaseline(),
          api.getTickets(),
          api.getHosts(),
          api.getAuditLogs(30),
          api.getNotifications().catch(() => null),
          api.getGroups().catch(() => ({ groups: [] })),
          api.getUsers().catch(() => null),
          api.getAssignees().catch(() => null),
          api.getAnalytics().catch(() => null),
        ]);
      setStatus(st);
      pushMetricPoint(st);
      setAlerts((alertsData.alerts || []).slice(0, 100));
      setBlockedMacs(blockedData.blocked || []);
      setBaseline(baseData);
      setHosts(hostsData.hosts || []);
      if (analyticsData) setAnalytics(analyticsData);
      setAuditLogs(auditData.logs || []);
      if (notifyData) setNotifications(notifyData);
      if (usersData && usersData.users) setUsers(usersData.users);
      if (assigneesData && assigneesData.assignees) setAssignees(assigneesData.assignees);

      const gList = groupsData?.groups || [];
      setGroups(gList);
      if (!selectedGroupIdRef.current && gList.length > 0) {
        selectGroup(gList[0].id);
      }

      const list = ticketsData.tickets || [];
      setTickets(list);
      if (!selectedTicketIdRef.current && list.length > 0) {
        selectTicket(list[0].id);
      }
    } catch (err) {
      addToast(t("toast.initial_sync_failed", { msg: err.message }), "error");
    }
  }, [addToast, pushMetricPoint, selectGroup, selectTicket, t]);

  const handleIdentityChange = useCallback((name, role) => {
    setMemberName(name);
    setMemberRole(role);
    localStorage.setItem(MEMBER_NAME_KEY, name || "Analyst-1");
    localStorage.setItem(MEMBER_ROLE_KEY, role || "ANALYST");
    if (wsRef.current) {
      wsRef.current.setIdentity(name.trim() || "Analyst-1", role || "ANALYST");
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => setLoginOpen(true));
    refreshAll();

    api
      .getMe()
      .then((me) => {
        setEnforceRbac(Boolean(me.enforce_rbac));
        if (!me.authenticated && localStorage.getItem(TOKEN_KEY)) {
          localStorage.removeItem(TOKEN_KEY);
          localStorage.removeItem(USER_KEY);
          setAuthUser(null);
        } else if (me.user) {
          setAuthUser(me.user);
          localStorage.setItem(USER_KEY, JSON.stringify(me.user));
        }
      })
      .catch(() => {});

    const client = new IDPSWebSocket(
      (msg) => {
        if (!msg || !msg.event) return;
        if (msg.event === "status" || msg.event === "metrics") {
          setStatus(msg.data);
          pushMetricPoint(msg.data);
        } else if (msg.event === "alert" && msg.data) {
          const isAutoBlocked = msg.data.action_taken === "BLOCKED_BY_IPTABLES";
          if (msg.data.severity === "CRITICAL" || isAutoBlocked) {
            playChime();
          }
          if (isAutoBlocked && msg.data.source_mac) {
            addToast(
              tRef.current("toast.ips_auto_blocked", {
                mac: msg.data.source_mac,
                type: msg.data.type,
              }),
              "error"
            );
          }
          setAlerts((prev) =>
            [msg.data, ...prev.filter((a) => a.id !== msg.data.id)].slice(0, 100)
          );
          refreshDefense();
          refreshAnalytics();
        } else if (msg.event === "ticket_update" && msg.data) {
          upsertTicket(msg.data);
        } else if (msg.event === "ticket_message" && msg.data) {
          appendIncomingMessage(msg.data);
        } else if (msg.event === "group_update" && msg.data) {
          upsertGroup(msg.data);
        } else if (msg.event === "group_message" && msg.data) {
          appendIncomingGroupMessage(msg.data);
        } else if (msg.event === "presence" && msg.data) {
          setPresence(msg.data);
        }
      },
      setWsState
    );

    wsRef.current = client;
    client.setIdentity(memberName, memberRole);
    client.connect();

    return () => {
      client.close();
    };
    // Run once on mount
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleQuickBlockMac = async (mac) => {
    try {
      const res = await api.blockMac(mac, "Blocked from Dashboard");
      if (res?.action === "ALREADY_BLOCKED") {
        addToast(t("toast.already_blocked_mac", { mac }), "info");
      } else {
        addToast(t("toast.blocked_mac", { mac }), "success");
      }
      await refreshAll();
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleQuickUnblockMac = async (mac) => {
    try {
      await api.unblockMac(mac);
      addToast(t("toast.unblocked_mac", { mac }), "success");
      await refreshAll();
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleQuickWhitelist = async (ip, mac) => {
    if (!ip || !mac) {
      addToast(t("toast.whitelist_missing"), "error");
      return;
    }
    const cleanMac = String(mac).trim().toLowerCase();
    const isCurrentlyBlocked =
      (status?.blocked_macs || []).some((m) => String(m).toLowerCase() === cleanMac) ||
      (blockedMacs || []).some((b) => String(b.mac).toLowerCase() === cleanMac);
    if (isCurrentlyBlocked) {
      addToast(t("toast.cannot_trust_blocked", { mac: cleanMac }), "error");
      return;
    }
    try {
      const current = await api.getBaseline();
      current.trusted_hosts = current.trusted_hosts || {};
      current.trusted_hosts[ip] = mac;
      await api.updateBaseline(current);
      addToast(t("toast.whitelisted_host", { ip, mac }), "success");
      await refreshAll();
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleResolveAlert = async (alertId) => {
    try {
      const res = await api.resolveAlert(alertId);
      if (res?.status) {
        setStatus(res.status);
      }
      addToast(t("toast.alert_resolved"), "success");
      await refreshAll();
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleResolveAll = async () => {
    try {
      const res = await api.resolveAllAlerts();
      if (res?.status) {
        setStatus(res.status);
      }
      addToast(t("toast.all_resolved"), "success");
      await refreshAll();
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleRetrainMl = async (payload = {}) => {
    try {
      const updated = await api.retrainMl(payload);
      if (updated) setAnalytics(updated);
      addToast(
        t("algo.retrain_ok", {
          samples: updated?.model?.train_samples ?? 0,
        }),
        "success"
      );
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleSaveMlPolicy = async (payload) => {
    try {
      const updated = await api.updateMlPolicy(payload);
      setAnalytics((prev) => (prev ? { ...prev, ml_policy: updated } : prev));
      addToast(t("algo.policy_saved"), "success");
      await refreshAnalytics();
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleUploadMlPcap = async (payload) => {
    try {
      const res = await api.uploadMlPcapDataset(payload);
      if (res?.analytics) setAnalytics(res.analytics);
      addToast(
        t("algo.pcap_added", { count: res?.added_samples ?? 0, label: res?.label || payload.label }),
        "success"
      );
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleUploadMlCsv = async (payload) => {
    try {
      const res = await api.uploadMlCsvDataset(payload);
      if (res?.analytics) setAnalytics(res.analytics);
      addToast(t("algo.csv_added", { count: res?.added_samples ?? 0 }), "success");
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleClearMlDataset = async () => {
    try {
      const res = await api.clearMlDataset(true);
      if (res?.analytics) setAnalytics(res.analytics);
      addToast(t("algo.data_cleared", { count: res?.removed_samples ?? 0 }), "info");
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleOpenTicketForMac = async (mac) => {
    if (!mac) return;
    setActiveTab("tickets");
    const norm = mac.trim().toLowerCase();
    const existing =
      tickets.find((tk) => tk.attacker_mac === norm && tk.status !== "CLOSED") ||
      tickets.find((tk) => tk.attacker_mac === norm);
    if (existing) {
      await selectTicket(existing.id);
      return;
    }
    try {
      const created = await api.createTicket({
        attacker_mac: norm,
        title: `Investigation: ${norm}`,
        severity: "HIGH",
      });
      upsertTicket(created);
      await selectTicket(created.id);
    } catch (err) {
      addToast(err.message, "error");
    }
  };

  const handleLogin = async (username, password) => {
    try {
      const session = await api.login(username, password);
      const user = {
        username: session.username,
        role: session.role,
        permissions: session.permissions,
        profile: session.profile,
      };
      localStorage.setItem(TOKEN_KEY, session.token);
      localStorage.setItem(USER_KEY, JSON.stringify(user));
      setAuthUser(user);
      const displayName = session.profile?.display_name || session.username;
      const mappedRole =
        session.profile?.chat_role ||
        (session.role === "ADMIN" ? "LEAD" : session.role === "ANALYST" ? "ANALYST" : "MEMBER");
      handleIdentityChange(displayName, mappedRole);
      setLoginOpen(false);
      addToast(t("toast.signed_in", { username: session.username, role: session.role }), "success");
      await refreshAll();
      return true;
    } catch (err) {
      addToast(err.message, "error");
      return false;
    }
  };

  const handleProfileUpdated = (updated) => {
    if (!updated) return;
    setAuthUser((prev) => {
      const next = {
        ...(prev || {}),
        username: updated.username || prev?.username,
        role: updated.role || prev?.role,
        permissions: updated.permissions || prev?.permissions,
        profile: updated.profile || prev?.profile,
      };
      localStorage.setItem(USER_KEY, JSON.stringify(next));
      return next;
    });
    if (updated.profile?.display_name || updated.profile?.chat_role) {
      handleIdentityChange(
        updated.profile.display_name || updated.username,
        updated.profile.chat_role || memberRole
      );
    }
    if (updated.username && updated.profile) {
      setAssignees((prev) =>
        prev.map((a) =>
          a.username === updated.username
            ? {
                ...a,
                display_name: updated.profile.display_name || a.display_name,
                avatar_url: updated.profile.avatar_url ?? a.avatar_url,
                avatar_color: updated.profile.avatar_color ?? a.avatar_color,
              }
            : a
        )
      );
    }
  };

  const handleLogout = () => {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
    setAuthUser(null);
    addToast(t("toast.signed_out"), "info");
  };

  const handleToggleSound = () => {
    const next = !soundEnabled;
    setSoundEnabled(next);
    addToast(t(next ? "toast.sound_on" : "toast.sound_off"), "info");
  };

  const openTicketCount = tickets.filter((tk) => tk.status !== "CLOSED").length;

  return (
    <div className="flex min-h-screen w-full">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={(tab) => {
          setActiveTab(tab);
          if (tab === "defense") refreshDefense();
          if (tab === "admin") refreshAdminData();
          if (tab === "ticket_mgmt") refreshAll();
        }}
        status={status}
        alertCount={status?.total_alerts ?? alerts.length}
        openTicketCount={openTicketCount}
        ticketCount={tickets.length}
        wsState={wsState}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar
          status={status}
          soundEnabled={soundEnabled}
          onToggleSound={handleToggleSound}
          onResolveAll={handleResolveAll}
          authUser={authUser}
          enforceRbac={enforceRbac}
          canAdmin={canAdmin}
          canAnalyze={canAnalyze}
          onOpenLogin={() => setLoginOpen(true)}
          onOpenProfile={() => setActiveTab("profile")}
          onLogout={handleLogout}
          onToggleMobileNav={() => setMobileNavOpen(true)}
          onToast={addToast}
        />

        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 lg:p-6">
          <Suspense fallback={<div className="soc-card p-8 text-center text-xs text-slate-400">Loading module...</div>}>
            {activeTab === "overview" && (
              <OverviewTab
                status={status}
                recentAlerts={alerts}
                trafficHistory={trafficHistory}
                hosts={hosts}
                baseline={baseline}
                canAdmin={canFirewall}
                onQuickBlockMac={handleQuickBlockMac}
                onQuickUnblockMac={handleQuickUnblockMac}
                onTrustHost={handleQuickWhitelist}
                onOpenTicket={handleOpenTicketForMac}
              />
            )}

            {activeTab === "alerts" && (
              <AlertsTab
                alerts={alerts}
                blockedMacs={status?.blocked_macs || []}
                canAdmin={canFirewall}
                canAnalyze={canResolveAlerts}
                onQuickBlockMac={handleQuickBlockMac}
                onQuickUnblockMac={handleQuickUnblockMac}
                onQuickWhitelist={handleQuickWhitelist}
                onResolveAlert={handleResolveAlert}
                onOpenTicket={handleOpenTicketForMac}
                onInspectAlert={setInspectedAlert}
                onAfterReplay={refreshAll}
                onToast={addToast}
              />
            )}

            {activeTab === "algorithms" && (
              <AlgorithmsTab
                analytics={analytics}
                canAdmin={canManageBaseline || canFirewall}
                onRefreshAnalytics={refreshAnalytics}
                onRetrainMl={handleRetrainMl}
                onSaveMlPolicy={handleSaveMlPolicy}
                onUploadMlPcap={handleUploadMlPcap}
                onUploadMlCsv={handleUploadMlCsv}
                onClearMlDataset={handleClearMlDataset}
                onQuickBlockMac={handleQuickBlockMac}
                onOpenTicket={handleOpenTicketForMac}
              />
            )}

            {activeTab === "ticket_mgmt" && (
              <TicketManagementTab
                tickets={tickets}
                assignees={assignees}
                authUser={authUser}
                canCreateTickets={canCreateTickets}
                canChangeTicketStatus={canChangeTicketStatus}
                canDeleteTickets={canManageGroups}
                canFirewall={canFirewall}
                onUpsertTicket={upsertTicket}
                onRemoveTickets={handleRemoveTickets}
                onOpenTicketChat={handleOpenTicketChat}
                onQuickBlockMac={handleQuickBlockMac}
                onRefreshTickets={refreshAll}
                onToast={addToast}
              />
            )}

            {activeTab === "tickets" && (
              <TicketsTab
                tickets={tickets}
                selectedTicketId={selectedTicketId}
                onSelectTicket={selectTicket}
                onUpsertTicket={upsertTicket}
                activeMessages={activeMessages}
                linkedAlerts={linkedAlerts}
                onAppendMessage={appendIncomingMessage}
                groups={groups}
                selectedGroupId={selectedGroupId}
                onSelectGroup={selectGroup}
                activeGroupMessages={activeGroupMessages}
                onAppendGroupMessage={appendIncomingGroupMessage}
                presence={presence}
                memberName={memberName}
                memberRole={memberRole}
                authUsername={authUser?.username}
                authRole={authUser?.role}
                authProfile={authUser?.profile}
                assignees={assignees}
                blockedMacs={status?.blocked_macs || []}
                canAdmin={canFirewall}
                canAnalyze={canSendMessages}
                canSendMessages={canSendMessages}
                isMuted={isMuted}
                onChangeIdentity={handleIdentityChange}
                onQuickBlockMac={handleQuickBlockMac}
                onQuickUnblockMac={handleQuickUnblockMac}
                onRefreshAfterCommand={refreshDefense}
                onToast={addToast}
              />
            )}

            {activeTab === "defense" && (
              <DefenseTab
                mode={status?.mode || "IPS"}
                blockedMacs={blockedMacs}
                baseline={baseline}
                hosts={hosts}
                auditLogs={auditLogs}
                notifications={notifications}
                canAdmin={canManageBaseline || canFirewall}
                onModeChanged={(nextStatus) => {
                  if (nextStatus) setStatus(nextStatus);
                  refreshDefense();
                }}
                onRefreshDefense={refreshDefense}
                onToast={addToast}
              />
            )}

            {activeTab === "logs" && <LogsTab active={activeTab === "logs"} onToast={addToast} />}

            {activeTab === "admin" && (
              <AdminSettingsTab
                users={users}
                groups={groups}
                tickets={tickets}
                currentUsername={authUser?.username}
                canManageGroups={canManageGroups}
                onRefreshAdminData={refreshAdminData}
                onToast={addToast}
              />
            )}

            {activeTab === "profile" && (
              <ProfileTab
                authUser={authUser}
                soundEnabled={soundEnabled}
                onToggleSound={handleToggleSound}
                onOpenLogin={() => setLoginOpen(true)}
                onLogout={handleLogout}
                onProfileUpdated={handleProfileUpdated}
                onToast={addToast}
              />
            )}

            {activeTab === "spec" && (
              <SpecificationTab status={status} onToast={addToast} />
            )}
          </Suspense>
        </main>
      </div>

      <PacketDrawer
        alert={inspectedAlert}
        onClose={() => setInspectedAlert(null)}
        canAdmin={canAdmin}
        canAnalyze={canAnalyze}
        onQuickBlockMac={handleQuickBlockMac}
        onQuickWhitelist={handleQuickWhitelist}
        onResolveAlert={handleResolveAlert}
        onOpenTicket={handleOpenTicketForMac}
      />

      <LoginModal
        open={loginOpen}
        onClose={() => setLoginOpen(false)}
        onLogin={handleLogin}
      />

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}

export default function App() {
  return (
    <I18nProvider>
      <ThemeProvider>
        <DashboardShell />
      </ThemeProvider>
    </I18nProvider>
  );
}

import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { I18nProvider } from "../i18n/I18nContext";
import { ThemeProvider } from "../theme/ThemeContext";
import TopBar from "../components/TopBar";
import LoginModal from "../components/LoginModal";
import TicketsTab from "../components/TicketsTab";
import AlertsTab from "../components/AlertsTab";
import AlgorithmsTab from "../components/AlgorithmsTab";
import AdminSettingsTab from "../components/AdminSettingsTab";
import ProfileTab from "../components/ProfileTab";
import TicketManagementTab from "../components/TicketManagementTab";
import SpecificationTab from "../components/SpecificationTab";
import { buildSpecMarkdown } from "../data/specContent";

function renderWithProviders(ui) {
  return render(
    <I18nProvider>
      <ThemeProvider>{ui}</ThemeProvider>
    </I18nProvider>
  );
}

describe("MitM IDPS React Dashboard UI/UX", () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute("data-theme");
    document.documentElement.lang = "en";
  });

  it("toggles EN <-> VI language and Light <-> Dark theme with localStorage persistence", () => {
    const onToast = vi.fn();
    renderWithProviders(
      <TopBar
        status={{ network_status: "SAFE", interface: "eth0" }}
        soundEnabled={false}
        onToggleSound={vi.fn()}
        onResolveAll={vi.fn()}
        authUser={null}
        enforceRbac={true}
        canAdmin={false}
        canAnalyze={false}
        onOpenLogin={vi.fn()}
        onLogout={vi.fn()}
        onToggleMobileNav={vi.fn()}
        onToast={onToast}
      />
    );

    expect(document.getElementById("btn-quick-mock")).toBeNull();

    const langBtn = document.getElementById("btn-lang-toggle");
    const themeBtn = document.getElementById("btn-theme-toggle");

    expect(langBtn).toHaveTextContent("EN → VI");
    fireEvent.click(langBtn);
    expect(langBtn).toHaveTextContent("VI → EN");
    expect(localStorage.getItem("idps_lang")).toBe("vi");

    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    fireEvent.click(themeBtn);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(localStorage.getItem("idps_theme")).toBe("light");
    fireEvent.click(themeBtn);
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
  });

  it("submits RBAC credentials in LoginModal without demo quick-fill buttons", () => {
    const onLogin = vi.fn().mockResolvedValue(true);
    renderWithProviders(
      <LoginModal open={true} onClose={vi.fn()} onLogin={onLogin} />
    );

    expect(screen.queryByText("Fill Admin")).not.toBeInTheDocument();
    expect(screen.queryByText("Fill Analyst")).not.toBeInTheDocument();
    expect(screen.queryByText("Fill Viewer")).not.toBeInTheDocument();

    const userInput = document.getElementById("login-username");
    const passInput = document.getElementById("login-password");
    fireEvent.change(userInput, { target: { value: "admin" } });
    fireEvent.change(passInput, { target: { value: "admin123" } });
    expect(userInput.value).toBe("admin");
    expect(passInput.value).toBe("admin123");

    fireEvent.click(screen.getByRole("button", { name: "Sign In" }));
    expect(onLogin).toHaveBeenCalledWith("admin", "admin123");
  });

  it("expands 'ub' + Tab to /unblock with live command suggestion popup", () => {
    const sampleTicket = {
      id: "TKT-DEMO1234",
      attacker_mac: "02:42:0a:0a:00:20",
      title: "ARP Spoof Test",
      status: "OPEN",
      severity: "CRITICAL",
      alert_count: 1,
      message_count: 1,
    };

    renderWithProviders(
      <TicketsTab
        tickets={[sampleTicket]}
        selectedTicketId="TKT-DEMO1234"
        onSelectTicket={vi.fn()}
        onUpsertTicket={vi.fn()}
        activeMessages={[]}
        linkedAlerts={[]}
        onAppendMessage={vi.fn()}
        presence={{ online_count: 1, members: [{ name: "Alice", role: "ANALYST" }] }}
        memberName="Alice"
        memberRole="ANALYST"
        canAdmin={true}
        canAnalyze={true}
        onChangeIdentity={vi.fn()}
        onQuickBlockMac={vi.fn()}
        onRefreshAfterCommand={vi.fn()}
        onToast={vi.fn()}
      />
    );

    const input = document.getElementById("chat-message-input");
    fireEvent.change(input, { target: { value: "ub" } });

    const popup = document.getElementById("chat-suggest-popup");
    expect(popup).toBeInTheDocument();
    expect(popup).toHaveTextContent("/unblock");

    fireEvent.keyDown(input, { key: "Tab" });
    expect(input.value).toBe("/unblock");
  });

  it("locks ADMIN and ANALYST actions cleanly when VIEWER role is active", () => {
    const sampleAlert = {
      id: "alert-1",
      timestamp: "2026-12-05T00:00:00+00:00",
      severity: "CRITICAL",
      type: "ARP_IP_MAC_MISMATCH",
      risk_score: 95,
      source_mac: "02:42:0a:0a:00:20",
      affected_ip: "10.10.0.30",
      action_taken: "ALERT_ONLY",
      detail: "Rogue ARP detected",
    };

    renderWithProviders(
      <AlertsTab
        alerts={[sampleAlert]}
        canAdmin={false}
        canAnalyze={false}
        onQuickBlockMac={vi.fn()}
        onQuickWhitelist={vi.fn()}
        onResolveAlert={vi.fn()}
        onOpenTicket={vi.fn()}
        onInspectAlert={vi.fn()}
      />
    );

    expect(screen.queryByText(/Simulate:/i)).toBeNull();

    expect(screen.getByRole("button", { name: "Block" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Whitelist" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Resolve" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Ticket Chat" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Inspect" })).toBeEnabled();
  });

  it("renders AdminSettingsTab permission toggles and handles member updates & group lock", async () => {
    const onUpdateUserOverride = vi.fn().mockResolvedValue({});
    const onRefreshAdminData = vi.fn().mockResolvedValue({});
    const sampleUsers = [
      {
        username: "admin",
        role: "ADMIN",
        permissions: {
          can_send_messages: true,
          can_create_tickets: true,
          can_change_ticket_status: true,
          can_resolve_alerts: true,
          can_firewall_commands: true,
          can_manage_baseline: true,
          can_manage_groups: true,
          is_muted: false,
        },
      },
      {
        username: "analyst",
        role: "ANALYST",
        permissions: {
          can_send_messages: true,
          can_create_tickets: true,
          can_change_ticket_status: true,
          can_resolve_alerts: true,
          can_firewall_commands: false,
          can_manage_baseline: false,
          can_manage_groups: false,
          is_muted: false,
        },
      },
    ];
    const sampleGroups = [
      {
        id: "GRP-GENERAL",
        name: "SOC General",
        description: "Team channel",
        is_locked: false,
        allowed_roles: ["ADMIN", "ANALYST"],
        message_count: 2,
        members: [],
      },
    ];

    const { rerender } = renderWithProviders(
      <AdminSettingsTab
        users={sampleUsers}
        groups={sampleGroups}
        tickets={[]}
        currentUsername="admin"
        canManageGroups={true}
        onRefreshAdminData={onRefreshAdminData}
        onUpdateUserOverride={onUpdateUserOverride}
        onToast={vi.fn()}
      />
    );

    const fwButtons = screen.getAllByRole("button", { name: "Firewall" });
    fireEvent.click(fwButtons[1]);
    expect(onUpdateUserOverride).toHaveBeenCalledWith("analyst", {
      permissions: expect.objectContaining({ can_firewall_commands: true }),
    });

    fireEvent.click(screen.getByRole("button", { name: /Message Groups/i }));
    expect(screen.getByText("SOC General")).toBeInTheDocument();

    rerender(
      <I18nProvider>
        <ThemeProvider>
          <AdminSettingsTab
            users={sampleUsers}
            groups={sampleGroups}
            tickets={[]}
            currentUsername="viewer"
            canManageGroups={false}
            onRefreshAdminData={onRefreshAdminData}
            onUpdateUserOverride={onUpdateUserOverride}
            onToast={vi.fn()}
          />
        </ThemeProvider>
      </I18nProvider>
    );
    expect(screen.getByText(/Read-only view/i)).toBeInTheDocument();
  });

  it("aligns other senders on the left, own messages on the right, and SYSTEM messages in the center", () => {
    const sampleTicket = {
      id: "TKT-CHAT1",
      attacker_mac: "02:42:0a:0a:00:20",
      title: "Alignment Test",
      status: "OPEN",
      severity: "HIGH",
      alert_count: 1,
      message_count: 3,
    };
    const msgs = [
      {
        id: "m1",
        ticket_id: "TKT-CHAT1",
        sender_name: "IDPS Engine",
        sender_role: "SYSTEM",
        message: "IPS isolated attacker MAC",
        timestamp: "2026-12-04T18:23:49+00:00",
      },
      {
        id: "m2",
        ticket_id: "TKT-CHAT1",
        sender_name: "test",
        sender_role: "ANALYST",
        message: "alo",
        timestamp: "2026-12-04T18:53:12+00:00",
      },
      {
        id: "m3",
        ticket_id: "TKT-CHAT1",
        sender_name: "analyst",
        sender_role: "ANALYST",
        message: "ok",
        timestamp: "2026-12-04T18:53:36+00:00",
      },
    ];

    renderWithProviders(
      <TicketsTab
        tickets={[sampleTicket]}
        selectedTicketId="TKT-CHAT1"
        onSelectTicket={vi.fn()}
        onUpsertTicket={vi.fn()}
        activeMessages={msgs}
        linkedAlerts={[]}
        onAppendMessage={vi.fn()}
        presence={{ online_count: 2, members: [] }}
        memberName="analyst"
        memberRole="ANALYST"
        authUsername="analyst"
        canAdmin={true}
        canAnalyze={true}
        onChangeIdentity={vi.fn()}
        onQuickBlockMac={vi.fn()}
        onRefreshAfterCommand={vi.fn()}
        onToast={vi.fn()}
      />
    );

    const sysBubble = screen.getByText("IPS isolated attacker MAC").closest("[data-message-side]");
    const otherBubble = screen.getByText("alo").closest("[data-message-side]");
    const ownBubble = screen.getByText("ok").closest("[data-message-side]");

    expect(sysBubble).toHaveAttribute("data-message-side", "center");
    expect(otherBubble).toHaveAttribute("data-message-side", "left");
    expect(ownBubble).toHaveAttribute("data-message-side", "right");
  });

  it("renders Profile Settings for VIEWER role with permissions, profile save, and workspace controls", async () => {
    const updateSpy = vi.spyOn(api, "updateProfile").mockResolvedValue({
      username: "viewer",
      role: "VIEWER",
      permissions: { can_send_messages: false, is_muted: false },
      profile: {
        display_name: "Audit Lead",
        chat_role: "VIEWER",
        title: "Security Auditor",
        email: "viewer@soc.local",
        bio: "Read-only observer",
        avatar_color: "emerald",
      },
    });
    const onProfileUpdated = vi.fn();
    const onToast = vi.fn();

    renderWithProviders(
      <ProfileTab
        authUser={{
          username: "viewer",
          role: "VIEWER",
          permissions: {
            can_send_messages: false,
            can_create_tickets: false,
            can_change_ticket_status: false,
            can_resolve_alerts: false,
            can_firewall_commands: false,
            can_manage_baseline: false,
            can_manage_groups: false,
            is_muted: false,
          },
          profile: {
            display_name: "Viewer",
            chat_role: "VIEWER",
            title: "",
            email: "",
            bio: "",
            avatar_color: "cyan",
          },
        }}
        soundEnabled={false}
        onToggleSound={vi.fn()}
        onOpenLogin={vi.fn()}
        onLogout={vi.fn()}
        onProfileUpdated={onProfileUpdated}
        onToast={onToast}
      />
    );

    expect(screen.getByText("My Effective Permissions")).toBeInTheDocument();
    expect(screen.getByTestId("perm-can_firewall_commands")).toHaveTextContent("Restricted");

    // 1. Choose a SOC preset avatar
    fireEvent.click(screen.getByTestId("avatar-preset-shield"));

    // 2. Upload a custom PNG file and verify preview + save payload
    const fileInput = document.getElementById("profile-avatar-file-input");
    const pngFile = new File(["fake-png-bytes"], "avatar.png", { type: "image/png" });
    fireEvent.change(fileInput, { target: { files: [pngFile] } });

    await waitFor(() => {
      const imgs = document.querySelectorAll('img[src^="data:image/png"]');
      expect(imgs.length).toBeGreaterThan(0);
    });

    fireEvent.change(screen.getByPlaceholderText(/How your name appears/i), {
      target: { value: "Audit Lead" },
    });
    fireEvent.click(screen.getByTestId("avatar-color-emerald"));
    fireEvent.click(screen.getByRole("button", { name: /Save Profile/i }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          display_name: "Audit Lead",
          avatar_color: "emerald",
          avatar_url: expect.stringMatching(/^data:image\/png;base64,/),
        })
      );
      expect(onProfileUpdated).toHaveBeenCalled();
    });

    // Reset avatar button clears back to initials
    fireEvent.click(document.getElementById("profile-avatar-remove-btn"));
    expect(document.querySelectorAll('img[src^="data:image/png"]').length).toBe(0);

    fireEvent.click(screen.getByRole("button", { name: "Light Mode" }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");

    fireEvent.click(screen.getByRole("button", { name: "VI" }));
    expect(document.documentElement.lang).toBe("vi");
    expect(screen.getByText("Cài đặt Hồ sơ Cá nhân")).toBeInTheDocument();

    updateSpy.mockRestore();
  });

  it("renders signed-in user custom avatar in TopBar account pill", () => {
    const dataImg =
      "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    renderWithProviders(
      <TopBar
        status={{ network_status: "SAFE", interface: "eth0" }}
        soundEnabled={false}
        onToggleSound={vi.fn()}
        onQuickMock={vi.fn()}
        onResolveAll={vi.fn()}
        authUser={{
          username: "analyst",
          role: "ANALYST",
          profile: {
            display_name: "L2 Analyst",
            avatar_color: "emerald",
            avatar_url: dataImg,
          },
        }}
        enforceRbac={true}
        canAdmin={false}
        canAnalyze={true}
        onOpenLogin={vi.fn()}
        onOpenProfile={vi.fn()}
        onLogout={vi.fn()}
        onToggleMobileNav={vi.fn()}
        onToast={vi.fn()}
      />
    );

    const pillBtn = document.getElementById("auth-status-btn");
    const img = pillBtn.querySelector("img");
    expect(img).not.toBeNull();
    expect(img.getAttribute("src")).toBe(dataImg);
  });

  it("renders TicketManagementTab with KPIs, filters, Kanban view, inline/bulk actions, and VIEWER restrictions", async () => {
    const updateSpy = vi.spyOn(api, "updateTicket").mockResolvedValue({
      id: "TKT-1001",
      attacker_mac: "02:42:0a:0a:00:20",
      title: "ARP Spoof Escalation",
      status: "INVESTIGATING",
      severity: "CRITICAL",
      priority: "P1",
      assignee: "analyst",
      tags: ["arp-spoof"],
      notes: "Escalated",
      alert_count: 3,
      message_count: 2,
      updated_at: "2026-12-05T02:00:00+00:00",
    });
    const bulkSpy = vi.spyOn(api, "bulkUpdateTickets").mockResolvedValue({
      deleted_ids: [],
      updated: [
        {
          id: "TKT-1002",
          attacker_mac: "02:42:0a:0a:00:99",
          title: "DNS Cache Poison",
          status: "CLOSED",
          severity: "MEDIUM",
          priority: "P3",
          assignee: "",
          tags: [],
          notes: "",
          alert_count: 1,
          message_count: 0,
          updated_at: "2026-12-05T02:05:00+00:00",
        },
      ],
    });

    const sampleTickets = [
      {
        id: "TKT-1001",
        attacker_mac: "02:42:0a:0a:00:20",
        title: "ARP Spoof Escalation",
        status: "OPEN",
        severity: "CRITICAL",
        priority: "P1",
        assignee: "analyst",
        tags: ["arp-spoof"],
        notes: "",
        alert_count: 3,
        message_count: 2,
        updated_at: "2026-12-05T02:00:00+00:00",
      },
      {
        id: "TKT-1002",
        attacker_mac: "02:42:0a:0a:00:99",
        title: "DNS Cache Poison",
        status: "CONTAINED",
        severity: "MEDIUM",
        priority: "P3",
        assignee: "",
        tags: ["dns"],
        notes: "",
        alert_count: 1,
        message_count: 0,
        updated_at: "2026-12-05T02:05:00+00:00",
      },
    ];
    const sampleAssignees = [
      { username: "admin", role: "ADMIN", display_name: "Admin" },
      { username: "analyst", role: "ANALYST", display_name: "L2 Analyst" },
    ];
    const onOpenTicketChat = vi.fn();
    const onUpsertTicket = vi.fn();

    const { rerender } = renderWithProviders(
      <TicketManagementTab
        tickets={sampleTickets}
        assignees={sampleAssignees}
        authUser={{ username: "analyst", role: "ANALYST" }}
        canCreateTickets={true}
        canChangeTicketStatus={true}
        canDeleteTickets={false}
        canFirewall={false}
        onUpsertTicket={onUpsertTicket}
        onRemoveTickets={vi.fn()}
        onOpenTicketChat={onOpenTicketChat}
        onQuickBlockMac={vi.fn()}
        onRefreshTickets={vi.fn()}
        onToast={vi.fn()}
      />
    );

    expect(screen.getByText("TKT-1001")).toBeInTheDocument();
    expect(screen.getByText("ARP Spoof Escalation")).toBeInTheDocument();

    // Open Chat callback
    fireEvent.click(screen.getAllByRole("button", { name: /SOC Chat/i })[0]);
    expect(onOpenTicketChat).toHaveBeenCalledWith("TKT-1001");

    // Inline status change triggers api.updateTicket
    fireEvent.change(screen.getByLabelText("Status for TKT-1001"), {
      target: { value: "INVESTIGATING" },
    });
    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith(
        "TKT-1001",
        expect.objectContaining({ status: "INVESTIGATING" })
      );
    });

    // Bulk selection + Apply triggers api.bulkUpdateTickets
    fireEvent.click(screen.getByLabelText("Select ticket TKT-1002"));
    fireEvent.change(document.getElementById("tm-bulk-status"), {
      target: { value: "CLOSED" },
    });
    fireEvent.click(document.getElementById("tm-bulk-apply"));
    await waitFor(() => {
      expect(bulkSpy).toHaveBeenCalledWith(
        expect.objectContaining({ ticket_ids: ["TKT-1002"], status: "CLOSED" })
      );
    });

    // Switch to Kanban view & search filter
    fireEvent.click(document.getElementById("tm-view-kanban"));
    expect(document.getElementById("tm-kanban-board")).toBeInTheDocument();
    fireEvent.change(document.getElementById("tm-search"), { target: { value: "DNS" } });
    expect(screen.queryByText("ARP Spoof Escalation")).not.toBeInTheDocument();
    expect(screen.getByText("DNS Cache Poison")).toBeInTheDocument();

    // VIEWER read-only restrictions
    rerender(
      <I18nProvider>
        <ThemeProvider>
          <TicketManagementTab
            tickets={sampleTickets}
            assignees={sampleAssignees}
            authUser={{ username: "viewer", role: "VIEWER" }}
            canCreateTickets={false}
            canChangeTicketStatus={false}
            canDeleteTickets={false}
            canFirewall={false}
            onUpsertTicket={onUpsertTicket}
            onRemoveTickets={vi.fn()}
            onOpenTicketChat={onOpenTicketChat}
            onQuickBlockMac={vi.fn()}
            onRefreshTickets={vi.fn()}
            onToast={vi.fn()}
          />
        </ThemeProvider>
      </I18nProvider>
    );
    expect(document.getElementById("tm-new-ticket-btn")).toBeDisabled();
    expect(screen.getByText(/Read-only access:/i)).toBeInTheDocument();

    updateSpy.mockRestore();
    bulkSpy.mockRestore();
  });

  it("renders SpecificationTab with all 8 sections, search filter, Markdown builder, and EN/VI support", () => {
    const sampleStatus = {
      network_status: "SAFE",
      mode: "IPS",
      database_backend: "postgresql",
      interface: "eth0",
    };

    const { unmount } = renderWithProviders(
      <SpecificationTab status={sampleStatus} onToast={vi.fn()} />
    );

    expect(screen.getByText("MitM IDPS — System & Software Specification")).toBeInTheDocument();
    expect(screen.getByText("mode=IPS")).toBeInTheDocument();
    expect(screen.getByText("db=postgresql")).toBeInTheDocument();
    expect(screen.getByText("ARP_IP_MAC_MISMATCH")).toBeInTheDocument();
    expect(screen.getByText("DNS_SPOOF")).toBeInTheDocument();
    expect(screen.getByText("CERT_MISMATCH")).toBeInTheDocument();
    expect(screen.getByText("ticket_messages")).toBeInTheDocument();
    expect(screen.getByText("message_groups")).toBeInTheDocument();

    // Filter down via live search
    const searchInput = document.getElementById("spec-search");
    fireEvent.change(searchInput, { target: { value: "CERT_MISMATCH" } });
    expect(document.getElementById("spec-section-detection")).toBeInTheDocument();
    expect(document.getElementById("spec-section-database")).toBeNull();

    fireEvent.change(searchInput, { target: { value: "" } });
    expect(document.getElementById("spec-section-database")).toBeInTheDocument();

    // Verify Markdown export builders in EN & VI
    const enMd = buildSpecMarkdown("en", sampleStatus);
    const viMd = buildSpecMarkdown("vi", sampleStatus);
    expect(enMd).toContain("System & Software Specification");
    expect(enMd).toContain("Database `postgresql`");
    expect(viMd).toContain("Tài liệu Đặc tả Hệ thống & Phần mềm");
    expect(viMd).toContain("ticket_messages");

    unmount();

    // Render in Vietnamese directly
    localStorage.setItem("idps_lang", "vi");
    renderWithProviders(<SpecificationTab status={sampleStatus} onToast={vi.fn()} />);
    expect(screen.getByText("MitM IDPS — Tài liệu Đặc tả Hệ thống & Phần mềm")).toBeInTheDocument();
  });

  it("supports Offline PCAP Replay upload with RBAC guard in AlertsTab", async () => {
    const uploadSpy = vi.spyOn(api, "uploadPcapReplay").mockResolvedValue({
      job_id: "job_demo_01",
      status: "queued",
      filename: "demo.pcap",
      packets_total: null,
      packets_processed: 0,
      alerts_triggered: 0,
      alert_types: [],
      alerts: [],
    });
    const jobSpy = vi.spyOn(api, "getPcapReplayJob").mockResolvedValue({
      job_id: "job_demo_01",
      status: "completed",
      filename: "demo.pcap",
      packets_total: 3,
      packets_processed: 3,
      alerts_triggered: 2,
      alert_types: ["ARP_IP_MAC_MISMATCH", "DNS_SPOOF"],
      alerts: [],
      status_snapshot: { network_status: "CRITICAL", mode: "IPS" },
    });
    const onAfterReplay = vi.fn().mockResolvedValue(undefined);
    const onToast = vi.fn();

    const { rerender } = renderWithProviders(
      <AlertsTab
        alerts={[]}
        canAdmin={false}
        canAnalyze={false}
        onQuickBlockMac={vi.fn()}
        onQuickWhitelist={vi.fn()}
        onResolveAlert={vi.fn()}
        onOpenTicket={vi.fn()}
        onInspectAlert={vi.fn()}
        onAfterReplay={onAfterReplay}
        onToast={onToast}
      />
    );

    expect(document.getElementById("btn-pcap-replay")).toBeDisabled();

    rerender(
      <I18nProvider>
        <ThemeProvider>
          <AlertsTab
            alerts={[]}
            canAdmin={true}
            canAnalyze={true}
            onQuickBlockMac={vi.fn()}
            onQuickWhitelist={vi.fn()}
            onResolveAlert={vi.fn()}
            onOpenTicket={vi.fn()}
            onInspectAlert={vi.fn()}
            onAfterReplay={onAfterReplay}
            onToast={onToast}
          />
        </ThemeProvider>
      </I18nProvider>
    );

    const replayBtn = document.getElementById("btn-pcap-replay");
    expect(replayBtn).not.toBeDisabled();

    fireEvent.click(document.getElementById("pcap-preserve-ts"));
    fireEvent.change(document.getElementById("pcap-pace-select"), {
      target: { value: "250" },
    });

    const fileInput = document.getElementById("pcap-file-input");
    const sampleFile = new File([new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1])], "demo.pcap", {
      type: "application/vnd.tcpdump.pcap",
    });
    fireEvent.change(fileInput, { target: { files: [sampleFile] } });

    await waitFor(() => expect(uploadSpy).toHaveBeenCalledTimes(1));
    expect(uploadSpy).toHaveBeenCalledWith(
      sampleFile,
      expect.objectContaining({
        filename: "demo.pcap",
        pace_ms: 250,
        preserve_timestamps: true,
      })
    );
    await waitFor(() => expect(jobSpy).toHaveBeenCalledWith("job_demo_01"), { timeout: 2000 });
    await waitFor(
      () =>
        expect(document.getElementById("pcap-replay-summary")).toHaveTextContent(
          "Replayed demo.pcap: 3/3 packets -> 2 alert(s)"
        ),
      { timeout: 2000 }
    );
    expect(onAfterReplay).toHaveBeenCalledTimes(1);
    uploadSpy.mockRestore();
    jobSpy.mockRestore();
  });

  it("renders AlgorithmsTab with Training Studio, 3-Tier Policy, Evaluation metrics, and ADMIN gates", async () => {
    const sampleAnalytics = {
      summary: {
        rf_alerts: 3,
        iforest_alerts: 1,
        rf_accuracy: 0.962,
        rf_macro_f1: 0.959,
        rf_cv_f1: 0.954,
        roc_auc_macro: 0.992,
        custom_samples: 12,
        ml_backend: "scikit-learn",
        max_threat_score: 88.5,
        auto_prevent_enabled: true,
      },
      model: {
        backend: "scikit-learn",
        model_type: "Hybrid RandomForestClassifier + IsolationForest",
        n_estimators: 100,
        max_depth: 12,
        train_samples: 1200,
        test_samples: 300,
        rf_alerts_emitted: 3,
        iforest_alerts_emitted: 1,
        metrics: {
          accuracy: 0.962,
          macro_precision: 0.964,
          macro_recall: 0.961,
          macro_f1: 0.959,
          cv_f1_mean: 0.954,
          cv_f1_std: 0.008,
          roc_auc_macro: 0.992,
        },
        feature_importance: [
          { feature: "arp_ratio", importance: 0.24 },
          { feature: "pps", importance: 0.19 },
        ],
        confusion_matrix: {
          labels: ["BENIGN", "ARP_SPOOF_MITM"],
          matrix: [
            [60, 0],
            [2, 58],
          ],
        },
      },
      dataset: {
        total_samples: 12,
        by_class: {
          BENIGN: 6,
          ARP_SPOOF_MITM: 6,
          PORT_SCAN: 0,
          TRAFFIC_FLOOD: 0,
          DNS_ANOMALY: 0,
        },
        sources: [{ source: "arp.pcap", count: 12 }],
      },
      ml_policy: {
        enabled: true,
        auto_prevent: true,
        alert_confidence: 0.55,
        quarantine_confidence: 0.75,
        block_confidence: 0.90,
        quarantine_ttl_seconds: 120,
      },
      mac_profiles: [
        {
          mac: "02:42:0a:0a:00:20",
          packets: 42,
          threat_score: 88.5,
          risk_level: "CRITICAL",
          iforest_max_score: 0.742,
          rf_predicted_class: "ARP_SPOOF_MITM",
          rf_confidence: 0.94,
          last_action: "BLOCKED (94%)",
        },
      ],
    };

    const onRetrainMl = vi.fn().mockResolvedValue(undefined);
    const onSaveMlPolicy = vi.fn().mockResolvedValue(undefined);
    const onClearMlDataset = vi.fn().mockResolvedValue(undefined);
    const onRefreshAnalytics = vi.fn();

    const { rerender } = renderWithProviders(
      <AlgorithmsTab
        analytics={sampleAnalytics}
        canAdmin={false}
        onRefreshAnalytics={onRefreshAnalytics}
        onRetrainMl={onRetrainMl}
        onSaveMlPolicy={onSaveMlPolicy}
        onUploadMlPcap={vi.fn()}
        onUploadMlCsv={vi.fn()}
        onClearMlDataset={onClearMlDataset}
        onQuickBlockMac={vi.fn()}
        onOpenTicket={vi.fn()}
      />
    );

    expect(document.getElementById("ml-train-panel")).toBeInTheDocument();
    expect(document.getElementById("ml-policy-panel")).toBeInTheDocument();
    expect(document.getElementById("ml-rf-panel")).toBeInTheDocument();
    expect(document.getElementById("ml-feature-importance")).toBeInTheDocument();
    expect(document.getElementById("ml-confusion-matrix")).toBeInTheDocument();
    expect(document.getElementById("algo-mac-tbody")).toHaveTextContent("02:42:0a:0a:00:20");
    expect(document.getElementById("algo-mac-tbody")).toHaveTextContent("ARP_SPOOF_MITM");
    expect(document.getElementById("algo-mac-tbody")).toHaveTextContent("88.5");
    expect(document.getElementById("btn-ml-retrain")).toBeDisabled();
    expect(document.getElementById("btn-ml-autotune")).toBeDisabled();
    expect(document.getElementById("btn-ml-policy-save")).toBeDisabled();
    expect(document.getElementById("btn-ml-clear-data")).toBeDisabled();

    rerender(
      <I18nProvider>
        <ThemeProvider>
          <AlgorithmsTab
            analytics={sampleAnalytics}
            canAdmin={true}
            onRefreshAnalytics={onRefreshAnalytics}
            onRetrainMl={onRetrainMl}
            onSaveMlPolicy={onSaveMlPolicy}
            onUploadMlPcap={vi.fn()}
            onUploadMlCsv={vi.fn()}
            onClearMlDataset={onClearMlDataset}
            onQuickBlockMac={vi.fn()}
            onOpenTicket={vi.fn()}
          />
        </ThemeProvider>
      </I18nProvider>
    );

    const retrainBtn = document.getElementById("btn-ml-retrain");
    expect(retrainBtn).toBeEnabled();
    fireEvent.click(retrainBtn);
    await waitFor(() => expect(onRetrainMl).toHaveBeenCalledTimes(1));

    const autoTuneBtn = document.getElementById("btn-ml-autotune");
    expect(autoTuneBtn).toBeEnabled();
    fireEvent.click(autoTuneBtn);
    await waitFor(() =>
      expect(onRetrainMl).toHaveBeenLastCalledWith({
        include_synthetic: true,
        tune_hyperparameters: true,
      })
    );

    const savePolicyBtn = document.getElementById("btn-ml-policy-save");
    expect(savePolicyBtn).toBeEnabled();
    fireEvent.click(savePolicyBtn);
    await waitFor(() =>
      expect(onSaveMlPolicy).toHaveBeenCalledWith(
        expect.objectContaining({
          enabled: true,
          auto_prevent: true,
          alert_confidence: 0.55,
          quarantine_confidence: 0.75,
          block_confidence: 0.90,
          quarantine_ttl_seconds: 120,
        })
      )
    );

    fireEvent.click(document.getElementById("btn-ml-clear-data"));
    expect(onClearMlDataset).toHaveBeenCalledTimes(1);

    fireEvent.click(document.getElementById("btn-analytics-refresh"));
    expect(onRefreshAnalytics).toHaveBeenCalledTimes(1);
  });
});

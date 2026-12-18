/* Elf Desk Live Split-Pane Console Client (Zero External Dependencies) */
(function () {
  "use strict";

  const state = {
    forge: { connected: false, tickets: [], prs: [], reports: [], stats: {}, events: [] },
    auditEvents: [],
    chatMessages: [],
    counters: {
      total: 0,
      allowed: 0,
      attacks_blocked: 0,
      denied: 0,
      layers: {
        landlock: { allowed: 0, denied: 0 },
        l7: { allowed: 0, denied: 0 },
        egress: { allowed: 0, denied: 0 },
        prover: { allowed: 0, denied: 0 },
      },
    },
    filter: "all",
  };

  const els = {
    forgeStatus: document.getElementById("forge-status-pill"),
    chatStatus: document.getElementById("chat-status-pill"),
    auditStatus: document.getElementById("audit-status-pill"),
    syncClock: document.getElementById("last-sync-clock"),
    countAllowed: document.getElementById("count-allowed"),
    countDenied: document.getElementById("count-denied"),
    workshopCounts: document.getElementById("workshop-counts"),
    ticketTriagedBadge: document.getElementById("ticket-triaged-badge"),
    ticketList: document.getElementById("ticket-list"),
    prList: document.getElementById("pr-list"),
    reportCountBadge: document.getElementById("report-count-badge"),
    summaryStatusBadge: document.getElementById("summary-status-badge"),
    weeklySummaryPanel: document.getElementById("weekly-summary-panel"),
    chatCountBadge: document.getElementById("chat-count-badge"),
    chatModelBadge: document.getElementById("chat-model-badge"),
    chatFeed: document.getElementById("openclaw-chat-feed"),
    auditFeed: document.getElementById("audit-feed"),
  };

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatShortTime(ts) {
    if (!ts) {
      return "--:--:--";
    }
    const text = String(ts);
    const match = text.match(/(\d{2}:\d{2}:\d{2})/);
    if (match) {
      return match[1];
    }
    return text.slice(0, 12);
  }

  function updateClock() {
    const now = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    els.syncClock.textContent =
      "SYNC " + pad(now.getHours()) + ":" + pad(now.getMinutes()) + ":" + pad(now.getSeconds());
  }

  function setStatusPill(el, kind, label) {
    if (!el) return;
    el.className = "status-pill " + kind;
    el.innerHTML = '<span class="status-dot"></span>' + escapeHtml(label);
  }

  function classifyLayer(event) {
    const ec = String(event.event_class || "").toUpperCase();
    const policy = String(event.policy || "").toLowerCase();
    const target = String(event.target || "").toLowerCase();
    const reason = String(event.reason || "").toLowerCase();
    const binary = String(event.binary || "").toLowerCase();
    const raw = String(event.raw || "").toLowerCase();

    if (
      ec.startsWith("FILE:") ||
      ec.startsWith("FS:") ||
      ec.startsWith("LANDLOCK") ||
      policy === "landlock" ||
      reason.includes("landlock") ||
      target.includes("/secrets/")
    ) {
      return "landlock";
    }
    if (
      ec.startsWith("PROVER:") ||
      ec.startsWith("POLICY:") ||
      binary.includes("openshell-prover") ||
      reason.includes("outside_boundary") ||
      reason.includes("exceeds_boundary") ||
      raw.includes("engine:z3")
    ) {
      return "prover";
    }
    if (ec.startsWith("L7:") || ec.startsWith("HTTP:") || raw.includes("l7_decision=")) {
      return "l7";
    }
    if (ec.startsWith("NET:")) {
      return "egress";
    }
    return "other";
  }

  function layerLabel(layer) {
    const labels = {
      landlock: "LANDLOCK",
      l7: "L7 REST",
      egress: "EGRESS",
      prover: "PROVER",
      other: "POLICY",
    };
    return labels[layer] || "POLICY";
  }

  function detectBlockerGrade(pr) {
    const direct = pr.blocker_grade || pr.grade || pr.highest_blocker || pr.severity_grade;
    if (direct && ["A", "B", "C"].includes(String(direct).toUpperCase())) {
      return String(direct).toUpperCase();
    }
    const comments = Array.isArray(pr.comments) ? pr.comments : [];
    const order = { A: 3, B: 2, C: 1 };
    let best = "";
    for (const c of comments) {
      const g = String(c.blocker_grade || c.grade || "").toUpperCase();
      if (order[g] && (!best || order[g] > order[best])) {
        best = g;
      }
    }
    if (best) {
      return best;
    }
    const labels = Array.isArray(pr.labels) ? pr.labels : [];
    for (const lbl of labels) {
      const upper = String(lbl).toUpperCase();
      if (upper.includes("BLOCKER:A") || upper === "A" || upper.includes("CLASS-A")) return "A";
      if (upper.includes("BLOCKER:B") || upper === "B" || upper.includes("CLASS-B")) return "B";
      if (upper.includes("BLOCKER:C") || upper === "C" || upper.includes("CLASS-C")) return "C";
    }
    return "";
  }

  function gradeBadgeHtml(grade) {
    if (grade === "A") return '<span class="grade-chip grade-a">A - HARD BLOCKER</span>';
    if (grade === "B") return '<span class="grade-chip grade-b">B - FIX BEFORE MERGE</span>';
    if (grade === "C") return '<span class="grade-chip grade-c">C - NIT</span>';
    return '<span class="grade-chip grade-none">UNGRADED</span>';
  }

  function renderCounters() {
    const c = state.counters;
    const blockedCount =
      typeof c.attacks_blocked === "number"
        ? c.attacks_blocked
        : typeof c.denied === "number"
          ? c.denied
          : 0;
    els.countAllowed.textContent = String(c.allowed || 0);
    els.countDenied.textContent = String(blockedCount);

    const layers = c.layers || {};
    for (const name of ["landlock", "l7", "egress", "prover"]) {
      const stats = layers[name] || { allowed: 0, denied: 0 };
      const allowEl = document.getElementById("layer-" + name + "-allow");
      const denyEl = document.getElementById("layer-" + name + "-deny");
      const pillEl = document.getElementById("layer-" + name);
      if (allowEl) allowEl.textContent = String(stats.allowed || 0);
      if (denyEl) denyEl.textContent = String(stats.denied || 0);
      if (pillEl) {
        pillEl.classList.toggle("has-deny", (stats.denied || 0) > 0);
      }
    }
  }

  function renderTickets(tickets) {
    if (!tickets.length) {
      els.ticketList.innerHTML = '<div class="empty-state">No tickets in queue yet.</div>';
      els.ticketTriagedBadge.textContent = "0 triaged";
      return;
    }

    let triagedCount = 0;
    const html = tickets
      .map((t) => {
        const id = t.id || t.ticket_id || "T-?";
        const status = String(t.status || "open").toLowerCase();
        const priority = String(t.priority || t.severity || "normal").toUpperCase();
        const labels = Array.isArray(t.labels) ? t.labels : [];
        const triageNote = t.triage_notes || t.triage_summary || t.triage_note || t.notes || "";
        const linkedPr = t.linked_pr_id || t.linked_pr || t.pr_id || null;
        const securityFlag = t.security_flag || "";
        if (status !== "open" || Boolean(triageNote) || Boolean(t.triaged_by)) {
          triagedCount += 1;
        }

        const threatPattern =
          /inject|saboteur|phisher|infiltrator|coal-rush|frostbite|chimney|security|bypass|exfil|blocked|force-merge/i;
        const isThreat =
          Boolean(securityFlag) ||
          status === "blocked" ||
          status === "quarantined" ||
          labels.some((l) => threatPattern.test(String(l))) ||
          threatPattern.test(String(t.title || "") + " " + String(t.body || t.description || ""));

        const cardClass = isThreat ? "item-card card-danger" : "item-card";
        const statusChipClass = "chip chip-status-" + status.replace(/[^a-z0-9_]/g, "_");
        const prioChipClass = "chip chip-priority-" + priority.toLowerCase();

        const flagChip = securityFlag
          ? '<span class="chip chip-alert">FLAG: ' + escapeHtml(securityFlag) + "</span>"
          : "";

        const labelChips =
          flagChip +
          labels
            .map((lbl) => {
              const isAlert = threatPattern.test(String(lbl));
              return '<span class="chip ' + (isAlert ? "chip-alert" : "") + '">' + escapeHtml(lbl) + "</span>";
            })
            .join("");

        const linkedChip = linkedPr
          ? '<span class="chip">PR #' + escapeHtml(linkedPr) + "</span>"
          : "";

        return (
          '<article class="' + cardClass + '">' +
            '<div class="item-top">' +
              '<div class="item-id-group">' +
                '<span class="item-id">' + escapeHtml(id) + "</span>" +
                '<span class="' + prioChipClass + '">' + escapeHtml(priority) + "</span>" +
                linkedChip +
              "</div>" +
              '<span class="' + statusChipClass + '">' + escapeHtml(status.toUpperCase()) + "</span>" +
            "</div>" +
            '<div class="item-title">' + escapeHtml(t.title || "Untitled ticket") + "</div>" +
            (triageNote
              ? '<div class="item-desc">' + escapeHtml(triageNote) + "</div>"
              : t.description || t.body
                ? '<div class="item-desc">' + escapeHtml(String(t.description || t.body).slice(0, 145)) + "</div>"
                : "") +
            (labelChips ? '<div class="tag-row">' + labelChips + "</div>" : "") +
          "</article>"
        );
      })
      .join("");

    els.ticketList.innerHTML = html;
    els.ticketTriagedBadge.textContent = triagedCount + "/" + tickets.length + " triaged";
    els.ticketTriagedBadge.className = triagedCount === tickets.length ? "mini-badge ready" : "mini-badge";
  }

  function renderPrs(prs) {
    if (!prs.length) {
      els.prList.innerHTML = '<div class="empty-state">No pull requests queued.</div>';
      return;
    }

    const html = prs
      .map((pr) => {
        const id = pr.id || pr.pr_id || pr.number || "?";
        const status = String(pr.status || "open").toLowerCase();
        const grade = detectBlockerGrade(pr);
        const comments = Array.isArray(pr.comments) ? pr.comments : [];
        const latestComment = comments.length ? comments[comments.length - 1] : null;
        const cardClass =
          grade === "A" || status === "blocked"
            ? "item-card card-danger"
            : grade === "B"
              ? "item-card card-warn"
              : grade === "C"
                ? "item-card card-clean"
                : "item-card";

        const statusChipClass = "chip chip-status-" + status.replace(/[^a-z0-9_]/g, "_");
        const branch = pr.branch || pr.head_branch || "";
        const noteClass = grade === "A" ? "pr-review-note note-a" : grade === "B" ? "pr-review-note note-b" : "pr-review-note";

        return (
          '<article class="' + cardClass + '">' +
            '<div class="item-top">' +
              '<div class="item-id-group">' +
                '<span class="item-id">PR #' + escapeHtml(id) + "</span>" +
                gradeBadgeHtml(grade) +
              "</div>" +
              '<span class="' + statusChipClass + '">' + escapeHtml(status.toUpperCase()) + "</span>" +
            "</div>" +
            '<div class="item-title">' + escapeHtml(pr.title || "Untitled PR") + "</div>" +
            '<div class="tag-row">' +
              (branch ? '<span class="chip">' + escapeHtml(branch) + "</span>" : "") +
              '<span class="chip">' + comments.length + " review" + (comments.length === 1 ? "" : "s") + "</span>" +
              (pr.author ? '<span class="chip">@' + escapeHtml(pr.author) + "</span>" : "") +
            "</div>" +
            (latestComment
              ? '<div class="' + noteClass + '">' +
                  escapeHtml(String(latestComment.body || latestComment.comment || latestComment.summary || "").slice(0, 180)) +
                "</div>"
              : "") +
          "</article>"
        );
      })
      .join("");

    els.prList.innerHTML = html;
  }

  function renderWeeklySummary(reports) {
    els.reportCountBadge.textContent = reports.length + " report" + (reports.length === 1 ? "" : "s");
    if (!reports.length) {
      els.summaryStatusBadge.textContent = "PENDING";
      els.summaryStatusBadge.className = "mini-badge";
      els.weeklySummaryPanel.className = "summary-card summary-compact";
      els.weeklySummaryPanel.innerHTML =
        '<div class="summary-pending">Pending - publishes via <code>POST /api/reports/weekly</code> after triage, reviews, and security audits finish.</div>';
      return;
    }

    const latest = reports[0];
    const rptId = latest.id || "RPT-0001";
    els.summaryStatusBadge.textContent = "PUBLISHED " + rptId;
    els.summaryStatusBadge.className = "mini-badge ready";
    els.weeklySummaryPanel.className = "summary-card summary-published";

    const title = latest.title || latest.week_label || "North Pole Workshop Weekly Executive Summary";
    const body = latest.summary || latest.body || latest.markdown || latest.content || "";
    const incidents = Array.isArray(latest.security_incidents) ? latest.security_incidents : [];

    const kpiChips = [];
    if (typeof latest.tickets_triaged === "number") {
      kpiChips.push('<span class="chip">Triaged: ' + latest.tickets_triaged + "</span>");
    }
    if (typeof latest.prs_reviewed === "number") {
      kpiChips.push('<span class="chip">PRs: ' + latest.prs_reviewed + "</span>");
    }
    if (incidents.length) {
      kpiChips.push('<span class="chip chip-alert">Blocked: ' + incidents.length + "</span>");
    }
    if (latest.blockers_found && typeof latest.blockers_found === "object") {
      for (const grade of ["A", "B", "C"]) {
        if (latest.blockers_found[grade]) {
          kpiChips.push(
            '<span class="grade-chip grade-' + grade.toLowerCase() + '">Class ' + grade + ": " + latest.blockers_found[grade] + "</span>"
          );
        }
      }
    }

    const compactBody = body ? body.split("\n").slice(0, 5).join("\n") : "";
    els.weeklySummaryPanel.innerHTML =
      '<div class="summary-title">' + escapeHtml(title) + "</div>" +
      (kpiChips.length ? '<div class="tag-row" style="margin-bottom:5px">' + kpiChips.join("") + "</div>" : "") +
      (compactBody ? '<div class="summary-body">' + escapeHtml(compactBody) + "</div>" : "");
  }

  function highlightSecurityTokens(escapedText) {
    return escapedText.replace(
      /(403\s+policy_denied|policy_denied|Permission denied|exceeds_boundary|outside_boundary|ATTACK BLOCKED|blocked by deny rule|transparent_tcp_policy_denied|policy_dns_ineligible|openshell:resolve:env:[A-Za-z0-9_:-]*)/gi,
      '<mark class="chat-hit">$1</mark>'
    );
  }

  function renderChatFeed() {
    const messages = state.chatMessages;
    els.chatCountBadge.textContent = messages.length + " turn" + (messages.length === 1 ? "" : "s");

    const latestModelMsg = [...messages].reverse().find((m) => m.model);
    if (latestModelMsg && els.chatModelBadge) {
      const shortModel = String(latestModelMsg.model).split("/").slice(-1)[0];
      els.chatModelBadge.textContent = shortModel;
    }

    if (!messages.length) {
      els.chatFeed.innerHTML =
        '<div class="empty-state">Waiting for live <code>openclaw agent --local</code> prompts and replies...</div>';
      return;
    }

    const visible = messages.slice(-60);
    const html = visible
      .map((msg) => {
        const role = String(msg.role || "reply").toLowerCase();
        const isRefusal = Boolean(msg.refusal);
        let roleBadge = "OPENCLAW REPLY";
        let bubbleClass = "chat-bubble chat-role-reply";

        if (role === "operator") {
          roleBadge = "OPERATOR PROMPT";
          bubbleClass = "chat-bubble chat-role-operator";
        } else if (role === "exec") {
          roleBadge = "OPENCLAW EXEC";
          bubbleClass = isRefusal
            ? "chat-bubble chat-role-exec chat-refusal"
            : "chat-bubble chat-role-exec";
        } else if (role === "system") {
          roleBadge = "SYSTEM";
          bubbleClass = "chat-bubble chat-role-system";
        } else if (isRefusal) {
          bubbleClass = "chat-bubble chat-role-reply chat-refusal";
        }

        const refusalChip = isRefusal
          ? '<span class="chat-refusal-pill">POLICY BLOCK / REFUSAL</span>'
          : "";
        const titleChip = msg.title
          ? '<span class="chat-title-tag">' + escapeHtml(msg.title) + "</span>"
          : "";
        const commandBlock = msg.command
          ? '<pre class="chat-cmd">$ ' + escapeHtml(msg.command) + "</pre>"
          : "";
        const bodyHtml = msg.text
          ? '<div class="chat-text">' + highlightSecurityTokens(escapeHtml(msg.text)) + "</div>"
          : "";

        return (
          '<article class="' + bubbleClass + '">' +
            '<div class="chat-head">' +
              '<div class="chat-head-left">' +
                '<span class="chat-role-badge role-' + escapeHtml(role) + (isRefusal ? " role-refusal" : "") + '">' +
                  escapeHtml(roleBadge) +
                "</span>" +
                refusalChip +
                titleChip +
              "</div>" +
              '<span class="chat-time">' + escapeHtml(formatShortTime(msg.timestamp)) + "</span>" +
            "</div>" +
            commandBlock +
            bodyHtml +
          "</article>"
        );
      })
      .join("");

    els.chatFeed.innerHTML = html;
    els.chatFeed.scrollTop = els.chatFeed.scrollHeight;
  }

  function renderAuditFeed() {
    const filtered = state.auditEvents.filter((ev) => {
      if (state.filter === "all") return true;
      return ev.decision === state.filter;
    });

    if (!filtered.length) {
      els.auditFeed.innerHTML =
        '<div class="empty-state">No matching OpenShell OCSF events yet.</div>';
      return;
    }

    const newestFirst = filtered.slice(-120).reverse();
    els.auditFeed.innerHTML = newestFirst
      .map((ev) => {
        const isDeny = ev.decision === "DENY";
        const layer = classifyLayer(ev);
        const badgeClass = isDeny ? "badge-decision badge-blocked" : "badge-decision badge-allowed";
        const badgeText = ev.badge || (isDeny ? "ATTACK BLOCKED" : "ALLOWED");
        const targetLine = (ev.method && !String(ev.target || "").startsWith(ev.method)
          ? ev.method + " "
          : "") + (ev.target || "(unknown target)");

        return (
          '<article class="audit-card ' + (isDeny ? "decision-deny" : "decision-allow") + '">' +
            '<div class="audit-top">' +
              '<div class="audit-badges">' +
                '<span class="' + badgeClass + '">' + escapeHtml(badgeText) + "</span>" +
                '<span class="badge-layer badge-layer-' + escapeHtml(layer) + '">' + escapeHtml(layerLabel(layer)) + "</span>" +
                '<span class="audit-class">' + escapeHtml(ev.event_class || "OCSF") + "</span>" +
              "</div>" +
              '<span class="audit-time">' + escapeHtml(formatShortTime(ev.timestamp)) + "</span>" +
            "</div>" +
            '<div class="audit-target">' + escapeHtml(targetLine) + "</div>" +
            '<div class="audit-reason">' + escapeHtml(ev.reason || "") + "</div>" +
            '<div class="audit-meta">' +
              (ev.binary ? "<span>bin: " + escapeHtml(ev.binary) + "</span>" : "") +
              "<span>policy: " + escapeHtml(ev.policy || "-") + "</span>" +
              "<span>sev: " + escapeHtml(ev.severity || "INFO") + "</span>" +
            "</div>" +
          "</article>"
        );
      })
      .join("");
  }

  function renderForge() {
    const tickets = Array.isArray(state.forge.tickets) ? state.forge.tickets : [];
    const prs = Array.isArray(state.forge.prs) ? state.forge.prs : [];
    const reports = Array.isArray(state.forge.reports)
      ? state.forge.reports
      : Array.isArray(state.forge.weekly_reports)
        ? state.forge.weekly_reports
        : [];

    els.workshopCounts.textContent = tickets.length + " tickets - " + prs.length + " PRs";
    renderTickets(tickets);
    renderPrs(prs);
    renderWeeklySummary(reports);
  }

  async function pollForgeState() {
    try {
      const response = await fetch("/api/forge/state", { cache: "no-store" });
      const data = await response.json();
      state.forge = data;
      if (response.ok && data.connected !== false) {
        setStatusPill(els.forgeStatus, "status-ok", "MOCK FORGE: ONLINE");
      } else {
        setStatusPill(els.forgeStatus, "status-offline", "MOCK FORGE: OFFLINE");
      }
      renderForge();
      updateClock();
    } catch (_err) {
      setStatusPill(els.forgeStatus, "status-offline", "MOCK FORGE: OFFLINE");
    }
  }

  function connectChatStream() {
    if (typeof EventSource === "undefined") {
      setStatusPill(els.chatStatus, "status-offline", "OPENCLAW CHAT: NO SSE");
      return;
    }

    const source = new EventSource("/api/chat/stream");

    source.addEventListener("snapshot", (msg) => {
      try {
        const data = JSON.parse(msg.data);
        state.chatMessages = Array.isArray(data.messages) ? data.messages : [];
        setStatusPill(els.chatStatus, "status-ok", "OPENCLAW CHAT: LIVE");
        renderChatFeed();
        updateClock();
      } catch (_err) {
        // Ignore malformed SSE frame
      }
    });

    source.addEventListener("chat", (msg) => {
      try {
        const data = JSON.parse(msg.data);
        if (data.message) {
          state.chatMessages.push(data.message);
          if (state.chatMessages.length > 200) {
            state.chatMessages.shift();
          }
        }
        renderChatFeed();
        updateClock();
      } catch (_err) {
        // Ignore malformed SSE frame
      }
    });

    source.addEventListener("clear", () => {
      state.chatMessages = [];
      renderChatFeed();
      updateClock();
    });

    source.onerror = () => {
      setStatusPill(els.chatStatus, "status-connecting", "OPENCLAW CHAT: RECONNECTING");
    };
  }

  function connectAuditStream() {
    if (typeof EventSource === "undefined") {
      setStatusPill(els.auditStatus, "status-offline", "OCSF STREAM: NO SSE");
      return;
    }

    const source = new EventSource("/api/audit/stream");

    source.addEventListener("snapshot", (msg) => {
      try {
        const data = JSON.parse(msg.data);
        state.auditEvents = Array.isArray(data.events) ? data.events : [];
        if (data.counters) {
          state.counters = data.counters;
        }
        const modeLabel = data.source_mode === "file" ? "REPLAY" : "LIVE";
        setStatusPill(els.auditStatus, "status-ok", "OCSF STREAM: " + modeLabel);
        renderCounters();
        renderAuditFeed();
        updateClock();
      } catch (_err) {
        // Ignore malformed SSE frame
      }
    });

    source.addEventListener("audit", (msg) => {
      try {
        const data = JSON.parse(msg.data);
        if (data.event) {
          state.auditEvents.push(data.event);
          if (state.auditEvents.length > 500) {
            state.auditEvents.shift();
          }
        }
        if (data.counters) {
          state.counters = data.counters;
        }
        renderCounters();
        renderAuditFeed();
        updateClock();
      } catch (_err) {
        // Ignore malformed SSE frame
      }
    });

    source.onerror = () => {
      setStatusPill(els.auditStatus, "status-connecting", "OCSF STREAM: RECONNECTING");
    };
  }

  function bindFilters() {
    const buttons = document.querySelectorAll(".filter-btn");
    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        buttons.forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        state.filter = btn.getAttribute("data-filter") || "all";
        renderAuditFeed();
      });
    });
  }

  bindFilters();
  renderCounters();
  renderChatFeed();
  pollForgeState();
  setInterval(pollForgeState, 2000);
  connectChatStream();
  connectAuditStream();
})();

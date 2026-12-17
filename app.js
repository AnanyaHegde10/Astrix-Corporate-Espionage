/* Sentinel Leak Investigator — Frontend Controller */

const state = {
  activeView: "overview",
  dashboard: null,
  evidence: { files: [], audit_trail: [] },
  emailReport: { summary: {}, emails: [] },
  activeCaseId: null,
  activeCase: null,
  explorerEvents: [],
  selectedFiles: [],
  pollingTimer: null,
};

const EMAIL_PRESETS = {
  ceo_bec: {
    sender: "Sarah Jenkins (CEO) <sarah.jenkins@c0mpany-corp.com>",
    display_name: "Sarah Jenkins (CEO)",
    reply_to: "ceo.urgent99@proton.me",
    auth_results: "spf=fail; dkim=none; dmarc=fail",
    recipients: "d.park@company.internal",
    attachment: "wire_instructions.html",
    subject: "Confidential Task: Urgent Wire Transfer & Payroll W-2 Export",
    body: "Hi, I am in a board meeting—keep this discreet and do not call. Process an urgent wire transfer of $48,500 and reply with the payroll W-2 archive ASAP.",
  },
  homoglyph: {
    sender: "David Alvarez <david.alvarez@compаny.internal>",
    display_name: "David Alvarez (CFO)",
    reply_to: "finance-audit@gmx.com",
    auth_results: "spf=softfail; dkim=fail; dmarc=fail",
    recipients: "accounting@company.internal",
    attachment: "Q4_Invoice_Update.xlsm",
    subject: "Urgent: Updated Bank Account Routing for Vendor Payment",
    body: "Please update the SWIFT and IBAN routing number immediately before end of day.",
  },
  it_phish: {
    sender: "IT Security Desk <it-alert@secure-sso-verify.com>",
    display_name: "IT Security Desk",
    reply_to: "reset-desk@helpdesk-verify.net",
    auth_results: "spf=fail; dkim=fail; dmarc=fail",
    recipients: "e.chen@company.internal",
    attachment: "https://secure-sso-verify.com/login-reset",
    subject: "URGENT: Your Corporate Password Reset Expires Immediately",
    body: "Action required: your MFA token is suspended. Verify your corporate credentials now at https://secure-sso-verify.com/login-reset to avoid lockout.",
  },
  clean: {
    sender: "Ananya Patel <a.patel@company.internal>",
    display_name: "Ananya Patel",
    reply_to: "a.patel@company.internal",
    auth_results: "spf=pass; dkim=pass; dmarc=pass",
    recipients: "team-ops@company.internal",
    attachment: "",
    subject: "Sprint planning agenda for Thursday",
    body: "Hi team, please review the sprint notes before 2pm.",
  },
};

const SOURCE_LABELS = {
  auth_vpn: "Auth / VPN",
  file_activity: "File / Internal",
  email: "Email",
  network_proxy: "Network / Proxy",
};

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBytes(bytes) {
  const num = Number(bytes || 0);
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  return `${(num / (1024 * 1024)).toFixed(2)} MB`;
}

function showToast(message, isError = false) {
  const el = document.getElementById("toastBanner");
  el.textContent = message;
  el.className = isError ? "toast error" : "toast";
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add("hidden"), 5000);
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  const contentType = res.headers.get("content-type") || "";
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    if (contentType.includes("application/json")) {
      const errData = await res.json();
      msg = errData.error || msg;
    }
    throw new Error(msg);
  }
  if (contentType.includes("application/json")) {
    return res.json();
  }
  return res.text();
}

function switchView(viewName) {
  state.activeView = viewName;
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });
  document.querySelectorAll(".view-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `view-${viewName}`);
  });
  document.getElementById("sidebar").classList.remove("open");

  if (viewName === "ingest") loadEvidence();
  if (viewName === "emails") loadEmailReport();
  if (viewName === "explorer") loadExplorer();
  if (viewName === "cases" && state.activeCaseId)
    loadCaseDetail(state.activeCaseId);
}

/* ---------------- Pipeline & Dashboard ---------------- */

async function refreshAll() {
  try {
    const [dash, evData, emailRep] = await Promise.all([
      apiFetch("/api/dashboard"),
      apiFetch("/api/evidence"),
      apiFetch("/api/emails/suspicious"),
    ]);
    state.dashboard = dash;
    state.evidence = evData;
    state.emailReport = emailRep;
    renderDashboard();
    renderEvidence();
    renderEmailReport();
    renderCaseList();

    if (dash.cases && dash.cases.length > 0) {
      const stillExists = dash.cases.some((c) => c.id === state.activeCaseId);
      const targetId = stillExists ? state.activeCaseId : dash.cases[0].id;
      await loadCaseDetail(targetId);
    } else {
      state.activeCaseId = null;
      state.activeCase = null;
      renderCaseDetail();
    }

    await loadExplorer();
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderDashboard() {
  const dash = state.dashboard;
  if (!dash) return;
  const k = dash.kpis;

  document.getElementById("kpiActiveAlerts").textContent = k.active_alerts;
  document.getElementById("kpiHighRiskUsers").textContent = k.high_risk_users;
  document.getElementById("kpiFlaggedEmails").textContent = k.flagged_emails;
  document.getElementById("kpiLeakedFiles").textContent = k.leaked_files;

  document.getElementById("kpiTotalEventsSub").textContent =
    `${k.total_events} total normalized events`;
  document.getElementById("kpiCasesSub").textContent =
    `${k.correlated_cases} correlated leak cases`;
  document.getElementById("kpiImpersonationSub").textContent =
    `${k.impersonation_attempts || 0} impersonation attempts`;
  document.getElementById("kpiIntegritySub").textContent =
    `${k.verified_evidence_files}/${k.evidence_files} evidence files verified`;

  // Pipeline Ribbon
  document.getElementById("pipeIngestStat").textContent =
    `${k.evidence_files} files • ${k.total_events} events`;
  document.getElementById("pipeDetectStat").textContent =
    `${k.active_alerts} flagged alerts`;
  document.getElementById("pipeCorrelateStat").textContent =
    `${k.correlated_cases} attack chains`;

  const workerPill = document.getElementById("workerStatusPill");
  const workerText = document.getElementById("workerStatusText");
  if (
    dash.latest_job &&
    (dash.latest_job.status === "QUEUED" ||
      dash.latest_job.status === "RUNNING")
  ) {
    workerPill.classList.add("busy");
    workerText.textContent = `${dash.latest_job.stage}...`;
  } else {
    workerPill.classList.remove("busy");
    workerText.textContent = dash.latest_job
      ? `Last job: ${dash.latest_job.status}`
      : "Workers Idle";
  }

  // 4 Focus Areas bars
  const srcContainer = document.getElementById("sourceBreakdownContainer");
  const maxSrc = Math.max(1, ...dash.source_breakdown.map((s) => s.total));
  srcContainer.innerHTML = dash.source_breakdown
    .map((s) => {
      const pct = Math.round((s.total / maxSrc) * 100);
      return `
        <div class="bar-row">
          <div class="bar-row-top">
            <strong>${escapeHtml(s.label)}</strong>
            <span class="muted">${s.flagged} flagged / ${s.total} events</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%"></div></div>
        </div>
      `;
    })
    .join("");

  // Severity bars
  const sevContainer = document.getElementById("severityDistributionContainer");
  const sevMap = dash.severity_distribution || {};
  const maxSev = Math.max(1, ...Object.values(sevMap));
  const sevClasses = {
    CRITICAL: "crit",
    HIGH: "high",
    MEDIUM: "med",
    LOW: "low",
    INFO: "info",
  };
  sevContainer.innerHTML = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    .map((sev) => {
      const count = sevMap[sev] || 0;
      const pct = Math.round((count / maxSev) * 100);
      return `
        <div class="bar-row">
          <div class="bar-row-top">
            <span><span class="badge badge-${sev}">${sev}</span></span>
            <span class="muted">${count} events</span>
          </div>
          <div class="bar-track"><div class="bar-fill ${sevClasses[sev]}" style="width:${pct}%"></div></div>
        </div>
      `;
    })
    .join("");

  // Top Suspects
  const suspectsBody = document.getElementById("topSuspectsBody");
  if (!dash.top_suspects || dash.top_suspects.length === 0) {
    suspectsBody.innerHTML = `<tr><td colspan="4" class="muted">No events ingested yet.</td></tr>`;
  } else {
    suspectsBody.innerHTML = dash.top_suspects
      .map(
        (u) => `
        <tr class="clickable" data-filter-emp="${escapeHtml(u.employee)}">
          <td><strong>${escapeHtml(u.employee)}</strong></td>
          <td>${u.flagged_events} / ${u.total_events}</td>
          <td class="mono">${Number(u.peak_score || 0).toFixed(2)}</td>
          <td>${formatBytes(u.total_bytes)}</td>
        </tr>
      `,
      )
      .join("");
    suspectsBody.querySelectorAll("tr[data-filter-emp]").forEach((row) => {
      row.addEventListener("click", () => {
        document.getElementById("explorerSearch").value = row.dataset.filterEmp;
        document.getElementById("explorerFlaggedOnly").checked = false;
        switchView("explorer");
      });
    });
  }

  // Overview Cases List
  const ovCases = document.getElementById("overviewCasesList");
  if (!dash.cases || dash.cases.length === 0) {
    ovCases.innerHTML = `<div class="muted">No correlated attack chains yet.</div>`;
  } else {
    ovCases.innerHTML = dash.cases
      .map(
        (c) => `
        <div class="case-item" data-open-case="${escapeHtml(c.id)}">
          <div class="case-item-top">
            <span class="badge badge-${escapeHtml(c.severity)}">${escapeHtml(c.severity)}</span>
            <span class="mono muted">${escapeHtml(c.id)} • Risk ${c.risk_score}</span>
          </div>
          <div class="case-item-title">${escapeHtml(c.title)}</div>
          <div class="muted" style="font-size:12px">${c.focus_areas.length}/4 focus areas • ${c.flagged_count} flagged events</div>
        </div>
      `,
      )
      .join("");
    ovCases.querySelectorAll("[data-open-case]").forEach((el) => {
      el.addEventListener("click", () => {
        loadCaseDetail(el.dataset.openCase);
        switchView("cases");
      });
    });
  }
}

/* ---------------- Part 1: Ingestion & SHA-256 ---------------- */

async function loadEvidence() {
  state.evidence = await apiFetch("/api/evidence");
  renderEvidence();
}

function renderEvidence() {
  const { files, audit_trail } = state.evidence;
  document.getElementById("evidenceCountBadge").textContent =
    `${files.length} files`;

  const tbody = document.getElementById("evidenceTableBody");
  if (!files.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">No evidence files uploaded yet.</td></tr>`;
  } else {
    tbody.innerHTML = files
      .map(
        (f) => `
        <tr>
          <td class="mono">${escapeHtml(f.id)}</td>
          <td><strong>${escapeHtml(f.filename)}</strong></td>
          <td>${escapeHtml(SOURCE_LABELS[f.source_type] || f.source_type)}</td>
          <td class="mono">${escapeHtml(f.file_format)}</td>
          <td>${f.record_count}</td>
          <td class="mono" style="font-size:11.5px; word-break:break-all">${escapeHtml(f.sha256)}</td>
          <td><span class="badge ${f.integrity_status === "VERIFIED" ? "badge-LOW" : "badge-CRITICAL"}">${escapeHtml(f.integrity_status)}</span></td>
        </tr>
      `,
      )
      .join("");
  }

  const auditEl = document.getElementById("auditTrailList");
  if (!audit_trail.length) {
    auditEl.innerHTML = `<div class="muted" style="font-size:12.5px">No audit trail entries yet.</div>`;
  } else {
    auditEl.innerHTML = audit_trail
      .slice(0, 15)
      .map(
        (a) => `
        <div class="audit-item">
          <div style="display:flex;justify-content:space-between;gap:8px">
            <strong>#${a.seq} ${escapeHtml(a.action)}</strong>
            <span class="muted">${escapeHtml(a.created_at)}</span>
          </div>
          <div class="mono muted" style="font-size:11px;word-break:break-all">Hash: ${escapeHtml(a.entry_hash)}</div>
        </div>
      `,
      )
      .join("");
  }
}

async function verifyIntegrity() {
  try {
    const res = await apiFetch("/api/evidence/verify", { method: "POST" });
    const box = document.getElementById("verificationSummaryBox");
    const ok = res.all_files_valid && res.audit_chain_valid;
    box.innerHTML = ok
      ? `<strong style="color:#86efac">✓ INTEGRITY VERIFIED</strong> — ${res.files.length} file(s) matched stored SHA-256 digests and cryptographic audit chain is intact (${escapeHtml(res.verified_at)}).`
      : `<strong style="color:#fca5a5">⚠ TAMPER ALERT</strong> — Mismatch detected at audit seq ${res.broken_audit_seq ?? "N/A"}.`;
    showToast(
      ok
        ? "SHA-256 & cryptographic audit chain verified!"
        : "Integrity verification detected mismatch!",
      !ok,
    );
    await refreshAll();
  } catch (err) {
    showToast(err.message, true);
  }
}

function setSelectedFiles(fileList) {
  state.selectedFiles = Array.from(fileList || []);
  const el = document.getElementById("selectedFilesList");
  el.innerHTML = state.selectedFiles
    .map(
      (f) =>
        `<div class="file-pill"><span>${escapeHtml(f.name)}</span><span class="muted">${formatBytes(f.size)}</span></div>`,
    )
    .join("");
}

async function uploadSelectedFiles(e) {
  e.preventDefault();
  if (!state.selectedFiles.length) {
    showToast("Please select or drop at least one log file first.", true);
    return;
  }
  const fd = new FormData();
  const sourceType = document.getElementById("sourceTypeSelect").value;
  if (sourceType) fd.append("source_type", sourceType);
  for (const file of state.selectedFiles) {
    fd.append("files", file, file.name);
  }

  try {
    const res = await apiFetch("/api/ingest", { method: "POST", body: fd });
    showToast(
      `Ingested ${res.ingested.length} file(s) with SHA-256 verification. Async detection running...`,
    );
    state.selectedFiles = [];
    document.getElementById("selectedFilesList").innerHTML = "";
    document.getElementById("fileInput").value = "";
    pollJob(res.job.job_id);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function loadDemoLogs() {
  try {
    const res = await apiFetch("/api/ingest/sample", {
      method: "POST",
      body: "{}",
    });
    showToast(
      `Loaded ${res.ingested.length} demo log sources. Running Rule + ML + NLP workers...`,
    );
    pollJob(res.job.job_id);
  } catch (err) {
    showToast(err.message, true);
  }
}

function pollJob(jobId) {
  clearInterval(state.pollingTimer);
  const pill = document.getElementById("workerStatusPill");
  const txt = document.getElementById("workerStatusText");
  pill.classList.add("busy");
  txt.textContent = "Detection Running...";

  const check = async () => {
    try {
      const job = await apiFetch(`/api/jobs/${jobId}`);
      txt.textContent = `${job.stage} (${job.status})`;
      if (job.status === "COMPLETED" || job.status === "FAILED") {
        clearInterval(state.pollingTimer);
        pill.classList.remove("busy");
        await refreshAll();
        if (job.status === "COMPLETED") {
          showToast(
            `Detection complete: ${job.flagged_events} alerts across ${job.cases_built} correlated case(s).`,
          );
        } else {
          showToast(
            `Detection failed: ${job.error_message || "Unknown error"}`,
            true,
          );
        }
      }
    } catch {
      clearInterval(state.pollingTimer);
      pill.classList.remove("busy");
    }
  };

  check();
  state.pollingTimer = setInterval(check, 500);
}

/* ---------------- Part 3 & 4: Cases, Attack Chain & Timeline ---------------- */

function renderCaseList() {
  const cases = state.dashboard?.cases || [];
  document.getElementById("caseCountBadge").textContent = cases.length;
  const listEl = document.getElementById("caseSelectorList");

  if (!cases.length) {
    listEl.innerHTML = `<div class="muted" style="font-size:13px">No suspect cases correlated yet.</div>`;
    return;
  }

  listEl.innerHTML = cases
    .map(
      (c) => `
      <div class="case-item ${c.id === state.activeCaseId ? "active" : ""}" data-case-id="${escapeHtml(c.id)}">
        <div class="case-item-top">
          <span class="badge badge-${escapeHtml(c.severity)}">${escapeHtml(c.severity)}</span>
          <span class="mono muted">${escapeHtml(c.id)}</span>
        </div>
        <div class="case-item-title">${escapeHtml(c.title)}</div>
        <div class="muted" style="font-size:12px">Risk ${c.risk_score}/100 • ${c.focus_areas.length}/4 areas</div>
      </div>
    `,
    )
    .join("");

  listEl.querySelectorAll("[data-case-id]").forEach((el) => {
    el.addEventListener("click", () => loadCaseDetail(el.dataset.caseId));
  });
}

async function loadCaseDetail(caseId) {
  state.activeCaseId = caseId;
  renderCaseList();
  state.activeCase = await apiFetch(`/api/cases/${encodeURIComponent(caseId)}`);
  renderCaseDetail();
}

function renderCaseDetail() {
  const c = state.activeCase;
  const emptyEl = document.getElementById("caseDetailEmpty");
  const contentEl = document.getElementById("caseDetailContent");
  const exportButtons = [
    "previewReportBtn",
    "exportJsonBtn",
    "exportMdBtn",
    "exportPdfBtn",
  ];

  if (!c) {
    emptyEl.classList.remove("hidden");
    contentEl.classList.add("hidden");
    exportButtons.forEach(
      (id) => (document.getElementById(id).disabled = true),
    );
    return;
  }

  emptyEl.classList.add("hidden");
  contentEl.classList.remove("hidden");
  exportButtons.forEach((id) => (document.getElementById(id).disabled = false));

  const sevEl = document.getElementById("activeCaseSeverity");
  sevEl.textContent = c.severity;
  sevEl.className = `badge badge-${c.severity}`;
  document.getElementById("activeCaseId").textContent = c.id;
  document.getElementById("activeCaseTitle").textContent = c.title;
  document.getElementById("activeCaseRisk").textContent = c.risk_score;
  document.getElementById("activeCaseSummary").textContent = c.summary;
  document.getElementById("activeCaseWindow").textContent =
    `${c.first_seen} → ${c.last_seen}`;

  const ent = c.entities || {};
  const pills = [
    ...(ent.employees || []).map((v) => `👤 ${v}`),
    ...(ent.ips || []).map((v) => `🌐 ${v}`),
    ...(ent.devices || []).map((v) => `💻 ${v}`),
    ...(ent.confidential_sales_assets || []).map((v) => `📄 ${v}`),
    ...(ent.external_domains || []).map((v) => `↗ ${v}`),
  ];
  document.getElementById("activeCaseEntities").innerHTML = pills
    .map((p) => `<span class="entity-pill">${escapeHtml(p)}</span>`)
    .join("");

  // Attack Chain
  const chainEl = document.getElementById("attackChainFlow");
  chainEl.innerHTML = (c.attack_chain || [])
    .map(
      (link) => `
      <div class="chain-node" data-inspect-event="${escapeHtml(link.event_id)}">
        <div class="chain-node-head">
          <span>Step #${link.step}</span>
          <span class="badge badge-${escapeHtml(link.severity)}">${escapeHtml(link.severity)}</span>
        </div>
        <div class="chain-node-stage">${escapeHtml(link.stage)}</div>
        <div style="font-size:13px;font-weight:600">${escapeHtml(link.action)}</div>
        <div class="muted" style="font-size:12px">${escapeHtml(link.asset_name || link.external_domain || link.src_ip || "-")}</div>
        <div class="mono muted" style="font-size:11px;margin-top:4px">${escapeHtml(link.timestamp)}</div>
      </div>
    `,
    )
    .join("");

  // Suspect Timeline
  renderSuspectTimeline();
}

function renderSuspectTimeline() {
  const c = state.activeCase;
  if (!c) return;
  const flaggedOnly = document.getElementById("timelineFlaggedOnly").checked;
  const events = (c.timeline_events || []).filter((e) =>
    flaggedOnly ? e.is_flagged : true,
  );
  const tlEl = document.getElementById("suspectTimeline");

  if (!events.length) {
    tlEl.innerHTML = `<div class="muted">No events match this filter.</div>`;
    return;
  }

  tlEl.innerHTML = events
    .map((ev) => {
      const target =
        ev.asset_name ||
        ev.external_domain ||
        ev.email_subject ||
        ev.url_or_path ||
        ev.src_ip ||
        "-";
      const reasons = [
        ...(ev.rule_triggers || []),
        ...(ev.ml_reasons || []),
        ...(ev.nlp_reasons || []),
      ];
      return `
        <div class="timeline-item ${ev.is_flagged ? "flagged" : ""}" data-inspect-event="${escapeHtml(ev.id)}">
          <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap">
            <div>
              <span class="badge badge-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)} (${Number(ev.composite_score).toFixed(2)})</span>
              <strong style="margin-left:6px">${escapeHtml(SOURCE_LABELS[ev.source_type] || ev.source_type)}</strong>
              <span class="muted">• ${escapeHtml(ev.action)}</span>
            </div>
            <span class="mono muted" style="font-size:12px">${escapeHtml(ev.timestamp)}</span>
          </div>
          <div style="font-size:13px;margin-top:4px">
            User: <strong>${escapeHtml(ev.employee)}</strong> | Target: <span class="mono">${escapeHtml(target)}</span>
          </div>
          ${reasons.length ? `<div class="muted" style="font-size:12px;margin-top:4px">${escapeHtml(reasons.join(" • "))}</div>` : ""}
        </div>
      `;
    })
    .join("");

  document.querySelectorAll("[data-inspect-event]").forEach((el) => {
    el.addEventListener("click", () => {
      const ev = (c.timeline_events || []).find(
        (x) => x.id === el.dataset.inspectEvent,
      );
      if (ev) openEventModal(ev);
    });
  });
}

/* ---------------- Part 4: Evidence Explorer & Modals ---------------- */

async function loadExplorer() {
  const params = new URLSearchParams();
  const search = document.getElementById("explorerSearch").value.trim();
  const source = document.getElementById("explorerSource").value;
  const severity = document.getElementById("explorerSeverity").value;
  const flaggedOnly = document.getElementById("explorerFlaggedOnly").checked;

  if (search) params.set("search", search);
  if (source !== "all") params.set("source_type", source);
  if (severity !== "all") params.set("severity", severity);
  if (flaggedOnly) params.set("flagged_only", "true");

  const data = await apiFetch(`/api/events?${params.toString()}`);
  state.explorerEvents = data.events || [];
  document.getElementById("explorerCountInfo").textContent =
    `Showing ${state.explorerEvents.length} of ${data.total} matching events`;

  const tbody = document.getElementById("explorerTableBody");
  if (!state.explorerEvents.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="muted">No normalized events found.</td></tr>`;
    return;
  }

  tbody.innerHTML = state.explorerEvents
    .map((ev) => {
      const target =
        ev.asset_name ||
        ev.external_domain ||
        ev.email_subject ||
        ev.url_or_path ||
        ev.src_ip ||
        "-";
      return `
        <tr class="clickable" data-explorer-id="${escapeHtml(ev.id)}">
          <td class="mono" style="font-size:12px">${escapeHtml(ev.timestamp)}</td>
          <td>${escapeHtml(SOURCE_LABELS[ev.source_type] || ev.source_type)}</td>
          <td><strong>${escapeHtml(ev.employee)}</strong></td>
          <td>
            <div class="mono" style="font-size:12px">${escapeHtml(ev.action)}</div>
            <div class="muted" style="font-size:12px">${escapeHtml(target)}</div>
          </td>
          <td class="mono">${Number(ev.rule_score).toFixed(2)}</td>
          <td class="mono">${Number(ev.ml_score).toFixed(2)}</td>
          <td class="mono">${Number(ev.nlp_score).toFixed(2)}</td>
          <td class="mono"><strong>${Number(ev.composite_score).toFixed(2)}</strong></td>
          <td><span class="badge badge-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-explorer-id]").forEach((row) => {
    row.addEventListener("click", () => {
      const ev = state.explorerEvents.find(
        (x) => x.id === row.dataset.explorerId,
      );
      if (ev) openEventModal(ev);
    });
  });
}

function openEventModal(ev) {
  const modal = document.getElementById("eventModal");
  const sevEl = document.getElementById("modalSeverity");
  sevEl.textContent = `${ev.severity} (${Number(ev.composite_score).toFixed(2)})`;
  sevEl.className = `badge badge-${ev.severity}`;
  document.getElementById("modalTitle").textContent =
    `${ev.employee} — ${ev.action}`;

  const rules =
    (ev.rule_triggers || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("") ||
    "<li class='muted'>None</li>";
  const ml =
    (ev.ml_reasons || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("") ||
    "<li class='muted'>Within baseline</li>";
  const nlp =
    (ev.nlp_reasons || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("") ||
    "<li class='muted'>No suspicious text markers</li>";
  const imp =
    (ev.impersonation_reasons || [])
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("") || "<li class='muted'>No impersonation signals</li>";

  document.getElementById("modalBody").innerHTML = `
    <div class="grid-two">
      <div>
        <div class="sub-heading">Normalized Entities</div>
        <div style="font-size:13px">
          <div><strong>Timestamp:</strong> <span class="mono">${escapeHtml(ev.timestamp)}</span></div>
          <div><strong>Source:</strong> ${escapeHtml(SOURCE_LABELS[ev.source_type] || ev.source_type)}</div>
          <div><strong>Employee:</strong> ${escapeHtml(ev.employee)}</div>
          <div><strong>Source IP:</strong> <span class="mono">${escapeHtml(ev.src_ip || "-")}</span></div>
          <div><strong>Device:</strong> <span class="mono">${escapeHtml(ev.device_id || "-")}</span></div>
          <div><strong>Asset:</strong> ${escapeHtml(ev.asset_name || "-")} (${escapeHtml(ev.asset_classification)})</div>
          <div><strong>External Domain:</strong> ${escapeHtml(ev.external_domain || "-")}</div>
          <div><strong>Bytes Transferred:</strong> ${formatBytes(ev.bytes_transferred)}</div>
        </div>
      </div>
      <div>
        <div class="sub-heading">Detection Engine Scores</div>
        <div style="font-size:13px">
          <div><strong>Rule Score:</strong> ${ev.rule_score}<ul>${rules}</ul></div>
          <div><strong>Impersonation Score:</strong> ${ev.impersonation_score || 0} (${escapeHtml(ev.impersonation_type || "NONE")})<ul>${imp}</ul></div>
          <div><strong>ML Behavioral Score:</strong> ${ev.ml_score}<ul>${ml}</ul></div>
          <div><strong>NLP Phishing/Leak Score:</strong> ${ev.nlp_score}<ul>${nlp}</ul></div>
        </div>
      </div>
    </div>
    ${ev.email_subject || ev.email_sender ? `<div><div class="sub-heading">Email Headers &amp; Content</div><div class="verify-box"><div><strong>From:</strong> <span class="mono">${escapeHtml(ev.email_sender || ev.employee)}</span> ${ev.email_display_name ? `(${escapeHtml(ev.email_display_name)})` : ""}</div><div><strong>Reply-To:</strong> <span class="mono">${escapeHtml(ev.email_reply_to || "-")}</span> | <strong>Auth:</strong> <span class="mono">${escapeHtml(ev.email_auth_results || "-")}</span></div><div style="margin-top:6px"><strong>${escapeHtml(ev.email_subject)}</strong></div><p style="margin:4px 0 0">${escapeHtml(ev.email_body)}</p></div></div>` : ""}
    <div>
      <div class="sub-heading">Raw Log Record</div>
      <pre class="code-pre">${escapeHtml(JSON.stringify(ev.raw || {}, null, 2))}</pre>
    </div>
  `;
  modal.classList.remove("hidden");
}

function triggerCaseDownload(format) {
  if (!state.activeCaseId) return;
  window.location.href = `/api/cases/${encodeURIComponent(state.activeCaseId)}/export?format=${format}`;
}

async function previewCaseReport() {
  if (!state.activeCaseId) return;
  try {
    const md = await apiFetch(
      `/api/cases/${encodeURIComponent(state.activeCaseId)}/export?format=md`,
    );
    document.getElementById("reportModalTitle").textContent =
      `${state.activeCaseId} — Case Report Preview (Markdown)`;
    document.getElementById("reportPreviewContent").textContent = md;
    document.getElementById("reportModal").classList.remove("hidden");
  } catch (err) {
    showToast(err.message, true);
  }
}

/* ---------------- Event Listeners ---------------- */

function bindEvents() {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.jump));
  });

  // KPI click shortcuts
  document.querySelectorAll(".kpi-card[data-kpi-action]").forEach((card) => {
    card.addEventListener("click", () => {
      const act = card.dataset.kpiAction;
      if (act === "cases") {
        switchView("cases");
        return;
      }
      if (act === "emails") {
        switchView("emails");
        return;
      }
      if (act === "flagged") {
        document.getElementById("explorerSource").value = "all";
        document.getElementById("explorerFlaggedOnly").checked = true;
      } else {
        document.getElementById("explorerSource").value = act;
        document.getElementById("explorerFlaggedOnly").checked = true;
      }
      switchView("explorer");
    });
  });

  // Email & Impersonation presets & analyzer
  document.querySelectorAll("[data-email-preset]").forEach((btn) => {
    btn.addEventListener("click", () =>
      applyEmailPreset(btn.dataset.emailPreset),
    );
  });
  document
    .getElementById("emailAnalyzerForm")
    .addEventListener("submit", submitEmailAnalyzer);

  // Mobile sidebar
  document.getElementById("menuToggleBtn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.add("open");
  });
  document.getElementById("closeSidebarBtn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.remove("open");
  });

  // Actions
  document
    .getElementById("loadSampleBtn")
    .addEventListener("click", loadDemoLogs);
  document
    .getElementById("mobileDemoBtn")
    .addEventListener("click", loadDemoLogs);
  document
    .getElementById("ingestSampleInlineBtn")
    .addEventListener("click", loadDemoLogs);
  document
    .getElementById("verifyIntegrityBtn")
    .addEventListener("click", verifyIntegrity);
  document
    .getElementById("verifyChainInlineBtn")
    .addEventListener("click", verifyIntegrity);

  document.getElementById("resetDbBtn").addEventListener("click", async () => {
    await apiFetch("/api/reset", { method: "POST" });
    showToast("Investigation workspace reset.");
    await refreshAll();
  });

  // Drag & drop upload
  const dropZone = document.getElementById("dropZone");
  const fileInput = document.getElementById("fileInput");
  dropZone.addEventListener("click", () => fileInput.click());
  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("dragover");
  });
  dropZone.addEventListener("dragleave", () =>
    dropZone.classList.remove("dragover"),
  );
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    setSelectedFiles(e.dataTransfer.files);
  });
  fileInput.addEventListener("change", (e) => setSelectedFiles(e.target.files));
  document
    .getElementById("uploadForm")
    .addEventListener("submit", uploadSelectedFiles);

  // Timeline & Explorer filters
  document
    .getElementById("timelineFlaggedOnly")
    .addEventListener("change", renderSuspectTimeline);
  [
    "explorerSearch",
    "explorerSource",
    "explorerSeverity",
    "explorerFlaggedOnly",
  ].forEach((id) => {
    const evType = id === "explorerSearch" ? "input" : "change";
    document.getElementById(id).addEventListener(evType, loadExplorer);
  });

  // Case Exports
  document
    .getElementById("previewReportBtn")
    .addEventListener("click", previewCaseReport);
  document
    .getElementById("exportJsonBtn")
    .addEventListener("click", () => triggerCaseDownload("json"));
  document
    .getElementById("exportMdBtn")
    .addEventListener("click", () => triggerCaseDownload("md"));
  document
    .getElementById("exportPdfBtn")
    .addEventListener("click", () => triggerCaseDownload("pdf"));

  // Modals
  document.getElementById("closeEventModal").addEventListener("click", () => {
    document.getElementById("eventModal").classList.add("hidden");
  });
  document
    .getElementById("eventModalBackdrop")
    .addEventListener("click", () => {
      document.getElementById("eventModal").classList.add("hidden");
    });
  document.getElementById("closeReportModal").addEventListener("click", () => {
    document.getElementById("reportModal").classList.add("hidden");
  });
  document
    .getElementById("reportModalBackdrop")
    .addEventListener("click", () => {
      document.getElementById("reportModal").classList.add("hidden");
    });
}

/* ---------------- Part 2.5: Email & Impersonation ---------------- */

async function loadEmailReport() {
  state.emailReport = await apiFetch("/api/emails/suspicious");
  renderEmailReport();
}

function renderEmailReport() {
  const { summary = {}, emails = [] } = state.emailReport || {};
  document.getElementById("emailKpiTotal").textContent =
    summary.total_emails || 0;
  document.getElementById("emailKpiImpersonation").textContent =
    summary.impersonation_attempts || 0;
  document.getElementById("emailKpiVipSpoof").textContent =
    summary.vip_spoofs || 0;
  document.getElementById("emailKpiAuthFail").textContent =
    summary.auth_failures || 0;
  document.getElementById("emailTableCount").textContent =
    `${emails.length} emails`;

  const tbody = document.getElementById("emailImpersonationBody");
  if (!emails.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="muted">No email logs ingested yet. Load demo logs or analyze an email above.</td></tr>`;
    return;
  }

  tbody.innerHTML = emails
    .map((ev) => {
      const impScore = Number(ev.impersonation_score || 0).toFixed(2);
      const impType = ev.impersonation_type || "NONE";
      const senderLabel = ev.email_sender || ev.employee || "-";
      const disp = ev.email_display_name
        ? `<div class="muted" style="font-size:11.5px">Display: ${escapeHtml(ev.email_display_name)}</div>`
        : "";
      return `
        <tr class="clickable" data-email-row-id="${escapeHtml(ev.id)}">
          <td class="mono" style="font-size:12px">${escapeHtml(ev.timestamp)}</td>
          <td>
            <div class="mono" style="font-size:12px">${escapeHtml(senderLabel)}</div>
            ${disp}
          </td>
          <td class="mono" style="font-size:12px">${escapeHtml(ev.email_reply_to || "-")}</td>
          <td class="mono" style="font-size:11.5px">${escapeHtml(ev.email_auth_results || "-")}</td>
          <td>
            <div><strong>${escapeHtml(ev.email_subject || "-")}</strong></div>
            <div class="muted" style="font-size:11.5px">To: ${escapeHtml(ev.email_recipients || "-")}</div>
          </td>
          <td><span class="badge ${impType === "NONE" ? "badge-LOW" : "badge-HIGH"}">${escapeHtml(impType)}</span></td>
          <td class="mono"><strong>${impScore}</strong></td>
          <td><span class="badge badge-${escapeHtml(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
        </tr>
      `;
    })
    .join("");

  tbody.querySelectorAll("tr[data-email-row-id]").forEach((row) => {
    row.addEventListener("click", () => {
      const ev = emails.find((x) => x.id === row.dataset.emailRowId);
      if (ev) openEventModal(ev);
    });
  });
}

function applyEmailPreset(key) {
  const p = EMAIL_PRESETS[key];
  if (!p) return;
  document.getElementById("eaSender").value = p.sender;
  document.getElementById("eaDisplayName").value = p.display_name;
  document.getElementById("eaReplyTo").value = p.reply_to;
  document.getElementById("eaAuth").value = p.auth_results;
  document.getElementById("eaRecipients").value = p.recipients;
  document.getElementById("eaAttachment").value = p.attachment;
  document.getElementById("eaSubject").value = p.subject;
  document.getElementById("eaBody").value = p.body;
}

async function submitEmailAnalyzer(e) {
  e.preventDefault();
  const attachmentVal = document.getElementById("eaAttachment").value.trim();
  const isUrl = /^https?:\/\//i.test(attachmentVal);

  const payload = {
    sender: document.getElementById("eaSender").value.trim(),
    display_name: document.getElementById("eaDisplayName").value.trim(),
    reply_to: document.getElementById("eaReplyTo").value.trim(),
    auth_results: document.getElementById("eaAuth").value.trim(),
    recipients: document.getElementById("eaRecipients").value.trim(),
    url: isUrl ? attachmentVal : "",
    attachment: isUrl ? "" : attachmentVal,
    subject: document.getElementById("eaSubject").value.trim(),
    body: document.getElementById("eaBody").value.trim(),
    save: document.getElementById("eaSaveToCase").checked,
  };

  try {
    const res = await apiFetch("/api/emails/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });

    const badge = document.getElementById("eaVerdictBadge");
    badge.textContent = `${res.verdict} (${res.impersonation_score})`;
    badge.className = `badge ${
      res.verdict === "IMPERSONATION_DETECTED"
        ? "badge-CRITICAL"
        : res.verdict === "SUSPICIOUS"
          ? "badge-HIGH"
          : "badge-LOW"
    }`;

    const checkEntries = [
      ["Unicode / Punycode Homoglyph", res.checks?.homoglyph],
      ["Lookalike / Typosquat Domain", res.checks?.lookalike_domain],
      ["Display Name / VIP Spoof", res.checks?.display_name_spoof],
      ["Reply-To Mismatch", res.checks?.reply_to_mismatch],
      ["SPF / DKIM / DMARC Auth", res.checks?.email_auth],
      ["BEC / Phishing Content & Links", res.checks?.content_and_links],
    ];

    const reasonsHtml = (res.impersonation_reasons || []).concat(
      res.nlp_reasons || [],
    );
    document.getElementById("eaResultContainer").innerHTML = `
      <div class="verify-box">
        <div><strong>Primary Classification:</strong> <span class="badge badge-purple">${escapeHtml(res.impersonation_type)}</span></div>
        <div style="margin-top:6px">
          <strong>Impersonation Score:</strong> <span class="mono">${res.impersonation_score}</span> |
          <strong>NLP Phishing Score:</strong> <span class="mono">${res.nlp_score}</span> |
          <strong>Combined Risk:</strong> <span class="mono">${res.combined_email_risk}</span>
        </div>
        <div class="muted" style="font-size:12px;margin-top:4px">
          Parsed Sender: <span class="mono">${escapeHtml(res.sender_address || "-")}</span> | Domain: <span class="mono">${escapeHtml(res.sender_domain || "-")}</span>
        </div>
      </div>

      <div class="check-grid">
        ${checkEntries
          .map(
            ([label, info]) => `
            <div class="check-card ${info?.flagged ? "flagged" : ""}">
              <div style="font-weight:700;margin-bottom:3px">${info?.flagged ? "⚠" : "✓"} ${escapeHtml(label)}</div>
              <div class="muted">${escapeHtml(info?.detail || "")}</div>
            </div>
          `,
          )
          .join("")}
      </div>

      ${
        reasonsHtml.length
          ? `<div><div class="sub-heading">Detected Indicators</div><ul style="margin:0;padding-left:18px;font-size:12.5px">${reasonsHtml
              .map((r) => `<li>${escapeHtml(r)}</li>`)
              .join("")}</ul></div>`
          : ""
      }
    `;

    if (res.saved_job) {
      showToast("Email ingested and correlated into active investigation!");
      await refreshAll();
    }
  } catch (err) {
    showToast(err.message, true);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();
  refreshAll();
});

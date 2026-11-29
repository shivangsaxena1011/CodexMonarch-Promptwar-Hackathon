/** Platform Investigator & Super Admin Portals: Cases, Evidence, Diff Comparator, Fraud Graph, Appeals, Tabbed Governance Console. */
import { apiFetch, confirmDialog, escapeHtml, openModal, paginateItems, renderEmptyState, renderPaginationBar, restoreSearchFocus, showToast } from "./api.js";
import { renderRelationshipGraph, statusBadge } from "./components.js";

export async function renderInvestigatorPortal(container, state = { q: "", status: "", page: 1 }) {
  const [cases, appeals, dups] = await Promise.all([
    apiFetch("/fraud/investigations"),
    apiFetch("/fraud/appeals"),
    apiFetch("/documents/duplicates"),
  ]);

  const filtered = cases.items.filter((c) => {
    const matchSt = !state.status || c.status === state.status;
    const term = state.q.trim().toLowerCase();
    const matchQ = !term || [c.report_uid, c.category, c.organization_name, c.suspected_domain].some((v) => String(v || "").toLowerCase().includes(term));
    return matchSt && matchQ;
  });
  const pg = paginateItems(filtered, state.page, 8);

  container.innerHTML = `
    <div class="page-header">
      <div><h1 class="page-title">Fraud Investigation Workbench</h1><p class="page-sub">Review SHA-256 evidence, compare suspicious documents, record accountable findings, and process appeals.</p></div>
    </div>

    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi"><div class="kpi-label">Total Cases</div><div class="kpi-value">${cases.items.length}</div></div>
      <div class="kpi"><div class="kpi-label">Open / Active</div><div class="kpi-value" style="color:var(--amber);">${cases.items.filter((c) => !["substantiated", "unsubstantiated", "dismissed", "closed"].includes(c.status)).length}</div></div>
      <div class="kpi"><div class="kpi-label">Substantiated</div><div class="kpi-value" style="color:var(--red);">${cases.items.filter((c) => c.status === "substantiated").length}</div></div>
      <div class="kpi"><div class="kpi-label">Open Appeals</div><div class="kpi-value">${appeals.items.filter((a) => a.status === "open").length}</div></div>
    </div>

    <div class="card">
      <div class="card-header">
        <h3 class="card-title">Investigation Cases (${filtered.length})</h3>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <input type="search" id="inv-search" placeholder="Search report UID, domain, org..." value="${escapeHtml(state.q)}" style="max-width:220px;" />
          <select id="inv-status-filter" style="max-width:170px;">
            <option value="">All Statuses</option>
            ${["initial_review", "under_investigation", "evidence_requested", "substantiated", "unsubstantiated", "dismissed", "appealed"].map((s) => `<option value="${s}" ${state.status === s ? "selected" : ""}>${s.replace(/_/g, " ").toUpperCase()}</option>`).join("")}
          </select>
        </div>
      </div>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Investigation cases">
        <table>
          <thead><tr><th>Case #</th><th>Report UID</th><th>Category</th><th>Target / Domain</th><th>Evidence</th><th>Priority</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            ${pg.items.map((c) => `
              <tr>
                <td class="mono">#${c.id}</td>
                <td class="mono">${escapeHtml(c.report_uid)}</td>
                <td>${escapeHtml(c.category.replace(/_/g, " "))}</td>
                <td>${escapeHtml(c.organization_name || c.suspected_domain || "—")}</td>
                <td class="mono">${c.evidence_count || 0} files</td>
                <td>${statusBadge(c.priority)}</td>
                <td>${statusBadge(c.status)}</td>
                <td><button type="button" class="btn btn-primary btn-sm open-case-btn" data-id="${c.id}">Investigate</button></td>
              </tr>
            `).join("") || `<tr><td colspan="8">${renderEmptyState({ title: "No investigation cases", description: "No cases match the current filter." })}</td></tr>`}
          </tbody>
        </table>
      </div>
      ${renderPaginationBar(pg, "inv-pg")}
    </div>

    <div class="card">
      <div class="card-header"><h3 class="card-title">Side-by-Side Document Diff Comparator</h3></div>
      <form id="doc-diff-form" style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:12px;">
        <select id="diff-doc-a" style="max-width:320px;">
          ${dups.items.filter((x) => x.document_id).map((x) => `<option value="${x.document_id}">Doc #${x.document_id} — ${escapeHtml(x.original_filename)} (${escapeHtml(x.offer_code)})</option>`).join("")}
        </select>
        <span>vs</span>
        <select id="diff-doc-b" style="max-width:320px;">
          ${dups.items.filter((x) => x.document_id).reverse().map((x) => `<option value="${x.document_id}">Doc #${x.document_id} — ${escapeHtml(x.original_filename)} (${escapeHtml(x.offer_code)})</option>`).join("")}
        </select>
        <button class="btn btn-secondary" type="submit">Compare Documents</button>
      </form>
      <div id="diff-output"></div>
    </div>

    <div class="card">
      <div class="card-header"><h3 class="card-title">Appeals Queue (${appeals.items.length})</h3></div>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Appeals queue">
        <table>
          <thead><tr><th>Appeal #</th><th>Report</th><th>Submitted By</th><th>Reason</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            ${appeals.items.map((a) => `
              <tr>
                <td class="mono">#${a.id}</td>
                <td class="mono">${escapeHtml(a.report_uid)}</td>
                <td>${escapeHtml(a.submitted_by_name)}</td>
                <td>${escapeHtml(a.reason)}</td>
                <td>${statusBadge(a.status)}</td>
                <td>
                  ${a.status === "open" ? `
                    <div style="display:flex;gap:6px;">
                      <button type="button" class="btn btn-primary btn-sm res-appeal-btn" data-id="${a.id}" data-st="upheld">Uphold</button>
                      <button type="button" class="btn btn-danger btn-sm res-appeal-btn" data-id="${a.id}" data-st="overturned">Overturn</button>
                    </div>
                  ` : "—"}
                </td>
              </tr>
            `).join("") || `<tr><td colspan="6">No appeals filed.</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  `;

  document.getElementById("inv-search").oninput = async (e) => {
    const pos = e.target.selectionStart;
    await renderInvestigatorPortal(container, { ...state, q: e.target.value, page: 1 });
    restoreSearchFocus("inv-search", pos);
  };
  document.getElementById("inv-status-filter").onchange = (e) => renderInvestigatorPortal(container, { ...state, status: e.target.value, page: 1 });
  const prev = document.getElementById("inv-pg-prev");
  const next = document.getElementById("inv-pg-next");
  if (prev) prev.onclick = () => renderInvestigatorPortal(container, { ...state, page: pg.page - 1 });
  if (next) next.onclick = () => renderInvestigatorPortal(container, { ...state, page: pg.page + 1 });

  container.querySelectorAll(".open-case-btn").forEach((b) => (b.onclick = () => openCaseModal(Number(b.dataset.id), () => renderInvestigatorPortal(container, state))));

  document.getElementById("doc-diff-form").onsubmit = async (e) => {
    e.preventDefault();
    const a = document.getElementById("diff-doc-a").value;
    const b = document.getElementById("diff-doc-b").value;
    if (!a || !b) return;
    try {
      const d = await apiFetch(`/documents/compare?doc_a=${a}&doc_b=${b}`);
      document.getElementById("diff-output").innerHTML = `
        <div class="grid-3" style="margin-bottom:12px;">
          <div class="kpi"><div class="kpi-label">Text Similarity</div><div class="kpi-value">${Math.round(d.text_similarity * 100)}%</div></div>
          <div class="kpi"><div class="kpi-label">Semantic Cosine</div><div class="kpi-value">${Math.round(d.semantic_similarity * 100)}%</div></div>
          <div class="kpi"><div class="kpi-label">Visual dHash Dist</div><div class="kpi-value">${d.visual_hamming_distance ?? "N/A"}</div></div>
        </div>
        <div class="table-wrap" style="margin-bottom:12px;">
          <table>
            <thead><tr><th>Field</th><th>${escapeHtml(d.doc_a.filename)}</th><th>${escapeHtml(d.doc_b.filename)}</th><th>Status</th></tr></thead>
            <tbody>
              ${d.field_comparisons.map((f) => `<tr style="${f.changed ? "background:var(--amber-soft);" : ""}"><td><strong>${escapeHtml(f.field)}</strong></td><td class="mono">${escapeHtml(f.doc_a || "—")}</td><td class="mono">${escapeHtml(f.doc_b || "—")}</td><td>${f.changed ? statusBadge("changed") : statusBadge("match")}</td></tr>`).join("")}
            </tbody>
          </table>
        </div>
        <div class="diff-box">${d.unified_diff.map((ln) => `<div class="${ln.startsWith("+") ? "diff-add" : ln.startsWith("-") ? "diff-del" : ""}">${escapeHtml(ln)}</div>`).join("") || "Identical extracted text."}</div>
      `;
    } catch (err) { showToast(err.message, "error"); }
  };

  container.querySelectorAll(".res-appeal-btn").forEach((b) => {
    b.onclick = async () => {
      const ok = await confirmDialog({
        title: `${b.dataset.st === "overturned" ? "Overturn" : "Uphold"} Appeal #${b.dataset.id}?`,
        message: `You are about to mark Appeal #${b.dataset.id} as ${b.dataset.st.toUpperCase()}.`,
        consequence: b.dataset.st === "overturned" ? "Overturning dismisses the associated investigation and retracts any published registry warning." : "Upholding confirms the original investigation decision.",
        confirmLabel: b.dataset.st === "overturned" ? "Overturn Decision" : "Uphold Decision",
        danger: b.dataset.st === "overturned",
      });
      if (!ok) return;
      try {
        await apiFetch(`/fraud/appeals/${b.dataset.id}/resolve`, {
          method: "POST",
          body: { status: b.dataset.st, resolution_notes: `Appeal ${b.dataset.st} after secondary review.` },
        });
        showToast(`Appeal ${b.dataset.st}.`);
        renderInvestigatorPortal(container, state);
      } catch (err) { showToast(err.message, "error"); }
    };
  });
}

async function openCaseModal(invId, onDone) {
  try {
    const data = await apiFetch(`/fraud/investigations/${invId}`);
    const inv = data.investigation;
    openModal(`Investigation #${inv.id} — ${inv.report_uid}`, `
      <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap;">${statusBadge(inv.status)} ${statusBadge(inv.priority)}</div>
      <p><strong>Category:</strong> ${escapeHtml(inv.category.replace(/_/g, " "))} | <strong>Domain:</strong> <code>${escapeHtml(inv.suspected_domain || "—")}</code></p>
      <p style="margin:8px 0;font-size:0.9rem;">${escapeHtml(inv.description)}</p>
      ${data.evidence?.length ? `<div style="margin:10px 0;"><strong>Evidence Items (${data.evidence.length}):</strong><ul style="padding-left:18px;font-size:0.8rem;">${data.evidence.map((e) => `<li><strong>${escapeHtml(e.evidence_uid)}</strong>: ${escapeHtml(e.original_filename)} <span class="mono">(SHA-256: ${escapeHtml(e.sha256_hash.slice(0, 16))}...)</span></li>`).join("")}</ul></div>` : ""}
      ${data.notes?.length ? `<div style="margin:10px 0;"><strong>Investigation Timeline:</strong><div class="timeline">${data.notes.map((n) => `<div class="timeline-item"><strong>[${escapeHtml(n.note_type)}]</strong> ${escapeHtml(n.author_name)}: ${escapeHtml(n.content)}</div>`).join("")}</div></div>` : ""}
      ${data.appeals?.length ? `<div style="margin:10px 0;"><strong>Appeals (${data.appeals.length}):</strong><ul style="padding-left:18px;font-size:0.82rem;">${data.appeals.map((a) => `<li>Appeal #${a.id} ${statusBadge(a.status)} — ${escapeHtml(a.reason)}</li>`).join("")}</ul></div>` : ""}

      <h4 style="margin-top:12px;">Add Investigation Note / Request Clarification</h4>
      <form id="case-note-form" style="display:flex;gap:8px;margin-top:6px;margin-bottom:14px;flex-wrap:wrap;">
        <select id="note-type" style="max-width:160px;"><option value="internal">Internal Note</option><option value="party_request">Request Evidence</option></select>
        <input type="text" id="note-content" placeholder="Add note..." required minlength="3" style="flex:1;min-width:180px;" />
        <button class="btn btn-secondary btn-sm" type="submit">Add</button>
      </form>

      <h4 style="margin-top:10px;">Record Formal Decision</h4>
      <form id="case-decision-form" style="margin-top:8px;">
        <div class="form-grid">
          <div class="form-group">
            <label>Outcome</label>
            <select id="dec-outcome">
              <option value="substantiated">Substantiated</option>
              <option value="unsubstantiated">Unsubstantiated</option>
              <option value="inconclusive">Inconclusive</option>
              <option value="dismissed">Dismissed</option>
            </select>
          </div>
          <div class="form-group">
            <label>Registry Entity Category</label>
            <select id="dec-ent-type">
              <option value="recruitment_domain">Recruitment Domain</option>
              <option value="company">Company</option>
              <option value="hr_professional">HR Professional</option>
              <option value="candidate">Candidate</option>
              <option value="recruitment_campaign">Recruitment Campaign</option>
            </select>
          </div>
        </div>
        <div class="form-group"><label>Evidence-Backed Reasoning</label><textarea id="dec-reason" required minlength="10"></textarea></div>
        <label class="checkbox-pill" style="margin-bottom:10px;"><input type="checkbox" id="dec-reg"/> Recommend for Restricted Trust & Risk Registry (requires Super Admin approval)</label>
        <button class="btn btn-primary" type="submit">Record Decision</button>
      </form>
    `, (close) => {
      document.getElementById("case-note-form").onsubmit = async (e) => {
        e.preventDefault();
        try {
          await apiFetch(`/fraud/investigations/${invId}/notes`, {
            method: "POST",
            body: { note_type: document.getElementById("note-type").value, content: document.getElementById("note-content").value },
          });
          showToast("Note added to investigation.");
          close();
          openCaseModal(invId, onDone);
        } catch (err) { showToast(err.message, "error"); }
      };

      document.getElementById("case-decision-form").onsubmit = async (e) => {
        e.preventDefault();
        try {
          await apiFetch(`/fraud/investigations/${invId}/decisions`, {
            method: "POST",
            body: {
              outcome: document.getElementById("dec-outcome").value,
              reasoning: document.getElementById("dec-reason").value,
              recommend_registry: document.getElementById("dec-reg").checked,
              registry_entity_type: document.getElementById("dec-ent-type").value,
            },
          });
          showToast("Investigation decision recorded.");
          close();
          onDone();
        } catch (err) { showToast(err.message, "error"); }
      };
    });
  } catch (err) { showToast(err.message, "error"); }
}

export async function renderFraudGraphPage(container) {
  const graph = await apiFetch("/fraud/graph");
  container.innerHTML = `
    <div class="page-header">
      <div><h1 class="page-title">Fraud Relationship Intelligence Graph</h1><p class="page-sub">Live database-backed graph linking organizations, domains, offers, SHA-256 fingerprints, and fraud reports.</p></div>
    </div>
    <div class="card"><div id="fraud-graph-canvas"></div></div>
  `;
  renderRelationshipGraph(document.getElementById("fraud-graph-canvas"), graph);
}

export async function renderSuperAdminPortal(container, activeTab = "registry") {
  const [overview, users, orgs, reg, secEvents, audits] = await Promise.all([
    apiFetch("/analytics/platform"),
    apiFetch("/security/users"),
    apiFetch("/organizations"),
    apiFetch("/registry"),
    apiFetch("/security/events"),
    apiFetch("/audit/events"),
  ]);

  const tabHtml = () => {
    if (activeTab === "registry") {
      return `
        <div class="card">
          <div class="card-header"><h3 class="card-title">Trust & Risk Registry Publication Approvals</h3></div>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Registry approvals">
            <table>
              <thead><tr><th>Entry</th><th>Category</th><th>Entity</th><th>Identifier</th><th>Visibility</th><th>Summary</th><th>Governance Action</th></tr></thead>
              <tbody>
                ${reg.items.map((r) => `
                  <tr>
                    <td class="mono">${escapeHtml(r.entry_uid)}</td>
                    <td>${statusBadge(r.entity_type)}</td>
                    <td>${escapeHtml(r.entity_name)}</td>
                    <td class="mono">${escapeHtml(r.entity_identifier)}</td>
                    <td>${statusBadge(r.visibility_status)}</td>
                    <td>${escapeHtml(r.summary.slice(0, 80))}</td>
                    <td style="display:flex;gap:6px;flex-wrap:wrap;">
                      <button type="button" class="btn btn-primary btn-sm reg-vis-btn" data-id="${r.id}" data-vis="published_warning">Publish</button>
                      <button type="button" class="btn btn-secondary btn-sm reg-vis-btn" data-id="${r.id}" data-vis="dismissed">Dismiss</button>
                      <button type="button" class="btn btn-secondary btn-sm reg-edit-btn" data-id="${r.id}" data-vis="${escapeHtml(r.visibility_status)}" data-sum="${escapeHtml(r.summary)}">Correct / History</button>
                    </td>
                  </tr>
                `).join("") || `<tr><td colspan="7">No registry entries.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }
    if (activeTab === "users") {
      return `
        <div class="card">
          <div class="card-header"><h3 class="card-title">User Management (${users.items.length})</h3></div>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Platform users">
            <table>
              <thead><tr><th>ID</th><th>Name</th><th>Email</th><th>Role</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                ${users.items.map((u) => `
                  <tr>
                    <td class="mono">#${u.id}</td>
                    <td>${escapeHtml(u.full_name)}</td>
                    <td class="mono">${escapeHtml(u.email)}</td>
                    <td>${statusBadge(u.role)}</td>
                    <td>${statusBadge(u.is_active ? "active" : "revoked")}</td>
                    <td>${u.role !== "super_admin" ? `<button type="button" class="btn btn-secondary btn-sm toggle-user-btn" data-id="${u.id}" data-active="${u.is_active}">${u.is_active ? "Deactivate" : "Reactivate"}</button>` : "Protected"}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }
    if (activeTab === "orgs") {
      return `
        <div class="card">
          <h3 class="card-title" style="margin-bottom:10px;">Organizations (${orgs.items.length})</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Organizations">
            <table>
              <thead><tr><th>Name</th><th>Domain</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                ${orgs.items.map((o) => `
                  <tr>
                    <td><strong>${escapeHtml(o.name)}</strong></td>
                    <td class="mono">${escapeHtml(o.email_domain)}</td>
                    <td>${statusBadge(o.verification_status)}</td>
                    <td>${o.verification_status !== "identity_confirmed" ? `<button type="button" class="btn btn-primary btn-sm org-confirm-btn" data-id="${o.id}">Confirm Identity</button>` : "Confirmed"}</td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }
    if (activeTab === "security") {
      return `
        <div class="card">
          <h3 class="card-title" style="margin-bottom:10px;">Security Events Monitor (${secEvents.items.length})</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Security events">
            <table>
              <thead><tr><th>Time</th><th>Event</th><th>Severity</th><th>User</th></tr></thead>
              <tbody>
                ${secEvents.items.slice(0, 30).map((s) => `
                  <tr>
                    <td class="mono">${escapeHtml(s.created_at)}</td>
                    <td>${escapeHtml(s.event_type)}</td>
                    <td>${statusBadge(s.severity)}</td>
                    <td class="mono">${escapeHtml(s.user_email || "anon")}</td>
                  </tr>
                `).join("") || `<tr><td colspan="4">No security events recorded.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }
    return `
      <div class="card">
        <h3 class="card-title" style="margin-bottom:10px;">Append-Only Audit Trail (${audits.items.length} recent)</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Audit trail">
          <table>
            <thead><tr><th>Time</th><th>Actor</th><th>Role</th><th>Action</th><th>Target</th><th>Result</th></tr></thead>
            <tbody>
              ${audits.items.slice(0, 30).map((a) => `
                <tr>
                  <td class="mono">${escapeHtml(a.created_at)}</td>
                  <td class="mono">${escapeHtml(a.actor_email || "system")}</td>
                  <td>${statusBadge(a.actor_role || "system")}</td>
                  <td><strong>${escapeHtml(a.action)}</strong></td>
                  <td class="mono">${escapeHtml(a.target_resource)} #${escapeHtml(a.target_id || "")}</td>
                  <td>${statusBadge(a.result)}</td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>
    `;
  };

  container.innerHTML = `
    <div class="page-header">
      <div><h1 class="page-title">Platform Governance & Security Centre</h1><p class="page-sub">Platform-wide oversight, user management, organization verification, Trust Registry approvals, and immutable audit monitoring.</p></div>
    </div>
    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi"><div class="kpi-label">Users</div><div class="kpi-value">${overview.total_users}</div></div>
      <div class="kpi"><div class="kpi-label">Organizations</div><div class="kpi-value">${overview.total_organizations}</div><div class="kpi-sub">${overview.verified_organizations} confirmed</div></div>
      <div class="kpi"><div class="kpi-label">Active Credentials</div><div class="kpi-value" style="color:var(--emerald);">${overview.active_credentials}</div></div>
      <div class="kpi"><div class="kpi-label">Open Investigations</div><div class="kpi-value" style="color:var(--amber);">${overview.open_investigations}</div></div>
    </div>

    <div class="tabs" role="tablist">
      <button type="button" class="tab-btn ${activeTab === "registry" ? "active" : ""}" data-tab="registry">Trust Registry (${reg.items.length})</button>
      <button type="button" class="tab-btn ${activeTab === "users" ? "active" : ""}" data-tab="users">Users (${users.items.length})</button>
      <button type="button" class="tab-btn ${activeTab === "orgs" ? "active" : ""}" data-tab="orgs">Organizations (${orgs.items.length})</button>
      <button type="button" class="tab-btn ${activeTab === "security" ? "active" : ""}" data-tab="security">Security Alerts (${secEvents.items.length})</button>
      <button type="button" class="tab-btn ${activeTab === "audit" ? "active" : ""}" data-tab="audit">Audit Log (${overview.audit_events_total})</button>
    </div>

    ${tabHtml()}
  `;

  container.querySelectorAll(".tab-btn").forEach((t) => {
    t.onclick = () => renderSuperAdminPortal(container, t.dataset.tab);
  });

  container.querySelectorAll(".reg-vis-btn").forEach((b) => {
    b.onclick = async () => {
      try {
        await apiFetch(`/registry/${b.dataset.id}/visibility`, { method: "POST", body: { visibility_status: b.dataset.vis } });
        showToast(`Registry entry updated to ${b.dataset.vis}.`);
        renderSuperAdminPortal(container, activeTab);
      } catch (err) { showToast(err.message, "error"); }
    };
  });

  container.querySelectorAll(".reg-edit-btn").forEach((b) => {
    b.onclick = async () => {
      try {
        const hist = await apiFetch(`/registry/${b.dataset.id}/history`);
        openModal(`Registry Entry #${b.dataset.id} — Correction & History`, `
          <form id="reg-correct-form" style="margin-bottom:14px;">
            <div class="form-group">
              <label>Visibility Status</label>
              <select id="rc-vis">
                ${["published_warning", "restricted", "appealed", "no_public_label", "dismissed"].map((v) => `<option value="${v}" ${b.dataset.vis === v ? "selected" : ""}>${v}</option>`).join("")}
              </select>
            </div>
            <div class="form-group"><label>Corrected Summary</label><textarea id="rc-sum" required>${escapeHtml(b.dataset.sum)}</textarea></div>
            <button class="btn btn-primary btn-sm" type="submit">Save Correction / Visibility</button>
          </form>
          <strong>Correction & Removal History (${hist.items.length}):</strong>
          <ul style="padding-left:18px;font-size:0.8rem;margin-top:6px;">
            ${hist.items.map((h) => `<li>${escapeHtml(h.created_at)} — <strong>${escapeHtml(h.action)}</strong> (${escapeHtml(h.actor_role || "system")}) ${escapeHtml(h.context_json || "")}</li>`).join("") || "<li>No changes recorded yet.</li>"}
          </ul>
        `, (close) => {
          document.getElementById("reg-correct-form").onsubmit = async (ev) => {
            ev.preventDefault();
            try {
              await apiFetch(`/registry/${b.dataset.id}/visibility`, {
                method: "POST",
                body: { visibility_status: document.getElementById("rc-vis").value, summary: document.getElementById("rc-sum").value },
              });
              showToast("Registry correction saved.");
              close();
              renderSuperAdminPortal(container, activeTab);
            } catch (err) { showToast(err.message, "error"); }
          };
        });
      } catch (err) { showToast(err.message, "error"); }
    };
  });

  container.querySelectorAll(".toggle-user-btn").forEach((b) => {
    b.onclick = async () => {
      const isAct = b.dataset.active === "1";
      if (isAct) {
        const ok = await confirmDialog({
          title: `Deactivate User #${b.dataset.id}?`,
          message: "Deactivating this user blocks them from signing in and accessing any workspace.",
          consequence: "Existing sessions will be rejected until reactivated by a Super Admin.",
          confirmLabel: "Deactivate User",
          danger: true,
        });
        if (!ok) return;
      }
      try {
        await apiFetch(`/security/users/${b.dataset.id}/toggle`, { method: "POST" });
        showToast("User status updated.");
        renderSuperAdminPortal(container, activeTab);
      } catch (err) { showToast(err.message, "error"); }
    };
  });

  container.querySelectorAll(".org-confirm-btn").forEach((b) => {
    b.onclick = async () => {
      try {
        await apiFetch(`/organizations/${b.dataset.id}/verify-status`, { method: "POST", body: { verification_status: "identity_confirmed", legal_reviewed: true } });
        showToast("Organization identity confirmed.");
        renderSuperAdminPortal(container, activeTab);
      } catch (err) { showToast(err.message, "error"); }
    };
  });
}

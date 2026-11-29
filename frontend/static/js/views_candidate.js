/** Candidate Portal Views: Dashboard, Upload, Multi-Offer Workspace + Lifecycle + Comparison, Wallet/QR, Compensation/Consent, Salary Intelligence, Fraud Reporting & Appeals, Profile & Security. */
import { apiFetch, confirmDialog, escapeHtml, formatFieldLabel, formatFieldList, formatMoney, openModal, paginateItems, renderEmptyState, renderPaginationBar, showToast } from "./api.js";
import { lifecycleBadge, renderBarChart, renderDonutBreakdown, showCredentialQrModal, statusBadge, verificationBadge } from "./components.js";

export async function renderCandidateDashboard(container, navigate) {
  const [me, stats, offers, reqs, notifs] = await Promise.all([
    apiFetch("/auth/me"),
    apiFetch("/analytics/candidate"),
    apiFetch("/offers"),
    apiFetch("/compensation/requests"),
    apiFetch("/auth/notifications"),
  ]);

  const pendingReqs = reqs.items.filter((r) => r.status === "pending");
  const verCounts = {
    verified: offers.items.filter((o) => o.overall_status === "verified").length,
    pending: offers.items.filter((o) => o.overall_status === "pending_issuer_verification").length,
    suspicious: offers.items.filter((o) => o.overall_status === "suspicious_review_required").length,
    rejected: offers.items.filter((o) => ["rejected", "revoked", "expired"].includes(o.overall_status)).length,
  };
  const lcCounts = {
    offered: offers.items.filter((o) => o.lifecycle_status === "offered").length,
    accepted: offers.items.filter((o) => o.lifecycle_status === "accepted").length,
    joined: offers.items.filter((o) => o.lifecycle_status === "joined").length,
    declined: offers.items.filter((o) => ["declined", "withdrawn"].includes(o.lifecycle_status)).length,
  };

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">Welcome, ${escapeHtml(me.full_name)}</h1>
        <p class="page-sub">Manage multiple offers, track verification & lifecycle statuses separately, and control HR compensation consent.</p>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button type="button" class="btn btn-primary" id="btn-go-upload">+ Upload Offer Letter</button>
        <button type="button" class="btn btn-secondary" id="btn-go-consent">Manage Consent</button>
      </div>
    </div>

    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi"><div class="kpi-label">Total Offers</div><div class="kpi-value">${stats.total_offers}</div></div>
      <div class="kpi"><div class="kpi-label">Verified by Issuer</div><div class="kpi-value" style="color:var(--emerald);">${stats.verified_offers}</div></div>
      <div class="kpi"><div class="kpi-label">Accepted Offers</div><div class="kpi-value" style="color:var(--blue);">${stats.accepted_offers}</div></div>
      <div class="kpi"><div class="kpi-label">Active Comp Consents</div><div class="kpi-value">${stats.active_consents}</div><div class="kpi-sub">${pendingReqs.length} pending requests</div></div>
    </div>

    <div class="grid-2">
      <div class="card">
        ${renderDonutBreakdown([
          { label: "Verified", value: verCounts.verified, color: "#059669" },
          { label: "Pending Verification", value: verCounts.pending, color: "#f59e0b" },
          { label: "Suspicious Review", value: verCounts.suspicious, color: "#dc2626" },
          { label: "Rejected / Revoked", value: verCounts.rejected, color: "#64748b" },
        ], "Verification Status Breakdown")}
      </div>
      <div class="card">
        ${renderDonutBreakdown([
          { label: "Offered", value: lcCounts.offered, color: "#2563eb" },
          { label: "Accepted", value: lcCounts.accepted, color: "#059669" },
          { label: "Joined", value: lcCounts.joined, color: "#4f46e5" },
          { label: "Declined / Withdrawn", value: lcCounts.declined, color: "#dc2626" },
        ], "Offer Lifecycle Breakdown")}
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="card-header"><h3 class="card-title">Pending Consent Requests (${pendingReqs.length})</h3><button type="button" class="btn btn-secondary btn-sm" id="btn-view-reqs">Review All</button></div>
        ${pendingReqs.slice(0, 3).map((r) => `
          <div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:10px;margin-bottom:8px;">
            <div style="display:flex;justify-content:space-between;"><strong>${escapeHtml(r.requester_org_name)}</strong> ${statusBadge(r.status)}</div>
            <p class="form-hint" style="margin-top:4px;">${escapeHtml(r.purpose)} · Fields: ${escapeHtml(formatFieldList(r.requested_fields))}</p>
          </div>
        `).join("") || `<p class="page-sub">No pending HR compensation requests.</p>`}
      </div>
      <div class="card">
        <div class="card-header"><h3 class="card-title">Recent Notifications</h3><button type="button" class="btn btn-secondary btn-sm" id="btn-view-notifs">Notification Centre</button></div>
        ${notifs.items.slice(0, 4).map((n) => `
          <div style="padding:7px 0;border-bottom:1px solid var(--border);font-size:0.84rem;">
            <div style="display:flex;justify-content:space-between;"><strong>${escapeHtml(n.title)}</strong> ${n.is_read ? "" : statusBadge("unread")}</div>
            <div class="form-hint">${escapeHtml(n.message)}</div>
          </div>
        `).join("") || `<p class="page-sub">No notifications yet.</p>`}
      </div>
    </div>

    <div class="card">
      <div class="card-header"><h3 class="card-title">Recent Offers</h3><button type="button" class="btn btn-secondary btn-sm" id="btn-all-offers">Open My Offers & Compare</button></div>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Recent offers">
        <table>
          <thead><tr><th>Offer Code</th><th>Company</th><th>Designation</th><th>Annual CTC</th><th>Verification</th><th>Lifecycle</th><th>Actions</th></tr></thead>
          <tbody>
            ${offers.items.slice(0, 6).map((o) => `
              <tr>
                <td class="mono" style="white-space:nowrap;">${escapeHtml(o.offer_code)}</td>
                <td><strong>${escapeHtml(o.company_name)}</strong></td>
                <td>${escapeHtml(o.designation)}</td>
                <td class="mono" style="white-space:nowrap;">${escapeHtml(formatMoney(o.annual_ctc))}</td>
                <td>${verificationBadge(o.overall_status)}</td>
                <td>${lifecycleBadge(o.lifecycle_status)}</td>
                <td>
                  <div class="row-actions">
                    <button type="button" class="btn btn-secondary btn-sm view-offer-btn" data-id="${o.id}">Inspect</button>
                    ${o.credential_uid ? `<button type="button" class="btn btn-primary btn-sm qr-btn" data-uid="${escapeHtml(o.credential_uid)}">QR</button>` : ""}
                  </div>
                </td>
              </tr>
            `).join("") || `<tr><td colspan="7">${renderEmptyState({ title: "No offers uploaded yet", description: "Upload your first offer letter PDF or image to run verification checks." })}</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  `;
  document.getElementById("btn-go-upload").onclick = () => navigate("/candidate/upload");
  document.getElementById("btn-go-consent").onclick = () => navigate("/candidate/compensation");
  document.getElementById("btn-view-reqs").onclick = () => navigate("/candidate/compensation");
  document.getElementById("btn-view-notifs").onclick = () => navigate("/security");
  document.getElementById("btn-all-offers").onclick = () => navigate("/candidate/offers");
  container.querySelectorAll(".view-offer-btn").forEach((b) => (b.onclick = () => openOfferDetailModal(Number(b.dataset.id))));
  container.querySelectorAll(".qr-btn").forEach((b) => (b.onclick = () => showCredentialQrModal(b.dataset.uid)));
}

export async function renderCandidateUpload(container) {
  const orgs = await apiFetch("/organizations");
  container.innerHTML = `
    <div class="page-header">
      <div><h1 class="page-title">Upload & Analyze Offer Letter</h1><p class="page-sub">PDF, PNG, or JPG/JPEG (max 10 MB). Runs security scanning, OCR/text extraction, 6-layer duplicate checks, and anomaly detection.</p></div>
    </div>
    <div class="card">
      <form id="upload-offer-form">
        <div class="upload-dropzone" id="upload-dropzone">
          <div style="font-weight:700;margin-bottom:4px;">Drop your offer letter here, or browse</div>
          <p class="form-hint" style="margin-bottom:12px;">Supported formats: PDF, PNG, JPG/JPEG · Maximum size: 10 MB</p>
          <input type="file" id="offer-file-input" accept=".pdf,.png,.jpg,.jpeg" required style="max-width:340px;margin:0 auto;" />
        </div>
        <button class="btn btn-primary" type="submit" id="upload-submit-btn">Upload & Run Document Intelligence</button>
      </form>
    </div>
    <div id="upload-analysis-output"></div>
  `;

  const dz = document.getElementById("upload-dropzone");
  const fi = document.getElementById("offer-file-input");
  dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("dragover"); };
  dz.ondragleave = () => dz.classList.remove("dragover");
  dz.ondrop = (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer?.files?.length) fi.files = e.dataTransfer.files;
  };

  document.getElementById("upload-offer-form").onsubmit = async (e) => {
    e.preventDefault();
    const fileInput = document.getElementById("offer-file-input");
    if (!fileInput.files.length) return;
    const btn = document.getElementById("upload-submit-btn");
    btn.disabled = true;
    btn.textContent = "Analyzing Document...";
    try {
      const fd = new FormData();
      fd.append("file", fileInput.files[0]);
      const res = await apiFetch("/offers/upload", { method: "POST", body: fd });
      showToast("Document processed! Review extracted fields and request issuer verification.");

      const fmap = Object.fromEntries(res.extracted_fields.map((f) => [f.field_name, f]));
      document.getElementById("upload-analysis-output").innerHTML = `
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Document Intelligence Results — ${escapeHtml(res.offer_code)}</h3>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">${verificationBadge(res.overall_status)} ${lifecycleBadge(res.lifecycle_status)}</div>
          </div>
          <div class="banner banner-blue">
            <strong>Proof over PDFs:</strong> OCR extraction alone never marks an offer Verified. Confirm fields below and request independent issuer attestation.
          </div>
          <div class="grid-4" style="margin-bottom:14px;">
            <div class="kpi"><div class="kpi-label">Integrity</div><div style="margin-top:6px;">${statusBadge(res.document_integrity_status)}</div></div>
            <div class="kpi"><div class="kpi-label">Digital Signature</div><div style="margin-top:6px;">${statusBadge(res.digital_signature_status)}</div></div>
            <div class="kpi"><div class="kpi-label">Duplicate Engine</div><div style="margin-top:6px;">${statusBadge(res.duplicate_detection_status)}</div></div>
            <div class="kpi"><div class="kpi-label">Avg Confidence</div><div class="kpi-value" style="font-size:1.3rem;">${Math.round(res.field_confidence_avg * 100)}%</div></div>
          </div>
          ${res.anomalies.length ? `<div class="banner banner-amber"><strong>Anomalies (${res.anomalies.length}):</strong><ul style="padding-left:18px;margin-top:4px;">${res.anomalies.map((a) => `<li>${escapeHtml(a.message)}</li>`).join("")}</ul></div>` : ""}
          ${res.duplicate_matches.length ? `<div class="banner banner-red"><strong>Duplicate / Similarity Signals:</strong><ul style="padding-left:18px;margin-top:4px;">${res.duplicate_matches.map((m) => `<li>${statusBadge(m.classification)} vs <strong>${escapeHtml(m.matched_filename)}</strong> — ${escapeHtml(m.signals.join(" | "))}</li>`).join("")}</ul></div>` : ""}
          ${res.verification_explanation ? renderExplanationBox(res.verification_explanation) : ""}

          <h4 style="margin:14px 0 10px;">Confirm or Correct Extracted Fields</h4>
          <form id="confirm-fields-form" class="form-grid">
            ${["company_name", "candidate_name", "designation", "department", "work_location", "offer_code", "issue_date", "joining_date", "annual_ctc", "base_salary", "variable_comp", "joining_bonus"].map((k) => `
              <div class="form-group">
                <label for="cf-${k}">${escapeHtml(k.replace(/_/g, " "))} (${Math.round((fmap[k]?.confidence || 0) * 100)}%)</label>
                <input id="cf-${k}" type="text" name="${k}" value="${escapeHtml(fmap[k]?.extracted_value || "")}" />
              </div>
            `).join("")}
            <div style="grid-column:1/-1;display:flex;gap:12px;align-items:center;flex-wrap:wrap;">
              <button class="btn btn-primary" type="submit">Save Confirmed Fields</button>
              <select id="verify-org-select" aria-label="Select organization for issuer verification" style="max-width:280px;">
                <option value="">Select Organization to Request Verification...</option>
                ${orgs.items.map((o) => `<option value="${o.id}">${escapeHtml(o.name)} (${escapeHtml(o.email_domain)})</option>`).join("")}
              </select>
              <button type="button" class="btn btn-secondary" id="req-issuer-verify-btn">Request Issuer Verification</button>
            </div>
          </form>
        </div>
      `;

      document.getElementById("confirm-fields-form").onsubmit = async (ev) => {
        ev.preventDefault();
        const body = Object.fromEntries(new FormData(ev.target).entries());
        try {
          await apiFetch(`/offers/${res.offer_id}/fields`, { method: "PUT", body });
          showToast("Confirmed fields saved as a new offer version.");
        } catch (err) { showToast(err.message, "error"); }
      };

      document.getElementById("req-issuer-verify-btn").onclick = async () => {
        const oid = document.getElementById("verify-org-select").value;
        try {
          await apiFetch(`/offers/${res.offer_id}/verify`, { method: "POST", body: { organization_id: oid ? Number(oid) : null } });
          showToast("Verification request sent to organization HR inbox!");
        } catch (err) { showToast(err.message, "error"); }
      };
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Upload & Run Document Intelligence";
    }
  };
}

export async function renderCandidateOffers(container, query = { page: 1 }) {
  const qs = new URLSearchParams();
  if (query.q) qs.set("q", query.q);
  if (query.status_filter) qs.set("status_filter", query.status_filter);
  if (query.lifecycle_filter) qs.set("lifecycle_filter", query.lifecycle_filter);
  if (query.sort_by) qs.set("sort_by", query.sort_by);
  const data = await apiFetch(`/offers${qs.toString() ? "?" + qs.toString() : ""}`);
  const pg = paginateItems(data.items, query.page || 1, 8);

  container.innerHTML = `
    <div class="page-header">
      <div><h1 class="page-title">My Offers — Multi-Offer Management & Comparison</h1><p class="page-sub">Filter, sort, update offer lifecycle statuses, and compare multiple offers side by side.</p></div>
      <button type="button" class="btn btn-primary" id="compare-selected-btn">Compare Selected Offers</button>
    </div>

    <div class="card">
      <form id="offer-filter-form" style="display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
        <input type="search" id="of-q" placeholder="Search company, role, code..." value="${escapeHtml(query.q || "")}" style="max-width:240px;" />
        <select id="of-ver" style="max-width:200px;">
          <option value="">All Verification Statuses</option>
          <option value="verified" ${query.status_filter === "verified" ? "selected" : ""}>Verified</option>
          <option value="pending_issuer_verification" ${query.status_filter === "pending_issuer_verification" ? "selected" : ""}>Pending Verification</option>
          <option value="suspicious_review_required" ${query.status_filter === "suspicious_review_required" ? "selected" : ""}>Suspicious</option>
          <option value="rejected" ${query.status_filter === "rejected" ? "selected" : ""}>Rejected</option>
          <option value="expired" ${query.status_filter === "expired" ? "selected" : ""}>Expired</option>
          <option value="revoked" ${query.status_filter === "revoked" ? "selected" : ""}>Revoked</option>
        </select>
        <select id="of-life" style="max-width:180px;">
          <option value="">All Lifecycle Statuses</option>
          ${["offered", "accepted", "declined", "withdrawn", "joined"].map((st) => `<option value="${st}" ${query.lifecycle_filter === st ? "selected" : ""}>${st.toUpperCase()}</option>`).join("")}
        </select>
        <select id="of-sort" style="max-width:180px;">
          <option value="">Newest First</option>
          <option value="ctc_desc" ${query.sort_by === "ctc_desc" ? "selected" : ""}>Highest CTC</option>
          <option value="ctc_asc" ${query.sort_by === "ctc_asc" ? "selected" : ""}>Lowest CTC</option>
          <option value="joining_date" ${query.sort_by === "joining_date" ? "selected" : ""}>Earliest Joining Date</option>
        </select>
        <button class="btn btn-secondary" type="submit">Apply</button>
      </form>
    </div>

    <div class="card">
      <div class="table-wrap" tabindex="0" role="region" aria-label="My offers table">
        <table>
          <thead><tr><th>Cmp</th><th>Company & Offer</th><th>Designation</th><th>Annual CTC (Fixed / Var / Bonus)</th><th>Location & Joining</th><th>Verification</th><th>Lifecycle</th><th>Actions</th></tr></thead>
          <tbody>
            ${pg.items.map((o) => `
              <tr>
                <td><input type="checkbox" class="cmp-check" value="${o.id}" aria-label="Select ${escapeHtml(o.offer_code)} for comparison" ${o.overall_status === "verified" ? "checked" : ""}/></td>
                <td><strong>${escapeHtml(o.company_name)}</strong><div class="mono" style="font-size:0.75rem;color:var(--text-muted);white-space:nowrap;">${escapeHtml(o.offer_code)}</div></td>
                <td>${escapeHtml(o.designation)}</td>
                <td class="mono" style="white-space:nowrap;">${escapeHtml(formatMoney(o.annual_ctc))}<div style="font-size:0.72rem;color:var(--text-muted);">F:${escapeHtml(formatMoney(o.base_salary))} · V:${escapeHtml(formatMoney(o.variable_comp))} · B:${escapeHtml(formatMoney(o.joining_bonus))}</div></td>
                <td>${escapeHtml(o.work_location || "—")}<div class="mono" style="font-size:0.74rem;color:var(--text-muted);white-space:nowrap;">${escapeHtml(o.joining_date || "—")}</div></td>
                <td>${verificationBadge(o.overall_status)}</td>
                <td>${lifecycleBadge(o.lifecycle_status)}</td>
                <td>
                  <div class="row-actions">
                    <button type="button" class="btn btn-secondary btn-sm inspect-btn" data-id="${o.id}">Details</button>
                    <details class="action-menu">
                      <summary aria-label="More actions for ${escapeHtml(o.offer_code)}">⋯</summary>
                      <div class="action-menu-list">
                        <button type="button" class="action-menu-item lifecycle-btn" data-id="${o.id}" data-code="${escapeHtml(o.offer_code)}">Update Lifecycle</button>
                        <a class="action-menu-item" href="/api/v1/offers/${o.id}/download-pdf" target="_blank" rel="noopener">Download PDF</a>
                        ${o.credential_uid ? `<button type="button" class="action-menu-item qr-btn" data-uid="${escapeHtml(o.credential_uid)}">View QR Credential</button>` : ""}
                      </div>
                    </details>
                  </div>
                </td>
              </tr>
            `).join("") || `<tr><td colspan="8">${renderEmptyState({ title: "No offers match your filter", description: "Adjust search filters or upload a new offer letter." })}</td></tr>`}
          </tbody>
        </table>
      </div>
      ${renderPaginationBar(pg, "cand-of")}
    </div>

    <div id="multi-offer-comparison-area"></div>
  `;

  const prev = document.getElementById("cand-of-prev");
  const next = document.getElementById("cand-of-next");
  if (prev) prev.onclick = () => renderCandidateOffers(container, { ...query, page: pg.page - 1 });
  if (next) next.onclick = () => renderCandidateOffers(container, { ...query, page: pg.page + 1 });

  document.getElementById("offer-filter-form").onsubmit = (e) => {
    e.preventDefault();
    renderCandidateOffers(container, {
      q: document.getElementById("of-q").value,
      status_filter: document.getElementById("of-ver").value,
      lifecycle_filter: document.getElementById("of-life").value,
      sort_by: document.getElementById("of-sort").value,
      page: 1,
    });
  };

  document.getElementById("compare-selected-btn").onclick = () => {
    const ids = [...container.querySelectorAll(".cmp-check:checked")].map((c) => Number(c.value));
    const chosen = data.items.filter((o) => ids.includes(o.id));
    if (chosen.length < 2) {
      showToast("Select at least 2 offers to compare side by side.", "error");
      return;
    }
    const rows = [
      ["Data Trust Level", (o) => o.is_issuer_verified ? statusBadge("Issuer Verified") : statusBadge("Candidate Entered / Unverified")],
      ["Verification Status", (o) => verificationBadge(o.overall_status)],
      ["Lifecycle Status", (o) => lifecycleBadge(o.lifecycle_status)],
      ["Designation", (o) => escapeHtml(o.designation)],
      ["Total Annual CTC", (o) => `<strong class="mono">${escapeHtml(formatMoney(o.annual_ctc))}</strong>`],
      ["Fixed / Base Salary", (o) => `<span class="mono">${escapeHtml(formatMoney(o.base_salary))}</span>`],
      ["Variable Compensation", (o) => `<span class="mono">${escapeHtml(formatMoney(o.variable_comp))}</span>`],
      ["Joining Bonus", (o) => `<span class="mono">${escapeHtml(formatMoney(o.joining_bonus))}</span>`],
      ["Work Location", (o) => escapeHtml(o.work_location || "—")],
      ["Joining Date", (o) => `<span class="mono">${escapeHtml(o.joining_date || "—")}</span>`],
    ];
    document.getElementById("multi-offer-comparison-area").innerHTML = `
      <div class="card">
        <div class="card-header"><h3 class="card-title">Side-by-Side Offer Comparison (${chosen.length} offers)</h3></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Offer comparison table">
          <table>
            <thead><tr><th>Attribute</th>${chosen.map((o) => `<th>${escapeHtml(o.company_name)}<br/><span class="mono">${escapeHtml(o.offer_code)}</span></th>`).join("")}</tr></thead>
            <tbody>${rows.map(([label, fn]) => `<tr><th>${label}</th>${chosen.map((o) => `<td>${fn(o)}</td>`).join("")}</tr>`).join("")}</tbody>
          </table>
        </div>
      </div>
    `;
  };

  container.querySelectorAll(".inspect-btn").forEach((b) => (b.onclick = () => openOfferDetailModal(Number(b.dataset.id))));
  container.querySelectorAll(".qr-btn").forEach((b) => (b.onclick = () => showCredentialQrModal(b.dataset.uid)));
  container.querySelectorAll(".lifecycle-btn").forEach((b) => {
    b.onclick = () => {
      openModal(`Update Offer Lifecycle — ${b.dataset.code}`, `
        <form id="lc-update-form">
          <div class="form-group">
            <label>New Lifecycle Status (Separate from Verification Status)</label>
            <select id="lc-new-status">
              <option value="accepted">Accepted</option>
              <option value="declined">Declined</option>
              <option value="joined">Joined</option>
              <option value="offered">Offered</option>
            </select>
          </div>
          <div class="form-group"><label>Reason</label><input type="text" id="lc-reason" value="Candidate confirmed decision" required minlength="3"/></div>
          <button class="btn btn-primary" type="submit">Update Lifecycle Status</button>
        </form>
      `, (close) => {
        document.getElementById("lc-update-form").onsubmit = async (ev) => {
          ev.preventDefault();
          try {
            await apiFetch(`/offers/${b.dataset.id}/lifecycle`, {
              method: "POST",
              body: { new_status: document.getElementById("lc-new-status").value, reason: document.getElementById("lc-reason").value },
            });
            showToast("Offer lifecycle updated & recorded in history!");
            close();
            renderCandidateOffers(container, query);
          } catch (err) { showToast(err.message, "error"); }
        };
      });
    };
  });
}

function renderExplanationBox(exp) {
  if (!exp) return "";
  return `
    <div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;margin:12px 0;background:var(--surface-subtle);">
      <div style="font-weight:700;font-size:0.88rem;margin-bottom:4px;">Verification Explanation</div>
      <p class="form-hint" style="margin-bottom:8px;color:var(--text-secondary);"><strong>Status Reason:</strong> ${escapeHtml(exp.status_reason)}</p>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px;font-size:0.79rem;">
        <div><strong>Checked:</strong><ul style="padding-left:16px;margin-top:4px;">${(exp.what_was_checked || []).map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul></div>
        <div><strong>Matched:</strong><ul style="padding-left:16px;margin-top:4px;">${(exp.matched || []).map((x) => `<li>${escapeHtml(x)}</li>`).join("") || "<li>None yet</li>"}</ul></div>
        <div><strong>Did Not Match:</strong><ul style="padding-left:16px;margin-top:4px;">${(exp.did_not_match || []).map((x) => `<li style="color:var(--red);">${escapeHtml(x)}</li>`).join("") || "<li>No mismatches</li>"}</ul></div>
        <div><strong>Unverified:</strong><ul style="padding-left:16px;margin-top:4px;">${(exp.unverified || []).map((x) => `<li>${escapeHtml(x)}</li>`).join("") || "<li>All checks verified</li>"}</ul></div>
      </div>
    </div>
  `;
}

export async function openOfferDetailModal(offerId) {
  try {
    const d = await apiFetch(`/offers/${offerId}`);
    const o = d.offer;
    const chk = d.latest_check;
    openModal(`Offer Record — ${o.offer_code}`, `
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px;">
        ${verificationBadge(o.overall_status)}
        ${lifecycleBadge(o.lifecycle_status)}
        <span class="mono" style="color:var(--text-muted);">Version ${o.current_version}</span>
      </div>
      <div class="table-wrap" style="margin-bottom:12px;">
        <table>
          <tr><th>Company</th><td><strong>${escapeHtml(o.company_name)}</strong></td></tr>
          <tr><th>Candidate</th><td>${escapeHtml(o.candidate_name)} <span class="mono">(${escapeHtml(o.candidate_email || "Protected")})</span></td></tr>
          <tr><th>Designation</th><td>${escapeHtml(o.designation)} · ${escapeHtml(o.department || "General")}</td></tr>
          <tr><th>Work Location</th><td>${escapeHtml(o.work_location || "—")}</td></tr>
          <tr><th>Annual CTC</th><td class="mono"><strong>${escapeHtml(formatMoney(o.annual_ctc))}</strong></td></tr>
          <tr><th>Base / Variable / Bonus</th><td class="mono">${escapeHtml(formatMoney(o.base_salary))} / ${escapeHtml(formatMoney(o.variable_comp))} / ${escapeHtml(formatMoney(o.joining_bonus))}</td></tr>
          <tr><th>Issue / Joining Date</th><td class="mono">${escapeHtml(o.issue_date || "—")} → ${escapeHtml(o.joining_date || "—")}</td></tr>
          <tr><th>Signatory</th><td>${escapeHtml(o.signatory_name || "—")} (${escapeHtml(o.signatory_designation || "—")})</td></tr>
        </table>
      </div>
      ${chk ? `
        <div style="margin-bottom:12px;">
          <strong style="font-size:0.86rem;">Verification Checks:</strong>
          <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px;">
            ${statusBadge("Integrity: " + chk.document_integrity_status)}
            ${statusBadge("Sig: " + chk.digital_signature_status)}
            ${statusBadge("Issuer: " + chk.issuer_confirmation_status)}
            ${statusBadge("Dup: " + chk.duplicate_detection_status)}
          </div>
        </div>
      ` : ""}
      ${d.verification_explanation ? renderExplanationBox(d.verification_explanation) : ""}
      ${d.status_history?.length ? `
        <div style="margin-top:12px;">
          <strong style="font-size:0.86rem;">Activity & Status Timeline:</strong>
          <div class="timeline">
            ${d.status_history.map((h) => `<div class="timeline-item">[${escapeHtml(h.status_type)}] <code>${escapeHtml(h.previous_status)}</code> → <strong>${escapeHtml(h.new_status)}</strong> by ${escapeHtml(h.updated_by_name)} (${escapeHtml(h.created_at.slice(0, 16))}) — ${escapeHtml(h.reason || "")}</div>`).join("")}
          </div>
        </div>
      ` : ""}
      <div style="margin-top:14px;display:flex;gap:8px;flex-wrap:wrap;">
        <a class="btn btn-primary btn-sm" href="/api/v1/offers/${o.id}/download-pdf" target="_blank" rel="noopener">Download Offer PDF</a>
        ${d.credentials?.[0]?.credential_uid ? `<button type="button" class="btn btn-secondary btn-sm" id="modal-qr-open-btn">View Credential QR</button>` : ""}
      </div>
    `, () => {
      const qbtn = document.getElementById("modal-qr-open-btn");
      if (qbtn && d.credentials?.[0]?.credential_uid) {
        qbtn.onclick = () => showCredentialQrModal(d.credentials[0].credential_uid);
      }
    });
  } catch (err) {
    showToast(err.message, "error");
  }
}

export async function renderCandidateWallet(container) {
  const creds = await apiFetch("/credentials");
  container.innerHTML = `
    <div class="page-header"><div><h1 class="page-title">Verified Offer Wallet</h1><p class="page-sub">Portable Ed25519 cryptographically signed offer credentials with privacy-preserving QR codes.</p></div></div>
    <div class="grid-2">
      ${creds.items.map((c) => `
        <div class="card">
          <div class="card-header">
            <div><strong>${escapeHtml(c.company_name)}</strong><div class="form-hint">${escapeHtml(c.designation)} (${escapeHtml(c.offer_code)})</div></div>
            ${statusBadge(c.credential_status)}
          </div>
          <p class="mono" style="font-size:0.8rem;margin-bottom:10px;">UID: ${escapeHtml(c.credential_uid)}<br/>Issuer DID: ${escapeHtml(c.issuer_did)}<br/>Expires: ${escapeHtml(c.expires_at)}</p>
          <button type="button" class="btn btn-primary btn-sm wallet-qr-btn" data-uid="${escapeHtml(c.credential_uid)}">Show Verification QR</button>
        </div>
      `).join("") || `<div class="card" style="grid-column:1/-1;">${renderEmptyState({ title: "No signed credentials yet", description: "Once an issuer confirms your offer, your Ed25519 credential appears here." })}</div>`}
    </div>
  `;
  container.querySelectorAll(".wallet-qr-btn").forEach((b) => (b.onclick = () => showCredentialQrModal(b.dataset.uid)));
}

export async function renderCandidateCompensation(container, activeTab = "requests") {
  const [me, offers, reqs, consents, history] = await Promise.all([
    apiFetch("/auth/me"), apiFetch("/offers"), apiFetch("/compensation/requests"), apiFetch("/compensation/consents"), apiFetch("/compensation/access-history"),
  ]);
  const instInfo = (me.institutions || [])[0];
  const allFields = [
    ["has_other_offer", "Whether another offer exists"],
    ["company_name", "Company identity"],
    ["designation", "Designation"],
    ["annual_ctc", "Total CTC"],
    ["base_salary", "Fixed / Base compensation"],
    ["variable_comp", "Variable compensation"],
    ["joining_bonus", "Joining bonus"],
    ["lifecycle_status", "Offer lifecycle status"],
    ["joining_date", "Joining date"],
  ];

  const renderTabBody = () => {
    if (activeTab === "grants") {
      return `
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px;">Active & Past Consent Grants (${consents.items.length})</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Consent grants">
            <table>
              <thead><tr><th>ID</th><th>Offer</th><th>Recipient</th><th>Allowed Fields</th><th>Mode / Expires</th><th>Status</th><th>Action</th></tr></thead>
              <tbody>
                ${consents.items.map((g) => `
                  <tr>
                    <td class="mono">#${g.id}</td>
                    <td class="mono" style="white-space:nowrap;">${escapeHtml(g.offer_code)}</td>
                    <td>${escapeHtml(g.recipient_email)}</td>
                    <td>${escapeHtml(formatFieldList(g.allowed_fields))}</td>
                    <td class="mono" style="white-space:nowrap;">${escapeHtml(g.access_mode)} · ${escapeHtml(g.expires_at.slice(0, 10))}</td>
                    <td>${statusBadge(g.status)}</td>
                    <td>${g.status === "active" ? `<button type="button" class="btn btn-danger btn-sm revoke-consent-btn" data-id="${g.id}">Revoke</button>` : "—"}</td>
                  </tr>
                `).join("") || `<tr><td colspan="7">${renderEmptyState({ title: "No consent grants yet", description: "Approve a request or create a direct share grant." })}</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }
    if (activeTab === "history") {
      return `
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px;">Compensation Access Audit History (${history.items.length})</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Compensation access audit history">
            <table>
              <thead><tr><th>Timestamp</th><th>Accessor</th><th>Offer</th><th>Fields Accessed</th><th>Result</th></tr></thead>
              <tbody>
                ${history.items.map((h) => `<tr><td class="mono" style="white-space:nowrap;">${escapeHtml(h.accessed_at)}</td><td>${escapeHtml(h.accessor_email)}</td><td class="mono" style="white-space:nowrap;">${escapeHtml(h.offer_code)}</td><td>${escapeHtml(formatFieldList(h.fields_accessed) || "None")}</td><td>${statusBadge(h.access_result)}</td></tr>`).join("") || `<tr><td colspan="5">${renderEmptyState({ title: "No access events yet", description: "Every granted or denied access attempt is logged here." })}</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }
    return `
      <div class="grid-2" style="align-items:start;">
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px;">Create Granular Share Grant</h3>
          <form id="direct-share-form">
            <div class="form-group">
              <label>Select Offer</label>
              <select id="share-offer-id" required>
                ${offers.items.map((o) => `<option value="${o.id}">${escapeHtml(o.offer_code)} — ${escapeHtml(o.company_name)} (${escapeHtml(o.overall_status.replace(/_/g, " "))} · #${o.id})</option>`).join("")}
              </select>
            </div>
            <div class="form-group"><label for="share-email">Recipient Recruiter Email</label><input type="email" id="share-email" value="hr@vertex-digital.example" required /></div>
            <div class="form-group"><label for="share-purpose">Purpose</label><input type="text" id="share-purpose" placeholder="e.g., Competing offer verification" required minlength="5" /></div>
            <div class="form-group">
              <label for="share-mode">Access Duration</label>
              <select id="share-mode"><option value="one_time">One-time access</option><option value="24h" selected>24-hour access</option><option value="7d">7-day access</option></select>
            </div>
            <div class="form-group">
              <label>Select Exact Fields to Disclose</label>
              <div class="checkbox-grid">
                ${allFields.map(([k, lbl]) => `<label class="checkbox-pill" for="cf-field-${k}"><input id="cf-field-${k}" type="checkbox" name="fields" value="${k}" aria-label="${escapeHtml(lbl)}" ${["has_other_offer", "base_salary", "annual_ctc"].includes(k) ? "checked" : ""}/> ${escapeHtml(lbl)}</label>`).join("")}
              </div>
            </div>
            <button class="btn btn-primary" type="submit">Grant Field-Level Access</button>
          </form>
        </div>

        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px;">Incoming HR Multi-Offer & Compensation Requests</h3>
          ${reqs.items.length ? reqs.items.map((r) => `
            <div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;margin-bottom:10px;">
              <div style="display:flex;justify-content:space-between;"><strong>${escapeHtml(r.requester_org_name)}</strong> ${statusBadge(r.status)}</div>
              <p class="form-hint" style="margin:4px 0;">Purpose: ${escapeHtml(r.purpose)}</p>
              <p style="font-size:0.82rem;margin:6px 0;">Requested: <strong>${escapeHtml(formatFieldList(r.requested_fields))}</strong></p>
              ${r.status === "pending" ? `
                <div style="display:flex;gap:8px;margin-top:8px;">
                  <button type="button" class="btn btn-primary btn-sm approve-comp-btn" data-id="${r.id}" data-fields='${JSON.stringify(r.requested_fields)}'>Review & Approve</button>
                  <button type="button" class="btn btn-danger btn-sm reject-comp-btn" data-id="${r.id}">Decline</button>
                </div>
              ` : ""}
            </div>
          `).join("") : `<p class="page-sub">No incoming HR verification requests.</p>`}
        </div>
      </div>
    `;
  };

  container.innerHTML = `
    <div class="page-header">
      <div><h1 class="page-title">Consent-Based Compensation & Multi-Offer Exchange</h1><p class="page-sub">Grant granular field-level permissions to HR recruiters. The existence of another offer never automatically exposes salary or full PDFs.</p></div>
    </div>
    <div class="banner banner-amber"><strong>Privacy Notice:</strong> Revoking a consent grant immediately blocks all future access, but cannot erase information already viewed or copied prior to revocation.</div>

    ${instInfo ? `
      <div class="card" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
        <div>
          <strong>Institutional Placement Cell Compensation Consent (${escapeHtml(instInfo.institution_name)})</strong>
          <p class="page-sub">Allow your college Placement Coordinator to view your Annual CTC in placement records & reports: <strong>${instInfo.comp_visibility_consent ? "Enabled" : "Disabled (Protected)"}</strong></p>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" id="toggle-inst-consent-btn" data-val="${instInfo.comp_visibility_consent ? "0" : "1"}">${instInfo.comp_visibility_consent ? "Revoke Institutional CTC Access" : "Grant Institutional CTC Access"}</button>
      </div>
    ` : ""}

    <div class="tabs" role="tablist">
      <button type="button" class="tab-btn ${activeTab === "requests" ? "active" : ""}" data-tab="requests">Requests & Share (${reqs.items.length})</button>
      <button type="button" class="tab-btn ${activeTab === "grants" ? "active" : ""}" data-tab="grants">Active & Past Grants (${consents.items.length})</button>
      <button type="button" class="tab-btn ${activeTab === "history" ? "active" : ""}" data-tab="history">Access History (${history.items.length})</button>
    </div>

    ${renderTabBody()}
  `;

  container.querySelectorAll(".tab-btn").forEach((b) => {
    b.onclick = () => renderCandidateCompensation(container, b.dataset.tab);
  });

  const instToggle = document.getElementById("toggle-inst-consent-btn");
  if (instToggle) {
    instToggle.onclick = async () => {
      try {
        await apiFetch("/placement/my-consent", { method: "PUT", body: { comp_visibility_consent: instToggle.dataset.val === "1" } });
        showToast("Institutional compensation visibility updated.");
        renderCandidateCompensation(container);
      } catch (err) { showToast(err.message, "error"); }
    };
  }

  const directForm = document.getElementById("direct-share-form");
  if (directForm) {
    directForm.onsubmit = async (e) => {
      e.preventDefault();
      const fields = [...e.target.querySelectorAll('input[name="fields"]:checked')].map((x) => x.value);
      if (!fields.length) { showToast("Select at least one field to share.", "error"); return; }
      try {
        await apiFetch("/compensation/consents", {
          method: "POST",
          body: {
            offer_id: Number(document.getElementById("share-offer-id").value),
            recipient_email: document.getElementById("share-email").value,
            purpose: document.getElementById("share-purpose").value,
            access_mode: document.getElementById("share-mode").value,
            allowed_fields: fields,
          },
        });
        showToast("Field-level consent grant created!");
        renderCandidateCompensation(container, "grants");
      } catch (err) { showToast(err.message, "error"); }
    };
  }

  container.querySelectorAll(".approve-comp-btn").forEach((b) => {
    b.onclick = () => {
      const reqFields = JSON.parse(b.dataset.fields);
      openModal(`Customize & Approve Consent Request #${b.dataset.id}`, `
        <form id="custom-approve-form">
          <div class="form-group">
            <label>Select Exact Fields to Share</label>
            <div class="checkbox-grid">
              ${reqFields.map((f, idx) => `<label class="checkbox-pill" for="ca-field-${idx}"><input id="ca-field-${idx}" type="checkbox" name="afields" value="${escapeHtml(f)}" aria-label="${escapeHtml(f.replace(/_/g, " "))}" checked/> ${escapeHtml(f.replace(/_/g, " "))}</label>`).join("")}
            </div>
          </div>
          <div class="form-group">
            <label for="custom-approve-mode">Access Expiry</label>
            <select id="custom-approve-mode">
              <option value="one_time">One-time view</option>
              <option value="24h" selected>24 hours</option>
              <option value="7d">7 days</option>
            </select>
          </div>
          <button class="btn btn-primary" type="submit">Approve Selected Fields</button>
        </form>
      `, (close) => {
        document.getElementById("custom-approve-form").onsubmit = async (ev) => {
          ev.preventDefault();
          const chosen = [...ev.target.querySelectorAll('input[name="afields"]:checked')].map((x) => x.value);
          try {
            await apiFetch(`/compensation/requests/${b.dataset.id}/respond`, {
              method: "POST",
              body: { approve: true, allowed_fields: chosen, access_mode: document.getElementById("custom-approve-mode").value },
            });
            showToast("Approved selected fields.");
            close();
            renderCandidateCompensation(container);
          } catch (err) { showToast(err.message, "error"); }
        };
      });
    };
  });

  container.querySelectorAll(".reject-comp-btn").forEach((b) => {
    b.onclick = async () => {
      try { await apiFetch(`/compensation/requests/${b.dataset.id}/respond`, { method: "POST", body: { approve: false } }); showToast("Declined request."); renderCandidateCompensation(container); } catch (err) { showToast(err.message, "error"); }
    };
  });

  container.querySelectorAll(".revoke-consent-btn").forEach((b) => {
    b.onclick = async () => {
      const ok = await confirmDialog({
        title: `Revoke Consent Grant #${b.dataset.id}?`,
        message: "Are you sure you want to revoke this recruiter's access?",
        consequence: "Future access is immediately blocked, but information already viewed prior to revocation cannot be erased.",
        confirmLabel: "Revoke Access",
        danger: true,
      });
      if (!ok) return;
      try { await apiFetch(`/compensation/consents/${b.dataset.id}/revoke`, { method: "POST" }); showToast("Consent grant revoked immediately."); renderCandidateCompensation(container); } catch (err) { showToast(err.message, "error"); }
    };
  });
}

export async function renderSalaryIntelligence(container) {
  const data = await apiFetch("/analytics/salary");
  container.innerHTML = `
    <div class="page-header"><div><h1 class="page-title">Verified Salary Intelligence</h1><p class="page-sub">Anonymized benchmarks computed strictly from issuer-verified offers with minimum cohort-size protection (n ≥ ${data.min_cohort_size}).</p></div></div>
    <div class="banner banner-amber">${escapeHtml(data.synthetic_demo_notice)}</div>
    <div class="grid-2">
      <div class="card">${renderBarChart(data.by_designation, "group", "median_ctc", "Median Annual CTC by Designation", true)}</div>
      <div class="card">${renderBarChart(data.by_experience, "group", "median_ctc", "Median Annual CTC by Experience Band", true)}</div>
    </div>
  `;
}

export async function renderFraudReporting(container) {
  const [reports, appeals, offers] = await Promise.all([
    apiFetch("/fraud/reports"),
    apiFetch("/fraud/appeals"),
    apiFetch("/offers").catch(() => ({ items: [] })),
  ]);
  container.innerHTML = `
    <div class="page-header"><div><h1 class="page-title">Report Suspected Recruitment Fraud & Appeals</h1><p class="page-sub">Reports enter a private, evidence-backed investigation workflow. Unverified allegations never become public blacklists.</p></div></div>
    <div class="grid-2">
      <div class="card">
        <h3 class="card-title" style="margin-bottom:12px;">Submit New Fraud Report</h3>
        <form id="fraud-report-form">
          <div class="form-group">
            <label>Category</label>
            <select id="fr-cat">
              <option value="fake_offer_letter">Fake offer letter</option>
              <option value="company_impersonation">Company impersonation</option>
              <option value="fake_recruiter">Fake recruiter</option>
              <option value="recruitment_fee_scam">Recruitment fee scam</option>
              <option value="unauthorized_document_modification">Unauthorized document modification</option>
              <option value="salary_misrepresentation">Salary misrepresentation</option>
            </select>
          </div>
          ${offers.items.length ? `
            <div class="form-group">
              <label>Related Offer (Optional)</label>
              <select id="fr-offer-id">
                <option value="">None / External</option>
                ${offers.items.map((o) => `<option value="${o.id}">${escapeHtml(o.offer_code)} — ${escapeHtml(o.company_name)}</option>`).join("")}
              </select>
            </div>
          ` : `<input type="hidden" id="fr-offer-id" value="" />`}
          <div class="form-group"><label>Organization Name</label><input type="text" id="fr-org" /></div>
          <div class="form-group"><label>Suspected Domain / Website</label><input type="text" id="fr-dom" /></div>
          <div class="form-group"><label>Suspected Recruiter Contact</label><input type="text" id="fr-rec" /></div>
          <div class="form-group"><label>Detailed Description</label><textarea id="fr-desc" required minlength="10"></textarea></div>
          <button class="btn btn-primary" type="submit">Submit Confidential Report</button>
        </form>
      </div>
      <div class="card">
        <h3 class="card-title" style="margin-bottom:12px;">My Submitted Reports & Case Tracking</h3>
        ${reports.items.map((r) => `
          <div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;margin-bottom:10px;">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
              <strong class="mono">${escapeHtml(r.report_uid)}</strong>
              <div>${statusBadge(r.status)} ${r.investigation_id ? `<span class="mono" style="font-size:0.74rem;">Case #${r.investigation_id}</span>` : ""}</div>
            </div>
            <p class="form-hint" style="margin:6px 0;">${escapeHtml(r.description.slice(0, 140))}</p>
            <button type="button" class="btn btn-secondary btn-sm inspect-fraud-btn" data-id="${r.id}">Evidence, Notes & Appeal</button>
          </div>
        `).join("") || `<p class="page-sub">No reports submitted yet.</p>`}

        <h3 class="card-title" style="margin:16px 0 10px;">My Appeals (${appeals.items.length})</h3>
        ${appeals.items.map((a) => `
          <div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:10px;margin-bottom:8px;">
            <div style="display:flex;justify-content:space-between;"><strong class="mono">Appeal #${a.id} (${escapeHtml(a.report_uid)})</strong> ${statusBadge(a.status)}</div>
            <p class="form-hint">${escapeHtml(a.reason)}</p>
            ${a.resolution_notes ? `<p style="font-size:0.8rem;margin-top:4px;"><strong>Decision Notes:</strong> ${escapeHtml(a.resolution_notes)}</p>` : ""}
          </div>
        `).join("") || `<p class="page-sub">No appeals submitted.</p>`}
      </div>
    </div>
  `;
  document.getElementById("fraud-report-form").onsubmit = async (e) => {
    e.preventDefault();
    const relOffer = document.getElementById("fr-offer-id")?.value;
    try {
      const res = await apiFetch("/fraud/reports", {
        method: "POST",
        body: {
          category: document.getElementById("fr-cat").value,
          related_offer_id: relOffer ? Number(relOffer) : null,
          organization_name: document.getElementById("fr-org").value,
          suspected_domain: document.getElementById("fr-dom").value,
          suspected_recruiter: document.getElementById("fr-rec").value,
          description: document.getElementById("fr-desc").value,
          is_confidential: true,
        },
      });
      showToast(`Report ${res.report_uid} submitted for private investigation.`);
      renderFraudReporting(container);
    } catch (err) { showToast(err.message, "error"); }
  };

  container.querySelectorAll(".inspect-fraud-btn").forEach((b) => {
    b.onclick = () => openFraudReportModal(Number(b.dataset.id), () => renderFraudReporting(container));
  });
}

async function openFraudReportModal(reportId, onDone) {
  try {
    const d = await apiFetch(`/fraud/reports/${reportId}`);
    const rep = d.report;
    const inv = d.investigation;
    openModal(`Case ${rep.report_uid} ${inv ? `(Investigation #${inv.id})` : ""}`, `
      <div style="margin-bottom:10px;">Report Status: ${statusBadge(rep.status)} ${inv ? `· Case Status: ${statusBadge(inv.status)}` : ""}</div>
      <p style="font-size:0.88rem;margin-bottom:10px;">${escapeHtml(rep.description)}</p>

      <h4 style="margin-top:10px;">Evidence Items (${d.evidence.length})</h4>
      <ul style="padding-left:18px;font-size:0.8rem;margin-bottom:8px;">
        ${d.evidence.map((e) => `<li><strong>${escapeHtml(e.evidence_uid)}</strong>: ${escapeHtml(e.original_filename)} <br/><span class="mono">SHA-256: ${escapeHtml(e.sha256_hash)}</span></li>`).join("") || "<li>No evidence files attached yet.</li>"}
      </ul>
      <form id="ev-upload-form" style="display:flex;gap:8px;align-items:center;margin-bottom:14px;flex-wrap:wrap;">
        <input type="file" id="ev-file" accept=".pdf,.png,.jpg,.jpeg" required />
        <button class="btn btn-secondary btn-sm" type="submit">Upload Evidence</button>
      </form>

      ${d.notes?.length ? `<h4 style="margin-top:10px;">Investigation Updates & Explanations</h4><div class="timeline">${d.notes.map((n) => `<div class="timeline-item">[${escapeHtml(n.note_type)}] ${escapeHtml(n.author_name)}: ${escapeHtml(n.content)}</div>`).join("")}</div>` : ""}
      <form id="party-clar-form" style="display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap;">
        <input type="text" id="party-clar-text" placeholder="Add clarification or supporting explanation..." minlength="5" required style="flex:1;min-width:180px;" />
        <button class="btn btn-secondary btn-sm" type="submit">Submit Explanation</button>
      </form>

      ${d.decisions?.length ? `<div class="banner banner-blue" style="margin-bottom:10px;"><strong>Decision (${escapeHtml(d.decisions[0].outcome)}):</strong> ${escapeHtml(d.decisions[0].reasoning)}</div>` : ""}

      ${inv ? `
        <h4 style="margin-top:10px;">Submit Formal Appeal</h4>
        <form id="cand-appeal-form">
          <div class="form-group"><label>Appeal Reason</label><textarea id="cand-appeal-reason" required minlength="10" placeholder="Explain why the decision or registry action should be reconsidered..."></textarea></div>
          <button class="btn btn-primary btn-sm" type="submit">Submit Appeal</button>
        </form>
      ` : ""}
    `, (close) => {
      document.getElementById("ev-upload-form").onsubmit = async (ev) => {
        ev.preventDefault();
        const f = document.getElementById("ev-file").files[0];
        if (!f) return;
        const fd = new FormData();
        fd.append("evidence_type", "document");
        fd.append("file", f);
        try {
          const res = await apiFetch(`/fraud/reports/${reportId}/evidence`, { method: "POST", body: fd });
          showToast(`Evidence ${res.evidence_uid} uploaded (SHA-256 recorded).`);
          close();
          openFraudReportModal(reportId, onDone);
        } catch (err) { showToast(err.message, "error"); }
      };

      document.getElementById("party-clar-form").onsubmit = async (ev) => {
        ev.preventDefault();
        try {
          await apiFetch(`/fraud/reports/${reportId}/clarification`, { method: "POST", body: { content: document.getElementById("party-clar-text").value } });
          showToast("Explanation recorded on investigation.");
          close();
          openFraudReportModal(reportId, onDone);
        } catch (err) { showToast(err.message, "error"); }
      };

      const apForm = document.getElementById("cand-appeal-form");
      if (apForm && inv) {
        apForm.onsubmit = async (ev) => {
          ev.preventDefault();
          try {
            await apiFetch("/fraud/appeals", { method: "POST", body: { investigation_id: inv.id, reason: document.getElementById("cand-appeal-reason").value } });
            showToast("Appeal submitted for secondary review.");
            close();
            onDone();
          } catch (err) { showToast(err.message, "error"); }
        };
      }
    });
  } catch (err) { showToast(err.message, "error"); }
}

export async function renderUserSecurity(container) {
  const [me, sessions, notifs] = await Promise.all([apiFetch("/auth/me"), apiFetch("/security/sessions"), apiFetch("/auth/notifications")]);
  const prof = me.profile || {};
  container.innerHTML = `
    <div class="page-header">
      <div><h1 class="page-title">Profile, Notification Centre & Session Security</h1></div>
      <button type="button" class="btn btn-secondary" id="mark-all-read-btn">Mark All Notifications Read</button>
    </div>

    <div class="card">
      <h3 class="card-title" style="margin-bottom:12px;">Profile Management (${escapeHtml(me.email)} · ${statusBadge(me.role)})</h3>
      <form id="profile-update-form" class="form-grid">
        <div class="form-group"><label for="prof-full-name">Full Name</label><input id="prof-full-name" type="text" name="full_name" value="${escapeHtml(me.full_name || "")}" required /></div>
        <div class="form-group"><label for="prof-phone">Phone</label><input id="prof-phone" type="text" name="phone" value="${escapeHtml(prof.phone || "")}" /></div>
        <div class="form-group"><label for="prof-location">Location</label><input id="prof-location" type="text" name="location" value="${escapeHtml(prof.location || "")}" /></div>
        <div class="form-group"><label for="prof-designation">Current Designation</label><input id="prof-designation" type="text" name="current_designation" value="${escapeHtml(prof.current_designation || "")}" /></div>
        <div class="form-group"><label for="prof-headline">Headline</label><input id="prof-headline" type="text" name="headline" value="${escapeHtml(prof.headline || "")}" /></div>
        <div class="form-group"><label for="prof-experience">Years Experience</label><input id="prof-experience" type="number" step="0.5" min="0" name="years_experience" value="${escapeHtml(prof.years_experience ?? 0)}" /></div>
        <div class="form-group" style="grid-column:1/-1;"><label for="prof-linkedin">LinkedIn URL</label><input id="prof-linkedin" type="text" name="linkedin_url" value="${escapeHtml(prof.linkedin_url || "")}" /></div>
        <div style="grid-column:1/-1;"><button class="btn btn-primary" type="submit">Save Profile</button></div>
      </form>
    </div>

    <div class="grid-2">
      <div class="card">
        <h3 class="card-title" style="margin-bottom:12px;">Notifications (${notifs.items.length})</h3>
        ${notifs.items.map((n) => `
          <div style="padding:10px;border-bottom:1px solid var(--border);${n.is_read ? "opacity:0.75;" : "background:var(--emerald-soft);border-radius:var(--radius-sm);margin-bottom:6px;"}">
            <div style="display:flex;justify-content:space-between;"><strong>${escapeHtml(n.title)}</strong> ${n.is_read ? statusBadge("read") : statusBadge("unread")}</div>
            <p class="form-hint" style="margin-top:3px;">${escapeHtml(n.message)}</p>
            <div class="mono" style="font-size:0.72rem;color:var(--text-muted);margin-top:3px;">${escapeHtml(n.created_at)}</div>
          </div>
        `).join("") || `<p class="page-sub">No notifications.</p>`}
      </div>
      <div class="card">
        <h3 class="card-title" style="margin-bottom:12px;">Active & Recent Sessions</h3>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Active sessions">
          <table>
            <thead><tr><th>ID</th><th>IP</th><th>Created</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>
              ${sessions.items.map((s) => `<tr><td class="mono">#${s.id}</td><td class="mono">${escapeHtml(s.ip_address)}</td><td class="mono">${escapeHtml(s.created_at.slice(0, 16))}</td><td>${statusBadge(s.revoked_at ? "revoked" : "active")}</td><td>${!s.revoked_at ? `<button type="button" class="btn btn-danger btn-sm rev-sess-btn" data-id="${s.id}">Revoke</button>` : "—"}</td></tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;
  document.getElementById("profile-update-form").onsubmit = async (e) => {
    e.preventDefault();
    const raw = Object.fromEntries(new FormData(e.target).entries());
    raw.years_experience = parseFloat(raw.years_experience || "0");
    try {
      await apiFetch("/auth/profile", { method: "PUT", body: raw });
      showToast("Profile updated successfully.");
      renderUserSecurity(container);
    } catch (err) { showToast(err.message, "error"); }
  };
  document.getElementById("mark-all-read-btn").onclick = async () => {
    try { await apiFetch("/auth/notifications/read-all", { method: "POST" }); showToast("All notifications marked read."); renderUserSecurity(container); } catch (err) { showToast(err.message, "error"); }
  };
  container.querySelectorAll(".rev-sess-btn").forEach((b) => {
    b.onclick = async () => {
      const ok = await confirmDialog({
        title: `Revoke Session #${b.dataset.id}?`,
        message: "This immediately terminates that login session.",
        confirmLabel: "Revoke Session",
        danger: true,
      });
      if (!ok) return;
      try { await apiFetch(`/security/sessions/${b.dataset.id}/revoke`, { method: "POST" }); showToast("Session revoked."); renderUserSecurity(container); } catch (err) { showToast(err.message, "error"); }
    };
  });
}

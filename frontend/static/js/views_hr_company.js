/** HR Professional & Company Administrator Portals (Clean Tabbed Enterprise SaaS Workspace). */
import { apiFetch, confirmDialog, escapeHtml, formatFieldList, formatMoney, openModal, paginateItems, renderEmptyState, renderPaginationBar, restoreSearchFocus, showToast } from "./api.js";
import { lifecycleBadge, showCredentialQrModal, statusBadge, verificationBadge } from "./components.js";
import { openOfferDetailModal } from "./views_candidate.js";

export async function renderHRDashboard(container, user, state = { tab: "inbox", inboxPage: 1 }) {
  const [stats, inbox, consents, sentReqs, myInvs] = await Promise.all([
    apiFetch("/analytics/hr"),
    apiFetch("/issuer/verification-requests"),
    apiFetch("/compensation/consents"),
    apiFetch("/compensation/requests"),
    apiFetch("/organizations/invitations/mine"),
  ]);

  const primaryOrg = (user.organizations || [])[0];
  const pgInbox = paginateItems(inbox.items, state.inboxPage || 1, 6);

  const multiFields = [
    ["has_other_offer", "Other offer exists"],
    ["company_name", "Company identity"],
    ["designation", "Designation"],
    ["annual_ctc", "Total CTC"],
    ["base_salary", "Fixed salary"],
    ["variable_comp", "Variable salary"],
    ["lifecycle_status", "Offer status"],
    ["joining_date", "Joining date"],
  ];

  const renderTabBody = () => {
    if (state.tab === "lookup") {
      return `
        <div class="grid-2" style="align-items:start;">
          <div class="card">
            <h3 class="card-title" style="margin-bottom:12px;">Candidate Offer Lookup & Consent Request</h3>
            <form id="hr-comp-req-form">
              <div class="form-group"><label for="hr-req-email">Candidate Email</label><input type="email" id="hr-req-email" value="candidate@demo.offertrust.local" required /></div>
              <div class="form-group"><label for="hr-req-purpose">Purpose</label><input type="text" id="hr-req-purpose" placeholder="e.g., Verify competing offer before final revision" required minlength="5" /></div>
              <div class="form-group">
                <label>Requested Fields (Candidate controls approval)</label>
                <div class="checkbox-grid">
                  ${multiFields.map(([k, lbl]) => `<label class="checkbox-pill" for="hr-rf-${k}"><input id="hr-rf-${k}" type="checkbox" name="rfields" value="${k}" aria-label="${escapeHtml(lbl)}" ${["has_other_offer", "annual_ctc", "lifecycle_status"].includes(k) ? "checked" : ""}/> ${escapeHtml(lbl)}</label>`).join("")}
                </div>
              </div>
              <button class="btn btn-primary" type="submit">Send Consent Request</button>
            </form>
          </div>

          <div class="card">
            <h3 class="card-title" style="margin-bottom:12px;">Authorized Disclosures Shared With You (${consents.items.length})</h3>
            <div class="table-wrap" tabindex="0" role="region" aria-label="Authorized disclosures">
              <table>
                <thead><tr><th>Grant</th><th>Candidate</th><th>Permitted Fields</th><th>Status</th><th>Action</th></tr></thead>
                <tbody>
                  ${consents.items.map((g) => `
                    <tr>
                      <td class="mono">#${g.id}</td>
                      <td>${escapeHtml(g.candidate_name || "Candidate")}</td>
                      <td>${escapeHtml(formatFieldList(g.allowed_fields))}</td>
                      <td>${statusBadge(g.status)}</td>
                      <td><button type="button" class="btn btn-primary btn-sm view-comp-grant-btn" data-id="${g.id}">View</button></td>
                    </tr>
                  `).join("") || `<tr><td colspan="5">${renderEmptyState({ title: "No disclosures yet", description: "Approved candidate compensation disclosures appear here." })}</td></tr>`}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      `;
    }
    if (state.tab === "sent") {
      return `
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px;">Sent Multi-Offer / Compensation Requests (${sentReqs.items.length})</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Sent requests">
            <table>
              <thead><tr><th>ID</th><th>Candidate</th><th>Offer</th><th>Requested Fields</th><th>Purpose</th><th>Status</th></tr></thead>
              <tbody>
                ${sentReqs.items.map((r) => `
                  <tr>
                    <td class="mono">#${r.id}</td>
                    <td>${escapeHtml(r.candidate_name || "Candidate")}</td>
                    <td class="mono" style="white-space:nowrap;">${escapeHtml(r.offer_code)}</td>
                    <td>${escapeHtml(formatFieldList(r.requested_fields))}</td>
                    <td>${escapeHtml(r.purpose)}</td>
                    <td>${statusBadge(r.status)}</td>
                  </tr>
                `).join("") || `<tr><td colspan="6">${renderEmptyState({ title: "No requests sent", description: "Use the Multi-Offer Lookup tab to send a consent request." })}</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      `;
    }
    return `
      <div class="card">
        <div class="card-header"><h3 class="card-title">Verification Inbox (Issuer Attestations · ${inbox.items.length})</h3></div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Verification inbox">
          <table>
            <thead><tr><th>Offer Code</th><th>Candidate</th><th>Designation</th><th>Stated CTC</th><th>Status</th><th>Decision</th></tr></thead>
            <tbody>
              ${pgInbox.items.map((a) => `
                <tr>
                  <td class="mono" style="white-space:nowrap;">${escapeHtml(a.offer_code)}</td>
                  <td><strong>${escapeHtml(a.candidate_name)}</strong></td>
                  <td>${escapeHtml(a.designation)}</td>
                  <td class="mono" style="white-space:nowrap;">${escapeHtml(formatMoney(a.annual_ctc))}</td>
                  <td>${statusBadge(a.status)}</td>
                  <td>
                    <div class="row-actions">
                      <button type="button" class="btn btn-secondary btn-sm hr-inspect-btn" data-offer-id="${a.offer_id}">Inspect</button>
                      ${a.status === "pending" ? `
                        <button type="button" class="btn btn-primary btn-sm hr-confirm-btn" data-id="${a.id}">Confirm</button>
                        <button type="button" class="btn btn-danger btn-sm hr-reject-btn" data-id="${a.id}">Reject</button>
                      ` : `<span class="form-hint">${escapeHtml(a.remarks || "Decided")}</span>`}
                    </div>
                  </td>
                </tr>
              `).join("") || `<tr><td colspan="6">${renderEmptyState({ title: "Inbox clear", description: "No candidate verification requests in your organization inbox." })}</td></tr>`}
            </tbody>
          </table>
        </div>
        ${renderPaginationBar(pgInbox, "hr-inb")}
      </div>
    `;
  };

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">HR Verification & Multi-Offer Workspace</h1>
        <p class="page-sub">Confirm candidate offers, request consent-based multi-offer verification, and view authorized disclosures.</p>
      </div>
      ${primaryOrg ? `<div>${statusBadge(primaryOrg.verification_status)}</div>` : ""}
    </div>

    ${myInvs.items.length ? `
      <div class="card">
        <h3 class="card-title" style="margin-bottom:8px;">Pending Organization Invitations</h3>
        ${myInvs.items.map((inv) => `
          <div style="display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid var(--border);gap:10px;flex-wrap:wrap;">
            <span>Invited to <strong>${escapeHtml(inv.organization_name)}</strong> (${escapeHtml(inv.email_domain)}) as ${statusBadge(inv.role)}</span>
            <button type="button" class="btn btn-primary btn-sm accept-inv-btn" data-token="${escapeHtml(inv.token)}">Accept Invitation</button>
          </div>
        `).join("")}
      </div>
    ` : ""}

    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi"><div class="kpi-label">Org Offers</div><div class="kpi-value">${stats.total_org_offers}</div></div>
      <div class="kpi"><div class="kpi-label">Verified Offers</div><div class="kpi-value" style="color:var(--emerald);">${stats.verified_offers}</div></div>
      <div class="kpi"><div class="kpi-label">Pending Attestations</div><div class="kpi-value" style="color:var(--amber);">${stats.pending_attestations}</div></div>
      <div class="kpi"><div class="kpi-label">Confirmed Attestations</div><div class="kpi-value">${stats.confirmed_attestations}</div></div>
    </div>

    <div class="tabs" role="tablist">
      <button type="button" class="tab-btn ${state.tab === "inbox" ? "active" : ""}" data-tab="inbox">Verification Inbox (${inbox.items.length})</button>
      <button type="button" class="tab-btn ${state.tab === "lookup" ? "active" : ""}" data-tab="lookup">Multi-Offer Lookup & Disclosures (${consents.items.length})</button>
      <button type="button" class="tab-btn ${state.tab === "sent" ? "active" : ""}" data-tab="sent">Sent Requests (${sentReqs.items.length})</button>
    </div>

    ${renderTabBody()}
  `;

  container.querySelectorAll(".tab-btn").forEach((b) => {
    b.onclick = () => renderHRDashboard(container, user, { ...state, tab: b.dataset.tab });
  });

  const prevInb = document.getElementById("hr-inb-prev");
  const nextInb = document.getElementById("hr-inb-next");
  if (prevInb) prevInb.onclick = () => renderHRDashboard(container, user, { ...state, inboxPage: pgInbox.page - 1 });
  if (nextInb) nextInb.onclick = () => renderHRDashboard(container, user, { ...state, inboxPage: pgInbox.page + 1 });

  container.querySelectorAll(".accept-inv-btn").forEach((b) => {
    b.onclick = async () => {
      try {
        await apiFetch(`/organizations/invitations/${encodeURIComponent(b.dataset.token)}/accept`, { method: "POST" });
        showToast("Invitation accepted! Reloading workspace...");
        window.location.reload();
      } catch (err) { showToast(err.message, "error"); }
    };
  });

  const reqForm = document.getElementById("hr-comp-req-form");
  if (reqForm) {
    reqForm.onsubmit = async (e) => {
      e.preventDefault();
      const fields = [...e.target.querySelectorAll('input[name="rfields"]:checked')].map((x) => x.value);
      if (!fields.length) { showToast("Select at least one field to request.", "error"); return; }
      try {
        await apiFetch("/compensation/requests", {
          method: "POST",
          body: {
            candidate_email: document.getElementById("hr-req-email").value,
            purpose: document.getElementById("hr-req-purpose").value,
            requested_fields: fields,
          },
        });
        showToast("Consent request sent to candidate!");
        renderHRDashboard(container, user, { ...state, tab: "sent" });
      } catch (err) { showToast(err.message, "error"); }
    };
  }

  container.querySelectorAll(".hr-inspect-btn").forEach((b) => (b.onclick = () => openOfferDetailModal(Number(b.dataset.offerId))));

  container.querySelectorAll(".hr-confirm-btn").forEach((b) => {
    b.onclick = async () => {
      try {
        const res = await apiFetch(`/issuer/attestations/${b.dataset.id}/confirm`, {
          method: "POST",
          body: { confirmed_fields: { issuance: true, compensation: true }, remarks: "Confirmed via HR Inbox" },
        });
        showToast(`Offer verified! Minted credential ${res.credential.credential_uid}`);
        renderHRDashboard(container, user, state);
      } catch (err) { showToast(err.message, "error"); }
    };
  });

  container.querySelectorAll(".hr-reject-btn").forEach((b) => {
    b.onclick = () => {
      openModal(`Reject Verification Request #${b.dataset.id}`, `
        <div class="banner banner-red">Rejecting marks the offer as Rejected and notifies the candidate.</div>
        <form id="hr-rej-form">
          <div class="form-group"><label>Rejection Reason</label><textarea id="hr-rej-reason" required minlength="3">Offer record does not match HR issuance ledger.</textarea></div>
          <button class="btn btn-danger" type="submit">Confirm Rejection</button>
        </form>
      `, (close) => {
        document.getElementById("hr-rej-form").onsubmit = async (ev) => {
          ev.preventDefault();
          try {
            await apiFetch(`/issuer/attestations/${b.dataset.id}/reject`, {
              method: "POST",
              body: { remarks: document.getElementById("hr-rej-reason").value, confirmed_issuer_mismatch: true },
            });
            showToast("Attestation rejected.");
            close();
            renderHRDashboard(container, user, state);
          } catch (err) { showToast(err.message, "error"); }
        };
      });
    };
  });

  container.querySelectorAll(".view-comp-grant-btn").forEach((b) => {
    b.onclick = async () => {
      try {
        const d = await apiFetch(`/compensation/consents/${b.dataset.id}`);
        openModal(`Authorized Disclosure — ${d.offer_code}`, `
          <div class="watermark-box" style="margin-bottom:14px;"><strong style="font-size:0.82rem;">${escapeHtml(d.watermark)}</strong></div>
          <p class="page-sub" style="margin-bottom:10px;">Purpose: ${escapeHtml(d.purpose)} · Expires: ${escapeHtml(d.expires_at)}</p>
          <div class="table-wrap">
            <table>${Object.entries(d.disclosed_data).map(([k, v]) => `<tr><th>${escapeHtml(k.replace(/_/g, " "))}</th><td class="mono">${escapeHtml(k.includes("salary") || k.includes("ctc") || k.includes("bonus") || k.includes("comp") ? formatMoney(v) : String(v))}</td></tr>`).join("")}</table>
          </div>
        `);
      } catch (err) { showToast(err.message, "error"); }
    };
  });
}

export async function renderHRIssueOffer(container, user, state = { tab: "ledger", q: "", page: 1 }) {
  const orgId = user.primary_org_id || 1;
  const offers = await apiFetch("/offers");
  const term = state.q.trim().toLowerCase();
  const filtered = term
    ? offers.items.filter((o) => [o.offer_code, o.candidate_name, o.designation].some((v) => String(v || "").toLowerCase().includes(term)))
    : offers.items;
  const pg = paginateItems(filtered, state.page || 1, 8);

  const renderTabBody = () => {
    if (state.tab === "issue") {
      return `
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px;">Issue New Official Offer</h3>
          <form id="hr-issue-form" class="form-grid">
            <div class="form-group"><label for="hi-code">Unique Offer ID (optional auto-generated)</label><input id="hi-code" type="text" name="offer_code" placeholder="e.g., NS-2026-8801" /></div>
            <div class="form-group"><label for="hi-cand-name">Candidate Name</label><input id="hi-cand-name" type="text" name="candidate_name" required /></div>
            <div class="form-group"><label for="hi-cand-email">Candidate Email</label><input id="hi-cand-email" type="email" name="candidate_email" value="candidate@demo.offertrust.local" required /></div>
            <div class="form-group"><label for="hi-desig">Job Designation</label><input id="hi-desig" type="text" name="designation" value="Senior Software Engineer" required /></div>
            <div class="form-group"><label for="hi-dept">Department</label><input id="hi-dept" type="text" name="department" value="Engineering" required /></div>
            <div class="form-group"><label for="hi-loc">Work Location</label><input id="hi-loc" type="text" name="work_location" value="Bengaluru, India" required /></div>
            <div class="form-group"><label for="hi-issue-date">Issue Date</label><input id="hi-issue-date" type="date" name="issue_date" value="2026-11-29" required /></div>
            <div class="form-group"><label for="hi-join-date">Joining Date</label><input id="hi-join-date" type="date" name="joining_date" value="2027-01-10" required /></div>
            <div class="form-group"><label for="hi-ctc">Annual CTC</label><input id="hi-ctc" type="text" name="annual_ctc" value="2800000" required /></div>
            <div class="form-group"><label for="hi-base">Base Salary</label><input id="hi-base" type="text" name="base_salary" value="2300000" required /></div>
            <div class="form-group"><label for="hi-var">Variable Comp</label><input id="hi-var" type="text" name="variable_comp" value="300000" /></div>
            <div class="form-group"><label for="hi-bonus">Joining Bonus</label><input id="hi-bonus" type="text" name="joining_bonus" value="200000" /></div>
            <div style="grid-column:1/-1;"><button class="btn btn-primary" type="submit">Issue Official Offer & Mint Ed25519 Credential</button></div>
          </form>
        </div>
      `;
    }
    return `
      <div class="card">
        <div class="card-header">
          <h3 class="card-title">Organization Offers Ledger (${filtered.length})</h3>
          <input type="search" id="hr-ledger-search" placeholder="Search offer code, candidate, role..." value="${escapeHtml(state.q)}" style="max-width:260px;" />
        </div>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Organization offers ledger">
          <table>
            <thead><tr><th>Offer Code</th><th>Candidate</th><th>Designation</th><th>Annual CTC</th><th>Verification</th><th>Lifecycle</th><th>Actions</th></tr></thead>
            <tbody>
              ${pg.items.map((o) => `
                <tr>
                  <td class="mono" style="white-space:nowrap;">${escapeHtml(o.offer_code)}</td>
                  <td style="white-space:nowrap;"><strong>${escapeHtml(o.candidate_name)}</strong></td>
                  <td>${escapeHtml(o.designation)}</td>
                  <td class="mono" style="white-space:nowrap;">${escapeHtml(formatMoney(o.annual_ctc))}</td>
                  <td>${verificationBadge(o.overall_status)}</td>
                  <td>${lifecycleBadge(o.lifecycle_status)}</td>
                  <td>
                    <div class="row-actions">
                      <button type="button" class="btn btn-secondary btn-sm hr-offer-inspect-btn" data-id="${o.id}">Inspect</button>
                      <details class="action-menu">
                        <summary aria-label="More actions for ${escapeHtml(o.offer_code)}">⋯</summary>
                        <div class="action-menu-list">
                          <button type="button" class="action-menu-item hr-offer-edit-btn" data-id="${o.id}">Correct Fields</button>
                          <a class="action-menu-item" href="/api/v1/offers/${o.id}/download-pdf" target="_blank" rel="noopener">Download PDF</a>
                          ${o.credential_uid ? `<button type="button" class="action-menu-item hr-qr-btn" data-uid="${escapeHtml(o.credential_uid)}">View QR Credential</button>` : ""}
                          ${o.lifecycle_status !== "joined" && o.lifecycle_status !== "withdrawn" ? `<button type="button" class="action-menu-item hr-joined-btn" data-id="${o.id}">Mark Joined</button>` : ""}
                          ${o.lifecycle_status !== "withdrawn" ? `<button type="button" class="action-menu-item danger hr-withdraw-btn" data-id="${o.id}">Withdraw Offer</button>` : ""}
                          ${o.overall_status !== "revoked" ? `<button type="button" class="action-menu-item danger hr-revoke-offer-btn" data-id="${o.id}">Revoke Offer</button>` : ""}
                        </div>
                      </details>
                    </div>
                  </td>
                </tr>
              `).join("") || `<tr><td colspan="7">${renderEmptyState({ title: "No offers found", description: "Issue a new official offer or clear your search." })}</td></tr>`}
            </tbody>
          </table>
        </div>
        ${renderPaginationBar(pg, "hr-led")}
      </div>
    `;
  };

  container.innerHTML = `
    <div class="page-header">
      <div><h1 class="page-title">Company Offer Records & Issuance</h1><p class="page-sub">Issue unique official offer IDs, generate signed PDFs + Ed25519 credentials, and manage lifecycle updates.</p></div>
      <button type="button" class="btn btn-primary" id="hr-toggle-issue-btn">${state.tab === "issue" ? "← Back to Offers Ledger" : "+ Issue Official Offer"}</button>
    </div>

    <div class="tabs" role="tablist">
      <button type="button" class="tab-btn ${state.tab === "ledger" ? "active" : ""}" data-tab="ledger">Offers Ledger (${offers.items.length})</button>
      <button type="button" class="tab-btn ${state.tab === "issue" ? "active" : ""}" data-tab="issue">Issue Official Offer</button>
    </div>

    ${renderTabBody()}
  `;

  document.getElementById("hr-toggle-issue-btn").onclick = () => renderHRIssueOffer(container, user, { ...state, tab: state.tab === "issue" ? "ledger" : "issue" });
  container.querySelectorAll(".tab-btn").forEach((b) => {
    b.onclick = () => renderHRIssueOffer(container, user, { ...state, tab: b.dataset.tab });
  });

  const ledSearch = document.getElementById("hr-ledger-search");
  if (ledSearch) {
    ledSearch.oninput = async (e) => {
      const pos = e.target.selectionStart;
      await renderHRIssueOffer(container, user, { ...state, q: e.target.value, page: 1 });
      restoreSearchFocus("hr-ledger-search", pos);
    };
  }
  const prevLed = document.getElementById("hr-led-prev");
  const nextLed = document.getElementById("hr-led-next");
  if (prevLed) prevLed.onclick = () => renderHRIssueOffer(container, user, { ...state, page: pg.page - 1 });
  if (nextLed) nextLed.onclick = () => renderHRIssueOffer(container, user, { ...state, page: pg.page + 1 });

  const issueForm = document.getElementById("hr-issue-form");
  if (issueForm) {
    issueForm.onsubmit = async (e) => {
      e.preventDefault();
      const raw = Object.fromEntries(new FormData(e.target).entries());
      if (!raw.offer_code) delete raw.offer_code;
      try {
        const res = await apiFetch("/offers/issue", { method: "POST", body: { organization_id: orgId, ...raw } });
        showToast(`Issued Offer ${res.offer_code} with Credential ${res.credential.credential_uid}!`);
        renderHRIssueOffer(container, user, { ...state, tab: "ledger" });
      } catch (err) { showToast(err.message, "error"); }
    };
  }

  container.querySelectorAll(".hr-qr-btn").forEach((b) => (b.onclick = () => showCredentialQrModal(b.dataset.uid)));
  container.querySelectorAll(".hr-offer-inspect-btn").forEach((b) => (b.onclick = () => openOfferDetailModal(Number(b.dataset.id))));
  container.querySelectorAll(".hr-offer-edit-btn").forEach((b) => {
    b.onclick = () => {
      const offer = offers.items.find((x) => x.id === Number(b.dataset.id));
      if (!offer) return;
      openModal(`Correct Offer Fields — ${offer.offer_code}`, `
        <form id="hr-correct-form" class="form-grid">
          <div class="form-group"><label for="hc-desig">Designation</label><input id="hc-desig" type="text" name="designation" value="${escapeHtml(offer.designation || "")}" /></div>
          <div class="form-group"><label for="hc-ctc">Annual CTC</label><input id="hc-ctc" type="text" name="annual_ctc" value="${escapeHtml(offer.annual_ctc || "")}" /></div>
          <div class="form-group"><label for="hc-base">Base Salary</label><input id="hc-base" type="text" name="base_salary" value="${escapeHtml(offer.base_salary || "")}" /></div>
          <div class="form-group"><label for="hc-join">Joining Date</label><input id="hc-join" type="text" name="joining_date" value="${escapeHtml(offer.joining_date || "")}" /></div>
          <div class="form-group" style="grid-column:1/-1;"><label for="hc-reason">Correction Reason</label><input id="hc-reason" type="text" name="change_reason" value="HR record correction" required /></div>
          <div style="grid-column:1/-1;"><button class="btn btn-primary" type="submit">Save Correction</button></div>
        </form>
      `, (close) => {
        document.getElementById("hr-correct-form").onsubmit = async (ev) => {
          ev.preventDefault();
          const body = Object.fromEntries(new FormData(ev.target).entries());
          try {
            await apiFetch(`/offers/${offer.id}/fields`, { method: "PUT", body });
            showToast("Offer fields corrected and versioned.");
            close();
            renderHRIssueOffer(container, user, state);
          } catch (err) { showToast(err.message, "error"); }
        };
      });
    };
  });

  container.querySelectorAll(".hr-joined-btn").forEach((b) => {
    b.onclick = async () => {
      const ok = await confirmDialog({
        title: "Mark Candidate as Joined?",
        message: "This updates the offer lifecycle status to Joined and records it in the audit history.",
        confirmLabel: "Mark Joined",
      });
      if (!ok) return;
      try {
        await apiFetch(`/offers/${b.dataset.id}/lifecycle`, { method: "POST", body: { new_status: "joined", reason: "Candidate onboarded and joined" } });
        showToast("Offer lifecycle updated to Joined.");
        renderHRIssueOffer(container, user, state);
      } catch (err) { showToast(err.message, "error"); }
    };
  });

  container.querySelectorAll(".hr-withdraw-btn").forEach((b) => {
    b.onclick = async () => {
      const ok = await confirmDialog({
        title: "Withdraw This Offer?",
        message: "This updates the offer lifecycle status to Withdrawn and notifies the candidate.",
        consequence: "The status change is permanently recorded in the offer status history.",
        confirmLabel: "Withdraw Offer",
        danger: true,
      });
      if (!ok) return;
      try {
        await apiFetch(`/offers/${b.dataset.id}/lifecycle`, { method: "POST", body: { new_status: "withdrawn", reason: "Offer withdrawn by HR" } });
        showToast("Offer lifecycle updated to Withdrawn.");
        renderHRIssueOffer(container, user, state);
      } catch (err) { showToast(err.message, "error"); }
    };
  });

  container.querySelectorAll(".hr-revoke-offer-btn").forEach((b) => {
    b.onclick = async () => {
      const ok = await confirmDialog({
        title: "Revoke Offer & Cryptographic Credential?",
        message: "Revoking invalidates the offer and its Ed25519 verification credential.",
        consequence: "Public QR verification will immediately show this credential as REVOKED, and the candidate will be notified.",
        confirmLabel: "Revoke Offer & Credential",
        danger: true,
      });
      if (!ok) return;
      try {
        await apiFetch(`/offers/${b.dataset.id}/revoke`, { method: "POST", body: { reason: "Offer revoked by HR" } });
        showToast("Offer and credential revoked.");
        renderHRIssueOffer(container, user, state);
      } catch (err) { showToast(err.message, "error"); }
    };
  });
}

export async function renderCompanyAdminPortal(container, user) {
  const orgId = user.primary_org_id;
  if (!orgId) {
    container.innerHTML = `
      <div class="page-header">
        <div><h1 class="page-title">Register Your Organization</h1><p class="page-sub">Create your company profile to generate a DNS TXT domain challenge and invite HR team members.</p></div>
      </div>
      <div class="card" style="max-width:640px;">
        <form id="create-org-form">
          <div class="form-group"><label for="org-name">Organization Name</label><input id="org-name" type="text" name="name" required minlength="2" /></div>
          <div class="form-group"><label for="org-legal">Legal Entity Name</label><input id="org-legal" type="text" name="legal_entity_name" required minlength="2" /></div>
          <div class="form-group"><label for="org-web">Official Website</label><input id="org-web" type="text" name="official_website" placeholder="https://company.example" required /></div>
          <div class="form-group"><label for="org-dom">Corporate Email Domain</label><input id="org-dom" type="text" name="email_domain" placeholder="company.example" required /></div>
          <div class="form-group"><label for="org-ref">Registration Reference (CIN / EIN)</label><input id="org-ref" type="text" name="registration_reference" /></div>
          <div class="form-group"><label for="org-desc">Business Description</label><textarea id="org-desc" name="business_description"></textarea></div>
          <button class="btn btn-primary" type="submit">Register Organization</button>
        </form>
      </div>
    `;
    document.getElementById("create-org-form").onsubmit = async (e) => {
      e.preventDefault();
      const body = Object.fromEntries(new FormData(e.target).entries());
      try {
        await apiFetch("/organizations", { method: "POST", body });
        showToast("Organization registered! Reloading workspace...");
        window.location.reload();
      } catch (err) { showToast(err.message, "error"); }
    };
    return;
  }

  const [detail, invs, audits, stats] = await Promise.all([
    apiFetch(`/organizations/${orgId}`),
    apiFetch(`/organizations/${orgId}/invitations`),
    apiFetch("/audit/events"),
    apiFetch("/analytics/company"),
  ]);
  const org = detail.organization;

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${escapeHtml(org.name)} — Company Admin</h1>
        <p class="page-sub">${escapeHtml(org.legal_entity_name)} · Domain: <code>${escapeHtml(org.email_domain)}</code> ${statusBadge(org.verification_status)}</p>
      </div>
    </div>

    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi"><div class="kpi-label">Total Offers</div><div class="kpi-value">${stats.total_org_offers}</div></div>
      <div class="kpi"><div class="kpi-label">Verified Offers</div><div class="kpi-value" style="color:var(--emerald);">${stats.verified_offers}</div></div>
      <div class="kpi"><div class="kpi-label">HR Issued</div><div class="kpi-value">${stats.hr_issued_offers}</div></div>
      <div class="kpi"><div class="kpi-label">Active Members</div><div class="kpi-value">${detail.members.filter((m) => m.is_active).length}</div></div>
    </div>

    <div class="grid-2" style="align-items:start;">
      <div class="card">
        <div class="card-header"><h3 class="card-title">DNS TXT Domain Ownership Verification</h3></div>
        ${detail.domains.map((d) => `
          <div style="border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;margin-bottom:10px;">
            <div style="display:flex;justify-content:space-between;align-items:center;"><strong>${escapeHtml(d.domain)}</strong> ${statusBadge(d.status)}</div>
            <p class="mono" style="font-size:0.78rem;margin:6px 0;word-break:break-all;">Host: ${escapeHtml(d.txt_record_host)}<br/>TXT Value: ${escapeHtml(d.txt_record_value)}</p>
            ${d.status !== "verified" ? `<button type="button" class="btn btn-primary btn-sm verify-dns-btn" data-id="${d.id}">Verify DNS TXT (Local Prototype Check)</button>` : `<span class="form-hint">Verified at ${escapeHtml(d.verified_at)}</span>`}
          </div>
        `).join("")}
        <form id="add-domain-form" style="display:flex;gap:8px;margin-top:10px;">
          <input type="text" id="new-domain-input" placeholder="careers.${escapeHtml(org.email_domain)}" required />
          <button class="btn btn-secondary btn-sm" type="submit">Add Domain</button>
        </form>
      </div>
      <div class="card">
        <div class="card-header"><h3 class="card-title">Invite HR Team Member</h3></div>
        <form id="invite-hr-form">
          <div class="form-group"><label>HR Email</label><input type="email" id="inv-email" placeholder="new.hr@${escapeHtml(org.email_domain)}" required /></div>
          <div class="form-group"><label>Role</label><select id="inv-role"><option value="hr">HR Professional</option><option value="signatory">Authorized Signatory</option><option value="company_admin">Company Admin</option></select></div>
          <button class="btn btn-primary" type="submit">Send Invitation</button>
        </form>
        <div style="margin-top:12px;">${invs.items.slice(0, 5).map((i) => `<div style="font-size:0.82rem;padding:6px 0;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;"><span>${escapeHtml(i.invited_email)} (${escapeHtml(i.role)})</span> ${statusBadge(i.status)}</div>`).join("")}</div>
      </div>
    </div>

    <div class="card">
      <h3 class="card-title" style="margin-bottom:12px;">Organization Members & Permissions</h3>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Organization members">
        <table>
          <thead><tr><th>Name</th><th>Email</th><th>Org Role</th><th>Signatory</th><th>Status</th><th>Action</th></tr></thead>
          <tbody>
            ${detail.members.map((m) => `<tr><td>${escapeHtml(m.full_name)}</td><td class="mono">${escapeHtml(m.email)}</td><td>${statusBadge(m.role)}</td><td>${m.is_authorized_signatory ? "Yes" : "No"}</td><td>${statusBadge(m.is_active ? "active" : "revoked")}</td><td style="display:flex;gap:6px;"><button type="button" class="btn btn-secondary btn-sm edit-mem-perm-btn" data-id="${m.id}" data-role="${escapeHtml(m.role)}" data-sig="${m.is_authorized_signatory ? "1" : "0"}">Permissions</button>${m.is_active && m.user_id !== user.id ? `<button type="button" class="btn btn-danger btn-sm rev-mem-btn" data-id="${m.id}">Revoke</button>` : ""}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h3 class="card-title" style="margin-bottom:10px;">Recent Organization Audit Trail</h3>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Audit trail">
        <table>
          <thead><tr><th>Timestamp</th><th>Action</th><th>Resource</th><th>Result</th></tr></thead>
          <tbody>${audits.items.slice(0, 10).map((a) => `<tr><td class="mono">${escapeHtml(a.created_at)}</td><td><strong>${escapeHtml(a.action)}</strong></td><td class="mono">${escapeHtml(a.target_resource)} #${escapeHtml(a.target_id || "")}</td><td>${statusBadge(a.result)}</td></tr>`).join("")}</tbody>
        </table>
      </div>
    </div>
  `;

  container.querySelectorAll(".verify-dns-btn").forEach((b) => {
    b.onclick = async () => {
      try { await apiFetch(`/organizations/${orgId}/domains/${b.dataset.id}/verify`, { method: "POST", body: { simulate_txt_published: true } }); showToast("Domain ownership verified!"); renderCompanyAdminPortal(container, user); } catch (err) { showToast(err.message, "error"); }
    };
  });
  document.getElementById("add-domain-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await apiFetch(`/organizations/${orgId}/domains`, { method: "POST", body: { domain: document.getElementById("new-domain-input").value } });
      showToast("Domain challenge created.");
      renderCompanyAdminPortal(container, user);
    } catch (err) { showToast(err.message, "error"); }
  };
  document.getElementById("invite-hr-form").onsubmit = async (e) => {
    e.preventDefault();
    try { await apiFetch(`/organizations/${orgId}/invitations`, { method: "POST", body: { invited_email: document.getElementById("inv-email").value, role: document.getElementById("inv-role").value } }); showToast("HR invitation created."); renderCompanyAdminPortal(container, user); } catch (err) { showToast(err.message, "error"); }
  };
  container.querySelectorAll(".edit-mem-perm-btn").forEach((b) => {
    b.onclick = () => {
      openModal(`Update Member #${b.dataset.id} Permissions`, `
        <form id="mem-perm-form">
          <div class="form-group">
            <label>Organization Role</label>
            <select id="mp-role">
              <option value="hr" ${b.dataset.role === "hr" ? "selected" : ""}>HR Professional</option>
              <option value="signatory" ${b.dataset.role === "signatory" ? "selected" : ""}>Authorized Signatory</option>
              <option value="company_admin" ${b.dataset.role === "company_admin" ? "selected" : ""}>Company Admin</option>
            </select>
          </div>
          <div class="checkbox-grid" style="margin-bottom:12px;">
            <label class="checkbox-pill"><input type="checkbox" id="mp-issue" checked /> Can Issue Offers</label>
            <label class="checkbox-pill"><input type="checkbox" id="mp-attest" checked /> Can Attest / Verify</label>
            <label class="checkbox-pill"><input type="checkbox" id="mp-manage" ${b.dataset.role === "company_admin" ? "checked" : ""} /> Can Manage Team</label>
            <label class="checkbox-pill"><input type="checkbox" id="mp-sig" ${b.dataset.sig === "1" ? "checked" : ""} /> Authorized Signatory</label>
          </div>
          <button class="btn btn-primary" type="submit">Save Permissions</button>
        </form>
      `, (close) => {
        document.getElementById("mem-perm-form").onsubmit = async (ev) => {
          ev.preventDefault();
          try {
            await apiFetch(`/organizations/${orgId}/members/${b.dataset.id}/permissions`, {
              method: "PUT",
              body: {
                role: document.getElementById("mp-role").value,
                can_issue: document.getElementById("mp-issue").checked,
                can_attest: document.getElementById("mp-attest").checked,
                can_manage_members: document.getElementById("mp-manage").checked,
                is_authorized_signatory: document.getElementById("mp-sig").checked,
              },
            });
            showToast("Member permissions updated.");
            close();
            renderCompanyAdminPortal(container, user);
          } catch (err) { showToast(err.message, "error"); }
        };
      });
    };
  });
  container.querySelectorAll(".rev-mem-btn").forEach((b) => {
    b.onclick = async () => {
      const ok = await confirmDialog({
        title: "Revoke Member Access?",
        message: "This immediately removes the member's ability to issue or attest offers for this organization.",
        confirmLabel: "Revoke Access",
        danger: true,
      });
      if (!ok) return;
      try { await apiFetch(`/organizations/${orgId}/members/${b.dataset.id}/revoke`, { method: "POST" }); showToast("Member access revoked."); renderCompanyAdminPortal(container, user); } catch (err) { showToast(err.message, "error"); }
    };
  });
}

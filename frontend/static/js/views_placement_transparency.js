/** Placement Coordinator Portal & Dedicated Transparency Analytics Dashboard. */
import { apiFetch, escapeHtml, formatMoney, paginateItems, renderEmptyState, renderPaginationBar, restoreSearchFocus } from "./api.js";
import { lifecycleBadge, renderBarChart, renderDonutBreakdown, renderSvgLineTrend, statusBadge, verificationBadge } from "./components.js";

export async function renderPlacementCoordinatorPortal(container, state = { tab: "overview", q: "", lc: "", page: 1 }) {
  const [ov, recs] = await Promise.all([apiFetch("/placement/overview"), apiFetch("/placement/records")]);
  const inst = ov.institution;
  const lc = ov.lifecycle_breakdown || {};
  const alertCount = (ov.verification_alerts?.length || 0) + (ov.fraud_alerts?.length || 0);

  const filtered = recs.items.filter((r) => {
    const matchLc = !state.lc || r.lifecycle_status === state.lc;
    const term = state.q.trim().toLowerCase();
    const matchQ = !term || [r.student_name, r.student_roll_no, r.company_name, r.designation, r.branch].some((v) => String(v || "").toLowerCase().includes(term));
    return matchLc && matchQ;
  });
  const pg = paginateItems(filtered, state.page, 8);

  const renderTabBody = () => {
    if (state.tab === "records") {
      return `
        <div class="card">
          <div class="card-header">
            <h3 class="card-title">Authorized Student Placement Records (${filtered.length})</h3>
            <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
              <input type="search" id="pl-search" placeholder="Search student, roll, company..." value="${escapeHtml(state.q)}" style="width:210px;" />
              <select id="pl-lc-filter" style="width:155px;">
                <option value="">All Lifecycles</option>
                ${["offered", "accepted", "joined", "declined", "withdrawn"].map((s) => `<option value="${s}" ${state.lc === s ? "selected" : ""}>${s.toUpperCase()}</option>`).join("")}
              </select>
            </div>
          </div>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Student placement records">
            <table>
              <thead><tr><th>Roll No</th><th>Student</th><th>Branch</th><th>Company</th><th>Designation</th><th>Verification</th><th>Lifecycle</th><th>Annual CTC</th></tr></thead>
              <tbody>
                ${pg.items.map((r) => `
                  <tr>
                    <td class="mono" style="white-space:nowrap;">${escapeHtml(r.student_roll_no || "—")}</td>
                    <td><strong>${escapeHtml(r.student_name)}</strong></td>
                    <td>${escapeHtml(r.branch || "—")}</td>
                    <td>${escapeHtml(r.company_name)}</td>
                    <td>${escapeHtml(r.designation)}</td>
                    <td>${verificationBadge(r.verification_status)}</td>
                    <td>${lifecycleBadge(r.lifecycle_status)}</td>
                    <td class="mono" style="white-space:nowrap;">${escapeHtml(formatMoney(r.annual_ctc))}</td>
                  </tr>
                `).join("") || `<tr><td colspan="8">${renderEmptyState({ title: "No matching student records", description: "Try clearing your search or lifecycle filter." })}</td></tr>`}
              </tbody>
            </table>
          </div>
          ${renderPaginationBar(pg, "pl-pg")}
        </div>
      `;
    }
    if (state.tab === "alerts") {
      return `
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px;">Verification & Recruitment Security Alerts</h3>
          ${(ov.verification_alerts || []).map((v) => `
            <div class="banner banner-amber" style="margin-bottom:8px;">
              <strong>Offer #${v.offer_id} (${escapeHtml(v.company_name)} — ${escapeHtml(v.designation)})</strong> ${verificationBadge(v.status)}
            </div>
          `).join("")}
          ${ov.fraud_alerts.map((a) => `
            <div class="banner banner-red" style="margin-bottom:8px;">
              <strong>${escapeHtml(a.entity_name)}</strong> (<code>${escapeHtml(a.entity_identifier)}</code>) ${statusBadge(a.visibility_status)}<br/>
              <span style="font-size:0.84rem;">${escapeHtml(a.summary)}</span>
            </div>
          `).join("") || (!(ov.verification_alerts || []).length ? renderEmptyState({ title: "No active alerts", description: "No suspicious offers or published fraud warnings affect your institution." }) : "")}
        </div>
      `;
    }
    return `
      <div class="grid-2">
        <div class="card">
          ${renderDonutBreakdown([
            { label: "Offered", value: lc.offered || 0, color: "#2563eb" },
            { label: "Accepted", value: lc.accepted || 0, color: "#059669" },
            { label: "Joined", value: lc.joined || 0, color: "#4f46e5" },
            { label: "Declined", value: lc.declined || 0, color: "#f59e0b" },
            { label: "Withdrawn", value: lc.withdrawn || 0, color: "#dc2626" },
          ], "Offer Lifecycle Distribution")}
        </div>
        <div class="card">
          ${ov.designation_compensation_trends.length
            ? renderBarChart(ov.designation_compensation_trends, "designation", "median_ctc", "Median CTC by Role (Cohort-Protected)", true)
            : `<h4 class="card-title" style="margin-bottom:10px;">Median CTC by Role (Cohort-Protected)</h4><div class="banner banner-amber">Groups smaller than minimum cohort size are suppressed (${ov.suppressed_small_cohorts} suppressed) to protect student privacy.</div>`}
        </div>
      </div>

      <div class="grid-2">
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px;">Offers Grouped by Company</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Company placement statistics">
            <table>
              <thead><tr><th>Company</th><th>Verified Offers</th></tr></thead>
              <tbody>
                ${ov.company_stats.map((c) => `<tr><td><strong>${escapeHtml(c.company)}</strong></td><td class="mono">${c.verified_offers}</td></tr>`).join("") || `<tr><td colspan="2">No verified offers yet.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <h3 class="card-title" style="margin-bottom:12px;">Offers Grouped by Role</h3>
          <div class="table-wrap" tabindex="0" role="region" aria-label="Role placement statistics">
            <table>
              <thead><tr><th>Role / Designation</th><th>Verified Offers</th></tr></thead>
              <tbody>
                ${(ov.role_stats || []).map((r) => `<tr><td><strong>${escapeHtml(r.role)}</strong></td><td class="mono">${r.verified_offers}</td></tr>`).join("") || `<tr><td colspan="2">No verified offers yet.</td></tr>`}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  };

  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">${escapeHtml(inst.name)} — Placement Cell</h1>
        <p class="page-sub">College Code: <code>${escapeHtml(inst.code)}</code> · ${escapeHtml(inst.city || "")} · Strictly isolated to your institution's authorized student records.</p>
      </div>
      <a class="btn btn-primary" href="/api/v1/placement/export-csv?institution_id=${inst.id}" target="_blank" rel="noopener">Export Placement Report (CSV)</a>
    </div>

    <div class="banner banner-blue">${escapeHtml(ov.privacy_notice)}</div>

    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi"><div class="kpi-label">Registered Students</div><div class="kpi-value">${ov.total_students}</div></div>
      <div class="kpi"><div class="kpi-label">Placed Students</div><div class="kpi-value" style="color:var(--emerald);">${ov.placed_students}</div></div>
      <div class="kpi"><div class="kpi-label">Verified Offers</div><div class="kpi-value">${ov.verified_offers}</div></div>
      <div class="kpi"><div class="kpi-label">Pending Verifications</div><div class="kpi-value" style="color:var(--amber);">${ov.pending_verifications}</div></div>
    </div>

    <div class="tabs" role="tablist">
      <button type="button" class="tab-btn ${state.tab === "overview" ? "active" : ""}" data-tab="overview">Overview & Analytics</button>
      <button type="button" class="tab-btn ${state.tab === "records" ? "active" : ""}" data-tab="records">Student Records (${recs.items.length})</button>
      <button type="button" class="tab-btn ${state.tab === "alerts" ? "active" : ""}" data-tab="alerts">Alerts (${alertCount})</button>
    </div>

    ${renderTabBody()}
  `;

  container.querySelectorAll(".tab-btn").forEach((b) => {
    b.onclick = () => renderPlacementCoordinatorPortal(container, { ...state, tab: b.dataset.tab });
  });
  const searchEl = document.getElementById("pl-search");
  if (searchEl) {
    searchEl.oninput = async (e) => {
      const pos = e.target.selectionStart;
      await renderPlacementCoordinatorPortal(container, { ...state, q: e.target.value, page: 1 });
      restoreSearchFocus("pl-search", pos);
    };
  }
  const lcEl = document.getElementById("pl-lc-filter");
  if (lcEl) lcEl.onchange = (e) => renderPlacementCoordinatorPortal(container, { ...state, lc: e.target.value, page: 1 });
  const prev = document.getElementById("pl-pg-prev");
  const next = document.getElementById("pl-pg-next");
  if (prev) prev.onclick = () => renderPlacementCoordinatorPortal(container, { ...state, page: pg.page - 1 });
  if (next) next.onclick = () => renderPlacementCoordinatorPortal(container, { ...state, page: pg.page + 1 });
}

export async function renderTransparencyDashboard(container) {
  const d = await apiFetch("/analytics/transparency");
  container.innerHTML = `
    <div class="page-header">
      <div>
        <h1 class="page-title">Transparency & Placement Analytics</h1>
        <p class="page-sub">${escapeHtml(d.scope)} · Role View: <strong>${escapeHtml(d.role_view.replace(/_/g, " "))}</strong></p>
      </div>
    </div>
    <div class="banner banner-amber">${escapeHtml(d.synthetic_demo_notice)}</div>

    <div class="grid-4" style="margin-bottom:18px;">
      <div class="kpi"><div class="kpi-label">Verified Offers</div><div class="kpi-value" style="color:var(--emerald);">${d.total_verified_offers}</div></div>
      <div class="kpi"><div class="kpi-label">Pending Verifications</div><div class="kpi-value" style="color:var(--amber);">${d.pending_verification_requests}</div></div>
      <div class="kpi"><div class="kpi-label">Accepted / Joined</div><div class="kpi-value">${d.accepted_offers} / ${d.joined_candidates}</div></div>
      <div class="kpi"><div class="kpi-label">Declined / Withdrawn</div><div class="kpi-value" style="color:var(--red);">${d.declined_offers} / ${d.withdrawn_offers}</div></div>
    </div>

    <div class="grid-2">
      <div class="card">
        ${renderSvgLineTrend(d.placement_trends_over_time, "month", "verified_offers", "Verified Offers Over Time")}
      </div>
      <div class="card">
        ${renderDonutBreakdown([
          { label: "Offered", value: d.offered_open || 0, color: "#2563eb" },
          { label: "Accepted", value: d.accepted_offers || 0, color: "#059669" },
          { label: "Joined", value: d.joined_candidates || 0, color: "#4f46e5" },
          { label: "Declined", value: d.declined_offers || 0, color: "#f59e0b" },
          { label: "Withdrawn", value: d.withdrawn_offers || 0, color: "#dc2626" },
        ], "Offer Lifecycle Distribution")}
      </div>
    </div>

    <div class="grid-2">
      <div class="card">
        ${renderBarChart(d.offers_by_company, "company", "count", "Verified Offers by Company", false)}
      </div>
      <div class="card">
        ${renderBarChart(d.offers_by_designation, "designation", "count", "Verified Offers by Role", false)}
      </div>
    </div>

    <div class="card">
      <h3 class="card-title" style="margin-bottom:12px;">Offers by Compensation Range (Cohort-Protected)</h3>
      ${d.offers_by_compensation_range.length
        ? renderBarChart(d.offers_by_compensation_range, "range", "count", "", false)
        : `<div class="banner banner-amber">Small cohorts suppressed (${d.suppressed_comp_buckets}) to prevent individual compensation disclosure.</div>`}
    </div>
  `;
}

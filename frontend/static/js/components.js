/** Reusable enterprise UI components: distinct verification/lifecycle badges, SVG charts, QR modal, Fraud Relationship Graph. */
import { escapeHtml, openModal, apiFetch, showToast } from "./api.js";

export function verificationBadge(status) {
  const s = String(status || "unknown").toLowerCase();
  const labels = {
    verified: ["badge-emerald", "✓ Verified"],
    pending_issuer_verification: ["badge-amber", "◷ Pending Verification"],
    pending_verification: ["badge-amber", "◷ Pending Verification"],
    rejected: ["badge-red", "✕ Rejected"],
    expired: ["badge-red", "⊘ Expired"],
    revoked: ["badge-red", "⊘ Revoked"],
    suspicious_review_required: ["badge-red", "⚠ Suspicious Review"],
  };
  const [cls, text] = labels[s] || ["badge-neutral", s.replace(/_/g, " ")];
  return `<span class="badge ${cls}">${escapeHtml(text)}</span>`;
}

export function lifecycleBadge(status) {
  const s = String(status || "offered").toLowerCase();
  const valid = ["offered", "accepted", "declined", "withdrawn", "joined"];
  const cls = valid.includes(s) ? `lc-${s}` : "";
  return `<span class="lc-badge ${cls}">${escapeHtml(s.charAt(0).toUpperCase() + s.slice(1))}</span>`;
}

export function statusBadge(status) {
  const s = String(status || "unknown").toLowerCase();
  if (["verified", "pending_issuer_verification", "suspicious_review_required", "rejected", "expired", "revoked"].includes(s)) {
    return verificationBadge(s);
  }
  if (["offered", "accepted", "declined", "withdrawn", "joined"].includes(s)) {
    return lifecycleBadge(s);
  }
  let cls = "badge-neutral";
  let icon = "•";
  if (["active", "confirmed", "identity_confirmed", "clean", "granted", "checks_passed_unverified_issuer", "no_duplicates_found", "upheld", "match", "success"].includes(s)) {
    cls = "badge-emerald";
    icon = "✓";
  } else if (["pending", "pending_review", "initial_review", "under_investigation", "evidence_requested", "review_recommended", "domain_verified", "same_template", "appealed", "restricted", "partially_verified", "open", "changed", "medium"].includes(s)) {
    cls = "badge-amber";
    icon = "◷";
  } else if (["not_verified", "substantiated", "published_warning", "suspected_modification", "reused_offer_identifier", "anomalies_detected", "tampered_invalid_signature", "high", "critical", "overturned", "denied_revoked", "denied_unauthorized"].includes(s)) {
    cls = "badge-red";
    icon = "!";
  } else if (["exact_duplicate", "similar_document", "info", "low", "draft", "read"].includes(s)) {
    cls = "badge-blue";
    icon = "i";
  }
  return `<span class="badge ${cls}"><span aria-hidden="true">${icon}</span> ${escapeHtml(s.replace(/_/g, " "))}</span>`;
}

export function renderBarChart(items, labelKey, valueKey, title = "", isCurrency = true) {
  if (!items || !items.length) {
    return `<div class="empty-state"><div class="empty-state-title">No qualifying data yet</div><p class="empty-state-desc">Data appears here once verified records meet cohort privacy thresholds.</p></div>`;
  }
  const maxVal = Math.max(...items.map((i) => Number(i[valueKey]) || 0), 1);
  const rows = items.map((item) => {
    const val = Number(item[valueKey]) || 0;
    const pct = Math.max(4, Math.round((val / maxVal) * 100));
    const formatted = isCurrency
      ? `₹${val.toLocaleString()}${item.cohort_size ? ` (n=${item.cohort_size})` : ""}`
      : `${val.toLocaleString()}`;
    return `
      <div style="margin-bottom:12px;">
        <div style="display:flex;justify-content:space-between;font-size:0.84rem;margin-bottom:4px;gap:8px;">
          <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(item[labelKey])}</strong>
          <span class="mono" style="color:var(--text-secondary);flex-shrink:0;">${formatted}</span>
        </div>
        <div style="background:var(--surface-alt);border-radius:5px;height:10px;overflow:hidden;">
          <div style="width:${pct}%;height:100%;background:var(--emerald);border-radius:5px;"></div>
        </div>
      </div>
    `;
  }).join("");
  return `<div>${title ? `<h4 class="card-title" style="margin-bottom:12px;">${escapeHtml(title)}</h4>` : ""}${rows}</div>`;
}

export function renderSvgLineTrend(items, labelKey, valueKey, title = "") {
  if (!items || !items.length) {
    return `<div class="empty-state"><div class="empty-state-title">No trend data yet</div><p class="empty-state-desc">Trends will render as verified offers are recorded over time.</p></div>`;
  }
  const w = 520, h = 190, padL = 36, padR = 16, padT = 18, padB = 30;
  const maxVal = Math.max(...items.map((x) => Number(x[valueKey]) || 0), 1);
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  const pts = items.map((it, idx) => {
    const x = items.length === 1 ? padL + innerW / 2 : padL + (idx / (items.length - 1)) * innerW;
    const y = padT + innerH - ((Number(it[valueKey]) || 0) / maxVal) * innerH;
    return { x, y, label: String(it[labelKey]), val: Number(it[valueKey]) || 0 };
  });
  const linePts = pts.map((p) => `${p.x},${p.y}`).join(" ");
  const areaPts = `${pts[0].x},${padT + innerH} ${linePts} ${pts[pts.length - 1].x},${padT + innerH}`;

  return `
    <div>
      ${title ? `<h4 class="card-title" style="margin-bottom:10px;">${escapeHtml(title)}</h4>` : ""}
      <svg role="img" aria-label="${escapeHtml(title || "Offer trend line chart")}" viewBox="0 0 ${w} ${h}" width="100%" style="max-height:200px;display:block;">
        <line x1="${padL}" y1="${padT + innerH}" x2="${w - padR}" y2="${padT + innerH}" stroke="var(--border-strong)" stroke-width="1"/>
        <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + innerH}" stroke="var(--border-strong)" stroke-width="1"/>
        <polygon points="${areaPts}" fill="var(--emerald)" opacity="0.12"/>
        <polyline fill="none" stroke="var(--emerald)" stroke-width="2.4" points="${linePts}"/>
        ${pts.map((p) => `
          <circle cx="${p.x}" cy="${p.y}" r="4" fill="var(--emerald)" stroke="var(--surface)" stroke-width="1.5"/>
          <text x="${p.x}" y="${p.y - 8}" text-anchor="middle" font-size="10" fill="var(--text)" font-weight="600">${p.val}</text>
          <text x="${p.x}" y="${h - 8}" text-anchor="middle" font-size="10" fill="var(--text-muted)">${escapeHtml(p.label)}</text>
        `).join("")}
      </svg>
    </div>
  `;
}

export function renderDonutBreakdown(segments, title = "") {
  const active = (segments || []).filter((s) => s.value > 0);
  const total = active.reduce((acc, s) => acc + s.value, 0);
  if (!total) {
    return `<div class="empty-state"><div class="empty-state-title">No distribution data</div><p class="empty-state-desc">No matching records in the database yet.</p></div>`;
  }
  const r = 46, c = 2 * Math.PI * r;
  let offset = 0;
  const circles = active.map((seg) => {
    const dash = (seg.value / total) * c;
    const el = `<circle cx="64" cy="64" r="${r}" fill="transparent" stroke="${seg.color}" stroke-width="14" stroke-dasharray="${dash} ${c - dash}" stroke-dashoffset="${-offset}" transform="rotate(-90 64 64)"/>`;
    offset += dash;
    return el;
  }).join("");

  return `
    <div>
      ${title ? `<h4 class="card-title" style="margin-bottom:12px;">${escapeHtml(title)}</h4>` : ""}
      <div style="display:flex;align-items:center;gap:20px;flex-wrap:wrap;">
        <svg role="img" aria-label="${escapeHtml(title || "Status breakdown donut chart")}" width="128" height="128" viewBox="0 0 128 128" style="flex-shrink:0;">
          <circle cx="64" cy="64" r="${r}" fill="transparent" stroke="var(--surface-alt)" stroke-width="14"/>
          ${circles}
          <text x="64" y="61" text-anchor="middle" font-size="18" font-weight="700" fill="var(--text)">${total}</text>
          <text x="64" y="76" text-anchor="middle" font-size="10" fill="var(--text-muted)">Total</text>
        </svg>
        <div style="flex:1;min-width:160px;display:flex;flex-direction:column;gap:6px;">
          ${active.map((s) => `
            <div style="display:flex;justify-content:space-between;align-items:center;font-size:0.83rem;">
              <span style="display:flex;align-items:center;gap:7px;">
                <span style="width:10px;height:10px;border-radius:3px;background:${s.color};display:inline-block;"></span>
                ${escapeHtml(s.label)}
              </span>
              <strong class="mono">${s.value} (${Math.round((s.value / total) * 100)}%)</strong>
            </div>
          `).join("")}
        </div>
      </div>
    </div>
  `;
}

export async function showCredentialQrModal(credentialUid) {
  try {
    const data = await apiFetch(`/credentials/${encodeURIComponent(credentialUid)}/verify`);
    openModal(`Verifiable Credential — ${credentialUid}`, `
      <div style="display:flex;gap:20px;align-items:flex-start;flex-wrap:wrap;">
        <div style="padding:10px;border:1px solid var(--border);border-radius:10px;background:#fff;flex-shrink:0;">${data.qr_svg}</div>
        <div style="flex:1;min-width:240px;">
          <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">
            ${statusBadge(data.current_status)}
            ${data.signature_valid ? statusBadge("Ed25519 Valid") : statusBadge("Invalid Signature")}
          </div>
          <div class="table-wrap">
            <table>
              <tr><th>Issuer</th><td>${escapeHtml(data.issuer_organization)}</td></tr>
              <tr><th>Offer Ref</th><td class="mono">${escapeHtml(data.offer_reference)}</td></tr>
              <tr><th>Designation</th><td>${escapeHtml(data.designation)}</td></tr>
              <tr><th>Expires</th><td class="mono">${escapeHtml(data.expires_at)}</td></tr>
            </table>
          </div>
          <p class="form-hint" style="margin-top:10px;">${escapeHtml(data.privacy_notice)}</p>
          <div style="margin-top:12px;">
            <a class="btn btn-primary btn-sm" href="#/verify/${encodeURIComponent(credentialUid)}" id="qr-open-pub-link">Open Public Verification Page</a>
          </div>
        </div>
      </div>
    `, (close) => {
      const link = document.getElementById("qr-open-pub-link");
      if (link) link.onclick = () => close();
    });
  } catch (err) {
    showToast(err.message, "error");
  }
}

export function renderRelationshipGraph(containerEl, graphData) {
  const { nodes = [], edges = [] } = graphData;
  if (!nodes.length) {
    containerEl.innerHTML = `<div class="empty-state"><div class="empty-state-title">No relationships recorded</div><p class="empty-state-desc">Entities and links will appear as offers and fraud reports are created.</p></div>`;
    return;
  }
  const width = 880, height = 430;
  const cx = width / 2, cy = height / 2;
  const rx = 340, ry = 165;
  const pos = {};
  nodes.forEach((n, idx) => {
    const angle = (2 * Math.PI * idx) / nodes.length;
    pos[n.id] = { x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) };
  });

  const colorMap = {
    organization: "#059669",
    verified_domain: "#0284c7",
    offer: "#0f766e",
    fingerprint: "#6366f1",
    fraud_report: "#dc2626",
    suspected_domain: "#b91c1c",
    recruiter_lead: "#d97706",
  };

  const edgeSvg = edges.map((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return "";
    const dashed = e.confidence === "investigative_lead" ? 'stroke-dasharray="5,4"' : "";
    const stroke = e.confidence === "investigative_lead" ? "#d97706" : "#64748b";
    return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${stroke}" stroke-width="1.5" ${dashed} opacity="0.72"/>`;
  }).join("");

  const nodeSvg = nodes.map((n) => {
    const p = pos[n.id];
    const fill = colorMap[n.type] || "#475569";
    return `
      <g class="graph-node" data-id="${escapeHtml(n.id)}" tabindex="0" role="button" aria-label="${escapeHtml(n.label)}" style="cursor:pointer;">
        <circle cx="${p.x}" cy="${p.y}" r="17" fill="${fill}" stroke="#fff" stroke-width="2"/>
        <text x="${p.x}" y="${p.y + 30}" text-anchor="middle" font-size="10.5" fill="var(--text)" font-weight="600">${escapeHtml(n.label.slice(0, 22))}</text>
      </g>
    `;
  }).join("");

  containerEl.innerHTML = `
    <div class="banner banner-amber" style="font-size:0.82rem;">${escapeHtml(graphData.disclaimer)}</div>
    <div style="display:flex;gap:12px;flex-wrap:wrap;margin-bottom:10px;font-size:0.78rem;color:var(--text-muted);">
      ${Object.entries(colorMap).map(([k, col]) => `<span style="display:inline-flex;align-items:center;gap:5px;"><span style="width:9px;height:9px;border-radius:50%;background:${col};"></span>${escapeHtml(k.replace(/_/g, " "))}</span>`).join("")}
    </div>
    <div style="overflow-x:auto;border:1px solid var(--border);border-radius:var(--radius-sm);background:var(--surface-alt);">
      <svg role="img" aria-label="Interactive fraud investigation entity relationship graph" viewBox="0 0 ${width} ${height}" width="100%" style="min-width:640px;max-height:440px;">
        ${edgeSvg}
        ${nodeSvg}
      </svg>
    </div>
    <div id="graph-node-detail" class="card" style="margin-top:12px;margin-bottom:0;">
      <span style="color:var(--text-muted);font-size:0.86rem;">Select any node in the graph to inspect its database record and connected edges.</span>
    </div>
  `;

  const inspectNode = (g) => {
    const nid = g.getAttribute("data-id");
    const node = nodes.find((x) => x.id === nid);
    const rel = edges.filter((e) => e.source === nid || e.target === nid);
    document.getElementById("graph-node-detail").innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;flex-wrap:wrap;gap:8px;">
        <strong>${escapeHtml(node.label)}</strong>
        <div style="display:flex;gap:6px;">${statusBadge(node.type)} ${statusBadge(node.risk)}</div>
      </div>
      <div style="font-size:0.83rem;color:var(--text-muted);margin-bottom:6px;">Connected Edges (${rel.length}):</div>
      <ul style="padding-left:18px;font-size:0.83rem;">
        ${rel.map((e) => `<li><code>${escapeHtml(e.source)}</code> — <strong>${escapeHtml(e.label)}</strong> (${escapeHtml(e.confidence)}) → <code>${escapeHtml(e.target)}</code></li>`).join("")}
      </ul>
    `;
  };
  containerEl.querySelectorAll(".graph-node").forEach((g) => {
    g.onclick = () => inspectNode(g);
    g.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); inspectNode(g); } };
  });
}

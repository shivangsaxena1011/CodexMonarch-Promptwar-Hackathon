/** OfferTrust live API client, native <dialog> modals, confirmations, skeletons, and pagination helpers. */

const API_BASE = "/api/v1";

export async function apiFetch(path, options = {}) {
  const opts = {
    credentials: "include",
    headers: { ...(options.headers || {}) },
    ...options,
  };
  if (opts.body && !(opts.body instanceof FormData) && typeof opts.body === "object") {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(`${API_BASE}${path}`, opts);
  const contentType = res.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const msg = typeof data === "object" && data.detail ? data.detail : `Request failed (${res.status})`;
    throw new Error(msg);
  }
  return data;
}

export function showToast(message, type = "success") {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const el = document.createElement("div");
  el.className = `toast ${type === "error" ? "error" : ""}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

function attachLightDismissFallback(dialog) {
  if ("closedBy" in HTMLDialogElement.prototype) {
    dialog.setAttribute("closedby", "any");
    return;
  }
  if (dialog.dataset.lightDismissBound) return;
  dialog.dataset.lightDismissBound = "1";
  let pressedOutside = false;
  const outside = (e) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  dialog.addEventListener("pointerdown", (e) => { pressedOutside = outside(e); });
  dialog.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e)) dialog.close(); });
}

export function openModal(title, bodyHtml, onMount = null) {
  const dialog = document.getElementById("app-dialog");
  const titleEl = document.getElementById("app-dialog-title");
  const bodyEl = document.getElementById("app-dialog-body");
  const closeBtn = document.getElementById("app-dialog-close");
  if (!dialog || !titleEl || !bodyEl) return;

  titleEl.textContent = title;
  bodyEl.innerHTML = bodyHtml;
  attachLightDismissFallback(dialog);

  const close = () => {
    if (dialog.open) dialog.close();
  };
  closeBtn.onclick = close;

  if (!dialog.open) dialog.showModal();
  if (onMount) onMount(close);
}

export function confirmDialog({ title, message, consequence = "", confirmLabel = "Confirm", danger = false }) {
  return new Promise((resolve) => {
    const dialog = document.getElementById("confirm-dialog");
    const titleEl = document.getElementById("confirm-dialog-title");
    const descEl = document.getElementById("confirm-dialog-desc");
    const okBtn = document.getElementById("confirm-ok-btn");
    const cancelBtn = document.getElementById("confirm-cancel-btn");
    if (!dialog) {
      resolve(window.confirm(`${title}\n\n${message}`));
      return;
    }

    titleEl.textContent = title;
    descEl.innerHTML = `
      <p style="font-size:0.9rem;color:var(--text-secondary);">${escapeHtml(message)}</p>
      ${consequence ? `<div class="banner ${danger ? "banner-red" : "banner-amber"}" style="margin-top:12px;margin-bottom:0;"><strong>Consequence:</strong> ${escapeHtml(consequence)}</div>` : ""}
    `;
    okBtn.textContent = confirmLabel;
    okBtn.className = `btn ${danger ? "btn-danger" : "btn-primary"}`;
    dialog.returnValue = "";

    const onClose = () => {
      const confirmed = dialog.returnValue === "confirm";
      dialog.returnValue = "";
      dialog.removeEventListener("close", onClose);
      resolve(confirmed);
    };
    dialog.addEventListener("close", onClose);
    dialog.showModal();
    cancelBtn?.focus();
  });
}

export function renderSkeleton(rows = 4) {
  return `
    <div class="card">
      ${Array.from({ length: rows }).map((_, i) => `<div class="skeleton" style="width:${95 - i * 10}%;margin-bottom:10px;"></div>`).join("")}
    </div>
  `;
}

export function renderEmptyState({ title, description, actionLabel = "", actionId = "" }) {
  return `
    <div class="empty-state">
      <div class="empty-state-title">${escapeHtml(title)}</div>
      <p class="empty-state-desc">${escapeHtml(description)}</p>
      ${actionLabel ? `<button type="button" class="btn btn-primary btn-sm" id="${escapeHtml(actionId)}">${escapeHtml(actionLabel)}</button>` : ""}
    </div>
  `;
}

export function renderErrorState(message, retryId = "retry-view-btn") {
  return `
    <div class="card">
      <div class="banner banner-red" role="alert"><strong>Unable to load view:</strong> ${escapeHtml(message)}</div>
      <button type="button" class="btn btn-secondary btn-sm" id="${escapeHtml(retryId)}">Retry</button>
    </div>
  `;
}

export function paginateItems(items, page = 1, pageSize = 8) {
  const total = items.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const start = (safePage - 1) * pageSize;
  return {
    items: items.slice(start, start + pageSize),
    page: safePage,
    totalPages,
    total,
  };
}

export function renderPaginationBar(pg, prefix) {
  if (pg.total <= 8 && pg.totalPages <= 1) return "";
  return `
    <div class="pagination-bar">
      <span>Showing page <strong>${pg.page}</strong> of <strong>${pg.totalPages}</strong> (${pg.total} records)</span>
      <div style="display:flex;gap:6px;">
        <button type="button" class="btn btn-secondary btn-sm" id="${prefix}-prev" ${pg.page <= 1 ? "disabled" : ""}>Previous</button>
        <button type="button" class="btn btn-secondary btn-sm" id="${prefix}-next" ${pg.page >= pg.totalPages ? "disabled" : ""}>Next</button>
      </div>
    </div>
  `;
}

export function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function restoreSearchFocus(inputId, cursorPos) {
  const el = document.getElementById(inputId);
  if (!el) return;
  el.focus();
  if (typeof cursorPos === "number" && el.setSelectionRange) {
    el.setSelectionRange(cursorPos, cursorPos);
  }
}

export function formatMoney(val) {
  if (val === null || val === undefined || val === "") return "—";
  const raw = String(val).trim();
  if (/^\d+(?:\.\d+)?$/.test(raw)) {
    return `₹${Number(raw).toLocaleString("en-IN")}`;
  }
  return raw;
}

const FIELD_LABELS = {
  has_other_offer: "Other Offer Exists",
  company_name: "Company",
  designation: "Designation",
  annual_ctc: "Annual CTC",
  base_salary: "Fixed Pay",
  variable_comp: "Variable Pay",
  joining_bonus: "Joining Bonus",
  lifecycle_status: "Offer Status",
  joining_date: "Joining Date",
  overall_status: "Verification Status",
};

export function formatFieldLabel(key) {
  return FIELD_LABELS[key] || String(key || "").replace(/_/g, " ");
}

export function formatFieldList(fields) {
  return (fields || []).map(formatFieldLabel).join(", ");
}

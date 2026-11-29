/** OfferTrust SPA Router, 6-Role Enterprise Navigation Shell, Mobile Drawer, Notification Badge, and Theme Controller. */
import { apiFetch, escapeHtml, renderErrorState, renderSkeleton, showToast } from "./api.js";
import { renderForgotPassword, renderLanding, renderLogin, renderPublicRegistry, renderPublicVerify, renderRegister } from "./views_public.js";
import { renderCandidateCompensation, renderCandidateDashboard, renderCandidateOffers, renderCandidateUpload, renderCandidateWallet, renderFraudReporting, renderSalaryIntelligence, renderUserSecurity } from "./views_candidate.js";
import { renderCompanyAdminPortal, renderHRDashboard, renderHRIssueOffer } from "./views_hr_company.js";
import { renderFraudGraphPage, renderInvestigatorPortal, renderSuperAdminPortal } from "./views_investigator_admin.js";
import { renderPlacementCoordinatorPortal, renderTransparencyDashboard } from "./views_placement_transparency.js";

let currentUser = null;

function initTheme() {
  const saved = localStorage.getItem("offertrust_theme") || "light";
  document.documentElement.setAttribute("data-theme", saved);
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme") || "light";
  const next = cur === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  localStorage.setItem("offertrust_theme", next);
}

function navigate(path) {
  window.location.hash = `#${path}`;
}

function defaultHomeForRole(role) {
  if (role === "candidate") return "/candidate/dashboard";
  if (role === "hr") return "/hr/dashboard";
  if (role === "company_admin") return "/company/dashboard";
  if (role === "placement_coordinator") return "/placement/dashboard";
  if (role === "investigator") return "/investigator/cases";
  if (role === "super_admin") return "/admin/overview";
  return "/";
}

function sidebarItemsForRole(role) {
  const common = [
    { path: "/transparency", label: "Transparency Analytics" },
    { path: "/salary-intelligence", label: "Salary Intelligence" },
    { path: "/public-registry", label: "Trust & Risk Registry" },
    { path: "/verify", label: "Verify Credential QR" },
    { path: "/security", label: "Profile, Alerts & Security" },
  ];
  if (role === "candidate") {
    return [
      { section: "Candidate Workspace" },
      { path: "/candidate/dashboard", label: "Overview" },
      { path: "/candidate/upload", label: "Upload Offer Letter" },
      { path: "/candidate/offers", label: "My Offers & Compare" },
      { path: "/candidate/wallet", label: "Verified Offer Wallet" },
      { path: "/candidate/compensation", label: "Compensation & Consent" },
      { path: "/candidate/report", label: "Fraud Reports & Appeals" },
      { section: "Analytics & Trust" },
      ...common,
    ];
  }
  if (role === "placement_coordinator") {
    return [
      { section: "Placement Cell" },
      { path: "/placement/dashboard", label: "Placement Overview & CSV" },
      { path: "/transparency", label: "Transparency Analytics" },
      { path: "/public-registry", label: "Fraud & Risk Alerts" },
      { path: "/verify", label: "Verify Credential QR" },
      { path: "/security", label: "Profile, Alerts & Security" },
    ];
  }
  if (role === "hr") {
    return [
      { section: "HR Workspace" },
      { path: "/hr/dashboard", label: "Inbox & Multi-Offer Check" },
      { path: "/hr/issue", label: "Company Offers & Issuance" },
      { path: "/candidate/report", label: "Report Fraud" },
      { section: "Analytics & Trust" },
      ...common,
    ];
  }
  if (role === "company_admin") {
    return [
      { section: "Company Administration" },
      { path: "/company/dashboard", label: "Organization & Domains" },
      { path: "/hr/dashboard", label: "HR Inbox & Multi-Offer" },
      { path: "/hr/issue", label: "Company Offers Ledger" },
      { section: "Analytics & Trust" },
      ...common,
    ];
  }
  if (role === "investigator") {
    return [
      { section: "Investigation Suite" },
      { path: "/investigator/cases", label: "Cases & Diff Comparator" },
      { path: "/investigator/graph", label: "Fraud Relationship Graph" },
      { section: "Analytics & Trust" },
      ...common,
    ];
  }
  if (role === "super_admin") {
    return [
      { section: "Platform Governance" },
      { path: "/admin/overview", label: "Governance & Security" },
      { path: "/investigator/cases", label: "Investigations" },
      { path: "/investigator/graph", label: "Fraud Graph" },
      { path: "/company/dashboard", label: "Organizations" },
      { section: "Analytics & Trust" },
      ...common,
    ];
  }
  return [];
}

async function hydrateSession() {
  try {
    currentUser = await apiFetch("/auth/me");
  } catch {
    currentUser = null;
  }
}

async function renderApp() {
  const hash = window.location.hash.replace(/^#/, "") || "/";
  const appEl = document.getElementById("app");
  const unread = currentUser?.unread_notifications || 0;
  const isPublicRoute =
    hash === "/" ||
    hash.startsWith("/verify") ||
    hash === "/public-registry" ||
    hash === "/login" ||
    hash === "/register" ||
    hash === "/forgot-password";

  if (!currentUser && !isPublicRoute) {
    navigate("/login");
    return;
  }

  const showSidebar = Boolean(currentUser && !isPublicRoute);
  const topbarHtml = `
    <a href="#view-root" class="skip-link" id="skip-to-main">Skip to main content</a>
    <header class="topbar">
      <div class="topbar-left">
        ${showSidebar ? `<button type="button" class="mobile-menu-btn" id="mobile-menu-btn" aria-label="Toggle navigation" aria-expanded="false">☰</button>` : ""}
        <button type="button" class="brand" id="brand-home">
          <span class="brand-badge">OT</span>
          <span>OfferTrust</span>
        </button>
        <span class="brand-tag">Verified Recruitment Intelligence</span>
      </div>
      <nav class="nav-links" aria-label="Global navigation">
        <button type="button" class="nav-btn nav-hide-mobile ${hash.startsWith("/verify") ? "active" : ""}" id="nav-verify">Verify QR</button>
        <button type="button" class="nav-btn nav-hide-mobile ${hash === "/public-registry" ? "active" : ""}" id="nav-registry">Trust Registry</button>
        <a class="nav-btn nav-hide-mobile" href="/docs" target="_blank" rel="noopener">API Docs</a>
        <button type="button" class="nav-btn" id="theme-toggle-btn" aria-label="Toggle color theme">Theme</button>
        ${currentUser ? `
          <button type="button" class="nav-btn" id="nav-notifs">Alerts ${unread > 0 ? `<span class="badge badge-amber">${unread}</span>` : ""}</button>
          <span class="user-chip">
            <span>${escapeHtml(currentUser.full_name)}</span>
            <span class="user-role-tag">${escapeHtml(currentUser.role.replace(/_/g, " "))}</span>
          </span>
          <button type="button" class="btn btn-secondary btn-sm" id="logout-btn">Sign Out</button>
        ` : `<button type="button" class="btn btn-primary btn-sm" id="nav-login-btn">Sign In</button>`}
      </nav>
    </header>
  `;

  if (showSidebar) {
    const items = sidebarItemsForRole(currentUser.role);
    appEl.innerHTML = `
      ${topbarHtml}
      <div class="app-shell">
        <aside class="sidebar" id="app-sidebar" aria-label="Role navigation">
          ${items.map((it) => it.section
            ? `<div class="sidebar-section">${escapeHtml(it.section)}</div>`
            : `<button type="button" class="side-item ${hash === it.path ? "active" : ""}" ${hash === it.path ? 'aria-current="page"' : ""} data-path="${it.path}">${escapeHtml(it.label)}</button>`
          ).join("")}
        </aside>
        <main class="main-content" id="view-root" tabindex="-1">${renderSkeleton(5)}</main>
      </div>
    `;
    const sidebarEl = document.getElementById("app-sidebar");
    const menuBtn = document.getElementById("mobile-menu-btn");
    if (menuBtn && sidebarEl) {
      menuBtn.onclick = () => {
        const open = sidebarEl.classList.toggle("open");
        menuBtn.setAttribute("aria-expanded", open ? "true" : "false");
      };
    }
    appEl.querySelectorAll(".side-item").forEach((b) => {
      b.onclick = () => {
        sidebarEl?.classList.remove("open");
        navigate(b.dataset.path);
      };
    });
  } else {
    appEl.innerHTML = `${topbarHtml}<main id="view-root" tabindex="-1">${renderSkeleton(4)}</main>`;
  }
  const skipEl = document.getElementById("skip-to-main");
  if (skipEl) {
    skipEl.onclick = (e) => { e.preventDefault(); document.getElementById("view-root")?.focus(); };
  }

  document.getElementById("brand-home").onclick = () => navigate(currentUser ? defaultHomeForRole(currentUser.role) : "/");
  document.getElementById("nav-verify").onclick = () => navigate("/verify");
  document.getElementById("nav-registry").onclick = () => navigate("/public-registry");
  document.getElementById("theme-toggle-btn").onclick = toggleTheme;
  const nBtn = document.getElementById("nav-notifs");
  if (nBtn) nBtn.onclick = () => navigate("/security");
  const loginBtn = document.getElementById("nav-login-btn");
  if (loginBtn) loginBtn.onclick = () => navigate("/login");
  const logoutBtn = document.getElementById("logout-btn");
  if (logoutBtn) {
    logoutBtn.onclick = async () => {
      await apiFetch("/auth/logout", { method: "POST" });
      currentUser = null;
      showToast("Signed out.");
      navigate("/");
      renderApp();
    };
  }

  const root = document.getElementById("view-root");
  try {
    if (hash === "/") renderLanding(root, navigate);
    else if (hash === "/verify") await renderPublicVerify(root, "");
    else if (hash.startsWith("/verify/")) await renderPublicVerify(root, decodeURIComponent(hash.slice(8)));
    else if (hash === "/public-registry") await renderPublicRegistry(root);
    else if (hash === "/login") renderLogin(root, async () => { await hydrateSession(); navigate(defaultHomeForRole(currentUser.role)); });
    else if (hash === "/register") renderRegister(root, async () => { await hydrateSession(); navigate(defaultHomeForRole(currentUser.role)); });
    else if (hash === "/forgot-password") renderForgotPassword(root, navigate);
    else if (hash === "/candidate/dashboard") await renderCandidateDashboard(root, navigate);
    else if (hash === "/candidate/upload") await renderCandidateUpload(root);
    else if (hash === "/candidate/offers") await renderCandidateOffers(root);
    else if (hash === "/candidate/wallet") await renderCandidateWallet(root);
    else if (hash === "/candidate/compensation") await renderCandidateCompensation(root);
    else if (hash === "/candidate/report") await renderFraudReporting(root);
    else if (hash === "/placement/dashboard") await renderPlacementCoordinatorPortal(root);
    else if (hash === "/transparency") await renderTransparencyDashboard(root);
    else if (hash === "/hr/dashboard") await renderHRDashboard(root, currentUser);
    else if (hash === "/hr/issue") await renderHRIssueOffer(root, currentUser);
    else if (hash === "/company/dashboard") await renderCompanyAdminPortal(root, currentUser);
    else if (hash === "/investigator/cases") await renderInvestigatorPortal(root);
    else if (hash === "/investigator/graph") await renderFraudGraphPage(root);
    else if (hash === "/admin/overview") await renderSuperAdminPortal(root);
    else if (hash === "/salary-intelligence") await renderSalaryIntelligence(root);
    else if (hash === "/security") await renderUserSecurity(root);
    else renderLanding(root, navigate);
  } catch (err) {
    root.innerHTML = renderErrorState(err.message, "retry-route-btn");
    const retryBtn = document.getElementById("retry-route-btn");
    if (retryBtn) retryBtn.onclick = () => renderApp();
  }
}

initTheme();
window.addEventListener("hashchange", renderApp);
(async () => {
  await hydrateSession();
  await renderApp();
})();

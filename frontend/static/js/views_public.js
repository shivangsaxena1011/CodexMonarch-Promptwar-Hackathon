/** Public Pages: Enterprise Landing, Public QR Verification, Public Trust Registry, Sign In, Sign Up (Role Onboarding), Forgot/Reset Password. */
import { apiFetch, escapeHtml, openModal, showToast } from "./api.js";
import { statusBadge } from "./components.js";

export function renderLanding(container, navigate) {
  container.innerHTML = `
    <div class="public-wrap">
      <section class="hero-enterprise">
        <div class="badge badge-emerald" style="background:rgba(16,185,129,0.18);color:#6ee7b7;border-color:rgba(16,185,129,0.35);margin-bottom:14px;">
          OfferTrust · Verified Recruitment Infrastructure
        </div>
        <h1>Proof over PDFs. Secure offers. Verified compensation. Accountable recruitment.</h1>
        <p>Static PDF offer letters are easy to forge and impossible to verify on sight. OfferTrust replaces unverified claims with issuer-attested Ed25519 credentials, consent-gated compensation sharing, and evidence-backed fraud governance.</p>
        <div class="hero-actions">
          <button type="button" class="btn btn-primary" id="hero-login-btn">Sign In to Workspace</button>
          <button type="button" class="btn btn-secondary" style="background:rgba(255,255,255,0.1);color:#fff;border-color:rgba(255,255,255,0.22);" id="hero-register-btn">Create Account</button>
          <button type="button" class="btn btn-secondary" style="background:rgba(255,255,255,0.1);color:#fff;border-color:rgba(255,255,255,0.22);" id="hero-verify-btn">Verify a Credential QR</button>
          <button type="button" class="btn btn-secondary" style="background:rgba(255,255,255,0.1);color:#fff;border-color:rgba(255,255,255,0.22);" id="hero-registry-btn">Trust & Risk Registry</button>
        </div>
      </section>

      <section style="margin-bottom:28px;">
        <div class="page-header" style="margin-bottom:14px;">
          <div>
            <h2 class="page-title" style="font-size:1.25rem;">Why Recruitment Needs Cryptographic Trust</h2>
            <p class="page-sub">Addressing fake offer letters, altered compensation disclosures, and unverified blacklists without compromising candidate privacy.</p>
          </div>
        </div>
        <div class="grid-3">
          <div class="card">
            <div class="step-num">01</div>
            <h3 class="card-title">The Recruitment Trust Problem</h3>
            <p class="page-sub" style="margin-top:6px;">Candidates face fake recruiter scams and forged letters, while HR teams cannot verify competing offers without invasive PDF forwarding.</p>
          </div>
          <div class="card">
            <div class="step-num">02</div>
            <h3 class="card-title">How OfferTrust Works</h3>
            <p class="page-sub" style="margin-top:6px;">Uploaded offers undergo SHA-256 hashing, OCR extraction, and 6-layer duplicate checks—then wait for independent HR attestation to mint an Ed25519 credential.</p>
          </div>
          <div class="card">
            <div class="step-num">03</div>
            <h3 class="card-title">Privacy & Evidence First</h3>
            <p class="page-sub" style="margin-top:6px;">Compensation sharing is strictly field-level and time-bounded. Fraud reports enter private investigation queues; unverified claims never become public blacklists.</p>
          </div>
        </div>
      </section>

      <section style="margin-bottom:28px;">
        <h2 class="page-title" style="font-size:1.25rem;margin-bottom:14px;">Built for Every Recruitment Stakeholder</h2>
        <div class="grid-3">
          <div class="card">
            <h3 class="card-title">Candidates & Students</h3>
            <p class="page-sub" style="margin-top:6px;">Manage multiple offers, compare verified vs. unverified terms side by side, track lifecycle separately from verification, and control exact HR data consent.</p>
          </div>
          <div class="card">
            <h3 class="card-title">HR & Company Admins</h3>
            <p class="page-sub" style="margin-top:6px;">Verify corporate domains via DNS TXT, issue unique tamper-evident offer IDs, confirm candidate uploads, and request consent-based multi-offer checks.</p>
          </div>
          <div class="card">
            <h3 class="card-title">Placement Cells & Investigators</h3>
            <p class="page-sub" style="margin-top:6px;">College-isolated placement analytics without exposing raw PDFs or private salaries, paired with forensic diffing and formal appeal workflows.</p>
          </div>
        </div>
      </section>

      <section class="grid-2" style="margin-bottom:24px;">
        <div class="card" style="margin-bottom:0;">
          <h3 class="card-title">Verification & Cryptography</h3>
          <p class="page-sub" style="margin-top:6px;">Every verified offer is backed by an asymmetric Ed25519 signature over canonical JSON, verifiable via public QR without exposing candidate PII or salary figures.</p>
        </div>
        <div class="card" style="margin-bottom:0;">
          <h3 class="card-title">Security & Data Protection</h3>
          <p class="page-sub" style="margin-top:6px;">Compensation fields are encrypted at rest (Fernet), uploads are scanned and quarantined for active payloads, and audit logs are append-only at the database layer.</p>
        </div>
      </section>

      <footer class="site-footer">
        <div><strong>OfferTrust</strong> · Proof over PDFs. Privacy over Exposure. Evidence over Allegations.</div>
        <div style="display:flex;gap:16px;">
          <a href="#/verify">Public QR Verifier</a>
          <a href="#/public-registry">Trust Registry</a>
          <a href="/docs" target="_blank" rel="noopener">OpenAPI Docs</a>
        </div>
      </footer>
    </div>
  `;
  document.getElementById("hero-login-btn").onclick = () => navigate("/login");
  document.getElementById("hero-register-btn").onclick = () => navigate("/register");
  document.getElementById("hero-verify-btn").onclick = () => navigate("/verify");
  document.getElementById("hero-registry-btn").onclick = () => navigate("/public-registry");
}

export async function renderPublicVerify(container, initialUid = "") {
  container.innerHTML = `
    <div class="public-wrap" style="max-width:780px;">
      <div class="page-header">
        <div>
          <h1 class="page-title">Public Credential Verification</h1>
          <p class="page-sub">Cryptographically validate an OfferTrust Ed25519 credential signature and live revocation status. Private salary and candidate contact info are never exposed.</p>
        </div>
      </div>
      <div class="card">
        <form id="verify-form" style="display:flex;gap:10px;flex-wrap:wrap;">
          <input type="text" id="cred-uid-input" placeholder="Enter Credential UID (e.g., ot-vc-...)" value="${escapeHtml(initialUid)}" required style="flex:1;min-width:220px;" />
          <button class="btn btn-primary" type="submit" id="verify-submit-btn">Verify Signature</button>
        </form>
      </div>
      <div id="verify-result"></div>
    </div>
  `;

  async function doVerify(uid) {
    if (!uid) return;
    const out = document.getElementById("verify-result");
    const btn = document.getElementById("verify-submit-btn");
    btn.disabled = true;
    out.innerHTML = `<div class="card"><div class="skeleton" style="width:65%;margin-bottom:10px;"></div><div class="skeleton" style="width:45%;"></div></div>`;
    try {
      const d = await apiFetch(`/credentials/${encodeURIComponent(uid.trim())}/verify`);
      const bannerCls = d.issuance_confirmed ? "banner-emerald" : "banner-red";
      out.innerHTML = `
        <div class="card">
          <div class="banner ${bannerCls}">
            <strong>${d.issuance_confirmed ? "VERIFIED ACTIVE CREDENTIAL" : "CREDENTIAL NOT ACTIVE / VERIFICATION FAILED"}</strong>
            — Status: ${escapeHtml(d.current_status.toUpperCase())} · Ed25519 Signature: ${d.signature_valid ? "VALID" : "INVALID"}
          </div>
          <div style="display:flex;gap:24px;align-items:flex-start;flex-wrap:wrap;">
            <div style="padding:10px;border:1px solid var(--border);border-radius:10px;background:#fff;">${d.qr_svg}</div>
            <div style="flex:1;min-width:260px;">
              <div class="table-wrap">
                <table>
                  <tr><th>Issuer Organization</th><td>${escapeHtml(d.issuer_organization)} ${statusBadge(d.organization_verification_status)}</td></tr>
                  <tr><th>Issuer DID</th><td class="mono">${escapeHtml(d.issuer_did)}</td></tr>
                  <tr><th>Offer Reference</th><td class="mono">${escapeHtml(d.offer_reference)}</td></tr>
                  <tr><th>Designation</th><td>${escapeHtml(d.designation)}</td></tr>
                  <tr><th>Issued At</th><td class="mono">${escapeHtml(d.issued_at)}</td></tr>
                  <tr><th>Expires At</th><td class="mono">${escapeHtml(d.expires_at)}</td></tr>
                  ${d.revocation_reason ? `<tr><th>Revocation Reason</th><td style="color:var(--red);">${escapeHtml(d.revocation_reason)}</td></tr>` : ""}
                </table>
              </div>
              <p class="form-hint" style="margin-top:10px;">${escapeHtml(d.privacy_notice)}</p>
            </div>
          </div>
        </div>
      `;
    } catch (err) {
      out.innerHTML = `<div class="banner banner-red">${escapeHtml(err.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  }

  document.getElementById("verify-form").onsubmit = (e) => { e.preventDefault(); doVerify(document.getElementById("cred-uid-input").value); };
  if (initialUid) doVerify(initialUid);
}

export async function renderPublicRegistry(container) {
  container.innerHTML = `<div class="public-wrap"><div class="card"><div class="skeleton" style="width:50%;"></div></div></div>`;
  try {
    const data = await apiFetch("/registry");
    const renderList = (q = "") => {
      const term = q.trim().toLowerCase();
      const filtered = term
        ? data.items.filter((e) =>
            [e.entry_uid, e.entity_name, e.entity_identifier, e.entity_type, e.summary].some((v) => String(v || "").toLowerCase().includes(term))
          )
        : data.items;

      const tbody = document.getElementById("pub-reg-tbody");
      if (!tbody) return;
          tbody.innerHTML = filtered.length
        ? filtered.map((e) => `
            <tr>
              <td class="mono" style="white-space:nowrap;">${escapeHtml(e.entry_uid)}</td>
              <td>${statusBadge(e.entity_type)}</td>
              <td><strong>${escapeHtml(e.entity_name)}</strong></td>
              <td class="mono" style="word-break:break-word;">${escapeHtml(e.entity_identifier)}</td>
              <td>${statusBadge(e.visibility_status)}</td>
              <td style="max-width:340px;">${escapeHtml(e.summary)}</td>
              <td><button type="button" class="btn btn-secondary btn-sm pub-reg-hist-btn" data-id="${e.id}">Details</button></td>
            </tr>
          `).join("")
        : `<tr><td colspan="7"><div class="empty-state"><div class="empty-state-title">No matching registry warnings</div><p class="empty-state-desc">Unverified complaints never appear in the public registry.</p></div></td></tr>`;

      tbody.querySelectorAll(".pub-reg-hist-btn").forEach((b) => {
        b.onclick = async () => {
          try {
            const [det, hist] = await Promise.all([apiFetch(`/registry/${b.dataset.id}`), apiFetch(`/registry/${b.dataset.id}/history`)]);
            openModal(`Registry Record — ${det.entry.entry_uid}`, `
              <p><strong>Entity:</strong> ${escapeHtml(det.entry.entity_name)} (<code>${escapeHtml(det.entry.entity_identifier)}</code>) ${statusBadge(det.entry.visibility_status)}</p>
              <p style="margin:10px 0;">${escapeHtml(det.entry.summary)}</p>
              <strong>Appeal History (${det.appeal_history.length}):</strong>
              <ul style="padding-left:18px;font-size:0.82rem;margin:6px 0;">${det.appeal_history.map((a) => `<li>Appeal #${a.id}: ${statusBadge(a.status)} (${escapeHtml(a.created_at)})</li>`).join("") || "<li>None</li>"}</ul>
              <strong>Correction & Removal History (${hist.items.length}):</strong>
              <ul style="padding-left:18px;font-size:0.82rem;margin:6px 0;">${hist.items.map((h) => `<li>${escapeHtml(h.created_at)} — ${escapeHtml(h.action)}</li>`).join("") || "<li>None</li>"}</ul>
            `);
          } catch (err) { showToast(err.message, "error"); }
        };
      });
    };

    container.innerHTML = `
      <div class="public-wrap">
        <div class="page-header">
          <div><h1 class="page-title">Recruitment Trust & Risk Registry</h1><p class="page-sub">${escapeHtml(data.governance_notice)}</p></div>
          <input type="search" id="pub-reg-search" placeholder="Filter by entity, domain, or ID..." style="max-width:280px;" />
        </div>
        <div class="card">
          <div class="table-wrap" tabindex="0" role="region" aria-label="Public Trust and Risk Registry">
            <table>
              <thead><tr><th>Entry ID</th><th>Category</th><th>Entity</th><th>Identifier</th><th>Status</th><th>Evidence Summary</th><th>History</th></tr></thead>
              <tbody id="pub-reg-tbody"></tbody>
            </table>
          </div>
        </div>
      </div>
    `;
    renderList("");
    document.getElementById("pub-reg-search").oninput = (e) => renderList(e.target.value);
  } catch (err) {
    container.innerHTML = `<div class="public-wrap"><div class="banner banner-red">${escapeHtml(err.message)}</div></div>`;
  }
}

export function renderLogin(container, onAuthSuccess) {
  const demoUsers = [
    { label: "Candidate / Student (Aarav Mehta)", email: "candidate@demo.offertrust.local", pw: "OfferTrust!Cand2026" },
    { label: "Placement Coordinator (OIST Demo)", email: "coordinator@oist-demo.edu.example", pw: "OfferTrust!Place2026" },
    { label: "HR Professional (Northstar)", email: "hr@northstar-tech.example", pw: "OfferTrust!HR2026" },
    { label: "HR Professional (Vertex)", email: "hr@vertex-digital.example", pw: "OfferTrust!HR2026" },
    { label: "Company Admin (Northstar)", email: "admin@northstar-tech.example", pw: "OfferTrust!Comp2026" },
    { label: "Platform Investigator", email: "investigator@demo.offertrust.local", pw: "OfferTrust!Inv2026" },
    { label: "Super Admin", email: "superadmin@demo.offertrust.local", pw: "OfferTrust!Super2026" },
  ];

  container.innerHTML = `
    <div class="public-wrap" style="max-width:940px;">
      <div class="grid-2">
        <div class="card">
          <h1 class="card-title" style="font-size:1.25rem;margin-bottom:4px;">Sign In to OfferTrust</h1>
          <p class="page-sub" style="margin-bottom:16px;">Access your role-isolated recruitment verification workspace.</p>
          <form id="login-form">
            <div class="form-group">
              <label for="login-email">Email Address</label>
              <input type="email" id="login-email" autocomplete="email" required />
            </div>
            <div class="form-group">
              <label for="login-password">Password</label>
              <input type="password" id="login-password" autocomplete="current-password" required />
            </div>
            <button class="btn btn-primary" type="submit" id="login-submit-btn" style="width:100%;">Sign In</button>
          </form>
          <div style="display:flex;justify-content:space-between;margin-top:14px;font-size:0.84rem;flex-wrap:wrap;gap:8px;">
            <a href="#/forgot-password">Forgot / Reset Password?</a>
            <a href="#/register">Create an account</a>
          </div>
        </div>

        <div class="card">
          <h2 class="card-title">Demo Environment Accounts</h2>
          <p class="page-sub" style="margin-bottom:12px;">Synthetic demonstration accounts for evaluating each stakeholder role:</p>
          <div style="display:flex;flex-direction:column;gap:8px;">
            ${demoUsers.map((u, idx) => `
              <button type="button" class="btn btn-secondary demo-fill-btn" data-idx="${idx}" style="flex-direction:column;align-items:flex-start;gap:2px;white-space:normal;text-align:left;width:100%;padding:9px 12px;">
                <span style="font-weight:600;">${escapeHtml(u.label)}</span>
                <span class="mono" style="font-size:0.73rem;color:var(--text-muted);word-break:break-all;">${escapeHtml(u.email)}</span>
              </button>
            `).join("")}
          </div>
        </div>
      </div>
    </div>
  `;

  container.querySelectorAll(".demo-fill-btn").forEach((btn) => {
    btn.onclick = () => {
      const u = demoUsers[Number(btn.getAttribute("data-idx"))];
      document.getElementById("login-email").value = u.email;
      document.getElementById("login-password").value = u.pw;
    };
  });

  document.getElementById("login-form").onsubmit = async (e) => {
    e.preventDefault();
    const btn = document.getElementById("login-submit-btn");
    btn.disabled = true;
    btn.textContent = "Signing in...";
    try {
      const res = await apiFetch("/auth/login", {
        method: "POST",
        body: { email: document.getElementById("login-email").value, password: document.getElementById("login-password").value },
      });
      showToast(`Signed in as ${res.user.full_name}`);
      await onAuthSuccess();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign In";
    }
  };
}

export function renderRegister(container, onAuthSuccess) {
  const roleGuides = {
    candidate: "Upload offer letters, track lifecycle vs. verification, and control HR compensation consent.",
    hr: "Confirm candidate offers, issue verified Offer IDs, and request consent-based multi-offer checks.",
    company_admin: "Register your organization, verify DNS TXT domains, and manage HR team permissions.",
    placement_coordinator: "View college-isolated placement progress, role/company stats, and privacy-safe reports.",
    investigator: "Review confidential fraud reports, inspect SHA-256 evidence, and record formal findings.",
  };

  container.innerHTML = `
    <div class="public-wrap" style="max-width:540px;">
      <div class="card">
        <h1 class="card-title" style="font-size:1.25rem;margin-bottom:4px;">Create OfferTrust Account</h1>
        <p class="page-sub" style="margin-bottom:16px;">Select your stakeholder role to configure your workspace onboarding.</p>
        <form id="reg-form">
          <div class="form-group">
            <label for="reg-name">Full Name</label>
            <input type="text" id="reg-name" autocomplete="name" minlength="2" required />
          </div>
          <div class="form-group">
            <label for="reg-email">Email Address</label>
            <input type="email" id="reg-email" autocomplete="email" required />
          </div>
          <div class="form-group">
            <label for="reg-pw">Password</label>
            <span class="form-hint">Minimum 8 characters.</span>
            <input type="password" id="reg-pw" autocomplete="new-password" minlength="8" required />
          </div>
          <div class="form-group">
            <label for="reg-role">Stakeholder Role</label>
            <select id="reg-role">
              <option value="candidate">Candidate / Student</option>
              <option value="hr">HR Professional</option>
              <option value="company_admin">Company Administrator</option>
              <option value="placement_coordinator">Placement Coordinator</option>
            </select>
          </div>
          <div id="role-onboarding-hint" class="banner banner-blue" style="font-size:0.82rem;">${escapeHtml(roleGuides.candidate)}</div>
          <button class="btn btn-primary" type="submit" id="reg-submit-btn" style="width:100%;">Create Account</button>
        </form>
        <p class="page-sub" style="margin-top:14px;">Already registered? <a href="#/login">Sign in</a></p>
      </div>
    </div>
  `;

  document.getElementById("reg-role").onchange = (e) => {
    document.getElementById("role-onboarding-hint").textContent = roleGuides[e.target.value] || "";
  };

  document.getElementById("reg-form").onsubmit = async (e) => {
    e.preventDefault();
    const btn = document.getElementById("reg-submit-btn");
    btn.disabled = true;
    btn.textContent = "Creating Account...";
    try {
      await apiFetch("/auth/register", {
        method: "POST",
        body: {
          full_name: document.getElementById("reg-name").value,
          email: document.getElementById("reg-email").value,
          password: document.getElementById("reg-pw").value,
          role: document.getElementById("reg-role").value,
        },
      });
      showToast("Account created successfully!");
      await onAuthSuccess();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Create Account";
    }
  };
}

export function renderForgotPassword(container, navigate) {
  container.innerHTML = `
    <div class="public-wrap" style="max-width:480px;">
      <div class="card">
        <h1 class="card-title" style="font-size:1.25rem;margin-bottom:4px;">Reset Your Password</h1>
        <p class="page-sub" style="margin-bottom:16px;">Request a single-use, time-limited reset token and enter your new password.</p>
        <form id="pw-req-form" style="margin-bottom:16px;">
          <div class="form-group">
            <label for="pr-email">Registered Email</label>
            <input type="email" id="pr-email" autocomplete="email" required />
          </div>
          <button class="btn btn-secondary" type="submit" id="pr-req-btn" style="width:100%;">1. Request Reset Token</button>
        </form>
        <div id="pr-dev-banner"></div>
        <form id="pw-reset-form">
          <div class="form-group">
            <label for="pr-token">Reset Token</label>
            <input type="text" id="pr-token" required minlength="16" placeholder="Paste your single-use reset token" />
          </div>
          <div class="form-group">
            <label for="pr-pw">New Password</label>
            <span class="form-hint">Minimum 8 characters.</span>
            <input type="password" id="pr-pw" autocomplete="new-password" minlength="8" required />
          </div>
          <button class="btn btn-primary" type="submit" id="pr-submit-btn" style="width:100%;">2. Complete Password Reset</button>
        </form>
        <p class="page-sub" style="margin-top:14px;"><a href="#/login">Back to Sign In</a></p>
      </div>
    </div>
  `;
  document.getElementById("pw-req-form").onsubmit = async (e) => {
    e.preventDefault();
    const btn = document.getElementById("pr-req-btn");
    btn.disabled = true;
    try {
      const res = await apiFetch("/auth/password-reset/request", {
        method: "POST",
        body: { email: document.getElementById("pr-email").value },
      });
      showToast("If the account exists, a reset token has been issued.");
      if (res.dev_reset_token) {
        document.getElementById("pr-token").value = res.dev_reset_token;
        document.getElementById("pr-dev-banner").innerHTML = `<div class="banner banner-blue" style="font-size:0.8rem;">Local Dev Mode Token: <code style="word-break:break-all;">${escapeHtml(res.dev_reset_token)}</code></div>`;
      }
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  };
  document.getElementById("pw-reset-form").onsubmit = async (e) => {
    e.preventDefault();
    const btn = document.getElementById("pr-submit-btn");
    btn.disabled = true;
    try {
      await apiFetch("/auth/password-reset", {
        method: "POST",
        body: {
          email: document.getElementById("pr-email").value,
          reset_token: document.getElementById("pr-token").value,
          new_password: document.getElementById("pr-pw").value,
        },
      });
      showToast("Password reset completed. Please sign in with your new password.");
      navigate("/login");
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  };
}

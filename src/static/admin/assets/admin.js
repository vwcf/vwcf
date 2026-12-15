"use strict";

(() => {
  const THEME_KEY = "vwcf-admin-theme";

  function storageGet(key) {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function storageSet(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch {
      // Ignore storage quota/security errors in restricted browsing contexts
    }
  }

  function getBaseUrl() {
    const pathname = window.location.pathname;
    const adminPos = pathname.indexOf("/admin");
    const prefix = adminPos !== -1 ? pathname.substring(0, adminPos) : "";
    return `${window.location.origin}${prefix}`;
  }

  const BASE_URL = getBaseUrl();

  /* ============================================================
   * Theme Management (auto / light / dark)
   * ============================================================ */
  function applyTheme(mode) {
    const root = document.documentElement;
    if (mode === "light" || mode === "dark") {
      root.setAttribute("data-theme", mode);
    } else {
      root.removeAttribute("data-theme");
      mode = "auto";
    }
    document.querySelectorAll("[data-theme-set]").forEach((btn) => {
      const active = btn.getAttribute("data-theme-set") === mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
  }

  function initTheme() {
    const stored = storageGet(THEME_KEY) || "auto";
    applyTheme(stored);
    document.querySelectorAll("[data-theme-set]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const next = btn.getAttribute("data-theme-set") || "auto";
        storageSet(THEME_KEY, next);
        applyTheme(next);
      });
    });
  }

  /* ============================================================
   * Toast Notifications
   * ============================================================ */
  function showToast(message, type = "info") {
    let stack = document.getElementById("toast-stack");
    if (!stack) {
      stack = document.createElement("div");
      stack.id = "toast-stack";
      stack.className = "toast-stack";
      stack.setAttribute("role", "status");
      stack.setAttribute("aria-live", "polite");
      document.body.appendChild(stack);
    }
    const toast = document.createElement("div");
    toast.className = `toast ${type === "success" ? "toast-success" : type === "error" ? "toast-error" : ""}`;
    const span = document.createElement("span");
    span.textContent = message;
    const close = document.createElement("button");
    close.type = "button";
    close.className = "callout-close";
    close.setAttribute("aria-label", "Dismiss");
    close.textContent = "×";
    close.addEventListener("click", () => toast.remove());
    toast.append(span, close);
    stack.appendChild(toast);
    setTimeout(() => toast.remove(), 4500);
  }

  /* ============================================================
   * API Helper
   * ============================================================ */
  async function adminApi(method, path, body) {
    const resp = await fetch(`${BASE_URL}${path}`, {
      method,
      mode: "same-origin",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (resp.ok) {
      const text = await resp.text();
      if (!text) return null;
      try {
        return JSON.parse(text);
      } catch {
        return text;
      }
    }
    const text = await resp.text();
    let msg = `${resp.status} ${resp.statusText}`;
    try {
      const json = JSON.parse(text);
      if (json?.errorModel?.message) msg = json.errorModel.message;
      else if (json?.message) msg = json.message;
    } catch {
      if (text) msg = text;
    }
    throw new Error(msg);
  }

  /* ============================================================
   * Confirm & Typed-Confirmation Modals
   * ============================================================ */
  function openConfirmModal({ title, message, confirmLabel = "Confirm", danger = false, requireMatch = null }) {
    const dialog = document.getElementById("confirm-modal");
    if (!dialog) return Promise.resolve(false);

    dialog.querySelector("[data-modal-title]").textContent = title;
    dialog.querySelector("[data-modal-message]").textContent = message;

    const matchWrap = dialog.querySelector("[data-modal-match-wrap]");
    const matchLabel = dialog.querySelector("[data-modal-match-label]");
    const matchInput = dialog.querySelector("[data-modal-match-input]");
    const confirmBtn = dialog.querySelector("[data-modal-confirm]");
    const cancelBtn = dialog.querySelector("[data-modal-cancel]");
    const closeBtn = dialog.querySelector("[data-modal-close]");

    confirmBtn.textContent = confirmLabel;
    confirmBtn.className = `btn btn-sm ${danger ? "btn-danger" : "btn-primary"}`;

    if (requireMatch) {
      matchWrap.classList.remove("hidden");
      matchLabel.textContent = `Type "${requireMatch}" to confirm`;
      matchInput.value = "";
      matchInput.placeholder = requireMatch;
      confirmBtn.disabled = true;
    } else {
      matchWrap.classList.add("hidden");
      confirmBtn.disabled = false;
    }

    return new Promise((resolve) => {
      const cleanup = (result) => {
        confirmBtn.removeEventListener("click", onConfirm);
        cancelBtn.removeEventListener("click", onCancel);
        closeBtn.removeEventListener("click", onCancel);
        matchInput.removeEventListener("input", onInput);
        matchInput.removeEventListener("keydown", onMatchKeydown);
        dialog.removeEventListener("cancel", onDialogCancel);
        if (dialog.open) dialog.close();
        resolve(result);
      };
      const onInput = () => {
        confirmBtn.disabled = matchInput.value.trim() !== requireMatch;
      };
      const onMatchKeydown = (e) => {
        if (e.key === "Enter" && !confirmBtn.disabled) {
          e.preventDefault();
          cleanup(true);
        }
      };
      const onConfirm = () => cleanup(true);
      const onCancel = () => cleanup(false);
      const onDialogCancel = (e) => {
        e.preventDefault();
        cleanup(false);
      };

      confirmBtn.addEventListener("click", onConfirm);
      cancelBtn.addEventListener("click", onCancel);
      closeBtn.addEventListener("click", onCancel);
      matchInput.addEventListener("input", onInput);
      matchInput.addEventListener("keydown", onMatchKeydown);
      dialog.addEventListener("cancel", onDialogCancel);
      dialog.showModal();
      if (requireMatch) matchInput.focus();
      else if (danger) cancelBtn.focus();
      else confirmBtn.focus();
    });
  }

  /* ============================================================
   * Navigation, Mobile Sidebar, Password Toggles
   * ============================================================ */
  function initShell() {
    const pathname = window.location.pathname.replace(/\/$/, "") || "/admin";
    document.querySelectorAll(".sidebar .nav-link[data-nav-match]").forEach((link) => {
      const match = link.getAttribute("data-nav-match");
      if (pathname === match) {
        link.classList.add("active");
        link.setAttribute("aria-current", "page");
      }
    });

    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("sidebar-backdrop");
    const toggle = document.getElementById("mobile-menu-toggle");
    if (sidebar && backdrop && toggle) {
      const setOpen = (open) => {
        sidebar.classList.toggle("open", open);
        backdrop.classList.toggle("open", open);
        toggle.setAttribute("aria-expanded", String(open));
      };
      toggle.addEventListener("click", () => setOpen(!sidebar.classList.contains("open")));
      backdrop.addEventListener("click", () => setOpen(false));
    }

    document.querySelectorAll("[data-pw-toggle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = document.getElementById(btn.getAttribute("data-pw-toggle"));
        if (!target) return;
        const showing = target.type === "text";
        target.type = showing ? "password" : "text";
        btn.setAttribute("aria-label", showing ? "Show token" : "Hide token");
      });
    });
  }

  /* ============================================================
   * Settings Page
   * ============================================================ */
  function initSettingsPage() {
    const smtpBtn = document.getElementById("smtpTest");
    const smtpInput = document.getElementById("smtp-test-email");
    if (smtpBtn && smtpInput) {
      const sendTest = async () => {
        const email = smtpInput.value.trim();
        if (!email || !/\S+@\S+\.\S+/.test(email)) {
          showToast("Please enter a valid recipient email address.", "error");
          smtpInput.focus();
          return;
        }
        smtpBtn.disabled = true;
        try {
          await adminApi("POST", "/admin/test/smtp", { email });
          showToast(`Test email sent to ${email}.`, "success");
        } catch (err) {
          showToast(`Failed to send test email: ${err.message}`, "error");
        } finally {
          smtpBtn.disabled = false;
        }
      };
      smtpBtn.addEventListener("click", sendTest);
      smtpInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          sendTest();
        }
      });
    }

    // Dismissible plaintext ADMIN_TOKEN notice (30-day snooze)
    const tokenEl = document.getElementById("input_admin_token");
    const disableEl = document.getElementById("input_disable_admin_token");
    const warnEl = document.getElementById("admin_token_warning");
    if (tokenEl && disableEl && warnEl && !disableEl.checked && tokenEl.value && !tokenEl.value.startsWith("$argon2")) {
      const closedAt = Number(storageGet("vwcf_admin_token_warning_closed") || "0");
      if (Date.now() - closedAt > 30 * 24 * 60 * 60 * 1000) {
        warnEl.classList.remove("hidden");
        warnEl.querySelector(".callout-close")?.addEventListener("click", () => {
          storageSet("vwcf_admin_token_warning_closed", String(Date.now()));
          warnEl.classList.add("hidden");
        });
      }
    }

    // Client-side config search
    const search = document.getElementById("config-search");
    if (search) {
      search.addEventListener("input", () => {
        const q = search.value.trim().toLowerCase();
        document.querySelectorAll("[data-config-group]").forEach((group) => {
          let visible = 0;
          group.querySelectorAll("[data-config-row]").forEach((row) => {
            const hay = (row.getAttribute("data-config-row") || "").toLowerCase();
            const match = !q || hay.includes(q);
            row.classList.toggle("hidden", !match);
            if (match) visible += 1;
          });
          group.classList.toggle("hidden", visible === 0);
        });
      });
    }
  }

  /* ============================================================
   * Users Page
   * ============================================================ */
  function initUsersPage() {
    const table = document.getElementById("users-table");
    if (!table) return;

    // Populate initials & deterministic avatar tone
    table.querySelectorAll("[data-avatar-seed]").forEach((el) => {
      const seed = (el.getAttribute("data-avatar-seed") || "").trim();
      const name = (el.getAttribute("data-avatar-name") || seed).trim();
      const parts = name.split(/[\s@._-]+/).filter(Boolean);
      const initials =
        parts.length >= 2 ? (parts[0][0] + parts[1][0]).toUpperCase() : name.slice(0, 2).toUpperCase() || "?";
      el.textContent = initials;
      let hash = 0;
      for (let i = 0; i < seed.length; i += 1) hash = (hash * 31 + seed.charCodeAt(i)) >>> 0;
      el.setAttribute("data-tone", String(hash % 5));
    });

    // Search & filter pills
    const search = document.getElementById("users-search");
    const emptyRow = document.getElementById("users-empty-filter");
    let activeFilter = "all";

    const applyFilter = () => {
      const q = (search?.value || "").trim().toLowerCase();
      let shown = 0;
      table.querySelectorAll("tbody tr[data-user-row]").forEach((row) => {
        const hay = (row.getAttribute("data-user-search") || "").toLowerCase();
        const status = row.getAttribute("data-user-status") || "";
        const enabled = row.getAttribute("data-user-enabled") === "true";
        const has2fa = row.getAttribute("data-user-2fa") === "true";
        const matchText = !q || hay.includes(q);
        let matchFilter = true;
        if (activeFilter === "active") matchFilter = enabled && status !== "1";
        else if (activeFilter === "invited") matchFilter = status === "1";
        else if (activeFilter === "disabled") matchFilter = !enabled;
        else if (activeFilter === "2fa") matchFilter = has2fa;
        const ok = matchText && matchFilter;
        row.classList.toggle("hidden", !ok);
        if (ok) shown += 1;
      });
      if (emptyRow) emptyRow.classList.toggle("hidden", shown > 0);
    };

    search?.addEventListener("input", applyFilter);
    document.querySelectorAll("[data-user-filter]").forEach((pill) => {
      pill.addEventListener("click", () => {
        activeFilter = pill.getAttribute("data-user-filter") || "all";
        document.querySelectorAll("[data-user-filter]").forEach((p) => p.classList.toggle("active", p === pill));
        applyFilter();
      });
    });
    applyFilter();

    // Action menus (viewport-fixed so .table-wrap overflow never clips them)
    const closeAllMenus = () => {
      document.querySelectorAll(".menu-list:not(.hidden)").forEach((m) => m.classList.add("hidden"));
      document.querySelectorAll("[data-menu-btn]").forEach((b) => b.setAttribute("aria-expanded", "false"));
    };

    const positionMenu = (btn, menu) => {
      const rect = btn.getBoundingClientRect();
      const pad = 8;
      const gap = 4;
      const mw = menu.offsetWidth;
      const mh = menu.offsetHeight;
      const left = Math.max(pad, Math.min(rect.right - mw, window.innerWidth - mw - pad));
      const fitsBelow = rect.bottom + gap + mh <= window.innerHeight - pad;
      const top = fitsBelow ? rect.bottom + gap : Math.max(pad, rect.top - mh - gap);
      menu.style.left = `${left}px`;
      menu.style.top = `${top}px`;
    };

    document.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-menu-btn]");
      if (btn) {
        e.stopPropagation();
        const menu = btn.parentElement.querySelector(".menu-list");
        const wasOpen = !menu.classList.contains("hidden");
        closeAllMenus();
        if (!wasOpen) {
          menu.classList.remove("hidden");
          positionMenu(btn, menu);
          btn.setAttribute("aria-expanded", "true");
        }
        return;
      }
      if (!e.target.closest(".menu-list")) closeAllMenus();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeAllMenus();
    });
    window.addEventListener("scroll", closeAllMenus, { passive: true });
    window.addEventListener("resize", closeAllMenus, { passive: true });
    table.closest(".table-wrap")?.addEventListener("scroll", closeAllMenus, { passive: true });

    // User row actions
    const runUserAction = async (method, path, successMsg) => {
      try {
        await adminApi(method, path, {});
        showToast(successMsg, "success");
        setTimeout(() => window.location.assign(window.location.href), 500);
      } catch (err) {
        showToast(err.message, "error");
      }
    };

    table.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-user-action]");
      if (!btn) return;
      closeAllMenus();
      const action = btn.getAttribute("data-user-action");
      const id = btn.getAttribute("data-user-id");
      const email = btn.getAttribute("data-user-email");

      if (action === "remove-2fa") {
        const ok = await openConfirmModal({
          title: "Remove all two-step login",
          message: `Removes all two-step login methods, clears the recovery code, and forgets remembered 2FA devices for ${email}. Existing signed-in sessions are not logged out.`,
          confirmLabel: "Remove 2FA",
          danger: true,
        });
        if (ok) await runUserAction("POST", `/admin/users/${id}/remove-2fa`, `Removed 2FA for ${email}.`);
      } else if (action === "deauth") {
        const ok = await openConfirmModal({
          title: "Deauthorize sessions",
          message: `Rotates the security stamp, removes all registered devices and pending login requests, and signs ${email} out of all clients.`,
          confirmLabel: "Deauthorize",
        });
        if (ok) await runUserAction("POST", `/admin/users/${id}/deauth`, `Deauthorized sessions for ${email}.`);
      } else if (action === "disable") {
        const ok = await openConfirmModal({
          title: "Disable user",
          message: `Blocks ${email} from signing in, rotates their security stamp, and signs out all active devices. Vault data is preserved until you re-enable or delete the account.`,
          confirmLabel: "Disable user",
          danger: true,
        });
        if (ok) await runUserAction("POST", `/admin/users/${id}/disable`, `Disabled ${email}.`);
      } else if (action === "enable") {
        const ok = await openConfirmModal({
          title: "Enable user",
          message: `Re-enables sign-in for ${email}. They will need to log in again on their devices.`,
          confirmLabel: "Enable user",
        });
        if (ok) await runUserAction("POST", `/admin/users/${id}/enable`, `Enabled ${email}.`);
      } else if (action === "resend-invite") {
        const ok = await openConfirmModal({
          title: "Resend invitation email",
          message: `Send a fresh account invitation email with a new registration link to ${email}?`,
          confirmLabel: "Resend email",
        });
        if (ok) await runUserAction("POST", `/admin/users/${id}/invite/resend`, `Invitation email resent to ${email}.`);
      } else if (action === "revoke-invite") {
        const ok = await openConfirmModal({
          title: "Revoke invitation",
          message: `Removes the pending invited account for ${email} and deletes its invitation record, invalidating any invitation link or email allowlist entry.`,
          confirmLabel: "Revoke invitation",
          danger: true,
        });
        if (ok) await runUserAction("POST", `/admin/users/${id}/delete`, `Revoked invitation for ${email}.`);
      } else if (action === "delete") {
        const ok = await openConfirmModal({
          title: "Delete user permanently",
          message: `Permanently deletes ${email} and all of their vault items, folders, Sends, attachments, devices, 2FA settings, and any pending invitation. This cannot be undone.`,
          confirmLabel: "Delete user",
          danger: true,
          requireMatch: email,
        });
        if (ok) await runUserAction("POST", `/admin/users/${id}/delete`, `Deleted ${email}.`);
      }
    });

    // Force resync
    document.getElementById("updateRevisions")?.addEventListener("click", async () => {
      const ok = await openConfirmModal({
        title: "Force all clients to resync",
        message: "Updates the revision timestamp for all users so Bitwarden clients download a fresh vault snapshot on their next sync.",
        confirmLabel: "Force resync",
      });
      if (ok) await runUserAction("POST", "/admin/users/update_revision", "Updated revisions for all users.");
    });

    // Invite modal
    const inviteDialog = document.getElementById("invite-modal");
    const inviteOpen = document.getElementById("open-invite-modal");
    const inviteForm = document.getElementById("inviteUserForm");
    const inviteEmail = document.getElementById("inviteEmail");
    const mailEnabled = table.getAttribute("data-mail-enabled") === "true";
    if (inviteDialog && inviteOpen && inviteForm && inviteEmail) {
      inviteOpen.addEventListener("click", () => {
        inviteEmail.value = "";
        inviteDialog.showModal();
        inviteEmail.focus();
      });
      inviteDialog.querySelectorAll("[data-invite-close]").forEach((b) =>
        b.addEventListener("click", () => inviteDialog.close()),
      );
      inviteForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const email = inviteEmail.value.trim();
        if (!email) return;
        const submitBtn = inviteForm.querySelector('button[type="submit"]');
        submitBtn.disabled = true;
        try {
          await adminApi("POST", "/admin/invite", { email });
          inviteDialog.close();
          showToast(mailEnabled ? `Invitation email sent to ${email}.` : `Created invitation for ${email}.`, "success");
          setTimeout(() => window.location.assign(window.location.href), 500);
        } catch (err) {
          showToast(err.message, "error");
        } finally {
          submitBtn.disabled = false;
        }
      });
    }
  }

  /* ============================================================
   * Diagnostics Page
   * ============================================================ */
  function initDiagnosticsPage() {
    const jsonEl = document.getElementById("diagnostics_json");
    if (!jsonEl) return;
    const dj = JSON.parse(jsonEl.textContent || "{}");

    const setBadge = (id, text, cls) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = text;
      el.className = `badge ${cls}`;
    };

    // Browser UTC timestamp & time drift checks
    const d = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    const browserUTC = `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
    const browserEl = document.getElementById("time-browser-string");
    if (browserEl) browserEl.textContent = browserUTC;

    const parseUtc = (s) => Date.parse(s.replace(" ", "T").replace(" UTC", "Z"));
    let timeOk = Math.abs(parseUtc(dj.server_time) - parseUtc(browserUTC)) <= 15_000;
    let ntpOk = false;
    if (dj.ntp_time && dj.ntp_time.includes("UTC")) {
      ntpOk = Math.abs(parseUtc(dj.ntp_time) - parseUtc(dj.server_time)) <= 15_000;
      setBadge("clock-badge", timeOk && ntpOk ? "Ok" : "Drift", timeOk && ntpOk ? "badge-success" : "badge-danger");
    } else {
      setBadge("clock-badge", timeOk ? "Server/Browser Ok" : "Drift", timeOk ? "badge-success" : "badge-danger");
    }

    // DNS check
    const ipv4 = /^(25[0-5]|2[0-4]\d|[01]?\d\d?)(\.(25[0-5]|2[0-4]\d|[01]?\d\d?)){3}$/;
    const dnsOk = ipv4.test(dj.dns_resolved || "");
    if (dnsOk) {
      setBadge("dns-badge", "Ok", "badge-success");
    } else if (dj.has_http_access) {
      setBadge("dns-badge", "DoH unavailable", "badge-warning");
    } else {
      setBadge("dns-badge", "Error", "badge-danger");
    }

    // Domain & HTTPS check
    const browserUrl = window.location.href.toLowerCase();
    const domainBrowserEl = document.getElementById("domain-browser-string");
    if (domainBrowserEl) domainBrowserEl.textContent = browserUrl;
    const domainOk = browserUrl === String(dj.admin_url || "").toLowerCase();
    const httpsOk = String(dj.admin_url || "").startsWith("https://");
    setBadge("domain-badge", domainOk ? "Match" : "Mismatch", domainOk ? "badge-success" : "badge-danger");
    setBadge("https-badge", httpsOk ? "HTTPS" : "No HTTPS", httpsOk ? "badge-success" : "badge-warning");

    // Version comparison badges
    if (dj.latest_release && dj.latest_release !== "-") {
      const same = dj.current_release === dj.latest_release;
      setBadge("server-ver-badge", same ? "Latest" : "Update", same ? "badge-success" : "badge-warning");
    }
    if (dj.latest_web_release && dj.latest_web_release !== "-") {
      if (dj.web_vault_compare === 1) setBadge("web-ver-badge", "Pre-release", "badge-brand");
      else if (dj.active_web_release === dj.latest_web_release) setBadge("web-ver-badge", "Latest", "badge-success");
      else setBadge("web-ver-badge", "Update", "badge-warning");
    }

    // WebSocket check
    let wsOk = false;
    const wsProbe = !dj.enable_websocket
      ? Promise.resolve()
      : new Promise((resolve) => {
          const wsUrl = `${BASE_URL.replace(/^https:/, "wss:").replace(/^http:/, "ws:")}/notifications/anonymous-hub?token=admin-diagnostics`;
          let settled = false;
          const finish = (ok) => {
            if (settled) return;
            settled = true;
            wsOk = ok;
            setBadge("ws-badge", ok ? "Ok" : "Error", ok ? "badge-success" : "badge-danger");
            resolve();
          };
          const timer = setTimeout(() => finish(false), 5000);
          try {
            const ws = new WebSocket(wsUrl);
            ws.onopen = () => {
              clearTimeout(timer);
              ws.close();
              finish(true);
            };
            ws.onerror = () => {
              clearTimeout(timer);
              finish(false);
            };
          } catch {
            clearTimeout(timer);
            finish(false);
          }
        });

    // Security headers & HTTP error responses check
    let httpOk = false;
    const httpErrEl = document.getElementById("http-response-errors");
    const httpProbe = (async () => {
      const fetchOne = async (url) => {
        try {
          const r = await fetch(url);
          return { status: r.status, headers: r.headers, text: await r.text() };
        } catch (err) {
          return { status: 0, headers: new Headers(), text: String(err) };
        }
      };
      const [apiCfg, connector, notFound, r404, r400, r401, r403] = await Promise.all([
        fetchOne(`${BASE_URL}/api/config`),
        fetchOne(`${BASE_URL}/webauthn-connector.html`),
        fetchOne(`${BASE_URL}/admin/does-not-exist`),
        fetchOne(`${BASE_URL}/admin/diagnostics/http?code=404`),
        fetchOne(`${BASE_URL}/admin/diagnostics/http?code=400`),
        fetchOne(`${BASE_URL}/admin/diagnostics/http?code=401`),
        fetchOne(`${BASE_URL}/admin/diagnostics/http?code=403`),
      ]);

      const errors = [];
      if (apiCfg.status !== 200) {
        errors.push(`/api/config returned HTTP ${apiCfg.status}`);
      } else {
        for (const h of ["x-frame-options", "x-content-type-options", "referrer-policy", "content-security-policy"]) {
          if (!apiCfg.headers.get(h)) errors.push(`/api/config missing ${h}`);
        }
      }
      if (connector.status !== 200) {
        errors.push(`/webauthn-connector.html returned HTTP ${connector.status}`);
      } else if (connector.headers.get("x-frame-options") || connector.headers.get("content-security-policy")) {
        errors.push("/webauthn-connector.html should omit X-Frame-Options and CSP");
      }
      if (notFound.status !== 404 || !notFound.text.includes("return to the web-vault")) {
        errors.push("404 HTML response is invalid");
      }
      for (const [code, res] of [[404, r404], [400, r400], [401, r401], [403, r403]]) {
        if (res.status !== code || !res.text.includes(`"message":"Testing error ${code} response",`)) {
          errors.push(`HTTP ${code} JSON response is invalid`);
        }
      }
      httpOk = errors.length === 0;
      setBadge("http-badge", httpOk ? "Ok" : "Issues", httpOk ? "badge-success" : "badge-danger");
      if (httpErrEl) {
        httpErrEl.textContent = httpOk ? "All header and error-code checks passed." : errors.join(" · ");
      }
    })();

    // Support string generator
    const genBtn = document.getElementById("gen-support");
    const copyBtn = document.getElementById("copy-support");
    const bodyEl = document.getElementById("support-body");
    const preEl = document.getElementById("support-string");
    genBtn?.addEventListener("click", async () => {
      genBtn.disabled = true;
      try {
        const [cfg] = await Promise.all([adminApi("GET", "/admin/diagnostics/config"), wsProbe, httpProbe]);
        const dbLabel = dj.db_version ? `${dj.db_type} ${dj.db_version}` : dj.db_type;
        const lines = [
          "### vwcf Diagnostics",
          "",
          `- vwcf version: v${dj.current_release}`,
          `- Web vault version: v${dj.active_web_release}`,
          `- Runtime: ${dj.host_os} (${dj.host_arch})`,
          `- Database: ${dbLabel}`,
          `- R2 storage: ${dj.r2_configured ? "bound" : "not configured"}`,
          `- Mail transport: ${dj.mail_transport}`,
          `- Internet access: ${dj.has_http_access}`,
          `- DNS check: ${dnsOk}`,
          `- Clock sync: server/browser=${timeOk}, ntp=${ntpOk}`,
          `- Domain match: ${domainOk}, HTTPS=${httpsOk}`,
          `- WebSocket: ${dj.enable_websocket ? wsOk : "disabled"}`,
          `- HTTP response checks: ${httpOk}`,
          "",
          "<details><summary>Masked configuration</summary>",
          "",
          "```json",
          JSON.stringify(cfg, null, 2),
          "```",
          "",
          "</details>",
        ];
        preEl.textContent = lines.join("\n");
        bodyEl?.classList.remove("hidden");
        copyBtn.classList.remove("hidden");
      } catch (err) {
        showToast(`Failed to generate support info: ${err.message}`, "error");
      } finally {
        genBtn.disabled = false;
      }
    });

    copyBtn?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(preEl.textContent || "");
        showToast("Copied diagnostics to clipboard.", "success");
      } catch {
        showToast("Unable to copy automatically — select the text manually.", "error");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initTheme();
    initShell();
    initSettingsPage();
    initUsersPage();
    initDiagnosticsPage();
  });
})();

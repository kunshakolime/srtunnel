// ── Dashboard: ports, tuning, users ───────────────────────────────────────────

async function loadDashboard() {
  const spinEl = document.getElementById("dash-spin");
  if (spinEl) spinEl.classList.add("spinning");

  try {
    await Promise.all([loadPorts(), loadKernelTuning()]);
    markRefresh();
  } catch (e) {
    console.error("Dashboard error", e);
  }
  if (spinEl) spinEl.classList.remove("spinning");
}

// ── Ports in use ─────────────────────────────────────────────────────────────

let _portRows = [];
let _portError = "";

function isLoopbackAddress(addr) {
  const a = String(addr || "").toLowerCase();
  return a === "::1" || a === "0:0:0:0:0:0:0:1" || a.startsWith("127.") || a.startsWith("::ffff:127.");
}

async function loadPorts() {
  try {
    const rows = await srtRun(["ports"]);
    _portRows = Array.isArray(rows) ? rows : [];
    _portError = "";
  } catch (e) {
    _portError = e.message || "Failed to load ports";
  }
  renderPorts();
}

function renderPorts() {
  const el = document.getElementById("portsBody");
  if (!el) return;
  if (_portError) {
    el.innerHTML = `<div class="port-empty error">${escHtml(_portError)}</div>`;
    return;
  }
  const showLocal = document.getElementById("portShowLocal")?.checked;
  const rows = _portRows.filter(r => showLocal || !isLoopbackAddress(r.address));
  const groups = new Map();
  for (const r of rows) {
    const key = (r.pid != null ? r.pid : "?") + "|" + (r.process || "kernel");
    let g = groups.get(key);
    if (!g) {
      g = { pid: r.pid, process: r.process || "kernel", addrs: new Set(), ports: [] };
      groups.set(key, g);
    }
    g.addrs.add(r.address);
    g.ports.push({ port: r.port, proto: r.proto });
  }
  const WILDCARD = new Set(["0.0.0.0", "::", ""]);
  const list = [...groups.values()].map(g => {
    const seen = new Set();
    const ports = g.ports
      .filter(x => { const k = x.proto + x.port; if (seen.has(k)) return false; seen.add(k); return true; })
      .sort((a, b) => (a.proto === b.proto ? a.port - b.port : (a.proto === "tcp" ? -1 : 1)));
    return {
      pid: g.pid,
      process: g.process,
      specific: [...g.addrs].filter(a => !WILDCARD.has(a)),
      ports,
    };
  }).sort((a, b) => (a.ports[0] ? a.ports[0].port : Infinity) - (b.ports[0] ? b.ports[0].port : Infinity));

  const emptyText = _portRows.length && !showLocal ? "No listeners outside localhost" : "No listeners";
  el.innerHTML = list.map(g => `
    <div class="port-item">
      <div class="port-line">
        <span class="port-name">${escHtml(g.process)}</span>
        <span class="port-meta">${g.pid != null ? g.pid : "—"}${g.specific.length ? " · " + g.specific.map(escHtml).join(" · ") : ""}</span>
      </div>
      <div class="port-chips">
        ${g.ports.map(x => `<span class="port-chip ${x.proto === "udp" ? "udp" : "tcp"}">${x.port}</span>`).join("")}
      </div>
    </div>`).join("") || `<div class="port-empty">${emptyText}</div>`;
  filterPorts();
}

function filterPorts() {
  const q = document.getElementById("portSearch").value.toLowerCase();
  const x = document.querySelector(".port-search-x");
  if (x) x.classList.toggle("visible", q.length > 0);
  document.querySelectorAll("#portsBody .port-item").forEach(it => {
    it.style.display = it.textContent.toLowerCase().includes(q) ? "" : "none";
  });
}

// ── Kernel Buffers & Port Forwarding (Compact + Modal) ───────────────────────

let _tuningData = null;

async function loadKernelTuning() {
  try {
    _tuningData = await srtRun(["tuning", "get"]);

    const bufEl = document.getElementById("dash-buf-val");
    if (bufEl) {
      const r = _tuningData.sysctl.live_rmem_max_human || _tuningData.sysctl.rmem_max_human;
      const w = _tuningData.sysctl.live_wmem_max_human || _tuningData.sysctl.wmem_max_human;
      bufEl.textContent = (r === w) ? r : `R ${r} · W ${w}`;
    }

    const chipsEl = document.getElementById("dash-routing-chips");
    if (chipsEl) {
      const rules = _tuningData.routing.rules || [];
      if (rules.length === 0) {
        chipsEl.innerHTML = '<span class="port-chip none">None configured</span>';
      } else {
        chipsEl.innerHTML = rules.map(rule => {
          const pfx = rule.interface && rule.interface !== "auto" ? `[${escHtml(rule.interface)}] ` : "";
          const proto = rule.proto === "tcp" ? "tcp" : "udp";
          return `<span class="port-chip ${proto}">${pfx}${escHtml(rule.dport)} → :${escHtml(rule.redirect)}</span>`;
        }).join("");
      }
    }
  } catch (e) {
    console.error("loadKernelTuning error", e);
  }
}

function openTuningModal() {
  if (!_tuningData) {
    loadKernelTuning().then(populateTuningModal);
  } else {
    populateTuningModal();
  }
  openModal("tuningModal");
}

function populateTuningModal() {
  if (!_tuningData) return;
  const rmemInput = document.getElementById("modal-input-rmem");
  const wmemInput = document.getElementById("modal-input-wmem");
  if (rmemInput) rmemInput.value = _tuningData.sysctl.rmem_max_human || _tuningData.sysctl.rmem_max;
  if (wmemInput) wmemInput.value = _tuningData.sysctl.wmem_max_human || _tuningData.sysctl.wmem_max;

  const tbody = document.getElementById("modalRoutingBody");
  if (tbody) {
    tbody.innerHTML = "";
    const rules = _tuningData.routing.rules || [];
    if (rules.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="port-empty">No active forwarding rules</td></tr>';
    } else {
      rules.forEach(r => addModalRoutingRow(r.proto, r.dport, r.redirect, r.interface || "auto"));
    }
  }
}

function setModalBufferPreset(val) {
  const r = document.getElementById("modal-input-rmem");
  const w = document.getElementById("modal-input-wmem");
  if (r) r.value = val;
  if (w) w.value = val;
}

function addModalRoutingRow(proto = "udp", dport = "", redirect = "", iface = "auto") {
  const tbody = document.getElementById("modalRoutingBody");
  if (!tbody) return;
  if (tbody.children.length === 1 && tbody.children[0].children.length === 1) {
    tbody.innerHTML = "";
  }

  const detected = (_tuningData && _tuningData.routing && _tuningData.routing.detected_interface) || "default";
  const avail = (_tuningData && _tuningData.routing && _tuningData.routing.available_interfaces) || [];

  let ifaceOpts = `
    <option value="auto" ${iface === "auto" ? "selected" : ""}>Auto (${detected})</option>
    <option value="all" ${iface === "all" ? "selected" : ""}>All (Any)</option>
  `;

  avail.forEach(name => {
    ifaceOpts += `<option value="${escHtml(name)}" ${iface === name ? "selected" : ""}>${escHtml(name)}</option>`;
  });

  if (iface && iface !== "auto" && iface !== "all" && !avail.includes(iface)) {
    ifaceOpts += `<option value="${escHtml(iface)}" selected>${escHtml(iface)}</option>`;
  }

  const tr = document.createElement("tr");
  tr.innerHTML = `
    <td>
      <select class="m-rule-proto">
        <option value="udp" ${proto === "udp" ? "selected" : ""}>UDP</option>
        <option value="tcp" ${proto === "tcp" ? "selected" : ""}>TCP</option>
      </select>
    </td>
    <td><select class="m-rule-iface">${ifaceOpts}</select></td>
    <td><input type="text" class="m-rule-dport" placeholder="53 or 1000-2999" value="${escHtml(dport)}"></td>
    <td><input type="text" class="m-rule-redirect" placeholder="8053" value="${escHtml(redirect)}"></td>
    <td style="text-align:center"><button type="button" class="del-btn" onclick="removeModalRoutingRow(this)" title="Delete rule">×</button></td>
  `;
  tbody.appendChild(tr);
}

function removeModalRoutingRow(btn) {
  const tr = btn.closest("tr");
  if (tr) tr.remove();
  const tbody = document.getElementById("modalRoutingBody");
  if (tbody && tbody.children.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="port-empty">No active forwarding rules</td></tr>';
  }
}

async function saveModalTuning() {
  const btn = document.getElementById("btn-save-tuning");
  const rmem = document.getElementById("modal-input-rmem").value.trim();
  const wmem = document.getElementById("modal-input-wmem").value.trim();
  const tbody = document.getElementById("modalRoutingBody");

  if (btn) btn.disabled = true;

  const rules = [];
  if (tbody) {
    tbody.querySelectorAll("tr").forEach(tr => {
      const protoEl = tr.querySelector(".m-rule-proto");
      const ifaceEl = tr.querySelector(".m-rule-iface");
      const dportEl = tr.querySelector(".m-rule-dport");
      const redirEl = tr.querySelector(".m-rule-redirect");
      if (protoEl && dportEl && redirEl) {
        const dport = dportEl.value.trim();
        const redirect = redirEl.value.trim();
        const iface = ifaceEl ? ifaceEl.value : "auto";
        if (dport && redirect) {
          rules.push({
            proto: protoEl.value,
            interface: iface,
            dport: dport,
            redirect: redirect,
          });
        }
      }
    });
  }

  try {
    await srtRun(
      [
        "tuning", "set",
        "--rmem-max", rmem,
        "--wmem-max", wmem,
        "--routing-enabled",
        "--rules", "-",
      ],
      { input: JSON.stringify(rules) }
    );
    toast("Tuning updated live", "ok");
    closeModal("tuningModal");
    await loadKernelTuning();
  } catch (e) {
    toast(e.message, "err");
  } finally {
    if (btn) btn.disabled = false;
  }
}

// ── Users ─────────────────────────────────────────────────────────────────────
let _usersRows = [];

function showUsersLoading() {
  document.getElementById("usersBody").innerHTML = '<tr><td colspan="10" class="loading"><span class="spinner"></span></td></tr>';
}

function userStatusFlags(status, expires) {
  const s = String(status || "");
  const disabled = s === "Disabled";
  let t = NaN;
  if (expires) {
    const parsed = Date.parse(expires);
    if (!isNaN(parsed)) t = parsed;
  }
  const now = Date.now();
  const expiredByDate = !isNaN(t) && t <= now;
  const expired = s === "Expired" || (s === "Active" && expiredByDate);
  const expiring = s === "Active" && !expired && !isNaN(t) && (t - now) <= 3 * 86400000;
  const active = s === "Active" && !expired;
  return { active, disabled, expired, expiring };
}

async function loadUsers() {
  showUsersLoading();
  try {
    const [users, sshUsersArr, trafficArr] = await Promise.all([
      srtRun(["user", "list"]),
      srtRun(["ssh-users"]).catch(() => []),
      srtRun(["traffic"]).catch(() => []),
    ]);

    const userList = Array.isArray(users) ? users : [];
    const dbUsernames = new Set(userList.map(u => u.username));
    const sshByUsername = new Map((sshUsersArr || []).map(s => [s.username, s]));
    const rows = [];

    // 1. Process Users
    for (const u of userList) {
      const conns = u.connections || 0;
      const max = u.max_logins;
      const connDisplay = max ? `${conns}/${max}` : conns;

      const isActive = u.status === "Active";
      const flags = userStatusFlags(u.status, u.expires);
      const expiry = u.status === "Disabled" ? "—" : (u.expires ? escHtml(String(u.expires).substring(0, 10)) : "Never");
      const badgeClass = u.status === "Active" ? "badge-active" : (u.status === "Expired" ? "badge-temp" : "badge-inactive");
      const html = `
        <tr class="row-link" onclick="openUserPanel('${escHtml(u.username)}')">
          <td><strong class="mono">${escHtml(u.username)}</strong></td>
          <td><code>${escHtml(u.password)}</code></td>
          <td><span class="badge ${badgeClass}">${escHtml(u.status)}</span></td>
          <td class="mono small">${expiry}</td>
          <td class="small">${u.services && u.services.length ? escHtml(u.services.join(", ")) : "—"}</td>
          <td class="mono small">${escHtml(u.shell || "—")}</td>
          <td><span class="conn-badge"><span class="conn-dot"></span>${connDisplay}</span></td>
          <td class="small">${formatBytes(u.download || 0)}</td>
          <td class="small">${formatBytes(u.upload || 0)}</td>
          <td onclick="event.stopPropagation()">
            <div class="cell-actions">
              <button class="btn-sm btn-icon" data-user="${escHtml(u.username)}" onclick="showSshLinks(this.dataset.user)">Links</button>
              <button class="${isActive ? "btn-sm" : "btn-green"} btn-icon" data-user="${escHtml(u.username)}" data-active="${isActive}" onclick="doToggleActive(this.dataset.user, this.dataset.active === 'true')">${isActive ? "Disable" : "Enable"}</button>
              <button class="btn-danger btn-icon" data-username="${escHtml(u.username)}" onclick="deleteUser(this.dataset.username)">Delete</button>
            </div>
          </td>
        </tr>
      `;
      const hay = [
        u.username, u.password, u.status, u.expires,
        ...(u.services || []), u.shell,
      ].join(" ").toLowerCase();
      rows.push(Object.assign({ html, hay, username: u.username }, flags));
    }

    // 2. Process System/SSH-only Users (those not in the users file, online or offline)
    const nonDbUsers = new Map();
    for (const s of (sshUsersArr || [])) {
      if (!dbUsernames.has(s.username)) {
        nonDbUsers.set(s.username, s);
      }
    }
    for (const t of (trafficArr || [])) {
      if (!dbUsernames.has(t.username) && !nonDbUsers.has(t.username)) {
        nonDbUsers.set(t.username, {
          username: t.username,
          connections: (sshByUsername.get(t.username) || {}).connections || 0,
          download: t.download || 0,
          upload: t.upload || 0,
          status: t.status,
          expires: t.expires,
          shell: t.shell,
        });
      }
    }
    for (const s of nonDbUsers.values()) {
      const flags = userStatusFlags(s.status, s.expires);
      const statusBadge = s.status
        ? `<span class="badge ${s.status === "Active" ? "badge-active" : (s.status === "Expired" ? "badge-temp" : "badge-inactive")}">${escHtml(s.status)}</span>`
        : "—";
      const expiryText = s.status === "Disabled" ? "—" : (s.expires ? escHtml(String(s.expires).substring(0, 10)) : (s.status ? "Never" : "—"));
      const html = `
        <tr class="row-dimmed" title="Not in users file (Linux account)">
          <td><strong class="mono">${escHtml(s.username)}</strong></td>
          <td>—</td>
          <td>${statusBadge}</td>
          <td class="mono small">${expiryText}</td>
          <td class="small">${s.status ? "ssh" : "—"}</td>
          <td class="mono small">${escHtml(s.shell || "—")}</td>
          <td><span class="conn-badge"><span class="conn-dot"></span>${s.connections || 0}</span></td>
          <td class="small">${formatBytes(s.download || 0)}</td>
          <td class="small">${formatBytes(s.upload || 0)}</td>
          <td>—</td>
        </tr>
      `;
      const hay = [
        s.username, s.status, s.expires, s.shell, s.status ? "ssh" : "",
      ].join(" ").toLowerCase();
      rows.push(Object.assign({ html, hay, username: s.username }, flags));
    }

    _usersRows = rows;
    const countEl = document.getElementById("userCount");
    if (countEl) countEl.textContent = userList.length;
    filterUsers();
  } catch (e) {
    console.error("loadUsers error:", e);
    _usersRows = [];
    const statsEl = document.getElementById("usersStats");
    if (statsEl) statsEl.style.display = "none";
    const bodyEl = document.getElementById("usersBody");
    if (bodyEl) bodyEl.innerHTML = `<tr><td colspan="10" class="error">Error: ${escHtml(e.message)}</td></tr>`;
  }
}

function usersMatchesFilter(row, q, filter) {
  if (q && !row.hay.includes(q)) return false;
  if (filter === "active") return row.active;
  if (filter === "disabled") return row.disabled;
  if (filter === "expired") return row.expired;
  if (filter === "expiring") return row.expiring;
  return true;
}

function renderUsersStats() {
  const stats = document.getElementById("usersStats");
  if (!stats) return;
  const filterEl = document.getElementById("usersFilter");
  const currentFilter = filterEl ? filterEl.value : "";
  const total = _usersRows.length;
  const active = _usersRows.filter(r => r.active).length;
  const disabled = _usersRows.filter(r => r.disabled).length;
  const expired = _usersRows.filter(r => r.expired).length;
  const expiring = _usersRows.filter(r => r.expiring).length;
  const card = (filter, label, value, tone, sub) => `
    <div class="metric clickable${currentFilter === filter ? " metric-selected" : ""}" data-filter="${filter}" role="button" tabindex="0"
         onclick="setUsersFilter(this.dataset.filter)"
         onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();setUsersFilter(this.dataset.filter)}">
      <div class="metric-label">${label}</div>
      <div class="metric-value${tone ? " tone-" + tone : ""}">${value}</div>
      <div class="metric-sub">${sub}</div>
    </div>`;
  stats.style.display = "grid";
  stats.innerHTML =
    card("", "Total Users", total, "", `${disabled} disabled`) +
    card("active", "Active", active, "green", "ready to connect") +
    card("disabled", "Disabled", disabled, "red", "access paused") +
    card("expired", "Expired", expired, "yellow", "past expiry") +
    card("expiring", "Expiring Soon", expiring, "yellow", "within 3 days");
}

function renderUsersTable() {
  const q = (document.getElementById("usersSearch")?.value || "").trim().toLowerCase();
  const filter = document.getElementById("usersFilter")?.value || "";
  const visible = _usersRows.filter(row => usersMatchesFilter(row, q, filter));
  const bodyEl = document.getElementById("usersBody");
  if (bodyEl) {
    bodyEl.innerHTML = visible.map(row => row.html).join("")
      || `<tr><td colspan="10" class="empty-state">${_usersRows.length ? "No users match the current filter" : "No users found"}</td></tr>`;
  }
  const shownEl = document.getElementById("usersShownCount");
  if (shownEl) shownEl.textContent = `${visible.length} / ${_usersRows.length} users`;
}

function filterUsers() {
  const q = document.getElementById("usersSearch")?.value || "";
  const clearBtn = document.querySelector(".users-search-x");
  if (clearBtn) clearBtn.classList.toggle("visible", q.length > 0);
  renderUsersStats();
  renderUsersTable();
}

function clearUsersSearch() {
  const input = document.getElementById("usersSearch");
  if (input) input.value = "";
  filterUsers();
}

function setUsersFilter(filter) {
  const sel = document.getElementById("usersFilter");
  if (sel) sel.value = filter;
  filterUsers();
}

async function doAddUser() {
  const username = document.getElementById("nu_username").value.trim();
  const password = document.getElementById("nu_password").value || null;
  const days = parseInt(document.getElementById("nu_days").value);
  const maxl = parseInt(document.getElementById("nu_maxlogins").value);
  const services = [];
  if (document.getElementById("nu_svc_ssh").checked) services.push("ssh");
  if (document.getElementById("nu_svc_zivpn").checked) services.push("zivpn");

  if (!username) { toast("Username required", "err"); return; }

  const args = ["user", "add", username];
  if (password) args.push("--password-stdin");
  if (!isNaN(days)) args.push("--days", String(days));
  if (!isNaN(maxl)) args.push("--max-logins", String(maxl));
  args.push("--services", services.length > 0 ? services.join(",") : "none");

  try {
    const d = await srtRun(args, password ? { input: password } : {});
    toast(`User "${d.username}" created — pw: ${d.password}`);
    closeModal("addUserModal");
    document.getElementById("nu_username").value = "";
    document.getElementById("nu_password").value = "";
    document.getElementById("nu_days").value = "";
    document.getElementById("nu_maxlogins").value = "";
    document.getElementById("nu_svc_ssh").checked = true;
    document.getElementById("nu_svc_zivpn").checked = true;
    loadUsers();
    if (services.includes("ssh")) showSshLinks(d.username);
  } catch (e) {
    toast(e.message || "Error", "err");
  }
}

async function deleteUser(username) {
  if (!confirm(`Delete user "${username}"?`)) return;
  try {
    await srtRun(["user", "delete", username]);
    toast(`"${username}" deleted`);
    loadUsers();
  } catch (e) {
    toast(e.message || "Error", "err");
  }
}

// ── User Panel ────────────────────────────────────────────────────────────────

let currentPanelUser = null;

const _userPanel = document.getElementById("userPanel");
if (_userPanel) _userPanel.addEventListener("close", () => { currentPanelUser = null; });

async function openUserPanel(username) {
  let u;
  try {
    u = await srtRun(["user", "show", username]);
  } catch (e) {
    toast(e.message || "Failed to load user", "err");
    return;
  }
  currentPanelUser = username;

  document.getElementById("panel_username").textContent = u.username;
  document.getElementById("panel_badges").innerHTML = `
    <span class="badge ${u.status === "Active" ? "badge-active" : "badge-inactive"}">${escHtml(u.status)}</span>
  `;
  document.getElementById("panel_info").innerHTML = `
    <div class="info-item"><div class="lbl">Password</div><div class="val">${escHtml(u.password)}</div></div>
    <div class="info-item"><div class="lbl">Expiry</div><div class="val">${u.status === "Disabled" ? "—" : (u.expires ? escHtml(u.expires.substring(0, 10)) : "Never")}</div></div>
    <div class="info-item"><div class="lbl">Max Logins</div><div class="val">${u.max_logins || "∞"}</div></div>
    <div class="info-item"><div class="lbl">Services</div><div class="val">${u.services && u.services.length ? escHtml(u.services.join(", ")) : "—"}</div></div>
    <div class="info-item"><div class="lbl">Shell</div><div class="val">${escHtml(u.shell || "—")}</div></div>
    <div class="info-item"><div class="lbl">Connections</div><div class="val connections-val">${u.connections || 0}</div></div>
  `;
  const isActive = u.status === "Active";
  document.getElementById("panel_actions").innerHTML = `
    <button class="btn-sm" data-user="${escHtml(u.username)}" onclick="closePanel();showSshLinks(this.dataset.user)">Links</button>
    <button class="btn-sm" data-user="${escHtml(u.username)}" onclick="openPwdModal(this.dataset.user)">Password</button>
    <button class="btn-sm" data-user="${escHtml(u.username)}" onclick="openExpiryModal(this.dataset.user)">Expiry</button>
    <button class="btn-sm" data-user="${escHtml(u.username)}" data-max="${u.max_logins || 0}" onclick="openMaxlogModal(this.dataset.user, parseInt(this.dataset.max))">Max Logins</button>
    <button class="btn-sm" data-user="${escHtml(u.username)}" onclick="openServicesModal(this.dataset.user)">Services</button>
    <button class="${isActive ? "btn-sm" : "btn-green"}" data-user="${escHtml(u.username)}" data-active="${isActive}" onclick="doToggleActive(this.dataset.user, this.dataset.active === 'true')">
      ${isActive ? "Disable" : "Enable"}
    </button>
    <button class="btn-danger" data-user="${escHtml(u.username)}" onclick="deleteUser(this.dataset.user);closePanel()">Delete</button>
  `;
  const panel = document.getElementById("userPanel");
  if (!panel.open) panel.showModal();
}

function closePanel() {
  const panel = document.getElementById("userPanel");
  if (panel && panel.open) panel.close();
  currentPanelUser = null;
}

// ── Change Password ───────────────────────────────────────────────────────────

function openPwdModal(username) {
  document.getElementById("pwd_username_lbl").textContent = username;
  document.getElementById("pwd_new").value = "";
  openModal("pwdModal");
}

async function doChangePassword() {
  const username = document.getElementById("pwd_username_lbl").textContent;
  const pass = document.getElementById("pwd_new").value || null;
  const args = ["user", "passwd", username];
  if (pass) args.push("--password-stdin");
  try {
    const d = await srtRun(args, pass ? { input: pass } : {});
    toast(`Password changed → ${d.new_password}`);
    closeModal("pwdModal");
    if (currentPanelUser === username) openUserPanel(username);
    loadUsers();
  } catch (e) {
    toast(e.message || "Error", "err");
  }
}

// ── Expiry ────────────────────────────────────────────────────────────────────

function openExpiryModal(username) {
  document.getElementById("exp_username_lbl").textContent = username;
  document.getElementById("exp_days").value = "";
  document.getElementById("exp_extend").checked = false;
  openModal("expiryModal");
}

async function doSetExpiry() {
  const username = document.getElementById("exp_username_lbl").textContent;
  const days = parseInt(document.getElementById("exp_days").value);
  if (isNaN(days) || days <= 0) { toast("Enter a positive number of days", "err"); return; }
  const extend = document.getElementById("exp_extend").checked;
  const args = ["user", "expiry", username, String(days)];
  if (extend) args.push("--extend");
  try {
    const d = await srtRun(args);
    toast(`Expiry ${extend ? "extended" : "set"} → ${d.expires || "Never"}`);
    closeModal("expiryModal");
    if (currentPanelUser === username) openUserPanel(username);
    loadUsers();
  } catch (e) {
    toast(e.message || "Error", "err");
  }
}

async function doRemoveExpiry() {
  const username = document.getElementById("exp_username_lbl").textContent;
  try {
    await srtRun(["user", "expiry", username, "--clear"]);
    toast(`${username} — expiry removed`);
    closeModal("expiryModal");
    if (currentPanelUser === username) openUserPanel(username);
    loadUsers();
  } catch (e) {
    toast(e.message || "Error", "err");
  }
}

// ── Max Logins ────────────────────────────────────────────────────────────────

function openMaxlogModal(username, current) {
  document.getElementById("maxlog_username_lbl").textContent = username;
  document.getElementById("maxlog_val").value = current || "";
  openModal("maxlogModal");
}

async function doSetMaxlogins() {
  const username = document.getElementById("maxlog_username_lbl").textContent;
  const n = parseInt(document.getElementById("maxlog_val").value) || 0;
  const args = ["user", "maxlogins", username];
  if (n > 0) args.push(String(n));
  try {
    const d = await srtRun(args);
    toast(`Max logins → ${d.max_logins || "∞"}`);
    closeModal("maxlogModal");
    if (currentPanelUser === username) openUserPanel(username);
    loadUsers();
  } catch (e) {
    toast(e.message || "Error", "err");
  }
}

// ── Toggle Active ─────────────────────────────────────────────────────────────

async function doToggleActive(username, isActive) {
  const ep = isActive ? "deactivate" : "activate";
  try {
    await srtRun(["user", ep, username]);
    toast(`${username} ${isActive ? "disabled" : "enabled"}`);
    if (currentPanelUser === username) await openUserPanel(username);
    loadUsers();
  } catch (e) {
    toast(e.message || "Error", "err");
  }
}

// ── Services ─────────────────────────────────────────────────────────────────

async function openServicesModal(username) {
  document.getElementById("svc_username_lbl").textContent = username;
  try {
    const user = await srtRun(["user", "show", username]);
    const svcs = new Set(user.services || []);
    document.getElementById("svc_ssh_user").checked = svcs.has("ssh");
    document.getElementById("svc_zivpn").checked = svcs.has("zivpn");
  } catch (e) {
    toast(e.message || "Failed to load services", "err");
    return;
  }
  openModal("servicesModal");
}

async function doSaveServices() {
  const username = document.getElementById("svc_username_lbl").textContent;
  const services = [];
  if (document.getElementById("svc_ssh_user").checked) services.push("ssh");
  if (document.getElementById("svc_zivpn").checked) services.push("zivpn");
  try {
    const d = await srtRun(["user", "services", username, services.length ? services.join(",") : "none"]);
    toast(`Services updated → ${(d.services || []).join(", ") || "none"}`);
    closeModal("servicesModal");
    if (currentPanelUser === username) openUserPanel(username);
    loadUsers();
  } catch (e) {
    toast(e.message || "Error", "err");
  }
}

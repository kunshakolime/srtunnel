let _xrayClients = [];
let _xrayOnline = new Set();
let _xrayInbounds = [];
let _xrayEditingEmail = null;
let _xrayEditingInbounds = [];

function xrayFormatBytes(b) {
  b = Number(b) || 0;
  return formatBytes(b);
}

function xrayFmtExpiry(ms) {
  ms = Number(ms) || 0;
  if (!ms) return "Never";
  if (ms < 0) return "On first use";
  const d = new Date(ms);
  if (isNaN(d.getTime())) return "—";
  const p = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

function xrayMsToLocalInput(ms) {
  ms = Number(ms) || 0;
  if (ms <= 0) return "";
  const d = new Date(ms);
  if (isNaN(d.getTime())) return "";
  const p = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

function xrayLocalInputToMs(val) {
  if (!val) return 0;
  const t = new Date(val).getTime();
  return isNaN(t) ? 0 : t;
}

function xrayInboundLabel(id) {
  const ib = _xrayInbounds.find(x => Number(x.id) === Number(id));
  if (!ib) return `#${id}`;
  return ib.remark || ib.tag || `#${id}`;
}

function xrayClientInfo(c) {
  const traffic = c.traffic || {};
  const up = Number(traffic.up || 0);
  const down = Number(traffic.down || 0);
  const used = up + down;
  const total = Number(c.totalGB || 0);
  const expiry = Number(c.expiryTime || 0);
  const now = Date.now();
  const disabled = c.enable === false;
  const expired = expiry > 0 && now >= expiry;
  const depleted = total > 0 && used >= total;
  const expiring = expiry > 0 && !expired && expiry - now <= 3 * 86400000;
  const online = _xrayOnline.has(c.email);
  let status = "Active";
  let badge = "badge-active";
  if (disabled) { status = "Disabled"; badge = "badge-inactive"; }
  else if (expired) { status = "Expired"; badge = "badge-inactive"; }
  else if (depleted) { status = "Depleted"; badge = "badge-temp"; }
  else if (expiring) { status = "Expiring"; badge = "badge-temp"; }
  return { email: c.email, up, down, used, total, expiry, disabled, expired, depleted, expiring, online, status, badge };
}

async function xrayRequest(args, opts = {}) {
  try {
    return { ok: true, data: await srtRun(args, opts) };
  } catch (e) {
    return {
      ok: false,
      error: e.message || "Request failed",
      loginRequired: e.code === "login_required",
    };
  }
}

function showXrayLogin(msg) {
  document.getElementById("xrayToolbar").style.display = "none";
  document.getElementById("xrayStats").style.display = "none";
  document.getElementById("xrayAddBtn").style.display = "none";
  document.getElementById("xrayClientCount").textContent = "";
  document.getElementById("xrayContent").innerHTML =
    '<div class="card login-card">' +
      '<p class="login-prompt">Sign in to the 3x-ui panel to manage Xray clients.</p>' +
      '<button class="btn" onclick="openXrayLogin()">Login to 3x-ui</button>' +
    '</div>';
  openXrayLogin(msg);
}

function openXrayLogin(msg) {
  const p = document.getElementById("xrayLoginMsg");
  p.textContent = (msg ? msg + " " : "") +
    "Enter the 3x-ui panel credentials. They will be saved after a successful login.";
  document.getElementById("xrayLoginErr").textContent = "";
  const btn = document.getElementById("xrayLoginBtn");
  btn.disabled = false;
  btn.textContent = "Login";
  openModal("xrayLoginModal");
  setTimeout(() => document.getElementById("xr_login_pass").focus(), 50);
}

async function submitXrayLogin() {
  const username = document.getElementById("xr_login_user").value.trim();
  const password = document.getElementById("xr_login_pass").value;
  const err = document.getElementById("xrayLoginErr");
  if (!username || !password) { err.textContent = "Username and password are required"; return; }
  const btn = document.getElementById("xrayLoginBtn");
  if (btn.disabled) return;
  btn.disabled = true;
  btn.textContent = "Signing in…";
  err.textContent = "";
  try {
    const r = await xrayRequest(
      ["xray", "login", "--username", username, "--password-stdin"],
      { input: password }
    );
    if (!r.ok) { err.textContent = r.error; return; }
    closeModal("xrayLoginModal");
    document.getElementById("xr_login_pass").value = "";
    toast("3x-ui login saved");
    await loadXray();
  } catch (e) {
    err.textContent = e.message || "Connection failed";
  } finally {
    btn.disabled = false;
    btn.textContent = "Login";
  }
}

async function loadXray() {
  const content = document.getElementById("xrayContent");
  content.innerHTML = '<div class="loading"><span class="spinner"></span></div>';
  const r = await xrayRequest(["xray", "clients"]);
  if (r.loginRequired) { showXrayLogin(r.error); return; }
  if (!r.ok) {
    document.getElementById("xrayToolbar").style.display = "none";
    document.getElementById("xrayStats").style.display = "none";
    document.getElementById("xrayAddBtn").style.display = "none";
    document.getElementById("xrayClientCount").textContent = "";
    content.innerHTML = `<div class="card error-card"><div class="error">${escHtml(r.error)}</div><button class="btn-sm" onclick="loadXray()">↺ Retry</button></div>`;
    return;
  }
  const d = r.data || {};
  _xrayClients = Array.isArray(d.clients) ? d.clients : [];
  _xrayOnline = new Set(Array.isArray(d.online) ? d.online : []);
  _xrayInbounds = Array.isArray(d.inbounds) ? d.inbounds : [];
  document.getElementById("xrayToolbar").style.display = "flex";
  document.getElementById("xrayAddBtn").style.display = "";
  renderXray();
}

function renderXray() {
  renderXrayStats();
  renderXrayTable();
}

function renderXrayStats() {
  const stats = document.getElementById("xrayStats");
  const filterEl = document.getElementById("xrayFilter");
  const currentFilter = filterEl ? filterEl.value : "";
  const infos = _xrayClients.map(xrayClientInfo);
  const active = infos.filter(i => !i.disabled && !i.expired && !i.depleted).length;
  const online = infos.filter(i => i.online).length;
  const depleted = infos.filter(i => i.depleted).length;
  const expired = infos.filter(i => i.expired).length;
  const card = (filter, label, value, tone, sub) => `
    <div class="metric clickable${currentFilter === filter ? " metric-selected" : ""}" data-filter="${filter}" role="button" tabindex="0"
         onclick="setXrayFilter(this.dataset.filter)"
         onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();setXrayFilter(this.dataset.filter)}">
      <div class="metric-label">${label}</div>
      <div class="metric-value${tone ? " tone-" + tone : ""}">${value}</div>
      <div class="metric-sub">${sub}</div>
    </div>`;
  stats.style.display = "grid";
  stats.innerHTML =
    card("", "Total Clients", infos.length, "", `${infos.filter(i => i.disabled).length} disabled`) +
    card("active", "Active", active, "green", "ready to connect") +
    card("online", "Online", online, "brand", "currently connected") +
    card("depleted", "Depleted", depleted, "yellow", "quota exhausted") +
    card("expired", "Expired", expired, "red", "past expiry");
}

function setXrayFilter(filter) {
  const sel = document.getElementById("xrayFilter");
  if (sel) sel.value = filter;
  renderXrayStats();
  renderXrayTable();
}

function xrayMatchesFilter(info, client, q, filter) {
  if (q) {
    const hay = [
      client.email,
      client.comment,
      client.flow,
      ...(client.inboundIds || []).map(xrayInboundLabel),
    ].join(" ").toLowerCase();
    if (!hay.includes(q)) return false;
  }
  if (filter === "active") return !info.disabled && !info.expired && !info.depleted;
  if (filter === "disabled") return info.disabled;
  if (filter === "depleted") return info.depleted;
  if (filter === "expired") return info.expired;
  if (filter === "expiring") return info.expiring;
  if (filter === "online") return info.online;
  return true;
}

function renderXrayTable() {
  const content = document.getElementById("xrayContent");
  const q = (document.getElementById("xraySearch").value || "").trim().toLowerCase();
  const filter = document.getElementById("xrayFilter").value || "";
  const rows = [];
  for (const c of _xrayClients) {
    const info = xrayClientInfo(c);
    if (!xrayMatchesFilter(info, c, q, filter)) continue;
    const totalText = info.total > 0 ? xrayFormatBytes(info.total) : "∞";
    const pct = info.total > 0 ? Math.min(100, info.used / info.total * 100) : 0;
    const tone = info.depleted ? "red" : (info.total > 0 && pct >= 80 ? "yellow" : "brand");
    const inboundsHtml = (c.inboundIds || []).length
      ? (c.inboundIds || []).map(id => `<span class="port-chip sm">${escHtml(xrayInboundLabel(id))}</span>`).join(" ")
      : '<span class="muted">—</span>';
    const enabled = c.enable !== false;
    const commentHtml = c.comment ? `<div class="xray-comment">${escHtml(c.comment)}</div>` : "";
    const flowHtml = c.flow ? `<div class="xray-flow">${escHtml(c.flow)}</div>` : "";
    const emailAttr = escHtml(c.email);
    rows.push(`
      <tr>
        <td>
          <div class="xray-email">${emailAttr}</div>
          ${commentHtml}${flowHtml}
        </td>
        <td>
          <div class="xray-status-tags">
            <span class="badge ${info.badge}">${info.status}</span>
            ${info.online ? '<span class="badge badge-active">● online</span>' : ""}
          </div>
        </td>
        <td>
          <div class="xray-usage">${xrayFormatBytes(info.used)} / ${totalText}</div>
          <div class="bar-wrap bar-sm"><div class="bar-fill tone-${tone}" style="width:${pct}%"></div></div>
          <div class="xray-usage-sub">↑ ${xrayFormatBytes(info.up)} · ↓ ${xrayFormatBytes(info.down)}</div>
        </td>
        <td class="mono small">${xrayFmtExpiry(info.expiry)}</td>
        <td class="xray-limits">IP ${Number(c.limitIp || 0) || "∞"}<br>HWID ${Number(c.limitHwid || 0) || "∞"}</td>
        <td>
          <div class="xray-inbounds">${inboundsHtml}</div>
        </td>
        <td>
          <div class="xray-actions">
            <button class="btn-sm" data-email="${emailAttr}" onclick="openXrayClientModal(this.dataset.email)">Edit</button>
            <button class="btn-sm" data-email="${emailAttr}" onclick="toggleXrayClient(this.dataset.email, ${enabled ? "false" : "true"})">${enabled ? "Disable" : "Enable"}</button>
            <button class="btn-sm" data-email="${emailAttr}" onclick="showXrayLinks(this.dataset.email)">Links</button>
            <button class="btn-sm" data-email="${emailAttr}" onclick="resetXrayClientTraffic(this.dataset.email)">Reset</button>
            <button class="btn-danger" data-email="${emailAttr}" onclick="deleteXrayClient(this.dataset.email)">Delete</button>
          </div>
        </td>
      </tr>`);
  }
  const countEl = document.getElementById("xrayClientCount");
  countEl.textContent = `${rows.length} / ${_xrayClients.length} clients`;
  if (!rows.length) {
    content.innerHTML = `<div class="card empty-state">${_xrayClients.length ? "No clients match the current filter" : "No Xray clients yet"}</div>`;
    return;
  }
  content.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead><tr>
          <th>Email</th><th>Status</th><th>Usage</th><th>Expiry</th><th>Limits</th><th>Inbounds</th><th>Actions</th>
        </tr></thead>
        <tbody>${rows.join("")}</tbody>
      </table>
    </div>`;
}

function filterXrayClients() {
  renderXrayStats();
  renderXrayTable();
}

function renderXrayInbounds(selected) {
  const wrap = document.getElementById("xrayInboundsChecks");
  const hint = document.getElementById("xrayInboundsHint");
  const selectedSet = new Set((selected || []).map(Number));
  if (!_xrayInbounds.length) {
    wrap.innerHTML = '<span class="muted small">No inbounds available</span>';
    hint.textContent = "No inbounds found in the 3x-ui panel.";
    return;
  }
  wrap.innerHTML = _xrayInbounds.map(ib => {
    const id = Number(ib.id);
    const checked = selectedSet.has(id);
    const meta = [ib.protocol, ib.port].filter(v => v !== null && v !== undefined && v !== "").join(":");
    const disabledMark = ib.enable === false ? '<span class="xr-inbound-off">disabled</span>' : "";
    return `<label class="xr-inbound-item${checked ? " checked" : ""}">
      <input type="checkbox" value="${id}" ${checked ? "checked" : ""} onchange="this.closest('label').classList.toggle('checked',this.checked)">
      <span class="xr-inbound-main">
        <span class="xr-inbound-name">${escHtml(ib.remark || ib.tag || ("#" + id))}</span>
        <span class="xr-inbound-meta">${meta ? escHtml(meta) : `#${id}`}</span>
      </span>
      ${disabledMark}
    </label>`;
  }).join("");
  hint.textContent = "Select the inbound(s) this client should be attached to.";
}

function openXrayClientModal(email) {
  const editing = typeof email === "string" && email.length > 0;
  if (editing) {
    const c = _xrayClients.find(x => x.email === email);
    if (!c) return;
    _xrayEditingEmail = c.email;
    _xrayEditingInbounds = (c.inboundIds || []).map(Number).filter(n => !isNaN(n));
    document.getElementById("xrayClientModalTitle").textContent = "Edit Xray Client";
    document.getElementById("xr_email").value = c.email || "";
    const gb = Number(c.totalGB || 0) / 1073741824;
    document.getElementById("xr_total").value = gb > 0 ? String(Number(gb.toFixed(6))) : "";
    document.getElementById("xr_expiry").value = xrayMsToLocalInput(c.expiryTime);
    document.getElementById("xr_limit_ip").value = Number(c.limitIp || 0) > 0 ? String(Number(c.limitIp)) : "";
    document.getElementById("xr_limit_hwid").value = Number(c.limitHwid || 0) > 0 ? String(Number(c.limitHwid)) : "";
    document.getElementById("xr_flow").value = c.flow || "";
    document.getElementById("xr_comment").value = c.comment || "";
    document.getElementById("xr_enable").checked = c.enable !== false;
    renderXrayInbounds(_xrayEditingInbounds);
  } else {
    _xrayEditingEmail = null;
    _xrayEditingInbounds = [];
    document.getElementById("xrayClientModalTitle").textContent = "Add Xray Client";
    document.getElementById("xr_email").value = "";
    document.getElementById("xr_total").value = "";
    document.getElementById("xr_expiry").value = "";
    document.getElementById("xr_limit_ip").value = "";
    document.getElementById("xr_limit_hwid").value = "";
    document.getElementById("xr_flow").value = "";
    document.getElementById("xr_comment").value = "";
    document.getElementById("xr_enable").checked = true;
    renderXrayInbounds([]);
  }
  const btn = document.getElementById("xrayClientSaveBtn");
  btn.disabled = false;
  btn.textContent = "Save";
  openModal("xrayClientModal");
  setTimeout(() => document.getElementById("xr_email").focus(), 50);
}

async function saveXrayClient() {
  const email = document.getElementById("xr_email").value.trim();
  if (!email) { toast("Email is required", "err"); return; }
  const gb = parseFloat(document.getElementById("xr_total").value || "0");
  if (isNaN(gb) || gb < 0) { toast("Invalid traffic limit", "err"); return; }
  const inboundIds = Array.from(document.querySelectorAll("#xrayInboundsChecks input[type=checkbox]:checked"))
    .map(el => parseInt(el.value, 10))
    .filter(n => !isNaN(n));
  if (!_xrayEditingEmail && !inboundIds.length) { toast("Select at least one inbound", "err"); return; }

  const expiryMs = xrayLocalInputToMs(document.getElementById("xr_expiry").value);
  const limitIp = Math.max(0, parseInt(document.getElementById("xr_limit_ip").value || "0", 10) || 0);
  const limitHwid = Math.max(0, parseInt(document.getElementById("xr_limit_hwid").value || "0", 10) || 0);
  const comment = document.getElementById("xr_comment").value.trim();
  const flow = document.getElementById("xr_flow").value.trim();
  const enable = document.getElementById("xr_enable").checked;

  const btn = document.getElementById("xrayClientSaveBtn");
  if (btn.disabled) return;
  btn.disabled = true;
  btn.textContent = "Saving…";
  try {
    if (_xrayEditingEmail) {
      const oldEmail = _xrayEditingEmail;
      const editArgs = [
        "xray", "edit", oldEmail,
        "--email", email,
        "--total-gb", String(gb),
        "--expiry-time", String(expiryMs),
        "--limit-ip", String(limitIp),
        "--limit-hwid", String(limitHwid),
        "--comment", comment,
        "--flow", flow,
        enable ? "--enable" : "--disable",
      ];
      const r = await xrayRequest(editArgs);
      if (r.loginRequired) { closeModal("xrayClientModal"); showXrayLogin(r.error); return; }
      if (!r.ok) { toast(r.error, "err"); return; }

      const oldSet = new Set(_xrayEditingInbounds);
      const newSet = new Set(inboundIds);
      const changed = oldSet.size !== newSet.size || [...oldSet].some(id => !newSet.has(id));
      if (changed) {
        const r2 = await xrayRequest(["xray", "inbounds", email, inboundIds.join(",")]);
        if (r2.loginRequired) { closeModal("xrayClientModal"); showXrayLogin(r2.error); return; }
        if (!r2.ok) {
          toast(`Client saved, inbound update failed: ${r2.error}`, "err");
          closeModal("xrayClientModal");
          loadXray();
          return;
        }
      }
      toast("Client updated");
    } else {
      const addArgs = [
        "xray", "add", email,
        "--inbounds", inboundIds.join(","),
        "--total-gb", String(gb),
        "--expiry-time", String(expiryMs),
        "--limit-ip", String(limitIp),
        "--limit-hwid", String(limitHwid),
        "--comment", comment,
        "--flow", flow,
      ];
      if (!enable) addArgs.push("--disabled");
      const r = await xrayRequest(addArgs);
      if (r.loginRequired) { closeModal("xrayClientModal"); showXrayLogin(r.error); return; }
      if (!r.ok) { toast(r.error, "err"); return; }
      toast("Client added");
    }
    closeModal("xrayClientModal");
    loadXray();
  } catch (e) {
    toast(e.message || "Connection failed", "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Save";
  }
}

async function toggleXrayClient(email, enable) {
  const action = enable ? "enable" : "disable";
  const r = await xrayRequest(["xray", action, email]);
  if (r.loginRequired) { showXrayLogin(r.error); return; }
  if (!r.ok) { toast(r.error, "err"); return; }
  toast(`${email} → ${action}d`);
  loadXray();
}

async function resetXrayClientTraffic(email) {
  if (!confirm(`Reset traffic counters for "${email}"?`)) return;
  const r = await xrayRequest(["xray", "reset", email]);
  if (r.loginRequired) { showXrayLogin(r.error); return; }
  if (!r.ok) { toast(r.error, "err"); return; }
  toast(`Traffic reset: ${email}`);
  loadXray();
}

async function deleteXrayClient(email) {
  if (!confirm(`Delete Xray client "${email}"?`)) return;
  const r = await xrayRequest(["xray", "delete", email]);
  if (r.loginRequired) { showXrayLogin(r.error); return; }
  if (!r.ok) { toast(r.error, "err"); return; }
  toast(`Client deleted: ${email}`);
  loadXray();
}

async function showXrayLinks(email) {
  const body = document.getElementById("xrayLinksBody");
  document.getElementById("xrayLinksTitle").textContent = email;
  body.innerHTML = '<div class="loading-sm"><span class="spinner"></span></div>';
  openModal("xrayLinksModal");
  const r = await xrayRequest(["xray", "links", email]);
  if (r.loginRequired) { closeModal("xrayLinksModal"); showXrayLogin(r.error); return; }
  if (!r.ok) {
    body.innerHTML = `<div class="error small">${escHtml(r.error)}</div>`;
    return;
  }
  const links = Array.isArray(r.data && r.data.links) ? r.data.links : [];
  if (!links.length) {
    body.innerHTML = '<div class="empty-state">No share links available for this client.</div>';
    return;
  }
  body.innerHTML = links.map(link => `
    <div class="xray-link-row">
      <input type="text" readonly value="${escHtml(link)}" onclick="this.select()">
      <button class="btn-sm" data-link="${escHtml(link)}" onclick="copyXrayLink(this.dataset.link)">Copy</button>
    </div>`).join("");
}

function copyXrayLink(link) {
  navigator.clipboard.writeText(link).then(() => toast("Link copied"));
}

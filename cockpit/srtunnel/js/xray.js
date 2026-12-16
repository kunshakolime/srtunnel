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
    '<div class="card" style="text-align:center;padding:36px">' +
      '<div style="font-size:13px;color:var(--text2);margin-bottom:14px">Sign in to the 3x-ui panel to manage Xray clients.</div>' +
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
  content.innerHTML = '<div style="text-align:center;padding:40px"><span class="spinner"></span></div>';
  const r = await xrayRequest(["xray", "clients"]);
  if (r.loginRequired) { showXrayLogin(r.error); return; }
  if (!r.ok) {
    document.getElementById("xrayToolbar").style.display = "none";
    document.getElementById("xrayStats").style.display = "none";
    document.getElementById("xrayAddBtn").style.display = "none";
    document.getElementById("xrayClientCount").textContent = "";
    content.innerHTML = `<div class="card" style="text-align:center;padding:28px"><div style="color:var(--red);font-size:13px;margin-bottom:12px">${escHtml(r.error)}</div><button class="btn-sm" onclick="loadXray()">↺ Retry</button></div>`;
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
  const card = (filter, label, value, color, sub) => `
    <div class="metric clickable${currentFilter === filter ? " metric-selected" : ""}" data-filter="${filter}" role="button" tabindex="0"
         onclick="setXrayFilter(this.dataset.filter)"
         onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();setXrayFilter(this.dataset.filter)}">
      <div class="metric-label">${label}</div>
      <div class="metric-value"${color ? ` style="color:${color}"` : ""}>${value}</div>
      <div class="metric-sub">${sub}</div>
    </div>`;
  stats.style.display = "grid";
  stats.innerHTML =
    card("", "Total Clients", infos.length, "", `${infos.filter(i => i.disabled).length} disabled`) +
    card("active", "Active", active, "var(--green)", "ready to connect") +
    card("online", "Online", online, "var(--accent)", "currently connected") +
    card("depleted", "Depleted", depleted, "var(--yellow)", "quota exhausted") +
    card("expired", "Expired", expired, "var(--red)", "past expiry");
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
    const barColor = info.depleted ? "var(--red)" : (info.total > 0 && pct >= 80 ? "var(--yellow)" : "var(--accent)");
    const inboundsHtml = (c.inboundIds || []).length
      ? (c.inboundIds || []).map(id => `<span class="port-chip" style="font-size:10px">${escHtml(xrayInboundLabel(id))}</span>`).join(" ")
      : '<span style="color:var(--text3)">—</span>';
    const enabled = c.enable !== false;
    const commentHtml = c.comment ? `<div style="font-size:11px;color:var(--text3);margin-top:3px">${escHtml(c.comment)}</div>` : "";
    const flowHtml = c.flow ? `<div style="font-size:10px;color:var(--text3);font-family:var(--font-mono);margin-top:2px">${escHtml(c.flow)}</div>` : "";
    const emailAttr = escHtml(c.email);
    rows.push(`
      <tr>
        <td>
          <div style="font-family:var(--font-mono);font-size:12.5px">${emailAttr}</div>
          ${commentHtml}${flowHtml}
        </td>
        <td style="white-space:nowrap">
          <div class="xray-status-tags">
            <span class="badge ${info.badge}">${info.status}</span>
            ${info.online ? '<span class="badge badge-active">● online</span>' : ""}
          </div>
        </td>
        <td style="min-width:150px">
          <div style="font-family:var(--font-mono);font-size:11.5px">${xrayFormatBytes(info.used)} / ${totalText}</div>
          <div class="bar-wrap" style="height:3px;background:var(--bg5);border-radius:2px;margin:5px 0;overflow:hidden"><div style="height:100%;width:${pct}%;background:${barColor};border-radius:2px"></div></div>
          <div style="font-size:10px;color:var(--text3);font-family:var(--font-mono)">↑ ${xrayFormatBytes(info.up)} · ↓ ${xrayFormatBytes(info.down)}</div>
        </td>
        <td style="font-family:var(--font-mono);font-size:11.5px">${xrayFmtExpiry(info.expiry)}</td>
        <td style="font-family:var(--font-mono);font-size:11px;color:var(--text2)">IP ${Number(c.limitIp || 0) || "∞"}<br>HWID ${Number(c.limitHwid || 0) || "∞"}</td>
        <td style="max-width:190px">
          <div style="display:flex;gap:4px;flex-wrap:wrap">${inboundsHtml}</div>
        </td>
        <td>
          <div style="display:flex;gap:5px;flex-wrap:wrap">
            <button class="btn-sm" style="padding:5px 9px;font-size:11px" data-email="${emailAttr}" onclick="openXrayClientModal(this.dataset.email)">Edit</button>
            <button class="btn-sm" style="padding:5px 9px;font-size:11px" data-email="${emailAttr}" onclick="toggleXrayClient(this.dataset.email, ${enabled ? "false" : "true"})">${enabled ? "Disable" : "Enable"}</button>
            <button class="btn-sm" style="padding:5px 9px;font-size:11px" data-email="${emailAttr}" onclick="showXrayLinks(this.dataset.email)">Links</button>
            <button class="btn-sm" style="padding:5px 9px;font-size:11px" data-email="${emailAttr}" onclick="resetXrayClientTraffic(this.dataset.email)">Reset</button>
            <button class="btn-danger btn-icon" style="padding:5px 8px;font-size:11px" data-email="${emailAttr}" onclick="deleteXrayClient(this.dataset.email)">Delete</button>
          </div>
        </td>
      </tr>`);
  }
  const countEl = document.getElementById("xrayClientCount");
  countEl.textContent = `${rows.length} / ${_xrayClients.length} clients`;
  if (!rows.length) {
    content.innerHTML = `<div class="card" style="text-align:center;padding:28px;color:var(--text3);font-size:13px">${_xrayClients.length ? "No clients match the current filter" : "No Xray clients yet"}</div>`;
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
    wrap.innerHTML = '<span style="font-size:12px;color:var(--text3)">No inbounds available</span>';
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
  body.innerHTML = '<div style="text-align:center;padding:24px"><span class="spinner"></span></div>';
  openModal("xrayLinksModal");
  const r = await xrayRequest(["xray", "links", email]);
  if (r.loginRequired) { closeModal("xrayLinksModal"); showXrayLogin(r.error); return; }
  if (!r.ok) {
    body.innerHTML = `<div style="color:var(--red);font-size:12px;padding:10px">${escHtml(r.error)}</div>`;
    return;
  }
  const links = Array.isArray(r.data && r.data.links) ? r.data.links : [];
  if (!links.length) {
    body.innerHTML = '<div style="color:var(--text3);font-size:13px;text-align:center;padding:20px">No share links available for this client.</div>';
    return;
  }
  body.innerHTML = links.map(link => `
    <div style="margin-bottom:10px">
      <div style="display:flex;gap:6px;align-items:center">
        <input type="text" readonly value="${escHtml(link)}" style="flex:1;font-family:var(--font-mono);font-size:11px;min-width:0">
        <button class="btn-sm" data-link="${escHtml(link)}" onclick="copyXrayLink(this.dataset.link)">Copy</button>
      </div>
    </div>`).join("");
}

function copyXrayLink(link) {
  navigator.clipboard.writeText(link).then(() => toast("Link copied"));
}

let _xrayClients = [];
let _xrayOnline = new Set();
let _xrayInbounds = [];
let _xrayEditingEmail = null;
let _xrayEditingInbounds = [];
let _xrayOriginalInbounds = [];
let _xrayInboundMenuOpen = false;
let _xrayInboundQuery = "";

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
  const q = document.getElementById("xraySearch")?.value || "";
  const clearBtn = document.querySelector(".xray-search-x");
  if (clearBtn) clearBtn.classList.toggle("visible", q.length > 0);
  renderXrayStats();
  renderXrayTable();
}

function clearXraySearch() {
  const input = document.getElementById("xraySearch");
  if (input) input.value = "";
  filterXrayClients();
}

function normalizeXrayInboundIds(list) {
  const out = [];
  for (const raw of (list || [])) {
    const id = Number(raw);
    if (!isNaN(id) && !out.includes(id)) out.push(id);
  }
  return out;
}

const _xrayNoClientProtocols = new Set([
  "http", "mixed", "socks", "tunnel", "tun", "dokodemo-door",
]);

function xrayInboundSupportsClients(ib) {
  if (!ib) return false;
  const protocol = String(ib.protocol || "").trim().toLowerCase();
  if (!protocol) return true;
  return !_xrayNoClientProtocols.has(protocol);
}

function xrayClientCapableInbounds() {
  return _xrayInbounds.filter(xrayInboundSupportsClients);
}

function xrayInboundById(id) {
  return _xrayInbounds.find(ib => Number(ib.id) === Number(id)) || null;
}

function xrayInboundName(ib, id) {
  return (ib && (ib.remark || ib.tag)) || ("#" + id);
}

function xrayInboundMeta(ib, id) {
  const meta = ib ? [ib.protocol, ib.port].filter(v => v !== null && v !== undefined && v !== "").join(":") : "";
  return meta || ("#" + id);
}

function setXrayInboundMenu(open) {
  _xrayInboundMenuOpen = !!open;
  const menu = document.getElementById("xrayInboundMenu");
  const select = document.getElementById("xrayInboundsSelect");
  if (menu) menu.style.display = _xrayInboundMenuOpen ? "" : "none";
  if (select) select.classList.toggle("open", _xrayInboundMenuOpen);
}

function toggleXrayInboundMenu(ev) {
  if (ev) ev.stopPropagation();
  if (!_xrayInbounds.length) return;
  setXrayInboundMenu(!_xrayInboundMenuOpen);
  if (_xrayInboundMenuOpen) {
    const search = document.getElementById("xrayInboundSearch");
    if (search) setTimeout(() => search.focus(), 0);
  }
}

function renderXrayInboundTags() {
  const wrap = document.getElementById("xrayInboundTags");
  if (!wrap) return;
  if (!_xrayInbounds.length) {
    wrap.innerHTML = '<span class="xr-ms-placeholder">No inbounds available</span>';
    return;
  }
  if (!_xrayEditingInbounds.length) {
    wrap.innerHTML = '<span class="xr-ms-placeholder">Select inbounds…</span>';
    return;
  }
  wrap.innerHTML = _xrayEditingInbounds.map(id => {
    const ib = xrayInboundById(id);
    const name = xrayInboundName(ib, id);
    const meta = xrayInboundMeta(ib, id);
    return `<span class="xr-ms-tag" title="${escHtml(meta)}">${escHtml(name)}<button type="button" class="xr-ms-tag-x" onclick="removeXrayInbound(${Number(id)},event)" aria-label="Remove ${escHtml(name)}">×</button></span>`;
  }).join("");
}

function xrayInboundMatchesQuery(ib, q) {
  if (!q) return true;
  const id = Number(ib.id);
  return [
    xrayInboundName(ib, id),
    xrayInboundMeta(ib, id),
    ib.protocol,
    ib.port,
    ib.tag,
  ].join(" ").toLowerCase().includes(q);
}

function renderXrayInboundOptions() {
  const wrap = document.getElementById("xrayInboundsChecks");
  const countEl = document.getElementById("xrayInboundSelectedCount");
  if (countEl) {
    const n = _xrayEditingInbounds.length;
    countEl.textContent = n ? `${n} selected` : "None selected";
  }
  if (!wrap) return;
  const capable = xrayClientCapableInbounds();
  if (!capable.length) {
    wrap.innerHTML = '<div class="xr-ms-empty">No client-capable inbounds available</div>';
    return;
  }
  const q = _xrayInboundQuery.trim().toLowerCase();
  const list = capable.filter(ib => xrayInboundMatchesQuery(ib, q));
  if (!list.length) {
    wrap.innerHTML = '<div class="xr-ms-empty">No inbounds match your search</div>';
    return;
  }
  wrap.innerHTML = list.map(ib => {
    const id = Number(ib.id);
    const checked = _xrayEditingInbounds.includes(id);
    const name = xrayInboundName(ib, id);
    const meta = xrayInboundMeta(ib, id);
    const disabledMark = ib.enable === false ? '<span class="xr-inbound-off">disabled</span>' : "";
    return `<label class="xr-ms-option${checked ? " selected" : ""}">
      <input type="checkbox" value="${id}" ${checked ? "checked" : ""} onchange="toggleXrayInbound(${id},this.checked)">
      <span class="xr-ms-option-main">
        <span class="xr-ms-option-name">${escHtml(name)}</span>
        <span class="xr-ms-option-meta">${escHtml(meta)}</span>
      </span>
      ${disabledMark}
    </label>`;
  }).join("");
}

function updateXrayInboundHint() {
  const hint = document.getElementById("xrayInboundsHint");
  if (!hint) return;
  const capable = xrayClientCapableInbounds();
  if (!_xrayInbounds.length) {
    hint.textContent = "No inbounds found in the 3x-ui panel.";
    return;
  }
  if (!capable.length) {
    hint.textContent = "No client-capable inbounds found in the 3x-ui panel.";
    return;
  }
  const skipped = _xrayInbounds.length - capable.length;
  const n = _xrayEditingInbounds.length;
  const base = n
    ? `${n} inbound${n === 1 ? "" : "s"} selected.`
    : "Select the inbound(s) this client should be attached to.";
  hint.textContent = skipped
    ? `${base} ${skipped} inbound${skipped === 1 ? "" : "s"} without client support skipped.`
    : base;
}

function refreshXrayInboundSelection() {
  renderXrayInboundTags();
  renderXrayInboundOptions();
  updateXrayInboundHint();
}

function renderXrayInbounds(selected) {
  if (Array.isArray(selected)) _xrayEditingInbounds = normalizeXrayInboundIds(selected);
  _xrayInboundQuery = "";
  const search = document.getElementById("xrayInboundSearch");
  if (search) search.value = "";
  setXrayInboundMenu(false);
  refreshXrayInboundSelection();
}

function toggleXrayInbound(id, checked) {
  id = Number(id);
  if (isNaN(id)) return;
  if (checked) {
    const ib = xrayInboundById(id);
    if (ib && !xrayInboundSupportsClients(ib)) return;
  }
  const next = _xrayEditingInbounds.filter(x => x !== id);
  if (checked) next.push(id);
  _xrayEditingInbounds = normalizeXrayInboundIds(next);
  refreshXrayInboundSelection();
}

function removeXrayInbound(id, ev) {
  if (ev) ev.stopPropagation();
  toggleXrayInbound(id, false);
}

function filterXrayInboundOptions(value) {
  _xrayInboundQuery = String(value == null ? "" : value);
  renderXrayInboundOptions();
}

function selectAllXrayInbounds() {
  const q = _xrayInboundQuery.trim().toLowerCase();
  const ids = xrayClientCapableInbounds()
    .filter(ib => xrayInboundMatchesQuery(ib, q))
    .map(ib => Number(ib.id));
  _xrayEditingInbounds = normalizeXrayInboundIds(_xrayEditingInbounds.concat(ids));
  refreshXrayInboundSelection();
  setXrayInboundMenu(false);
}

function clearXrayInbounds() {
  _xrayEditingInbounds = [];
  refreshXrayInboundSelection();
}

document.addEventListener("click", e => {
  if (!_xrayInboundMenuOpen) return;
  const select = document.getElementById("xrayInboundsSelect");
  if (select && !select.contains(e.target)) setXrayInboundMenu(false);
});

function xraySetFieldValue(id, value) {
  const el = document.getElementById(id);
  if (el) el.value = value == null ? "" : String(value);
}

function xrayPositiveIntValue(value) {
  const n = Number(value || 0);
  return Number.isFinite(n) && n > 0 ? String(Math.trunc(n)) : "";
}

function syncXrayDelayedState() {
  const delayed = document.getElementById("xr_delayed");
  const expiry = document.getElementById("xr_expiry");
  const days = document.getElementById("xr_delayed_days");
  if (!delayed || !expiry || !days) return;
  const on = !!delayed.checked;
  expiry.disabled = on;
  days.disabled = !on;
  if (on) {
    expiry.value = "";
    if (!days.value) days.value = "0";
  }
}

function syncXrayTrafficResetState() {
  const select = document.getElementById("xr_traffic_reset");
  const wrap = document.getElementById("xr_traffic_reset_day_wrap");
  if (!select || !wrap) return;
  wrap.style.display = select.value === "monthly" ? "" : "none";
}

function xrayTrafficResetValue(value) {
  const allowed = ["never", "hourly", "daily", "weekly", "monthly"];
  const v = String(value || "never").toLowerCase();
  return allowed.includes(v) ? v : "never";
}

function openXrayClientModal(email) {
  const editing = typeof email === "string" && email.length > 0;
  if (editing) {
    const c = _xrayClients.find(x => x.email === email);
    if (!c) return;
    _xrayEditingEmail = c.email;
    _xrayOriginalInbounds = normalizeXrayInboundIds(c.inboundIds || []);
    _xrayEditingInbounds = _xrayOriginalInbounds.slice();
    document.getElementById("xrayClientModalTitle").textContent = "Edit Xray Client";
    document.getElementById("xr_email").value = c.email || "";
    const gb = Number(c.totalGB || 0) / 1073741824;
    document.getElementById("xr_total").value = gb > 0 ? String(Number(gb.toFixed(6))) : "";
    const expiry = Number(c.expiryTime || 0);
    const delayed = expiry < 0;
    document.getElementById("xr_delayed").checked = delayed;
    document.getElementById("xr_delayed_days").value = delayed
      ? String(Math.max(0, Math.round(-expiry / 86400000)))
      : "";
    document.getElementById("xr_expiry").value = delayed ? "" : xrayMsToLocalInput(expiry);
    document.getElementById("xr_limit_ip").value = xrayPositiveIntValue(c.limitIp);
    document.getElementById("xr_limit_hwid").value = xrayPositiveIntValue(c.limitHwid);
    document.getElementById("xr_flow").value = c.flow || "";
    document.getElementById("xr_comment").value = c.comment || "";
    document.getElementById("xr_enable").checked = c.enable !== false;
    document.getElementById("xr_traffic_reset").value = xrayTrafficResetValue(c.trafficReset);
    document.getElementById("xr_traffic_reset_day").value = String(Math.min(31, Math.max(1, Number(c.trafficResetDay) || 1)));
    const rawId = typeof c.id === "string" && !/^\d+$/.test(c.id.trim()) ? c.id.trim() : "";
    xraySetFieldValue("xr_uuid", c.uuid || rawId);
    xraySetFieldValue("xr_password", c.password || "");
    xraySetFieldValue("xr_auth", c.auth || "");
    xraySetFieldValue("xr_security", c.security || "");
    xraySetFieldValue("xr_sub_id", c.subId || c.sub_id || "");
    xraySetFieldValue("xr_tg_id", xrayPositiveIntValue(c.tgId));
    xraySetFieldValue("xr_group", c.group || "");
    xraySetFieldValue("xr_reset_days", xrayPositiveIntValue(c.reset));
    xraySetFieldValue("xr_reset_max", xrayPositiveIntValue(c.resetMax));
    xraySetFieldValue("xr_reset_day", xrayPositiveIntValue(c.resetDay));
    xraySetFieldValue("xr_reset_weekday", xrayPositiveIntValue(c.resetWeekday));
    document.getElementById("xrayClientResetBtn").style.display = "";
    renderXrayInbounds(_xrayEditingInbounds);
  } else {
    _xrayEditingEmail = null;
    _xrayOriginalInbounds = [];
    _xrayEditingInbounds = [];
    document.getElementById("xrayClientModalTitle").textContent = "Add Xray Client";
    document.getElementById("xr_email").value = "";
    document.getElementById("xr_total").value = "";
    document.getElementById("xr_expiry").value = "";
    document.getElementById("xr_delayed").checked = false;
    document.getElementById("xr_delayed_days").value = "";
    document.getElementById("xr_limit_ip").value = "";
    document.getElementById("xr_limit_hwid").value = "";
    document.getElementById("xr_flow").value = "";
    document.getElementById("xr_comment").value = "";
    document.getElementById("xr_enable").checked = true;
    document.getElementById("xr_traffic_reset").value = "never";
    document.getElementById("xr_traffic_reset_day").value = "1";
    for (const id of [
      "xr_uuid", "xr_password", "xr_auth", "xr_security", "xr_sub_id",
      "xr_tg_id", "xr_group", "xr_reset_days", "xr_reset_max",
      "xr_reset_day", "xr_reset_weekday",
    ]) {
      xraySetFieldValue(id, "");
    }
    document.getElementById("xrayClientResetBtn").style.display = "none";
    renderXrayInbounds([]);
  }
  syncXrayDelayedState();
  syncXrayTrafficResetState();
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
  const inboundIds = normalizeXrayInboundIds(_xrayEditingInbounds);
  if (!_xrayEditingEmail && !inboundIds.length) { toast("Select at least one inbound", "err"); return; }

  const delayed = document.getElementById("xr_delayed").checked;
  const delayedDays = Math.max(0, parseInt(document.getElementById("xr_delayed_days").value || "0", 10) || 0);
  const expiryMs = xrayLocalInputToMs(document.getElementById("xr_expiry").value);
  const limitIp = Math.max(0, parseInt(document.getElementById("xr_limit_ip").value || "0", 10) || 0);
  const limitHwid = Math.max(0, parseInt(document.getElementById("xr_limit_hwid").value || "0", 10) || 0);
  const comment = document.getElementById("xr_comment").value.trim();
  const flow = document.getElementById("xr_flow").value.trim();
  const enable = document.getElementById("xr_enable").checked;
  const trafficReset = xrayTrafficResetValue(document.getElementById("xr_traffic_reset").value);
  const trafficResetDay = Math.min(31, Math.max(1, parseInt(document.getElementById("xr_traffic_reset_day").value || "1", 10) || 1));
  const subId = document.getElementById("xr_sub_id").value.trim();
  const tgId = Math.max(0, parseInt(document.getElementById("xr_tg_id").value || "0", 10) || 0);
  const group = document.getElementById("xr_group").value.trim();
  const resetDays = Math.max(0, parseInt(document.getElementById("xr_reset_days").value || "0", 10) || 0);
  const resetDay = Math.min(31, Math.max(0, parseInt(document.getElementById("xr_reset_day").value || "0", 10) || 0));
  const resetWeekday = Math.min(7, Math.max(0, parseInt(document.getElementById("xr_reset_weekday").value || "0", 10) || 0));
  const resetMax = Math.max(0, parseInt(document.getElementById("xr_reset_max").value || "0", 10) || 0);
  const uuid = document.getElementById("xr_uuid").value.trim();
  const password = document.getElementById("xr_password").value.trim();
  const auth = document.getElementById("xr_auth").value.trim();
  const security = document.getElementById("xr_security").value.trim();

  const expiryArgs = delayed
    ? ["--delayed-days", String(delayedDays)]
    : ["--expiry-time", String(expiryMs)];
  const credentialArgs = [];
  if (uuid) credentialArgs.push("--uuid", uuid);
  if (password) credentialArgs.push("--password", password);
  if (auth) credentialArgs.push("--auth", auth);
  if (security) credentialArgs.push("--security", security);
  const extraArgs = [
    "--limit-ip", String(limitIp),
    "--limit-hwid", String(limitHwid),
    "--comment", comment,
    "--flow", flow,
    "--sub-id", subId,
    "--tg-id", String(tgId),
    "--group", group,
    "--reset-days", String(resetDays),
    "--reset-day", String(resetDay),
    "--reset-weekday", String(resetWeekday),
    "--reset-max", String(resetMax),
    "--traffic-reset", trafficReset,
    "--traffic-reset-day", String(trafficResetDay),
  ];

  const btn = document.getElementById("xrayClientSaveBtn");
  if (btn.disabled) return;
  const creating = !_xrayEditingEmail;
  btn.disabled = true;
  btn.textContent = "Saving…";
  try {
    if (_xrayEditingEmail) {
      const oldEmail = _xrayEditingEmail;
      const editArgs = [
        "xray", "edit", oldEmail,
        "--email", email,
        "--total-gb", String(gb),
        ...expiryArgs,
        ...extraArgs,
        ...credentialArgs,
        enable ? "--enable" : "--disable",
      ];
      const r = await xrayRequest(editArgs);
      if (r.loginRequired) { closeModal("xrayClientModal"); showXrayLogin(r.error); return; }
      if (!r.ok) { toast(r.error, "err"); return; }

      const oldSet = new Set(_xrayOriginalInbounds);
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
        ...expiryArgs,
        ...extraArgs,
        ...credentialArgs,
      ];
      if (!enable) addArgs.push("--disabled");
      const r = await xrayRequest(addArgs);
      if (r.loginRequired) { closeModal("xrayClientModal"); showXrayLogin(r.error); return; }
      if (!r.ok) { toast(r.error, "err"); return; }
      toast("Client added");
    }
    closeModal("xrayClientModal");
    loadXray();
    if (creating) showXrayLinks(email);
  } catch (e) {
    toast(e.message || "Connection failed", "err");
  } finally {
    btn.disabled = false;
    btn.textContent = "Save";
  }
}

async function resetXrayClientTrafficFromModal() {
  const email = _xrayEditingEmail;
  if (!email) return;
  if (!confirm(`Reset traffic counters for "${email}"?`)) return;
  const r = await xrayRequest(["xray", "reset", email]);
  if (r.loginRequired) { closeModal("xrayClientModal"); showXrayLogin(r.error); return; }
  if (!r.ok) { toast(r.error, "err"); return; }
  toast(`Traffic reset: ${email}`);
  loadXray();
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

let _xrayLinkCtx = null;
let _xrayLinkTemplates = [];
let _xrayLinkTemplate = null;
let _xrayLinkValues = {};
let _xrayLinkSsl = false;
let _xrayLinkEditingId = null;

const _xrayLinkStoreName = "srtunnel.linkFields.v1";
const _xrayLinkSelectionStoreName = "srtunnel.linkSelected.v1";

const _xrayLinkFieldLabels = {
  host: "Host",
  sni: "SNI",
  port: "Port",
  path: "Path",
  tag: "Tag",
};
const _xrayLinkFieldOrder = ["host", "port", "sni", "path", "tag"];

function xrayLinkDomain(ctx) {
  const pageHost = String(window.location.hostname || "").trim();
  const configured = String((ctx && ctx.configured_domain) || "").trim();
  const isLoopback = !pageHost ||
    pageHost === "localhost" ||
    pageHost === "::1" ||
    pageHost === "[::1]" ||
    pageHost.startsWith("127.");
  if (isLoopback && configured && configured.toLowerCase() !== "example.com") {
    return configured;
  }
  return pageHost;
}

function xrayLinkPorts() {
  const raw = (_xrayLinkCtx && _xrayLinkCtx.ports) || {};
  const clean = arr => Array.isArray(arr)
    ? arr.map(v => String(v == null ? "" : v).trim()).filter(Boolean)
    : [];
  const http = clean(raw.http);
  const ssl = clean(raw.ssl);
  return {
    http: http.length ? http : ["80"],
    ssl: ssl.length ? ssl : ["443", "9443"],
  };
}

function xrayLinkPortPillsHtml(current, supportsSsl, isSsl) {
  const ports = xrayLinkPorts();
  const currentText = String(current == null ? "" : current);
  const group = (label, kind, list) => {
    if (!list.length) return "";
    const pills = list.map(port => {
      const active = currentText === port;
      return `<button type="button" class="link-port-pill${active ? " active" : ""}" data-port="${escHtml(port)}" data-group="${kind}" aria-pressed="${active}" onclick="selectLinkPort(this.dataset.port,this.dataset.group)">${escHtml(port)}</button>`;
    }).join("");
    return `<span class="link-port-group"><span class="link-port-group-label">${label}</span><span class="link-port-pills">${pills}</span></span>`;
  };
  const parts = [];
  if (supportsSsl || !isSsl) parts.push(group("HTTP", "http", ports.http));
  if (supportsSsl || isSsl) parts.push(group("SSL", "ssl", ports.ssl));
  if (!parts.length) return "";
  return `<div class="link-port-pills-wrap">${parts.join("")}</div>`;
}

function xrayLinkResolveDefault(value, ctx) {
  return String(value == null ? "" : value).replace(/\{\{\s*([\w.-]+)\s*\}\}/g, (m, key) => {
    if (ctx && Object.prototype.hasOwnProperty.call(ctx, key) && ctx[key] != null) {
      return String(ctx[key]);
    }
    return m;
  });
}

function xrayLinkReadStore(name) {
  try {
    const raw = localStorage.getItem(name);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch (_) {
    return {};
  }
}

function xrayLinkWriteStore(name, store) {
  try {
    localStorage.setItem(name, JSON.stringify(store));
  } catch (_) {
    // Browser storage is optional; links still work without it.
  }
}

function xrayLinkReadSelection() {
  const store = xrayLinkReadStore(_xrayLinkSelectionStoreName);
  return {
    template: typeof store.template === "string" ? store.template : "",
    ssl: !!store.ssl,
  };
}

function xrayLinkSaveSelection() {
  if (!_xrayLinkTemplate) return;
  xrayLinkWriteStore(_xrayLinkSelectionStoreName, {
    template: _xrayLinkTemplate.id,
    ssl: !!_xrayLinkSsl,
  });
}

function xrayLinkNormalizeTemplates(raw) {
  const items = Array.isArray(raw) ? raw.filter(t => t && t.id && t.template) : [];
  const base = items.filter(t => (t.group || "direct") !== "ssl");
  return base.length ? base : items;
}

function xrayLinkFindTemplate(id) {
  return _xrayLinkTemplates.find(t => t.id === id) || null;
}

function xrayLinkSupportsSsl(tpl) {
  return /(?:^|[?&])security=none(?=&|#|$)/.test(String((tpl && tpl.template) || ""));
}

function xrayLinkEffectiveSsl(tpl) {
  if (_xrayLinkSsl && xrayLinkSupportsSsl(tpl)) return true;
  return /(?:^|[?&])security=tls(?=&|#|$)/.test(String((tpl && tpl.template) || ""));
}

function xrayLinkRawDefaults(tpl, ssl) {
  const defaults = tpl && tpl.defaults && typeof tpl.defaults === "object" ? tpl.defaults : {};
  const raw = {};
  for (const key of Object.keys(defaults)) raw[key] = defaults[key];
  if (xrayLinkSupportsSsl(tpl)) {
    if (ssl) {
      raw.sni = raw.sni || "{{domain}}";
      raw.port = "443";
    } else {
      delete raw.sni;
    }
  }
  return raw;
}

function xrayLinkDefaultsFor(tpl, ssl) {
  const raw = xrayLinkRawDefaults(tpl, ssl);
  const values = {};
  for (const key of Object.keys(raw)) {
    values[key] = xrayLinkResolveDefault(raw[key], _xrayLinkCtx);
  }
  return values;
}

function xrayLinkFieldKeys(tpl, ssl) {
  const keys = Object.keys(xrayLinkRawDefaults(tpl, ssl));
  return keys.sort((a, b) => {
    const ia = _xrayLinkFieldOrder.indexOf(a);
    const ib = _xrayLinkFieldOrder.indexOf(b);
    if (ia === -1 && ib === -1) return a.localeCompare(b);
    if (ia === -1) return 1;
    if (ib === -1) return -1;
    return ia - ib;
  });
}

function xrayLinkStoreKey(tpl, ssl) {
  return `${(tpl && tpl.id) || ""}|${ssl ? "ssl" : "direct"}`;
}

function xrayLinkLoadStored(tpl, ssl) {
  const store = xrayLinkReadStore(_xrayLinkStoreName);
  const saved = store[xrayLinkStoreKey(tpl, ssl)];
  return saved && typeof saved === "object" && !Array.isArray(saved) ? saved : null;
}

function xrayLinkSaveValues() {
  if (!_xrayLinkTemplate) return;
  const store = xrayLinkReadStore(_xrayLinkStoreName);
  store[xrayLinkStoreKey(_xrayLinkTemplate, _xrayLinkSsl)] = Object.assign({}, _xrayLinkValues);
  xrayLinkWriteStore(_xrayLinkStoreName, store);
}

function xrayLinkClearStored() {
  if (!_xrayLinkTemplate) return;
  const store = xrayLinkReadStore(_xrayLinkStoreName);
  delete store[xrayLinkStoreKey(_xrayLinkTemplate, _xrayLinkSsl)];
  xrayLinkWriteStore(_xrayLinkStoreName, store);
}

function xrayLinkValuesModified(tpl, ssl) {
  const defaults = xrayLinkDefaultsFor(tpl, ssl);
  return Object.keys(defaults).some(key => {
    const current = _xrayLinkValues[key] == null ? "" : String(_xrayLinkValues[key]);
    const fallback = defaults[key] == null ? "" : String(defaults[key]);
    return current !== fallback;
  });
}

function xrayLinkInitValues(tpl, ssl, carry) {
  const values = xrayLinkDefaultsFor(tpl, ssl);
  const saved = xrayLinkLoadStored(tpl, ssl);
  if (saved) {
    for (const key of Object.keys(values)) {
      if (Object.prototype.hasOwnProperty.call(saved, key) && saved[key] != null) {
        values[key] = String(saved[key]);
      }
    }
  } else if (carry) {
    for (const key of Object.keys(values)) {
      if (Object.prototype.hasOwnProperty.call(carry, key) && carry[key] != null) {
        values[key] = String(carry[key]);
      }
    }
  }
  _xrayLinkValues = values;
}

function xrayLinkPersistIfModified() {
  if (!_xrayLinkTemplate) return;
  if (xrayLinkValuesModified(_xrayLinkTemplate, _xrayLinkSsl)) {
    xrayLinkSaveValues();
  } else {
    xrayLinkClearStored();
  }
}

function xrayLinkTemplateString(tpl) {
  const raw = String((tpl && tpl.template) || "");
  if (_xrayLinkSsl && xrayLinkSupportsSsl(tpl)) {
    if (tpl && tpl.ssl_template) return String(tpl.ssl_template);
    return raw.replace(/([?&])security=none(?=&|#|$)/, "$1security=tls&sni={{sni}}");
  }
  return raw;
}

function xrayLinkVars() {
  const ctx = _xrayLinkCtx || {};
  const vars = {
    domain: ctx.domain || "",
    email: ctx.email || "",
    uuid: ctx.uuid || "",
    password: ctx.password || "",
    auth: ctx.auth || "",
    flow: ctx.flow || "",
    sub_id: ctx.sub_id || "",
  };
  for (const key of Object.keys(_xrayLinkValues)) {
    vars[key] = _xrayLinkValues[key];
  }
  return vars;
}

function xrayLinkRender() {
  const tpl = _xrayLinkTemplate;
  if (!tpl) return { uri: "", missing: [] };
  const vars = xrayLinkVars();
  const missing = [];
  const template = xrayLinkTemplateString(tpl);
  const uri = template.replace(/\{\{\s*([\w.-]+)\s*\}\}/g, (m, key) => {
    const value = Object.prototype.hasOwnProperty.call(vars, key) ? vars[key] : "";
    if (value === null || value === undefined || String(value) === "") {
      missing.push(key);
      return "";
    }
    return String(value);
  });
  return { uri, missing: Array.from(new Set(missing)) };
}

function selectLinkTemplate(id) {
  const tpl = xrayLinkFindTemplate(id);
  if (!tpl) return;
  if (_xrayLinkTemplate && _xrayLinkTemplate.id === id) {
    xrayLinkSaveSelection();
    return;
  }
  const current = Object.assign({}, _xrayLinkValues);
  const carry = {};
  if (Object.prototype.hasOwnProperty.call(current, "host")) carry.host = current.host;
  if (_xrayLinkSsl && Object.prototype.hasOwnProperty.call(current, "sni")) carry.sni = current.sni;
  if (Object.prototype.hasOwnProperty.call(current, "tag")) carry.tag = current.tag;
  _xrayLinkTemplate = tpl;
  xrayLinkInitValues(tpl, _xrayLinkSsl, carry);
  xrayLinkPersistIfModified();
  xrayLinkSaveSelection();
  renderXrayLinkBuilder();
}

function toggleLinkSsl(checked) {
  const next = !!checked;
  if (!_xrayLinkTemplate || !xrayLinkSupportsSsl(_xrayLinkTemplate)) return;
  if (next === _xrayLinkSsl) return;
  const oldSsl = _xrayLinkSsl;
  const current = Object.assign({}, _xrayLinkValues);
  const carry = {};
  for (const key of ["host", "path", "tag"]) {
    if (Object.prototype.hasOwnProperty.call(current, key)) carry[key] = current[key];
  }
  if (next && Object.prototype.hasOwnProperty.call(current, "sni")) carry.sni = current.sni;
  if (Object.prototype.hasOwnProperty.call(current, "port")) {
    const ports = xrayLinkPorts();
    const oldPorts = oldSsl ? ports.ssl : ports.http;
    const oldDefaultPort = oldSsl ? (ports.ssl[0] || "443") : (ports.http[0] || "80");
    const newDefaultPort = next ? (ports.ssl[0] || "443") : (ports.http[0] || "80");
    const portVal = String(current.port);
    carry.port = (oldPorts.includes(portVal) || portVal === oldDefaultPort) ? newDefaultPort : current.port;
  }
  _xrayLinkSsl = next;
  xrayLinkInitValues(_xrayLinkTemplate, next, carry);
  xrayLinkPersistIfModified();
  xrayLinkSaveSelection();
  renderXrayLinkBuilder();
}

function selectLinkPort(port, group) {
  port = String(port == null ? "" : port);
  if (!_xrayLinkTemplate || !port) return;
  const supportsSsl = xrayLinkSupportsSsl(_xrayLinkTemplate);
  if (supportsSsl && group === "ssl" && !_xrayLinkSsl) {
    const current = Object.assign({}, _xrayLinkValues);
    const carry = {};
    for (const key of ["host", "path", "tag"]) {
      if (Object.prototype.hasOwnProperty.call(current, key)) carry[key] = current[key];
    }
    if (Object.prototype.hasOwnProperty.call(current, "sni")) carry.sni = current.sni;
    carry.port = port;
    _xrayLinkSsl = true;
    xrayLinkInitValues(_xrayLinkTemplate, true, carry);
    _xrayLinkValues.port = port;
    xrayLinkPersistIfModified();
    xrayLinkSaveSelection();
    renderXrayLinkBuilder();
    return;
  }
  if (supportsSsl && group === "http" && _xrayLinkSsl) {
    const current = Object.assign({}, _xrayLinkValues);
    const carry = {};
    for (const key of ["host", "path", "tag"]) {
      if (Object.prototype.hasOwnProperty.call(current, key)) carry[key] = current[key];
    }
    carry.port = port;
    _xrayLinkSsl = false;
    xrayLinkInitValues(_xrayLinkTemplate, false, carry);
    _xrayLinkValues.port = port;
    xrayLinkPersistIfModified();
    xrayLinkSaveSelection();
    renderXrayLinkBuilder();
    return;
  }
  _xrayLinkValues.port = port;
  xrayLinkPersistIfModified();
  renderXrayLinkBuilder();
}

function renderXrayLinkBuilder() {
  const body = document.getElementById("xrayLinksBody");
  const tpl = _xrayLinkTemplate;
  if (!body || !tpl) return;

  const supportsSsl = xrayLinkSupportsSsl(tpl);
  const isSsl = xrayLinkEffectiveSsl(tpl);
  const buttons = _xrayLinkTemplates.map(t => {
    const active = t.id === tpl.id;
    const editBtn = t.custom
      ? `<button type="button" class="link-template-edit" data-id="${escHtml(t.id)}" title="Edit template" aria-label="Edit ${escHtml(t.name || t.id)}" onclick="openLinkTemplateEditor(this.dataset.id)">✎</button>`
      : "";
    return `<span class="link-template-item">
      <button type="button" class="link-template-btn${active ? " active" : ""}" data-id="${escHtml(t.id)}" aria-pressed="${active}" onclick="selectLinkTemplate(this.dataset.id)">${escHtml(t.name || t.id)}</button>
      ${editBtn}
    </span>`;
  }).join("");
  const addBtn = `<button type="button" class="link-template-add" title="Add template" aria-label="Add template" onclick="openLinkTemplateEditor()">+</button>`;

  const fieldKeys = xrayLinkFieldKeys(tpl, isSsl);
  const fieldsHtml = fieldKeys.map(key => {
    const value = _xrayLinkValues[key] == null ? "" : String(_xrayLinkValues[key]);
    const label = _xrayLinkFieldLabels[key] || key;
    const portPills = key === "port" ? xrayLinkPortPillsHtml(value, supportsSsl, isSsl) : "";
    return `<div class="link-field">
      <label for="link_field_${escHtml(key)}">${escHtml(label)}</label>
      <input id="link_field_${escHtml(key)}" data-key="${escHtml(key)}" type="text" value="${escHtml(value)}" oninput="updateLinkField(this.dataset.key,this.value)">
      ${portPills}
    </div>`;
  }).join("");

  const sslControl = supportsSsl
    ? `<label class="link-ssl-control">
        <span class="link-template-group-label">SSL / TLS</span>
        <span class="toggle"><input type="checkbox" id="linkSslToggle"${_xrayLinkSsl ? " checked" : ""} onchange="toggleLinkSsl(this.checked)"><span class="toggle-slider"></span></span>
      </label>`
    : "";

  body.innerHTML = `
    <div class="link-builder">
      <div class="link-template-top">
        <div class="link-template-group">
          <div class="link-template-group-label">Template</div>
          <div class="link-template-buttons">${buttons}${addBtn}</div>
        </div>
        ${sslControl}
      </div>
      <div class="link-fields">${fieldsHtml || '<div class="muted small">No editable fields.</div>'}</div>
      <div class="link-preview-wrap">
        <div class="link-preview-bar">
          <div class="link-preview-title">Generated URI
            <span class="badge ${isSsl ? "badge-ssl" : "badge-active"}">${isSsl ? "SSL / TLS" : "Direct"}</span>
          </div>
          <div class="link-preview-actions">
            <button type="button" class="btn-sm" onclick="resetLinkFields()">Reset defaults</button>
            <button type="button" class="btn" onclick="copyLinkPreview()">Copy</button>
          </div>
        </div>
        <input id="linkPreview" class="link-preview link-preview-single" type="text" readonly onclick="this.select()">
        <div id="linkWarning" class="link-warning" style="display:none"></div>
      </div>
    </div>`;
  updateLinkPreview();
}

function updateLinkField(key, value) {
  _xrayLinkValues[key] = value;
  xrayLinkPersistIfModified();
  updateLinkPreview();
}

function resetLinkFields() {
  if (!_xrayLinkTemplate) return;
  xrayLinkClearStored();
  xrayLinkInitValues(_xrayLinkTemplate, _xrayLinkSsl);
  renderXrayLinkBuilder();
}

function updateLinkPreview() {
  const preview = document.getElementById("linkPreview");
  const warn = document.getElementById("linkWarning");
  if (!preview || !_xrayLinkTemplate) return;
  const result = xrayLinkRender();
  preview.value = result.uri;
  if (warn) {
    if (result.missing.length) {
      warn.textContent = "Missing value for: " + result.missing.join(", ");
      warn.style.display = "";
    } else {
      warn.textContent = "";
      warn.style.display = "none";
    }
  }
}

function copyLinkPreview() {
  const preview = document.getElementById("linkPreview");
  const link = preview ? preview.value : "";
  if (!link) { toast("No link to copy", "err"); return; }
  const fallback = () => {
    if (preview) { preview.focus(); preview.select(); }
    try {
      if (document.execCommand("copy")) toast("Link copied");
      else toast("Could not copy link", "err");
    } catch (_) {
      toast("Could not copy link", "err");
    }
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(link).then(() => toast("Link copied")).catch(fallback);
  } else {
    fallback();
  }
}

function xrayLinkApplyTemplateForm(tpl, name) {
  const defaults = tpl && tpl.defaults && typeof tpl.defaults === "object" ? tpl.defaults : {};
  document.getElementById("linkTplName").value = name == null ? "" : String(name);
  document.getElementById("linkTplUri").value = tpl && tpl.template ? String(tpl.template) : "";
  document.getElementById("linkTplHost").value = defaults.host == null ? "" : String(defaults.host);
  document.getElementById("linkTplSni").value = defaults.sni == null ? "" : String(defaults.sni);
  document.getElementById("linkTplPort").value = defaults.port == null ? "" : String(defaults.port);
  document.getElementById("linkTplPath").value = defaults.path == null ? "" : String(defaults.path);
  document.getElementById("linkTplTag").value = defaults.tag == null ? "" : String(defaults.tag);
}

function openLinkTemplateEditor(id) {
  const editing = id ? xrayLinkFindTemplate(id) : null;
  if (id && (!editing || !editing.custom)) return;
  _xrayLinkEditingId = editing ? editing.id : null;
  const isEditing = !!editing;
  document.getElementById("xrayTemplateModalTitle").textContent = isEditing ? "Edit Template" : "Add Template";
  document.getElementById("linkTplSaveBtn").textContent = isEditing ? "Save Changes" : "Add Template";
  document.getElementById("linkTplDeleteBtn").style.display = isEditing ? "" : "none";
  document.getElementById("linkTemplateErr").textContent = "";
  const baseWrap = document.getElementById("linkTplBaseWrap");
  const baseSel = document.getElementById("linkTplBase");
  baseWrap.style.display = isEditing ? "none" : "";
  baseSel.innerHTML = _xrayLinkTemplates.map(t => `<option value="${escHtml(t.id)}">${escHtml(t.name || t.id)}</option>`).join("");

  if (isEditing) {
    xrayLinkApplyTemplateForm(editing, editing.name || "");
  } else {
    const baseId = _xrayLinkTemplate ? _xrayLinkTemplate.id : ((_xrayLinkTemplates[0] && _xrayLinkTemplates[0].id) || "");
    const base = xrayLinkFindTemplate(baseId) || _xrayLinkTemplates[0] || null;
    if (base) baseSel.value = base.id;
    xrayLinkApplyTemplateForm(base, base ? ((base.name || base.id) + " Custom") : "");
  }

  openModal("xrayTemplateModal");
  setTimeout(() => {
    const nameInput = document.getElementById("linkTplName");
    if (nameInput) { nameInput.focus(); nameInput.select(); }
  }, 50);
}

function linkTemplatePrefillFrom(baseId) {
  if (_xrayLinkEditingId) return;
  const base = xrayLinkFindTemplate(baseId);
  if (!base) return;
  xrayLinkApplyTemplateForm(base, (base.name || base.id) + " Custom");
}

function xrayLinkCollectTemplateForm() {
  const defaults = {};
  const pairs = [
    ["host", "linkTplHost"],
    ["sni", "linkTplSni"],
    ["port", "linkTplPort"],
    ["path", "linkTplPath"],
    ["tag", "linkTplTag"],
  ];
  for (const [key, elId] of pairs) {
    const value = (document.getElementById(elId).value || "").trim();
    if (value) defaults[key] = value;
  }
  const payload = {
    name: (document.getElementById("linkTplName").value || "").trim(),
    template: (document.getElementById("linkTplUri").value || "").trim(),
    group: "direct",
    defaults,
  };
  if (_xrayLinkEditingId) payload.id = _xrayLinkEditingId;
  return payload;
}

async function saveLinkTemplate() {
  const err = document.getElementById("linkTemplateErr");
  const btn = document.getElementById("linkTplSaveBtn");
  if (btn.disabled) return;
  const payload = xrayLinkCollectTemplateForm();
  if (!payload.name) { err.textContent = "Template name is required."; return; }
  if (!payload.template) { err.textContent = "URI template is required."; return; }
  const wasEditing = !!_xrayLinkEditingId;
  const previousText = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Saving…";
  err.textContent = "";
  try {
    const r = await xrayRequest(["xray", "template-save"], { input: JSON.stringify(payload) });
    if (r.loginRequired) {
      closeModal("xrayTemplateModal");
      closeModal("xrayLinksModal");
      showXrayLogin(r.error);
      return;
    }
    if (!r.ok) { err.textContent = r.error || "Could not save template"; return; }
    const data = r.data || {};
    const templates = xrayLinkNormalizeTemplates(data.templates);
    if (!templates.length) { err.textContent = "No templates available after saving."; return; }
    _xrayLinkTemplates = templates;
    const savedId = data.template && data.template.id ? data.template.id : "";
    closeModal("xrayTemplateModal");
    _xrayLinkEditingId = null;
    if (savedId) {
      if (_xrayLinkTemplate && _xrayLinkTemplate.id === savedId) {
        const updated = xrayLinkFindTemplate(savedId);
        if (updated) {
          _xrayLinkTemplate = updated;
          xrayLinkInitValues(updated, _xrayLinkSsl);
          xrayLinkPersistIfModified();
          xrayLinkSaveSelection();
          renderXrayLinkBuilder();
        }
      } else {
        _xrayLinkTemplate = null;
        _xrayLinkValues = {};
        selectLinkTemplate(savedId);
      }
      toast(wasEditing ? "Template updated" : "Template added");
    } else {
      renderXrayLinkBuilder();
      toast("Template saved");
    }
  } catch (e) {
    err.textContent = e.message || "Could not save template";
  } finally {
    btn.disabled = false;
    btn.textContent = previousText;
  }
}

async function deleteLinkTemplateFromEditor() {
  const id = _xrayLinkEditingId;
  if (!id) return;
  if (!confirm("Delete this custom template?")) return;
  const err = document.getElementById("linkTemplateErr");
  const btn = document.getElementById("linkTplDeleteBtn");
  if (btn.disabled) return;
  btn.disabled = true;
  err.textContent = "";
  try {
    const r = await xrayRequest(["xray", "template-delete", id]);
    if (r.loginRequired) {
      closeModal("xrayTemplateModal");
      closeModal("xrayLinksModal");
      showXrayLogin(r.error);
      return;
    }
    if (!r.ok) { err.textContent = r.error || "Could not delete template"; return; }
    const templates = xrayLinkNormalizeTemplates(r.data && r.data.templates);
    _xrayLinkTemplates = templates;
    closeModal("xrayTemplateModal");
    _xrayLinkEditingId = null;
    if (!_xrayLinkTemplate || _xrayLinkTemplate.id === id) {
      if (!templates.length) {
        _xrayLinkTemplate = null;
        _xrayLinkValues = {};
        document.getElementById("xrayLinksBody").innerHTML = '<div class="empty-state">No link templates available.</div>';
      } else {
        _xrayLinkTemplate = null;
        _xrayLinkValues = {};
        _xrayLinkSsl = false;
        selectLinkTemplate(templates[0].id);
      }
    } else {
      _xrayLinkTemplate = xrayLinkFindTemplate(_xrayLinkTemplate.id) || templates[0] || null;
      renderXrayLinkBuilder();
    }
    toast("Template deleted");
  } finally {
    btn.disabled = false;
  }
}

async function showXrayLinks(email) {
  const body = document.getElementById("xrayLinksBody");
  document.getElementById("xrayLinksTitle").textContent = email;
  _xrayLinkCtx = null;
  _xrayLinkTemplates = [];
  _xrayLinkTemplate = null;
  _xrayLinkValues = {};
  _xrayLinkSsl = false;
  _xrayLinkEditingId = null;
  body.innerHTML = '<div class="loading-sm"><span class="spinner"></span></div>';
  openModal("xrayLinksModal");
  const r = await xrayRequest(["xray", "context", email]);
  if (r.loginRequired) { closeModal("xrayLinksModal"); showXrayLogin(r.error); return; }
  if (!r.ok) {
    body.innerHTML = `<div class="error small">${escHtml(r.error)}</div>`;
    return;
  }
  const data = r.data || {};
  const templates = xrayLinkNormalizeTemplates(data.templates);
  if (!templates.length) {
    body.innerHTML = '<div class="empty-state">No link templates available.</div>';
    return;
  }
  _xrayLinkCtx = Object.assign({}, data, { domain: xrayLinkDomain(data) });
  _xrayLinkTemplates = templates;
  const saved = xrayLinkReadSelection();
  const savedId = saved.template && templates.some(t => t.id === saved.template) ? saved.template : "";
  const selectedId = savedId || templates[0].id;
  const chosen = templates.find(t => t.id === selectedId);
  _xrayLinkSsl = !!(saved.template === selectedId && saved.ssl && chosen && xrayLinkSupportsSsl(chosen));
  selectLinkTemplate(selectedId);
}

// ── SSH links ────────────────────────────────────────────────────────────────

let _sshLinkCtx = null;
let _sshLinkTemplate = "";
let _sshLinkValues = {};
let _sshLinkPorts = { proxy: "", ssl: "" };

const _sshLinkPrefsStoreName = "srtunnel.sshLinkPrefs.v1";

function sshLinkPorts() {
  const raw = (_sshLinkCtx && _sshLinkCtx.ports) || {};
  const clean = arr => Array.isArray(arr)
    ? arr.map(v => String(v == null ? "" : v).trim()).filter(Boolean)
    : [];
  const proxy = clean(raw.http);
  const ssl = clean(raw.ssl);
  return {
    proxy: proxy.length ? proxy : ["80"],
    ssl: ssl.length ? ssl : ["443", "9443"],
  };
}

function sshLinkReadPrefs() {
  const store = xrayLinkReadStore(_sshLinkPrefsStoreName);
  return {
    host: typeof store.host === "string" ? store.host : "",
    proxy: typeof store.proxy === "string" ? store.proxy : "",
    ssl: typeof store.ssl === "string" ? store.ssl : "",
  };
}

function sshLinkSavePrefs() {
  xrayLinkWriteStore(_sshLinkPrefsStoreName, {
    host: _sshLinkValues.host == null ? "" : String(_sshLinkValues.host),
    proxy: _sshLinkPorts.proxy,
    ssl: _sshLinkPorts.ssl,
  });
}

function sshLinkLine(port) {
  const template = _sshLinkTemplate || "{{host}}:{{port}}@{{username}}:{{password}}";
  const vars = Object.assign({}, _sshLinkValues, { port: String(port == null ? "" : port) });
  return template.replace(/\{\{\s*([\w.-]+)\s*\}\}/g, (m, key) => {
    if (!Object.prototype.hasOwnProperty.call(vars, key)) return "";
    const value = vars[key];
    return value == null ? "" : String(value);
  });
}

function sshLinkPillsHtml(kind, ports, selected) {
  return ports.map(port => {
    const active = String(selected) === port;
    return `<button type="button" class="link-port-pill${active ? " active" : ""}" data-kind="${escHtml(kind)}" data-port="${escHtml(port)}" aria-pressed="${active}" onclick="selectSshLinkPort(this.dataset.kind,this.dataset.port)">${escHtml(port)}</button>`;
  }).join("");
}

function sshLinkCard(kind, title, badgeClass, badgeText, line, pillsHtml, note) {
  const inputId = "sshLine_" + kind;
  return `<div class="ssh-line-card">
    <div class="ssh-line-head">
      <div class="ssh-line-title">${escHtml(title)} <span class="badge ${badgeClass}">${escHtml(badgeText)}</span></div>
      <div class="ssh-line-actions">
        ${pillsHtml ? `<span class="ssh-line-pills">${pillsHtml}</span>` : ""}
        <button type="button" class="btn-sm" onclick="copySshLine('${inputId}','${escHtml(title)}')">Copy</button>
      </div>
    </div>
    <input id="${inputId}" class="link-preview ssh-line-value" type="text" readonly onclick="this.select()" value="${escHtml(line)}">
    ${note ? `<div class="ssh-line-note">${escHtml(note)}</div>` : ""}
  </div>`;
}

function renderSshLinkBuilder() {
  const body = document.getElementById("sshLinksBody");
  if (!body) return;
  const ports = sshLinkPorts();
  if (!ports.proxy.includes(_sshLinkPorts.proxy)) _sshLinkPorts.proxy = ports.proxy[0];
  if (!ports.ssl.includes(_sshLinkPorts.ssl)) _sshLinkPorts.ssl = ports.ssl[0];

  const host = _sshLinkValues.host == null ? "" : String(_sshLinkValues.host);
  const username = _sshLinkValues.username == null ? "" : String(_sshLinkValues.username);
  const password = _sshLinkValues.password == null ? "" : String(_sshLinkValues.password);

  body.innerHTML = `
    <div class="link-builder ssh-link-builder">
      <div class="ssh-link-fields">
        <div class="link-field">
          <label for="sshLinkHost">Host</label>
          <input id="sshLinkHost" type="text" value="${escHtml(host)}" oninput="updateSshLinkField('host',this.value)">
        </div>
        <div class="link-field">
          <label for="sshLinkUsername">Username</label>
          <input id="sshLinkUsername" type="text" value="${escHtml(username)}" oninput="updateSshLinkField('username',this.value)">
        </div>
        <div class="link-field">
          <label for="sshLinkPassword">Password</label>
          <input id="sshLinkPassword" type="text" value="${escHtml(password)}" oninput="updateSshLinkField('password',this.value)">
        </div>
      </div>
      ${sshLinkCard("direct", "Direct", "badge-active", "Port 22", sshLinkLine("22"), "")}
      ${sshLinkCard(
        "proxy",
        "Proxy",
        "badge-active",
        "Port " + _sshLinkPorts.proxy,
        sshLinkLine(_sshLinkPorts.proxy),
        `<span class="link-port-group-label">HTTP</span>${sshLinkPillsHtml("proxy", ports.proxy, _sshLinkPorts.proxy)}`
      )}
      ${sshLinkCard(
        "ssl",
        "SSL / HTTPS",
        "badge-ssl",
        "SSL · Port " + _sshLinkPorts.ssl,
        sshLinkLine(_sshLinkPorts.ssl),
        `<span class="link-port-group-label">SSL</span>${sshLinkPillsHtml("ssl", ports.ssl, _sshLinkPorts.ssl)}`,
        "Default is HTTPS except for configured SNIs."
      )}
      <div class="ssh-link-footer">
        <button type="button" class="btn-sm" onclick="resetSshLinkDefaults()">Reset defaults</button>
      </div>
    </div>`;
}

function updateSshLinkField(key, value) {
  _sshLinkValues[key] = value;
  if (key === "host") sshLinkSavePrefs();
  const lines = {
    direct: sshLinkLine("22"),
    proxy: sshLinkLine(_sshLinkPorts.proxy),
    ssl: sshLinkLine(_sshLinkPorts.ssl),
  };
  for (const kind of Object.keys(lines)) {
    const el = document.getElementById("sshLine_" + kind);
    if (el) el.value = lines[kind];
  }
}

function selectSshLinkPort(kind, port) {
  port = String(port == null ? "" : port);
  if (!port) return;
  if (kind === "proxy") _sshLinkPorts.proxy = port;
  else if (kind === "ssl") _sshLinkPorts.ssl = port;
  else return;
  sshLinkSavePrefs();
  renderSshLinkBuilder();
}

function copySshLine(id, label) {
  const el = document.getElementById(id);
  const text = el ? String(el.value || "") : "";
  if (!text) { toast("No link to copy", "err"); return; }
  const fallback = () => {
    if (el) { el.focus(); el.select(); }
    try {
      if (document.execCommand("copy")) toast(`${label} link copied`);
      else toast("Could not copy link", "err");
    } catch (_) {
      toast("Could not copy link", "err");
    }
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => toast(`${label} link copied`)).catch(fallback);
  } else {
    fallback();
  }
}

function resetSshLinkDefaults() {
  if (!_sshLinkCtx) return;
  try { localStorage.removeItem(_sshLinkPrefsStoreName); } catch (_) {}
  _sshLinkPorts = { proxy: "", ssl: "" };
  _sshLinkValues = {
    host: _sshLinkCtx.domain || "",
    username: _sshLinkCtx.username || "",
    password: _sshLinkCtx.password || "",
  };
  renderSshLinkBuilder();
}

async function showSshLinks(username) {
  const body = document.getElementById("sshLinksBody");
  const title = document.getElementById("sshLinksTitle");
  if (!body) return;
  if (title) title.textContent = username || "";
  _sshLinkCtx = null;
  _sshLinkTemplate = "";
  _sshLinkValues = {};
  _sshLinkPorts = { proxy: "", ssl: "" };
  body.innerHTML = '<div class="loading-sm"><span class="spinner"></span></div>';
  openModal("sshLinksModal");
  const r = await xrayRequest(["ssh", "context", username]);
  if (!r.ok) {
    body.innerHTML = `<div class="error small">${escHtml(r.error)}</div>`;
    return;
  }
  const data = r.data || {};
  const templates = Array.isArray(data.templates) ? data.templates.filter(t => t && t.template) : [];
  _sshLinkTemplate = templates.length ? String(templates[0].template) : "{{host}}:{{port}}@{{username}}:{{password}}";
  _sshLinkCtx = Object.assign({}, data, {
    domain: xrayLinkDomain(data),
    username: data.username || username || "",
    password: data.password || "",
  });
  const prefs = sshLinkReadPrefs();
  _sshLinkPorts = { proxy: prefs.proxy, ssl: prefs.ssl };
  _sshLinkValues = {
    host: prefs.host || _sshLinkCtx.domain || "",
    username: _sshLinkCtx.username,
    password: _sshLinkCtx.password,
  };
  renderSshLinkBuilder();
}

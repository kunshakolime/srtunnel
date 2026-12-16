// ── Services ──────────────────────────────────────────────────────────────────

let _svcData = [];

async function loadServices() {
  const el = document.getElementById("servicesList");
  el.innerHTML = '<p class="empty-state"><span class="spinner"></span></p>';

  let d;
  try {
    d = await srtRun(["service", "list"]);
  } catch (e) {
    el.innerHTML = `<p class="empty-state" style="color:var(--red)">${escHtml(e.message || "Could not load services")}</p>`;
    return;
  }

  const services = d.services || [];
  _svcData = services;
  const countEl = document.getElementById("svcCount");
  if (countEl) countEl.textContent = services.length + " services";
  if (!services.length) { el.innerHTML = '<p class="empty-state">No services configured</p>'; return; }

  el.innerHTML = services.map(s => `
    <div class="svc-card">
      <div class="svc-card-header">
        <div class="svc-card-left">
          <span class="svc-dot" style="color:${s.running ? "var(--green)" : "var(--red)"}">${s.running ? "●" : "○"}</span>
          <span class="svc-name">${escHtml(s.name)}</span>
        </div>
        <div class="svc-card-right">
          ${s.running
            ? `<button class="btn-sm" data-svc="${escHtml(s.name)}" onclick="svcAction(this.dataset.svc,'reload')">⟲ Reload</button>
               <button class="btn-sm" data-svc="${escHtml(s.name)}" onclick="svcAction(this.dataset.svc,'restart')">↺ Restart</button>
               <button class="btn-danger btn-icon" data-svc="${escHtml(s.name)}" onclick="svcAction(this.dataset.svc,'stop')">■ Stop</button>`
            : `<button class="btn-green btn-sm" data-svc="${escHtml(s.name)}" onclick="svcAction(this.dataset.svc,'start')">▶ Start</button>`
          }
          <button class="btn-sm" data-svc="${escHtml(s.name)}" onclick="editUnit(this.dataset.svc)" title="Edit systemd unit">✎ Edit</button>
          <select class="btn-sm" style="padding:5px 8px;font-size:11px;font-family:var(--font-mono)"
            data-svc="${escHtml(s.name)}" onchange="setSvcStatus(this.dataset.svc,this.value)">
            <option value="enable"  ${s.status === "enable" ? "selected" : ""}>enabled</option>
            <option value="disable" ${s.status === "disable" ? "selected" : ""}>disabled</option>
          </select>
        </div>
      </div>
    </div>`).join("");
  filterServices();
}

function filterServices() {
  const q = document.getElementById("svcSearch").value.toLowerCase();
  const x = document.querySelector("#page-services .svc-search-x");
  if (x) x.classList.toggle("visible", q.length > 0);
  const cards = document.querySelectorAll("#servicesList .svc-card");
  cards.forEach((card, i) => {
    if (i >= _svcData.length) return;
    card.style.display = _svcData[i].name.toLowerCase().includes(q) ? "" : "none";
  });
}

async function svcAction(name, action) {
  try {
    const d = await srtRun(["service", action, name]);
    const actionDisplay = d.action || action.charAt(0).toUpperCase() + action.slice(1);
    toast(`${actionDisplay}: ${d.status || action}`);
    loadServices();
  } catch (e) {
    toast(e.message || `${action} failed`, "err");
  }
}

async function setSvcStatus(name, status) {
  try {
    const d = await srtRun(["service", status, name]);
    toast(`Status set to ${d.status || status}`);
    loadServices();
  } catch (e) {
    toast(e.message || "Status change failed", "err");
    loadServices();
  }
}

async function spawnServices() {
  try {
    const d = await srtRun(["service", "spawn"]);
    const names = Object.keys(d.results || {});
    toast(names.length ? `Spawned: ${names.join(", ")}` : "Nothing to spawn");
    loadServices();
  } catch (e) {
    toast(e.message || "Failed", "err");
  }
}

// ── Edit Unit ─────────────────────────────────────────────────────────────────

let _editingUnit = null;

async function editUnit(name) {
  _editingUnit = name;
  const nameEl = document.getElementById("editUnitName");
  const pathEl = document.getElementById("editUnitPath");
  const textEl = document.getElementById("editUnitContent");
  const applyEl = document.getElementById("editUnitApply");

  if (nameEl) nameEl.textContent = name + ".service";
  if (pathEl) pathEl.textContent = "configs/units/" + name + ".service";
  if (textEl) {
    textEl.value = "Loading unit content...";
    textEl.disabled = true;
  }
  if (applyEl) applyEl.checked = true;

  openModal("editUnitModal");

  try {
    const data = await srtRun(["service", "unit", name]);
    if (textEl) {
      textEl.value = data.content || "";
      textEl.disabled = false;
      textEl.focus();
    }
  } catch (e) {
    toast(e.message || "Failed to fetch unit", "err");
    closeModal("editUnitModal");
  }
}

async function doSaveUnit() {
  if (!_editingUnit) return;
  const textEl = document.getElementById("editUnitContent");
  const applyEl = document.getElementById("editUnitApply");
  const btn = document.getElementById("saveUnitBtn");
  const name = _editingUnit;
  const content = textEl ? textEl.value : "";
  const apply = applyEl ? applyEl.checked : true;

  if (!content.trim()) {
    toast("Unit content cannot be empty", "err");
    return;
  }

  if (btn) {
    btn.disabled = true;
    btn.textContent = "Saving...";
  }

  const args = ["service", "edit", name, "--file", "-"];
  if (!apply) args.push("--no-apply");

  try {
    const d = await srtRun(args, { input: content });
    toast(d.reconciled ? `${name}.service saved & reconciled!` : `${name}.service saved!`);
    closeModal("editUnitModal");
    loadServices();
  } catch (e) {
    toast(e.message || "Save failed", "err");
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Save Unit";
    }
  }
}

// ── Speed Test ────────────────────────────────────────────────────────────────

let _stRunning = false;

async function runSpeedtest() {
  if (_stRunning) return;
  _stRunning = true;
  const btn = document.getElementById("st-btn");
  const fill = document.getElementById("st-fill");
  const pct = document.getElementById("st-pct");
  const status = document.getElementById("st-status");
  const results = document.getElementById("st-results");

  btn.disabled = true;
  btn.textContent = "⏳ Running…";
  results.style.display = "none";
  status.textContent = "Starting speed test…";
  fill.style.width = "5%";
  pct.textContent = "5%";

  let fake = 5;
  const fakeInterval = setInterval(() => {
    if (fake < 85) { fake += Math.random() * 3; fill.style.width = fake + "%"; pct.textContent = Math.round(fake) + "%"; }
  }, 800);

  try {
    const d = await srtRun(["speedtest"]);
    clearInterval(fakeInterval);
    fill.style.width = "100%"; pct.textContent = "100%";
    status.textContent = `✅ ${d.server_name || "Test"} — ${d.server_location || ""} · ${d.isp || ""}`;
    results.style.display = "grid";
    results.innerHTML = `
      <div class="speed-card">
        <div class="speed-val">${d.dl_mbps ? (d.dl_mbps >= 1000 ? (d.dl_mbps / 1000).toFixed(2) + ' <span style="font-size:14px">Gbps</span>' : d.dl_mbps.toFixed(1)) : "—"}</div>
        <div class="speed-unit">Download ↓ Mbps</div>
        <div style="font-size:11px;color:var(--text3);margin-top:6px">lat ${Number(d.dl_lat_iqm || 0).toFixed(2)} ms · jitter ${Number(d.dl_lat_jitter || 0).toFixed(2)} ms</div>
      </div>
      <div class="speed-card">
        <div class="speed-val">${d.ul_mbps ? (d.ul_mbps >= 1000 ? (d.ul_mbps / 1000).toFixed(2) + ' <span style="font-size:14px">Gbps</span>' : d.ul_mbps.toFixed(1)) : "—"}</div>
        <div class="speed-unit">Upload ↑ Mbps</div>
        <div style="font-size:11px;color:var(--text3);margin-top:6px">lat ${Number(d.ul_lat_iqm || 0).toFixed(2)} ms · jitter ${Number(d.ul_lat_jitter || 0).toFixed(2)} ms</div>
      </div>
      <div class="speed-card">
        <div class="speed-val" style="font-size:22px">${Number(d.ping_ms || 0).toFixed(2)} <span style="font-size:14px">ms</span></div>
        <div class="speed-unit">Ping</div>
        <div style="font-size:11px;color:var(--text3);margin-top:6px">jitter ${Number(d.ping_jitter || 0).toFixed(3)} ms · loss ${d.packet_loss ?? 0}%</div>
      </div>
      <div class="speed-card">
        <div class="speed-val" style="font-size:16px;color:var(--text2)">${escHtml(d.server_location || "—")}</div>
        <div class="speed-unit">Server — ${escHtml(d.server_name || "")}</div>
        <div style="font-size:11px;color:var(--text3);margin-top:6px">${escHtml(d.external_ip || "")}</div>
      </div>
      ${d.result_url ? `<div style="grid-column:span 2;text-align:center;padding-top:4px">
        <a href="${escHtml(d.result_url)}" target="_blank" rel="noopener" style="font-size:12px;color:var(--accent);font-family:var(--font-mono)">
          ↗ View full result on speedtest.net
        </a>
      </div>` : ""}
    `;
  } catch (e) {
    clearInterval(fakeInterval);
    fill.style.width = "0%"; pct.textContent = "—";
    status.textContent = "❌ " + (e.message || "Speed test failed");
  }

  btn.disabled = false;
  btn.textContent = "▶ Run Again";
  _stRunning = false;
}

// ── Backup ────────────────────────────────────────────────────────────────────

async function downloadBackup() {
  try {
    const d = await srtRun(["user", "backup"]);
    const blob = new Blob([d.content || ""], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "users"; a.click();
    URL.revokeObjectURL(url);
    toast("Download started");
  } catch (e) {
    toast(e.message || "Users file not found on server", "err");
  }
}

async function handleDb(mode) {
  const inputId = mode === "restore" ? "dbFileRestore" : "dbFileMerge";
  const file = document.getElementById(inputId).files[0];
  if (!file) { toast("Select a users file first", "err"); return; }
  const endpoint = mode === "restore" ? "restore" : "merge";
  const label = mode === "restore" ? "Replace" : "Merge";
  if (mode === "restore" && !confirm("This will REPLACE the current users file. Are you sure?")) return;

  try {
    const text = await file.text();
    await srtRun(["user", endpoint, "-"], { input: text });
    toast(`Users file ${label === "Replace" ? "restored" : "merged"} successfully`);
    document.getElementById(inputId).value = "";
  } catch (e) {
    toast(e.message || "Error", "err");
  }
}

// ── Scope ─────────────────────────────────────────────────────────────────────

async function loadScope() {
  let d;
  try {
    d = await srtRun(["scope", "get"]);
  } catch (e) {
    toast(e.message || "Failed to load scope", "err");
    return;
  }
  document.getElementById("sc_max_users").value = d.max_users ?? "";
  document.getElementById("sc_default_expiry").value = d.default_expiry ?? "";
  document.getElementById("sc_max_expiry").value = d.max_expiry ?? "";
  document.getElementById("sc_max_connections").value = d.max_connections ?? "";
  document.getElementById("svc_ssh").checked = !d.services || d.services.ssh_dropbear !== false;
}

async function saveScope() {
  const body = {
    max_users: parseInt(document.getElementById("sc_max_users").value) || null,
    default_expiry: parseInt(document.getElementById("sc_default_expiry").value) || null,
    max_expiry: parseInt(document.getElementById("sc_max_expiry").value) || null,
    max_connections: parseInt(document.getElementById("sc_max_connections").value) || null,
    services: { ssh_dropbear: document.getElementById("svc_ssh").checked },
  };
  try {
    await srtRun(["scope", "set", "-"], { input: JSON.stringify(body) });
    toast("Scope saved");
    await loadScope();
  } catch (e) {
    toast(e.message || "Save failed", "err");
  }
}

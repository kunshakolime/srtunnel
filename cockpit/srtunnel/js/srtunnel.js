// ── srtunnel CLI bridge ───────────────────────────────────────────────────────
// All actions go through the CLI as root via Cockpit's superuser bridge.
// JSON is requested on every call; errors are returned as JSON on stderr.

const SRTUNNEL_BIN = "/usr/sbin/srtunnel";

class SrtError extends Error {
  constructor(message, code = null) {
    super(message);
    this.name = "SrtError";
    this.code = code;
  }
}

function srtParseError(err) {
  const raw = err && err.message ? String(err.message) : "";
  let message = raw.trim();
  let code = null;
  if (message) {
    let d = null;
    try {
      d = JSON.parse(message);
    } catch (_) {
      const lines = message.split("\n").map(l => l.trim()).filter(Boolean);
      for (let i = lines.length - 1; i >= 0; i--) {
        if (!lines[i].startsWith("{")) continue;
        try { d = JSON.parse(lines[i]); break; } catch (_) {}
      }
    }
    if (d && typeof d === "object") {
      if (d.error) message = d.error;
      if (d.code) code = d.code;
    }
  }
  if (!message) {
    if (err && err.problem) message = "srtunnel: " + err.problem;
    else if (err && err.exit_status !== undefined && err.exit_status !== null)
      message = "srtunnel exited with code " + err.exit_status;
    else message = "srtunnel command failed";
  }
  return new SrtError(message, code);
}

async function srtRun(args, opts = {}) {
  const argv = [SRTUNNEL_BIN, ...args];
  if (opts.json !== false) argv.push("--json");
  const proc = cockpit.spawn(argv, { superuser: "require" });
  if (opts.input !== undefined && opts.input !== null) {
    // Do not pass stream=true here: the CLI reads stdin until EOF (e.g. --password-stdin).
    proc.input(String(opts.input));
  }
  let out;
  try {
    out = await proc;
  } catch (err) {
    throw srtParseError(err);
  }
  if (opts.raw) return out;
  const text = out === null || out === undefined ? "" : String(out);
  if (!text.trim()) return null;
  try {
    return JSON.parse(text);
  } catch (_) {
    throw new SrtError("Unexpected response from srtunnel: " + text.trim().slice(0, 200));
  }
}

// ── Toast ─────────────────────────────────────────────────────────────────────

let _toastTimer;
function toast(msg, type = "ok") {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = "show " + type;
  clearTimeout(_toastTimer);
  _toastTimer = setTimeout(() => el.className = "", 3000);
}

// ── Helpers ───────────────────────────────────────────────────────────────────

function escHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function formatBytes(b) {
  b = Number(b) || 0;
  if (b >= 1073741824) return (b / 1073741824).toFixed(1) + "G";
  if (b >= 1048576) return (b / 1048576).toFixed(1) + "M";
  if (b >= 1024) return (b / 1024).toFixed(1) + "K";
  return b + "B";
}

"use strict";

const $ = (id) => document.getElementById(id);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
const fmtNum = (n) => Number(n || 0).toLocaleString();
const fmtBytes = (b) => {
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return `${b.toFixed(i ? 1 : 0)} ${u[i]}`;
};
const SEV_COLOR = { critical: "#ef4b4b", high: "#f08c2e", medium: "#e6b422", low: "#3ea6ff" };

const state = {
  packetSince: 0,
  alertSince: 0,
  alerts: [],
  marks: new Map(),       // ip -> status (suspicious | malicious | trusted)
  hosts: [],
  settings: {},
  lastMode: "idle",
};

async function api(path, opts = {}) {
  // hosted (GitHub Pages) build: everything runs in the browser, see local-backend.js
  if (window.localApi) return window.localApi(path, opts);
  const headers = { "X-Requested-With": "network-packet-sniffer" };  // anti-CSRF header the server requires
  if (opts.body && !(opts.body instanceof FormData)) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { ...opts, headers, credentials: "same-origin" });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `${res.status} ${res.statusText}`);
  return data;
}

function showMessage(text, kind = "error") {
  const el = $("message");
  if (!text) { el.hidden = true; return; }
  el.textContent = text;
  el.className = `message ${kind === "info" ? "info" : ""}`;
  el.hidden = false;
}

// ---------------------------------------------------------------- controls
async function loadInterfaces() {
  const sel = $("iface");
  sel.innerHTML = `<option value="">Loading interfaces…</option>`;
  try {
    const list = await api("/api/interfaces");
    sel.innerHTML = list.length
      ? list.map((i) => `<option value="${esc(i.name)}">${esc(i.index)}. ${esc(i.description)}</option>`).join("")
      : `<option value="">No interfaces found (run as administrator?)</option>`;
    const wifi = list.find((i) => /wi-?fi|wlan|wireless/i.test(i.description));
    if (wifi) sel.value = wifi.name;
  } catch (e) {
    if (window.localApi) {  // hosted demo: the banner already explains this
      sel.innerHTML = `<option value="">Live capture: local app only</option>`;
      return;
    }
    sel.innerHTML = `<option value="">tshark unavailable</option>`;
    showMessage(`${e.message} You can still try the dashboard with "Demo traffic".`);
  }
}

async function startCapture(mode) {
  showMessage("");
  try {
    await api("/api/capture/start", {
      method: "POST",
      body: JSON.stringify({ mode, interface: $("iface").value, filter: $("bpf").value }),
    });
    clearClient();
  } catch (e) { showMessage(e.message); }
}

async function uploadPcap(file) {
  if (!file) return;
  showMessage(`Uploading and analyzing ${file.name}…`, "info");
  const fd = new FormData();
  fd.append("file", file);
  try {
    await api("/api/upload", { method: "POST", body: fd });
    clearClient();
    state.lastMode = "pcap";  // so a fast file still gets the "Finished" notice
    showMessage(`Analyzing ${file.name}. Results appear below as the file is read.`, "info");
  } catch (e) { showMessage(e.message); }
  $("pcapFile").value = "";
}

function clearClient() {
  state.packetSince = 0; state.alertSince = 0; state.alerts = [];
  state.marks.clear();
  $("packetsTable").tBodies[0].innerHTML = "";
  renderAlerts();
}

$("startBtn").onclick = () => startCapture("live");
$("demoBtn").onclick = () => startCapture("demo");
$("stopBtn").onclick = () => api("/api/capture/stop", { method: "POST" }).catch((e) => showMessage(e.message));
$("refreshIfaces").onclick = loadInterfaces;
$("pcapFile").onchange = (e) => uploadPcap(e.target.files[0]);
$("resetBtn").onclick = async () => { await api("/api/reset", { method: "POST" }); clearClient(); };
$("sevFilter").onchange = renderAlerts;
$("drawerClose").onclick = () => { $("drawer").hidden = true; };

// settings dialog
$("settingsBtn").onclick = async () => {
  const s = await api("/api/settings");
  const form = $("settingsForm");
  for (const [k, v] of Object.entries(s)) if (form.elements[k]) form.elements[k].value = v;
  $("settingsDlg").showModal();
};
$("settingsDlg").addEventListener("close", async () => {
  if ($("settingsDlg").returnValue !== "save") return;
  const form = $("settingsForm");
  const body = {};
  for (const el of form.elements) if (el.name && el.value !== "") body[el.name] = Number(el.value);
  try { await api("/api/settings", { method: "POST", body: JSON.stringify(body) }); showMessage("Thresholds saved.", "info"); }
  catch (e) { showMessage(e.message); }
});

async function setLabel(ip, label) {
  try {
    await api(`/api/hosts/${encodeURIComponent(ip)}/label`, { method: "POST", body: JSON.stringify({ label }) });
    poll();
  } catch (e) { showMessage(e.message); }
}

// ---------------------------------------------------------------- polling
let polling = false;
async function poll() {
  if (polling) return;
  polling = true;
  try {
    const s = await api(`/api/state?packet_since=${state.packetSince}&alert_since=${state.alertSince}`);
    // backend was reset under us
    if (s.packet_seq < state.packetSince || s.alert_seq < state.alertSince) { clearClient(); return; }
    renderStatus(s.capture);
    state.hosts = s.suspicious;
    state.settings = s.settings;
    state.marks = new Map(s.suspicious.map((h) => [h.ip, h.status]));
    renderTiles(s.stats);
    renderChart(s.stats.pps);
    renderBars($("protoBars"), s.stats.protocols, "#3ea6ff");
    renderBars($("scanBars"), s.stats.scan_types, "#f08c2e");
    renderHosts(s.suspicious);
    renderTalkers(s.talkers);
    const known = new Set(state.alerts.map((a) => a.id));
    const newAlerts = s.alerts.filter((a) => !known.has(a.id));
    if (newAlerts.length) {
      state.alerts = state.alerts.concat(newAlerts).slice(-500);
      renderAlerts(new Set(newAlerts.map((a) => a.id)));
    }
    if (!$("pauseFeed").checked) appendPackets(s.packets.filter((p) => p.id > state.packetSince));
    state.packetSince = s.packet_seq;
    state.alertSince = s.alert_seq;
    if (!$("drawer").hidden) renderDrawer($("drawer").dataset.ip);
  } catch (e) {
    renderStatus({ running: false, mode: "offline", error: "Lost connection to the Network Packet Sniffer server." });
  } finally {
    polling = false;
  }
}

function renderStatus(c) {
  const pill = $("statusPill");
  const mode = c.running ? c.mode : (c.mode === "offline" ? "offline" : "idle");
  pill.className = `pill ${mode}`;
  const labels = { live: `Live · ${c.source}`, demo: "Demo · simulated traffic", pcap: `PCAP · ${c.source}`, idle: "Idle", offline: "Server offline" };
  $("statusText").textContent = labels[mode] || mode;
  $("stopBtn").disabled = !c.running;
  if (c.error && c.error !== state.lastError) showMessage(c.error);
  state.lastError = c.error;
  if (state.lastMode === "pcap" && mode === "idle" && !c.error) showMessage(`Finished analyzing ${c.source}.`, "info");
  state.lastMode = mode;
}

function renderTiles(st) {
  $("tPackets").textContent = fmtNum(st.packets);
  $("tBytes").textContent = fmtBytes(st.bytes);
  $("tPps").textContent = fmtNum(st.pps.at(-2) ?? 0);
  $("tHosts").textContent = fmtNum(st.hosts);
  $("tAlerts").textContent = fmtNum(st.alerts);
  $("tSev").textContent = ["critical", "high", "medium", "low"].filter((k) => st.severity[k]).map((k) => `${st.severity[k]} ${k}`).join(" · ") || "—";
  $("tSusp").textContent = fmtNum(st.suspicious_hosts);
  $("tMal").textContent = fmtNum(st.malicious_hosts);
}

function renderChart(series) {
  const c = $("ppsChart");
  const dpr = window.devicePixelRatio || 1;
  const w = c.clientWidth, h = 140;
  if (c.width !== w * dpr) { c.width = w * dpr; c.height = h * dpr; }
  const ctx = c.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const max = Math.max(10, ...series);
  const pad = 22;
  ctx.strokeStyle = "#233044"; ctx.fillStyle = "#8193a8"; ctx.font = "10px Segoe UI, sans-serif";
  for (let i = 0; i <= 2; i++) {
    const y = pad / 2 + (h - pad) * (i / 2);
    ctx.beginPath(); ctx.moveTo(30, y); ctx.lineTo(w, y); ctx.stroke();
    ctx.fillText(Math.round(max * (1 - i / 2)), 0, y + 3);
  }
  const step = (w - 32) / (series.length - 1);
  const pts = series.map((v, i) => [30 + i * step, pad / 2 + (h - pad) * (1 - v / max)]);
  const grad = ctx.createLinearGradient(0, 0, 0, h);
  grad.addColorStop(0, "rgba(62,166,255,.35)"); grad.addColorStop(1, "rgba(62,166,255,0)");
  ctx.beginPath(); ctx.moveTo(pts[0][0], h - pad / 2);
  pts.forEach(([x, y]) => ctx.lineTo(x, y));
  ctx.lineTo(pts.at(-1)[0], h - pad / 2); ctx.closePath(); ctx.fillStyle = grad; ctx.fill();
  ctx.beginPath(); pts.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
  ctx.strokeStyle = "#3ea6ff"; ctx.lineWidth = 2; ctx.stroke(); ctx.lineWidth = 1;
}

function renderBars(el, data, color) {
  const entries = Object.entries(data);
  if (!entries.length) { el.innerHTML = `<div class="empty">Nothing yet.</div>`; return; }
  const max = Math.max(...entries.map(([, v]) => v));
  el.innerHTML = entries.map(([k, v]) => `
    <div class="bar"><span class="name" title="${esc(k)}">${esc(k)}</span>
      <div class="track"><div class="fill" style="width:${(v / max) * 100}%;background:${color}"></div></div>
      <span class="n">${fmtNum(v)}</span></div>`).join("");
}

function scoreColor(score) {
  return score >= 60 ? "#ef4b4b" : score >= 30 ? "#f08c2e" : score > 0 ? "#e6b422" : "#2fbf71";
}

function markButtons(h) {
  return `<div class="mark-btns">
    <button class="trust ${h.label === "trusted" ? "on" : ""}" data-ip="${esc(h.ip)}" data-label="${h.label === "trusted" ? "" : "trusted"}" title="Mark as trusted">✓ trust</button>
    <button class="flag ${h.label === "flagged" ? "on" : ""}" data-ip="${esc(h.ip)}" data-label="${h.label === "flagged" ? "" : "flagged"}" title="Flag as malicious">⚑ flag</button>
  </div>`;
}

function renderHosts(hosts) {
  const body = $("hostsTable").tBodies[0];
  if (!hosts.length) {
    body.innerHTML = `<tr class="empty"><td colspan="8">No suspicious IPs yet. Start a capture or run the demo.</td></tr>`;
    return;
  }
  body.innerHTML = hosts.map((h) => `
    <tr data-ip="${esc(h.ip)}">
      <td class="mono">${esc(h.ip)}${h.private ? `<span class="tag-private">LAN</span>` : ""}</td>
      <td><span class="badge ${h.status}">${h.status}</span></td>
      <td><div class="score"><div class="track"><div class="fill" style="width:${h.score}%;background:${scoreColor(h.score)}"></div></div><b>${h.score}</b></div></td>
      <td>${h.tags.map((t) => `<span class="chip ${t.severity}" title="${esc(t.label)} ×${t.count}">${esc(t.flag)}</span>`).join("") || "—"}</td>
      <td>${fmtNum(h.targets)}</td>
      <td>${fmtNum(h.packets)}</td>
      <td>${fmtTime(h.last_seen)}</td>
      <td>${markButtons(h)}</td>
    </tr>`).join("");
}

$("hostsTable").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-ip]");
  if (btn) { e.stopPropagation(); setLabel(btn.dataset.ip, btn.dataset.label); return; }
  const row = e.target.closest("tr[data-ip]");
  if (row) openDrawer(row.dataset.ip);
});

function renderAlerts(fresh = new Set()) {
  const sev = $("sevFilter").value;
  const list = state.alerts.filter((a) => !sev || a.severity === sev).slice(-200).reverse();
  $("alertCount").textContent = state.alerts.length ? `${state.alerts.length} total` : "";
  $("alerts").innerHTML = list.length ? list.map((a) => `
    <li class="${a.severity} ${fresh.has(a.id) ? "new" : ""}">
      <div class="head"><span><span class="chip ${a.severity}">${esc(a.flag)}</span> <b>${esc(a.label)}</b></span><span class="time">${fmtTime(a.ts)}</span></div>
      <div class="who">${esc(a.src)} → ${esc(a.dst)}${a.trusted ? " (trusted)" : ""}</div>
      <div class="detail">${esc(a.detail)}</div>
      ${a.evidence.length ? `<div class="ev">${a.evidence.map(esc).join(", ")}</div>` : ""}
    </li>`).join("") : `<li class="empty">No alerts.</li>`;
}

function appendPackets(packets) {
  const body = $("packetsTable").tBodies[0];
  const onlySusp = $("onlySusp").checked;
  const rows = packets
    .filter((p) => !onlySusp || state.marks.has(p.src))
    .map((p) => {
      const mark = state.marks.get(p.src);
      const cls = mark === "malicious" ? "mark-malicious" : mark === "suspicious" ? "mark-suspicious" : "";
      return `<tr class="${cls}"><td>${p.id}</td><td>${fmtTime(p.ts)}</td><td>${esc(p.src)}</td><td>${esc(p.dst)}</td>
        <td>${esc(p.proto)}</td><td>${p.length}</td><td>${esc(p.info)}</td></tr>`;
    });
  if (!rows.length) return;
  body.insertAdjacentHTML("afterbegin", rows.reverse().join(""));
  while (body.rows.length > 300) body.deleteRow(-1);
}

function renderTalkers(talkers) {
  $("talkers").innerHTML = talkers.length
    ? talkers.slice(0, 10).map((h) => `<li>${esc(h.ip)} <span>${fmtNum(h.packets)} pkts</span></li>`).join("")
    : `<li class="empty">—</li>`;
}

function openDrawer(ip) {
  $("drawer").dataset.ip = ip;
  $("drawer").hidden = false;
  renderDrawer(ip);
}

function renderDrawer(ip) {
  const h = state.hosts.find((x) => x.ip === ip);
  $("drawerTitle").textContent = ip;
  if (!h) { $("drawerBody").innerHTML = `<p class="empty">No longer in the marked list.</p>`; return; }
  const alerts = state.alerts.filter((a) => a.src === ip).slice().reverse();
  $("drawerBody").innerHTML = `
    <dl class="kv">
      <dt>Status</dt><dd><span class="badge ${h.status}">${h.status}</span></dd>
      <dt>Threat score</dt><dd>${h.score} / 100</dd>
      <dt>Network</dt><dd>${h.private ? "Private / LAN address" : "Public address"}</dd>
      <dt>First seen</dt><dd>${fmtTime(h.first_seen)}</dd>
      <dt>Last seen</dt><dd>${fmtTime(h.last_seen)}</dd>
      <dt>Packets / bytes</dt><dd>${fmtNum(h.packets)} / ${fmtBytes(h.bytes)}</dd>
      <dt>Hosts contacted</dt><dd>${fmtNum(h.targets)}</dd>
      <dt>Mark</dt><dd>${markButtons(h)}</dd>
    </dl>
    <h2>Detected behaviour</h2>
    <div>${h.tags.map((t) => `<div><span class="chip ${t.severity}">${esc(t.flag)}</span> ${esc(t.label)} · ${t.count} alert(s)</div>`).join("") || "—"}</div>
    <h2 class="mt">Alerts from this IP</h2>
    <ol class="alerts">${alerts.map((a) => `<li class="${a.severity}"><div class="head"><b>${esc(a.label)}</b><span class="time">${fmtTime(a.ts)}</span></div>
      <div class="who">→ ${esc(a.dst)}</div><div class="detail">${esc(a.detail)}</div>
      ${a.evidence.length ? `<div class="ev">${a.evidence.map(esc).join(", ")}</div>` : ""}</li>`).join("") || `<li class="empty">None</li>`}</ol>`;
}
$("drawerBody").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-ip]");
  if (btn) setLabel(btn.dataset.ip, btn.dataset.label);
});

loadInterfaces();
poll();
setInterval(poll, 1000);
window.addEventListener("resize", () => poll());

// hosted build has no server to serve the CSV, so build it in the browser
$("exportLink").addEventListener("click", (e) => {
  if (window.localExportCsv) { e.preventDefault(); window.localExportCsv(); }
});

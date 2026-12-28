// Patchwatch dashboard. Reads data.json on the demo site, or the API when served by Patchwatch.
const API = window.PATCHWATCH_API;  // set by the server's page
const SEV = ["critical", "high", "medium", "low"];
const TABS = [["open", "Open"], ["accepted", "Accepted risk"], ["false_positive", "False positive"], ["fixed", "Fixed"], ["", "All"]];
const SCANNER = { semgrep: "Code rules", ai: "AI checks", secrets: "Secrets", deps: "Dependencies" };
const EVENT = { opened: "Found", fixed: "Fixed", reopened: "Reopened", accepted: "Risk accepted", false_positive: "Marked false positive", acceptance_expired: "Accepted risk ran out", open: "Reopened by a reviewer" };
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const day = (iso) => iso ? new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : "";
let data, state = { tab: "open", q: "", sev: "", scanner: "", sel: null };

async function load() {
  if (!API) return (await fetch("data.json")).json();
  const p = API.project;
  const [issues, scans, me] = await Promise.all(["issues", "scans"].map((k) => fetch(`/api/projects/${p}/${k}`).then((r) => r.json())).concat(fetch("/api/me").then((r) => r.json())));
  return { project: p, now: new Date().toISOString(), issues, scans, me, latest: {} };
}

function stats() {
  const open = data.issues.filter((i) => i.status === "open");
  const now = new Date(data.now);
  const overdue = open.filter((i) => i.overdue).length;
  const fixed = data.issues.filter((i) => i.status === "fixed");
  const inSla = fixed.filter((i) => new Date(i.fixed_at) <= new Date(i.due)).length;
  const expiring = data.issues.filter((i) => i.status === "accepted" && i.accepted_until && (new Date(i.accepted_until) - now) / 864e5 < 14).length;
  const bar = SEV.map((s) => { const n = open.filter((i) => i.severity === s).length; return n ? `<i class="${s}" style="flex:${n}" title="${n} ${s}"></i>` : ""; }).join("");
  $("#stats").innerHTML = `
    <div class="stat"><b>${open.length}</b><span>open findings</span><div class="sevbar">${bar}</div></div>
    <div class="stat"><b style="color:var(--err)">${overdue}</b><span>past their deadline</span></div>
    <div class="stat"><b style="color:var(--ok)">${fixed.length}</b><span>fixed, ${inSla} within deadline</span></div>
    <div class="stat"><b>${data.issues.length}</b><span>tracked since the first scan</span></div>
    <div class="stat"><b style="color:var(--warn)">${expiring}</b><span>accepted risks ending within 14 days</span></div>`;
}

function scans() {
  $("#scan-list").innerHTML = data.scans.map((s) => `<div class="scan">
    <div class="commit">${esc(s.commit)} · ${day(s.at)}</div><h3>${esc(s.label || "Scan")}</h3>
    <div class="deltas"><span class="n">+${s.new} new</span><span class="f">−${s.fixed} fixed</span><span class="r">↺ ${s.reopened} reopened</span>${s.total != null ? `<span class="t">${s.total} found</span>` : ""}</div></div>`).join("");
}

function tabs() {
  $("#tabs").innerHTML = TABS.map(([k, label]) => {
    const n = data.issues.filter((i) => !k || i.status === k).length;
    return `<button data-tab="${k}" aria-pressed="${state.tab === k}">${label} (${n})</button>`;
  }).join("");
}

function visible() {
  const q = state.q.toLowerCase();
  return data.issues.filter((i) => (!state.tab || i.status === state.tab) && (!state.sev || i.severity === state.sev)
    && (!state.scanner || i.scanner === state.scanner)
    && (!q || `${i.title} ${i.path} ${i.rule_id} ${i.cwe}`.toLowerCase().includes(q)))
    .sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || a.path.localeCompare(b.path) || a.line - b.line);
}

function rows() {
  const list = visible();
  $("#rows").innerHTML = list.length ? list.map((i) => `<tr class="row${state.sel === i.id ? " sel" : ""}" data-id="${i.id}" tabindex="0">
    <td><span class="sev ${i.severity}">${i.severity}</span></td>
    <td>${esc(i.title)}<span class="path">${esc(i.path)}:${i.line} · ${esc(i.rule_id)}</span></td>
    <td><span class="status ${i.status}">${i.status.replace("_", " ")}</span></td>
    <td class="due${i.overdue ? " late" : ""}">${i.status === "open" ? (i.overdue ? "overdue " : "") + day(i.due) : i.status === "accepted" ? "until " + day(i.accepted_until) : i.status === "fixed" ? day(i.fixed_at) : ""}</td></tr>`).join("")
    : `<tr><td colspan="4" class="empty">Nothing here.</td></tr>`;
}

function detail() {
  const i = data.issues.find((x) => x.id === state.sel);
  if (!i) return;
  const canTriage = i.status !== "fixed" && (!API || ["reviewer", "admin"].includes(data.me?.role));
  $("#detail").innerHTML = `
    <span class="sev ${i.severity}">${i.severity}</span> <span class="status ${i.status}">${i.status.replace("_", " ")}</span>
    <h2>${esc(i.title)}</h2>
    <div class="code"><span class="ln">${i.line}</span>${esc(i.snippet)}</div>
    <p class="small" style="white-space:pre-line">${esc(i.message)}</p>
    ${i.fix ? `<p class="small"><b>Fix:</b> ${esc(i.fix)}</p>` : ""}
    <dl class="kv"><dt>File</dt><dd class="mono">${esc(i.path)}:${i.line}</dd><dt>Rule</dt><dd class="mono">${esc(i.rule_id)}</dd>
      <dt>Scanner</dt><dd>${SCANNER[i.scanner] || esc(i.scanner)}</dd>${i.cwe ? `<dt>Reference</dt><dd>${esc(i.cwe)}</dd>` : ""}
      <dt>First found</dt><dd>${day(i.first_seen)}</dd><dt>Deadline</dt><dd class="${i.overdue ? "due late" : ""}">${day(i.due)}${i.overdue ? " (overdue)" : ""}</dd>
      ${i.reason ? `<dt>Reason</dt><dd>${esc(i.reason)}</dd>` : ""}</dl>
    <h3>History</h3>
    <ol class="timeline">${i.events.map((e) => `<li class="${e.kind}"><time>${day(e.at)}</time>${EVENT[e.kind] || esc(e.kind)}${e.actor && e.actor !== "patchwatch" ? ` by ${esc(e.actor)}` : ""}${e.note ? (/^(Found|Gone|Back) in /.test(e.note) ? ` in ${esc(e.note.replace(/^\w+ in /, ""))}` : `: ${esc(e.note)}`) : ""}</li>`).join("")}</ol>
    ${canTriage ? `<form class="triage" id="triage">
      <label for="reason">Reviewer decision</label>
      <textarea id="reason" placeholder="Why? A reason is required and kept in the history." required></textarea>
      <div class="row2"><div><label for="until">Accept until</label><input id="until" type="date" value="${new Date(Date.parse(data.now) + 30 * 864e5).toISOString().slice(0, 10)}"></div><div></div></div>
      <div class="row2"><button type="submit" name="accepted" class="primary">Accept the risk</button><button type="submit" name="false_positive">False positive</button></div>
      ${API ? "" : `<p class="small muted">Demo: decisions stay in this browser tab.</p>`}
      <p class="error-box" id="terr"></p></form>` : ""}`;
  const f = $("#triage");
  if (f) f.addEventListener("submit", (ev) => triage(ev, i));
}

async function triage(ev, i) {
  ev.preventDefault();
  const status = ev.submitter.name, reason = $("#reason").value.trim(), until = $("#until").value;
  if (!reason) return ($("#terr").textContent = "Write a reason first.");
  let updated;
  if (API) {
    const r = await fetch(`/api/issues/${i.id}/triage`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ status, reason, until: status === "accepted" ? until : null }) });
    if (!r.ok) return ($("#terr").textContent = (await r.json()).detail || "Couldn't save that.");
    updated = await r.json();
  } else {
    updated = { ...i, status, reason, accepted_until: status === "accepted" ? until + "T00:00:00Z" : null,
      events: [...i.events, { at: data.now, kind: status, actor: "you", note: reason + (status === "accepted" ? ` (until ${until})` : "") }] };
  }
  Object.assign(i, updated);
  render();
}

function render() { stats(); tabs(); rows(); detail(); }

document.addEventListener("click", (e) => {
  const t = e.target.closest("[data-tab]");
  if (t) { state.tab = t.dataset.tab; render(); return; }
  const r = e.target.closest("tr.row");
  if (r) { state.sel = Number(r.dataset.id); rows(); detail(); }
});
document.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target.matches("tr.row")) e.target.click(); });
$("#q").addEventListener("input", (e) => { state.q = e.target.value; rows(); });
$("#sev").addEventListener("change", (e) => { state.sev = e.target.value; rows(); });
$("#scanner").addEventListener("change", (e) => { state.scanner = e.target.value; rows(); });

load().then((d) => {
  data = d;
  const firstOpen = visible()[0];
  state.sel = firstOpen ? firstOpen.id : null;
  scans(); render();
  if (data.latest?.sarif_results != null) $("#sarif-n").textContent = data.latest.sarif_results;
  if (data.built) $("#built").textContent = `Built by CI on ${day(data.built)}.`;
}).catch((e) => { $("#rows").innerHTML = `<tr><td colspan="4" class="error-box">Couldn't load the findings: ${esc(e.message)}</td></tr>`; });

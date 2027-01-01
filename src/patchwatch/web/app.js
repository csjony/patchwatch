// Patchwatch dashboard. Reads data.json on the demo site, or the API when served by Patchwatch.
const API = window.PATCHWATCH_API;  // set by the server's page
const SEV = ["critical", "high", "medium", "low"];
const SEV_ICON = { critical: "octagon-alert", high: "triangle-alert", medium: "circle-alert", low: "info" };
const STATUS = [["open", "Open"], ["accepted", "Accepted risk"], ["false_positive", "False positive"], ["fixed", "Fixed"], ["", "All"]];
const SCANNER = { semgrep: "Code rules", ai: "AI checks", secrets: "Secrets", deps: "Dependencies" };
const SCANNER_ICON = { semgrep: "file-code", ai: "bot", secrets: "key-round", deps: "package" };
const EVENT = { opened: "Found", fixed: "Fixed", reopened: "Reopened", accepted: "Risk accepted", false_positive: "Marked false positive", acceptance_expired: "Accepted risk ran out", open: "Reopened by a reviewer", severity_changed: "Severity changed" };
const EVENT_ICON = { opened: "search", fixed: "circle-check", reopened: "rotate-ccw", accepted: "shield-check", false_positive: "circle-x", acceptance_expired: "clock", open: "rotate-ccw" };
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const icon = (n, cls = "sm") => `<svg class="i ${cls}" aria-hidden="true"><use href="#i-${n}"/></svg>`;
const day = (iso) => iso ? new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }) : "";
const short = (iso) => iso ? new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" }) : "";
const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
const sevTag = (s) => `<span class="sev ${s}">${icon(SEV_ICON[s])}${cap(s)}</span>`;
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
let data, state = { status: "open", q: "", sev: "", scanner: "", file: "", sel: null, more: false };

async function load() {
  if (!API) return (await fetch("data.json")).json();
  const p = API.project;
  const [issues, scans, me] = await Promise.all(["issues", "scans"].map((k) => fetch(`/api/projects/${p}/${k}`).then((r) => r.json())).concat(fetch("/api/me").then((r) => r.json())));
  return { project: p, now: new Date().toISOString(), issues, scans, me, latest: {} };
}

const now = () => new Date(data.now);
const daysTo = (iso) => Math.round((new Date(iso) - now()) / 864e5);
function dueText(i) {
  if (i.status === "accepted") return `accepted until ${short(i.accepted_until)}`;
  if (i.status === "fixed") return `fixed ${short(i.fixed_at)}`;
  if (i.status === "false_positive") return "dismissed";
  const d = daysTo(i.due);
  return d < 0 ? `${plural(-d, "day")} overdue` : d === 0 ? "due today" : `due in ${plural(d, "day")}`;
}
const lastScan = () => data.scans[data.scans.length - 1];
// Which findings the last scan brought in, new or back again: what a pull request would see.
function introduced() {
  const s = lastScan();
  if (!s) return [];
  return data.issues.filter((i) => i.events.some((e) => (e.kind === "opened" || e.kind === "reopened") && (e.note || "").endsWith(s.commit)));
}
const blocking = () => introduced().filter((i) => i.status === "open" && SEV.indexOf(i.severity) <= 1);
// Open findings right after each scan, replayed from each finding's history.
function openAfter(scan) {
  const t = new Date(scan.at);
  return data.issues.filter((i) => {
    const ev = i.events.filter((e) => new Date(e.at) <= t);
    const last = ev[ev.length - 1];
    return last && ["opened", "reopened", "open", "acceptance_expired"].includes(last.kind);
  });
}

function header() {
  const s = lastScan();
  if (s) $("#branch").innerHTML = `${icon("git-branch")}main <span class="mono">@ ${esc(s.commit)}</span>`;
  const b = blocking();
  $("#gate-chip").className = `gate-chip ${b.length ? "fail" : "pass"}`;
  $("#gate-chip").innerHTML = b.length ? `${icon("shield-x")}<span>Gate failing<span class="long">: ${plural(b.length, "new finding")}</span></span>` : `${icon("shield-check")}<span>Gate passing</span>`;
  $("#n-open").textContent = data.issues.filter((i) => i.status === "open").length;
  $("#n-scans").textContent = data.scans.length;
  if (API) $("#demo-note").hidden = true;
}

function summary() {
  const open = data.issues.filter((i) => i.status === "open");
  const overdue = open.filter((i) => i.overdue).length;
  const fixed = data.issues.filter((i) => i.status === "fixed");
  const inSla = fixed.filter((i) => new Date(i.fixed_at) <= new Date(i.due)).length;
  const counts = SEV.map((s) => [s, open.filter((i) => i.severity === s).length]);
  const trend = data.scans.map((s) => openAfter(s).length);
  const max = Math.max(1, ...trend);
  const spark = trend.map((v, k) => `<i style="height:${Math.max(6, (v / max) * 100)}%" title="${v} open after ${esc(data.scans[k].commit)}"></i>`).join("");
  $("#summary").innerHTML = `
    <div class="sum-sev">${counts.map(([s, n]) => `<button class="sev-count ${s}${state.sev === s ? " on" : ""}" data-sev="${s}" aria-pressed="${state.sev === s}">${icon(SEV_ICON[s], "")}<b>${n}</b><span>${s}</span></button>`).join("")}</div>
    <div class="sum-facts">
      <div><b class="${overdue ? "bad" : ""}">${overdue}</b><span>past their deadline</span></div>
      <div><b>${fixed.length}</b><span>fixed, ${inSla} on time</span></div>
      <a class="spark" href="#/scans" aria-label="Open findings after each scan: ${trend.join(", ")}"><span class="bars">${spark}</span><span>${trend.join(" → ")} open<br>over ${plural(data.scans.length, "scan")}</span></a>
    </div>`;
}

// The search box also takes filters, like "severity:high is:open file:api/main.py".
const QUERY_KEYS = { severity: "severity", sev: "severity", is: "status", status: "status", scanner: "scanner", file: "path", path: "path", rule: "rule_id" };
const STATUS_WORDS = { open: "open", fixed: "fixed", accepted: "accepted", "false-positive": "false_positive", fp: "false_positive" };
function parseQuery(raw) {
  const filters = []; const words = [];
  for (const tok of raw.toLowerCase().split(/\s+/).filter(Boolean)) {
    const m = tok.match(/^([a-z]+):(.+)$/);
    if (m && QUERY_KEYS[m[1]]) filters.push([QUERY_KEYS[m[1]], m[1] === "is" || m[1] === "status" ? (STATUS_WORDS[m[2]] || m[2]) : m[2]]);
    else words.push(tok);
  }
  return { filters, text: words.join(" ") };
}
function matches(i, skip) {
  const { filters, text } = parseQuery(state.q);
  const byQuery = filters.every(([k, v]) => {
    const have = String(i[k] ?? "").toLowerCase();
    if (k === "scanner") return have === v || String(SCANNER[i.scanner] || "").toLowerCase().startsWith(v);
    return k === "path" || k === "rule_id" ? have.includes(v) : have === v;
  });
  const queryHasStatus = filters.some(([k]) => k === "status");
  return (skip === "status" || !state.status || queryHasStatus || i.status === state.status) && (skip === "sev" || !state.sev || i.severity === state.sev)
    && (skip === "scanner" || !state.scanner || i.scanner === state.scanner) && (skip === "file" || !state.file || i.path === state.file)
    && byQuery && (!text || `${i.title} ${i.path} ${i.rule_id} ${i.cwe}`.toLowerCase().includes(text));
}
const visible = () => data.issues.filter((i) => matches(i))
  .sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || (b.overdue - a.overdue) || a.path.localeCompare(b.path) || a.line - b.line);

function facets() {
  const facet = (key, items) => items.map(([v, label, ic]) => {
    const n = data.issues.filter((i) => matches(i, key) && (!v || i[key === "sev" ? "severity" : key] === v)).length;
    const on = state[key] === v;
    return `<button class="fb${on ? " on" : ""}" data-f="${key}" data-v="${v}" aria-pressed="${on}">${ic ? icon(ic) : ""}<span>${label}</span><b>${n}</b></button>`;
  }).join("");
  $("#f-status").innerHTML = facet("status", STATUS.map(([k, l]) => [k, l]));
  $("#f-sev").innerHTML = facet("sev", [["", "Any"], ...SEV.map((s) => [s, cap(s), SEV_ICON[s]])]);
  $("#f-scanner").innerHTML = facet("scanner", [["", "Any"], ...Object.entries(SCANNER).map(([k, l]) => [k, l, SCANNER_ICON[k]])]);
  // Files, grouped by folder, with the worst severity among the matching findings.
  const byFile = {};
  data.issues.filter((i) => matches(i, "file")).forEach((i) => { (byFile[i.path] ||= []).push(i); });
  const dirs = {};
  Object.keys(byFile).sort().forEach((p) => { const d = p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "."; (dirs[d] ||= []).push(p); });
  $("#f-files").innerHTML = Object.entries(dirs).map(([d, files]) => `<div class="dir">${icon("folder")}${esc(d)}/</div>` + files.map((p) => {
    const list = byFile[p];
    const worst = SEV.find((s) => list.some((i) => i.severity === s));
    const on = state.file === p;
    return `<button class="file${on ? " on" : ""}" data-f="file" data-v="${esc(p)}" aria-pressed="${on}"><span class="dot ${worst}" aria-hidden="true"></span><span class="mono">${esc(p.split("/").pop())}</span><b>${list.length}</b></button>`;
  }).join("")).join("") || `<p class="muted small">No files match.</p>`;
  const filtered = state.q || state.sev || state.scanner || state.file || state.status !== "open";
  $("#clear").hidden = !filtered;
}

function rows() {
  const list = visible();
  const qStatus = parseQuery(state.q).filters.find(([k]) => k === "status")?.[1];
  const shownStatus = qStatus || state.status;
  const statusLabel = STATUS.find(([k]) => k === shownStatus)?.[1];
  $("#list-count").textContent = `${plural(list.length, "finding")}${shownStatus ? " · " + (statusLabel || shownStatus).toLowerCase() : ""}`;
  $("#rows").innerHTML = list.length ? list.map((i) => `<li class="row ${i.severity}${state.sel === i.id ? " sel" : ""}">
    <button class="row-btn" data-id="${i.id}" aria-current="${state.sel === i.id}">
      <span class="glyph ${i.severity}" title="${i.severity}">${icon(SEV_ICON[i.severity], "")}</span>
      <span class="row-main"><span class="row-title">${esc(i.title)}</span>
        <span class="row-meta"><span class="mono">${esc(i.path)}:${i.line}</span><span class="scanner">${icon(SCANNER_ICON[i.scanner] || "file-code")}${SCANNER[i.scanner] || esc(i.scanner)}</span></span></span>
      <span class="row-due${i.overdue && i.status === "open" ? " late" : ""}">${dueText(i)}</span>
    </button></li>`).join("")
    : `<li class="empty">${state.q ? `Nothing matches "${esc(state.q)}".` : "Nothing here."}</li>`;
}

// A dependency finding lists its advisories one per line: "- ID (severity): summary".
// The code around a finding, with the finding written in under its line, as code review tools do.
// Falls back to the single flagged line when the surrounding code isn't known (e.g. a fixed finding).
function codeBlock(i) {
  const ctx = i.context;
  if (!ctx || !ctx.lines?.length) {
    return `<div class="code" role="group" tabindex="0" aria-label="The flagged line"><span class="ln">${i.line}</span><code>${esc(i.snippet)}</code></div>`;
  }
  const rows = ctx.lines.map((text, k) => {
    const n = ctx.start + k;
    const hit = n === i.line;
    const row = `<div class="cl${hit ? " hit" : ""}"><span class="ln">${n}</span><code>${esc(text) || " "}</code></div>`;
    if (!hit) return row;
    const sev = SEV.includes(i.severity) ? i.severity : "medium";
    return `${row}<div class="annot ${sev}" role="note"><span class="a-sev">${sevTag(i.severity)}</span><p>${esc(i.message && !advisories(i.message) ? i.message : i.title)}</p><span class="a-rule mono">${esc(i.rule_id)}</span></div>`;
  }).join("");
  return `<div class="src-file"><div class="src-head mono">${icon("file-code")}${esc(i.path)}<span>lines ${ctx.start}–${ctx.start + ctx.lines.length - 1}</span></div>
    <div class="code ctx" role="group" tabindex="0" aria-label="${esc(i.path)}, lines ${ctx.start} to ${ctx.start + ctx.lines.length - 1}, with the finding on line ${i.line}">${rows}</div></div>`;
}

function advisories(msg) {
  const lines = msg.split("\n");
  const items = lines.map((l) => l.match(/^- (\S+) \((\w+)\): (.*)$/)).filter(Boolean);
  if (items.length < 2) return null;
  return { intro: lines.find((l) => !l.startsWith("- ")) || "", items: items.map(([, id, sev, text]) => ({ id, sev, text })) };
}

function detail() {
  const i = data.issues.find((x) => x.id === state.sel);
  const el = $("#detail");
  if (!i) { el.innerHTML = `<p class="empty">Pick a finding to see the code, the fix and its history.</p>`; return; }
  const canTriage = i.status !== "fixed" && (!API || ["reviewer", "admin"].includes(data.me?.role));
  const adv = advisories(i.message || "");
  const shown = adv ? (state.more ? adv.items : adv.items.slice(0, 5)) : [];
  el.innerHTML = `
    <a class="back" href="#/findings">${icon("chevron-left")}All findings</a>
    <div class="d-tags">${sevTag(i.severity)}<span class="status ${i.status}">${STATUS.find(([k]) => k === i.status)?.[1] || i.status}</span><span class="d-due${i.overdue && i.status === "open" ? " late" : ""}">${icon("clock")}${dueText(i)}</span></div>
    <h2 id="d-title" tabindex="-1">${esc(i.title)}</h2>
    <p class="d-where mono">${esc(i.path)}:${i.line} · ${esc(i.rule_id)}</p>
    ${codeBlock(i)}
    ${adv ? `<p class="d-msg">${esc(adv.intro)}</p>
      <table class="adv"><caption class="vh">Advisories</caption><thead><tr><th>Advisory</th><th>Severity</th><th>What it allows</th></tr></thead><tbody>
      ${shown.map((a) => `<tr><td class="mono">${esc(a.id)}</td><td>${SEV.includes(a.sev) ? sevTag(a.sev) : esc(a.sev)}</td><td>${esc(a.text)}</td></tr>`).join("")}</tbody></table>
      ${adv.items.length > 5 ? `<button class="link" id="more">${state.more ? "Show fewer" : `Show all ${adv.items.length} advisories`}</button>` : ""}`
      : i.context ? "" : `<p class="d-msg">${esc(i.message)}</p>`}
    ${i.fix ? `<div class="fix">${icon("circle-check", "")}<div><b>Fix</b><p>${esc(i.fix)}</p></div></div>` : ""}
    <dl class="kv"><dt>Scanner</dt><dd>${SCANNER[i.scanner] || esc(i.scanner)}</dd>${i.cwe && !adv ? `<dt>Reference</dt><dd>${esc(i.cwe)}</dd>` : ""}
      <dt>First found</dt><dd>${day(i.first_seen)}</dd><dt>Deadline</dt><dd class="${i.overdue ? "late" : ""}">${day(i.due)}</dd>
      ${i.reason ? `<dt>Reason</dt><dd>${esc(i.reason)}</dd>` : ""}</dl>
    <h3>History</h3>
    <ol class="timeline">${i.events.map((e) => `<li class="${e.kind}"><span class="t-ic">${icon(EVENT_ICON[e.kind] || "history")}</span><span><b>${EVENT[e.kind] || esc(e.kind)}</b>${e.actor && e.actor !== "patchwatch" ? ` by ${esc(e.actor)}` : ""}${e.note ? (/^(Found|Gone|Back) in /.test(e.note) ? ` in <span class="mono">${esc(e.note.replace(/^\w+ in /, ""))}</span>` : `: ${esc(e.note)}`) : ""}<time>${day(e.at)}</time></span></li>`).join("")}</ol>
    ${canTriage ? `<form class="triage" id="triage">
      <h3>Reviewer decision</h3>
      <label for="reason">Reason <span class="muted">(kept in the history)</span></label>
      <textarea id="reason" required placeholder="For example: only reachable from the admin network; replaced in the next release."></textarea>
      <label for="until">Accept until</label><input id="until" type="date" value="${new Date(Date.parse(data.now) + 30 * 864e5).toISOString().slice(0, 10)}">
      <div class="btns"><button type="submit" name="accepted" class="primary">${icon("shield-check")}Accept the risk</button><button type="submit" name="false_positive">${icon("circle-x")}False positive</button></div>
      <p class="error-box" id="terr" role="alert"></p></form>` : ""}`;
  const f = $("#triage");
  if (f) f.addEventListener("submit", (ev) => triage(ev, i));
  const m = $("#more");
  if (m) m.addEventListener("click", () => { state.more = !state.more; detail(); });
}

async function triage(ev, i) {
  ev.preventDefault();
  const status = ev.submitter.name, reason = $("#reason").value.trim(), until = $("#until").value;
  if (!reason) { $("#terr").textContent = "Write a reason first."; $("#reason").focus(); return; }
  let updated;
  if (API) {
    const r = await fetch(`/api/issues/${i.id}/triage`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ status, reason, until: status === "accepted" ? until : null }) });
    if (!r.ok) return ($("#terr").textContent = (await r.json()).detail || "Couldn't save that.");
    updated = await r.json();
  } else {
    updated = { ...i, status, reason, overdue: false, accepted_until: status === "accepted" ? until + "T00:00:00Z" : null,
      events: [...i.events, { at: data.now, kind: status, actor: "you", note: reason + (status === "accepted" ? ` (until ${until})` : "") }] };
  }
  Object.assign(i, updated);
  renderFindings(); header();
}

function scansView() {
  const max = Math.max(...data.scans.map((s) => s.total || 0), 1);
  $("#commits").innerHTML = [...data.scans].reverse().map((s, k) => {
    const open = openAfter(s);
    const bySev = SEV.map((v) => [v, open.filter((i) => i.severity === v).length]);
    return `<li class="commit${k === 0 ? " head" : ""}"><span class="node" aria-hidden="true">${icon("git-commit-horizontal")}</span>
      <div class="card"><div class="c-top"><span class="mono sha">${esc(s.commit)}</span><time>${day(s.at)}</time>${k === 0 ? `<span class="latest">latest</span>` : ""}</div>
      <h2>${esc(s.label || "Scan")}</h2>
      <div class="deltas"><span class="n">+${s.new} new</span><span class="f">${s.fixed} fixed</span><span class="r">${s.reopened} reopened</span><span class="t">${s.total ?? "?"} found in all</span></div>
      <div class="sevline" role="img" aria-label="${open.length} open after this scan: ${bySev.filter(([, n]) => n).map(([v, n]) => `${n} ${v}`).join(", ")}">${bySev.map(([v, n]) => n ? `<i class="${v}" style="flex:${n}"></i>` : "").join("")}</div>
      <p class="small muted">${open.length} open after this scan${s.total != null ? `, out of ${s.total} found` : ""}.</p></div></li>`;
  }).join("");
  // A small bar chart: open findings by severity after each scan.
  const rowsH = data.scans.map((s) => { const o = openAfter(s); return SEV.map((v) => o.filter((i) => i.severity === v).length); });
  const top = Math.max(...rowsH.map((r) => r.reduce((a, b) => a + b, 0)), 1);
  $("#trend").innerHTML = `<div class="bars-chart">${rowsH.map((r, k) => {
    const tot = r.reduce((a, b) => a + b, 0);
    return `<div class="col"><b>${tot}</b><div class="stack" style="height:${(tot / top) * 100}%">${r.map((n, j) => n ? `<i class="${SEV[j]}" style="flex:${n}" title="${n} ${SEV[j]}"></i>` : "").join("")}</div><span class="mono">${esc(data.scans[k].commit)}</span></div>`;
  }).join("")}</div><div class="legend">${SEV.map((s) => `<span><i class="${s}"></i>${cap(s)}</span>`).join("")}</div>`;
  const totals = rowsH.map((r) => r.reduce((a, b) => a + b, 0));
  $("#trend-note").textContent = totals.length > 1 ? `From ${totals[0]} open to ${totals[totals.length - 1]}: the developer's fixes cleared most of the first version, and the assistant's search feature brought some back.` : "";
  void max;
}

function gateView() {
  const s = lastScan();
  const intro = introduced();
  const b = blocking();
  const accepted = data.issues.filter((i) => i.status === "accepted" && s && new Date(i.last_seen) >= new Date(s.at));
  const line = (i, verdict) => `<li class="${verdict}"><span class="v">${verdict === "fail" ? icon("circle-x") : icon("circle-check")}</span>
    <span><b>${esc(i.title)}</b><span class="mono small">${esc(i.path)}:${i.line}</span></span>${sevTag(i.severity)}
    <span class="why">${verdict === "fail" ? (i.events.some((e) => e.kind === "reopened") ? "Reopened: it was fixed before" : "New in this pull request") : i.status === "accepted" ? `Accepted until ${short(i.accepted_until)}` : SEV.indexOf(i.severity) > 1 ? "Below the gate" : cap(i.status.replace("_", " "))}</span></li>`;
  $("#check").innerHTML = `
    <div class="check-head ${b.length ? "fail" : "pass"}">${icon(b.length ? "shield-x" : "shield-check", "")}
      <div><b>patchwatch / security ${b.length ? "failed" : "passed"}</b><span>${b.length ? `${plural(b.length, "finding")} new or reopened at high or above block the merge` : "Nothing new at high or above"} · commit <span class="mono">${esc(s?.commit || "")}</span></span></div></div>
    <ul class="check-list">${intro.map((i) => line(i, b.includes(i) ? "fail" : "pass")).join("")}${accepted.filter((i) => !intro.includes(i)).map((i) => line(i, "pass")).join("")}</ul>`;
  const sla = data.sla_days || {};
  $("#sla").innerHTML = `<thead><tr><th>Severity</th><th>Fix within</th></tr></thead><tbody>${SEV.filter((v) => sla[v] != null).map((v) => `<tr><td>${sevTag(v)}</td><td>${plural(sla[v], "day")}</td></tr>`).join("")}</tbody>`;
  if (data.latest?.sarif_results != null) $("#sarif-n").textContent = data.latest.sarif_results;
}

function renderFindings() { summary(); facets(); rows(); detail(); }

// Routing: #/findings, #/finding/ID, #/scans, #/gate, #/how.
function route() {
  const [, view = "findings", id] = location.hash.split("/");
  const v = view === "finding" ? "findings" : ["findings", "scans", "gate", "how"].includes(view) ? view : "findings";
  document.querySelectorAll(".view").forEach((el) => { el.hidden = el.id !== `v-${v}`; });
  document.querySelectorAll(".tabs a").forEach((a) => a.setAttribute("aria-current", a.dataset.view === v ? "page" : "false"));
  document.body.classList.toggle("reading", view === "finding");
  if (view === "finding" && id) { state.sel = Number(id); state.more = false; rows(); detail(); if (matchMedia("(max-width: 899px)").matches) { scrollTo(0, 0); $("#d-title")?.focus(); } }
  if (v === "scans") scansView();
  if (v === "gate") gateView();
}

document.addEventListener("click", (e) => {
  const f = e.target.closest("[data-f]");
  if (f) { state[f.dataset.f] = state[f.dataset.f] === f.dataset.v && f.dataset.f !== "status" ? "" : f.dataset.v; renderFindings(); return; }
  const sv = e.target.closest("[data-sev]");
  if (sv) { state.sev = state.sev === sv.dataset.sev ? "" : sv.dataset.sev; renderFindings(); return; }
  const r = e.target.closest(".row-btn");
  if (r) {
    const id = Number(r.dataset.id);
    if (matchMedia("(max-width: 899px)").matches) { location.hash = `#/finding/${id}`; return; }
    state.sel = id; state.more = false; rows(); detail();
  }
});
document.addEventListener("keydown", (e) => {
  if (!e.target.closest(".rows") || !["ArrowDown", "ArrowUp"].includes(e.key)) return;
  e.preventDefault();
  const btns = [...document.querySelectorAll(".row-btn")];
  const k = btns.indexOf(e.target.closest(".row-btn"));
  const next = btns[Math.max(0, Math.min(btns.length - 1, k + (e.key === "ArrowDown" ? 1 : -1)))];
  if (next) { next.click(); document.querySelector(`.row-btn[data-id="${next.dataset.id}"]`)?.focus(); }
});
$("#q").addEventListener("input", (e) => { state.q = e.target.value; facets(); rows(); });
$("#clear").addEventListener("click", () => { Object.assign(state, { status: "open", q: "", sev: "", scanner: "", file: "" }); $("#q").value = ""; renderFindings(); });
addEventListener("hashchange", route);

load().then((d) => {
  data = d;
  const first = visible()[0];
  state.sel = first ? first.id : null;
  header(); renderFindings(); route();
  if (data.built) $("#built").textContent = `Built by CI on ${day(data.built)}.`;
}).catch((e) => {
  $("#rows").innerHTML = `<li class="error-box" role="alert">Couldn't load the findings: ${esc(e.message)}. <button class="link" onclick="location.reload()">Try again</button></li>`;
});

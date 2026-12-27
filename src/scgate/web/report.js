"use strict";
const D = JSON.parse(document.getElementById("data").textContent);
const $ = id => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "class") n.className = v;
    else if (k in n && !k.includes("-")) n[k] = v;
    else n.setAttribute(k, v);
  }
  n.append(...kids.flat(Infinity).filter(x => x != null && x !== false && x !== ""));
  return n;
};
const SEV = ["critical", "high", "medium", "low", "info"];
const STATE = {blocking: "Blocks the merge", review: "To review", existing: "Already there", unreachable: "Not reachable", waived: "Waived", fixed: "Fixed"};
if (!D.compared) STATE.blocking = "Would block";
const SCANNER = {flow: "Data flow", semgrep: "Semgrep rules", bandit: "Bandit", authz: "Login checks", secrets: "Credentials", iac: "Server setup", deps: "Packages", zap: "Live test"};
const TRIAGE = {open: "Open", reviewing: "Reviewing", fix: "To fix", ignored: "Ignored"};
const REASON = ["False positive", "Acceptable risk", "No time to fix"];
const REACH = {reachable: "Your code calls it", possible: "Your code may call it", unknown: "Not known if called", not_reachable: "Not called"};
const title = f => f.pkg ? `${f.pkg} ${f.ver}` : f.scanner === "iac" ? f.msg.replace(/ \([^)]*\)$/, "") : f.guide ? D.guides[f.guide].title : f.rule;
const fill = (box, ...kids) => box.replaceChildren(...kids.flat(Infinity).filter(x => x != null && x !== false && x !== ""));

// ---- triage, kept in this browser ----
const STORE = "scgate:" + D.repo;
let notes = {};
try { notes = JSON.parse(localStorage.getItem(STORE)) || {}; } catch { /* storage is off: triage lasts until the tab closes */ }
const note = f => notes[f.id] || {s: "open"};
const setNote = (fs, change) => {
  for (const f of fs) notes[f.id] = {...note(f), ...change};
  try { localStorage.setItem(STORE, JSON.stringify(notes)); } catch { /* same */ }
};
let timer;
const toast = text => { $("toast").textContent = text; $("toast").className = "show"; clearTimeout(timer); timer = setTimeout(() => $("toast").className = "", 2200); };
const save = (name, text, type) => {
  const a = el("a", {href: URL.createObjectURL(new Blob([text], {type})), download: name});
  a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
const copy = async (text, said) => { try { await navigator.clipboard.writeText(text); toast(said); } catch { toast("The browser blocked copying"); } };

// ---- filters ----
const FACETS = {
  state: ["Status", f => f.state, STATE], sev: ["Severity", f => f.sev, Object.fromEntries(SEV.map(s => [s, s[0].toUpperCase() + s.slice(1)]))],
  scanner: ["Found by", f => f.scanner, SCANNER], triage: ["Your decision", f => note(f).s, TRIAGE],
};
const on = {state: new Set(["blocking", "review"]), sev: new Set(), scanner: new Set(), triage: new Set(["open", "reviewing", "fix"])};
let query = "", chosen = null, picked = new Set(), closed = new Set(), shown = [];
// what blocks first, then code, then packages nobody has shown to be used
const order = f => (f.state === "blocking" ? 0 : 2) + (f.pkg && f.reach !== "reachable" ? 1 : 0);
const items = D.items.slice().sort((a, b) => order(a) - order(b) || SEV.indexOf(a.sev) - SEV.indexOf(b.sev) || a.unsure - b.unsure || a.path.localeCompare(b.path) || a.line - b.line);
const passes = (f, skip) => Object.entries(FACETS).every(([k, [, get]]) => k === skip || !on[k].size || on[k].has(get(f)))
  && (!query || [f.rule, title(f), f.path, f.msg, f.code, f.cwe && "cwe-" + f.cwe, ...f.aliases].join(" ").toLowerCase().includes(query));

function drawFilters() {
  $("filters").replaceChildren(...Object.entries(FACETS).map(([k, [name, get, labels]]) => {
    const n = {};
    for (const f of items) if (passes(f, k)) n[get(f)] = (n[get(f)] || 0) + 1;
    const keys = Object.keys(labels).filter(v => k === "triage" || items.some(f => get(f) === v));
    return el("fieldset", {}, el("legend", {}, name), keys.map(v => el("label", {},
      el("input", {type: "checkbox", checked: on[k].has(v), onchange: e => { e.target.checked ? on[k].add(v) : on[k].delete(v); draw(); }}),
      el("span", {class: k === "sev" ? "sev " + v : ""}, labels[v]), el("span", {}, String(n[v] || 0)))));
  }));
}

function rowOf(f) {
  const t = note(f), side = t.s !== "open" ? TRIAGE[t.s] : f.state === "blocking" || f.state === "review" ? (f.reach ? REACH[f.reach] : f.unsure ? "Less certain" : "") : STATE[f.state];
  return el("div", {class: "row" + (f === chosen ? " on" : "") + (t.s === "ignored" ? " done" : ""), "data-id": f.id, onclick: e => { if (e.target.type !== "checkbox") open(f); }},
    el("input", {type: "checkbox", checked: picked.has(f), "aria-label": "Select " + f.path, onchange: e => { e.target.checked ? picked.add(f) : picked.delete(f); drawPicked(); }}),
    el("span", {class: "sev " + f.sev}, f.sev[0].toUpperCase() + f.sev.slice(1)),
    el("div", {}, el("a", {class: "file", href: "#" + f.id, onclick: e => e.preventDefault()}, `${f.path}:${f.line}`), el("div", {class: "what"}, f.pkg ? f.msg.slice(f.msg.indexOf(": ") + 2) : $("group").value !== "rule" ? title(f) : f.scanner === "secrets" ? f.msg : f.code || f.msg)),
    el("span", {class: "side"}, side));
}

function drawRows() {
  shown = items.filter(f => passes(f));
  const by = $("group").value, box = $("rows");
  if (!shown.length) {
    box.replaceChildren(el("p", {class: "none"}, items.length ? "Nothing matches these filters. Clear the search or tick more boxes on the left." :
      D.errors.length ? "No findings, but some checks did not finish. See the Checks tab before you trust this." : "No problems found by the checks that ran."));
    return;
  }
  if (!by) { box.replaceChildren(...shown.map(rowOf)); return; }
  const groups = new Map();
  for (const f of shown) { const k = by === "rule" ? title(f) : f.path; groups.has(k) ? groups.get(k).push(f) : groups.set(k, [f]); }
  shown = [...groups].flatMap(([k, fs]) => closed.has(k) ? [] : fs);
  box.replaceChildren(...[...groups].flatMap(([k, fs]) => [
    el("button", {class: "group", "aria-expanded": String(!closed.has(k)), onclick: () => { closed.has(k) ? closed.delete(k) : closed.add(k); drawRows(); }},
      el("span", {}, k), el("span", {}, String(fs.length))), ...(closed.has(k) ? [] : fs.map(rowOf))]));
}

function triageControls(fs, small) {
  const now = fs.length === 1 ? note(fs[0]) : {s: "open"};
  const why = el("select", {"aria-label": "Reason", hidden: now.s !== "ignored"}, REASON.map(r => el("option", {selected: r === now.r}, r)));
  const say = el("input", {type: "text", placeholder: "Note (optional)", value: now.n || "", "aria-label": "Note", hidden: now.s === "open"});
  const store = () => { setNote(fs, {s: what.value, r: what.value === "ignored" ? why.value : null, n: say.value}); };
  const what = el("select", {"aria-label": "Decision", onchange: () => {
    store(); why.hidden = what.value !== "ignored"; say.hidden = what.value === "open"; if (small) picked.clear(); draw(); toast("Marked " + TRIAGE[what.value].toLowerCase());
  }}, small && el("option", {value: "", disabled: true, selected: true}, "Mark as…"), Object.entries(TRIAGE).map(([v, t]) => el("option", {value: v, selected: !small && v === now.s}, t)));
  why.addEventListener("change", store); say.addEventListener("change", store);
  return small ? [what] : [what, why, say];
}
function drawPicked() {
  const fs = [...picked], box = $("picked");
  box.hidden = !fs.length;
  if (fs.length) fill(box, el("span", {}, `${fs.length} selected`), ...triageControls(fs, true),
    el("button", {onclick: () => { copy(waivers(fs), "Waivers copied"); }}, "Copy as waivers"), el("button", {onclick: () => { picked.clear(); draw(); }}, "Clear"));
}
// fnmatch reads [ ] * ? as patterns, so a literal path needs them wrapped
const literal = s => s.replace(/[[*?]/g, "[$&]");
const waivers = fs => {
  const until = new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10), seen = new Set();
  return "waivers:\n" + fs.map(f => { const n = note(f); return `  - {rule: ${JSON.stringify(literal(f.rule))}, path: ${JSON.stringify(literal(f.path))}, reason: ${JSON.stringify([n.r, n.n].filter(Boolean).join(": ") || "say why here")}, expires: ${until}}`; })
    .filter(x => !seen.has(x) && seen.add(x)).join("\n") + "\n";
};

// ---- code ----
const WORDS = /^(?:def|class|return|if|elif|else|for|while|try|except|finally|raise|with|as|import|from|async|await|not|and|or|in|is|lambda|yield|None|True|False|pass|break|continue|const|let|var|function|new|export|default|throw|catch|switch|case|null|true|false|func|package|type|struct|go|defer|range|nil)$/;
const TOKEN = /(#.*|\/\/.*)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|([A-Za-z_]\w*)/g;
function paint(text, path) {
  if (!/\.(py|js|jsx|ts|tsx|mjs|go)$/.test(path)) return [text];
  const out = []; let last = 0;
  for (const m of text.matchAll(TOKEN)) {
    const c = m[1] ? (m[1][0] === "#") === path.endsWith(".py") && "c" : m[2] ? "s" : WORDS.test(m[3]) && "k";
    if (!c) continue;
    if (m.index > last) out.push(text.slice(last, m.index));
    out.push(el("span", {class: c}, m[0])); last = m.index + m[0].length;
  }
  out.push(text.slice(last)); return out;
}
const github = (path, line) => D.link && D.commit ? `${D.link}/blob/${D.commit}/${path.split("/").map(encodeURIComponent).join("/")}#L${line}` : "";

function viewer(path, line, around) {
  const parts = D.files[path];
  const link = github(path, line), box = el("div", {class: "src"});
  const total = parts ? parts.reduce((n, p) => n + p[1].length, 0) : 0;
  let full = false;
  const show = () => {
    if (!parts) { box.replaceChildren(el("p", {class: "none"}, "This file isn't in the report. " + (link ? "Open it on GitHub instead." : "Run the scan again with the code folder to include it."))); return; }
    const rows = []; let before = 0;
    for (const [first, lines] of parts) lines.forEach((t, i) => {
      const n = first + i;
      if (!full && Math.abs(n - line) > around) return;
      if (before && n > before + 1) rows.push(el("tr", {class: "gap"}, el("td", {}, "…"), el("td", {}, "")));
      rows.push(el("tr", {class: n === line ? "hit" : ""}, el("td", {}, String(n)), el("td", {}, paint(t, path)))); before = n;
    });
    box.className = "src" + (full ? "" : " small");
    box.replaceChildren(el("table", {}, el("tbody", {}, rows)));
    if (full) { const hit = box.querySelector(".hit"); if (hit) box.scrollTop = hit.offsetTop - box.clientHeight / 2; }
  };
  const more = total > around * 2 + 1 && el("button", {onclick: () => { full = !full; show(); more.textContent = full ? "Show less" : more.dataset.t; }}, parts.length > 1 ? "Show more of the file" : "Show the whole file");
  if (more) more.dataset.t = more.textContent;
  show();
  return el("div", {}, el("div", {class: "file-head"}, el("code", {}, `${path}:${line}`), el("span", {class: "acts"}, more, link && el("a", {href: link, target: "_blank", rel: "noopener noreferrer"}, "Open on GitHub"))), box);
}

// ---- one finding ----
function open(f, quiet) {
  chosen = f;
  for (const r of document.querySelectorAll(".row")) r.classList.toggle("on", r.dataset.id === f.id);
  history.replaceState(null, "", "#" + f.id);
  drawDetail();
  $("detail").scrollTop = 0;
  if (!quiet && innerWidth <= 760) $("detail").scrollIntoView();
}
function drawDetail() {
  const f = chosen, box = $("detail");
  if (!f) { box.replaceChildren(el("p", {class: "none"}, items.length ? "Pick a finding to see the code. J and K move through the list, / searches." : "")); return; }
  const g = f.guide && D.guides[f.guide];
  const facts = [STATE[f.state], "found by " + SCANNER[f.scanner], f.cwe && "CWE-" + f.cwe, f.unsure && "less certain: the value passes through code scgate can't see"].filter(Boolean).join(", ");
  fill(box,
    el("h2", {}, el("span", {class: "sev " + f.sev}, f.sev[0].toUpperCase() + f.sev.slice(1) + " "), title(f)),
    el("p", {class: "facts"}, facts), el("p", {class: "msg"}, f.msg),
    el("div", {class: "triage"}, triageControls([f])),
    f.steps.length ? [el("h3", {}, "How the value gets there"), el("ol", {class: "trail"}, f.steps.map((s, i) => el("li", {},
      el("div", {class: "step"}, el("span", {}, s.label)), viewer(s.path, s.line, i === f.steps.length - 1 ? 6 : 1))))]
      : [el("h3", {}, "Where it is"), viewer(f.path, f.line, 7)],
    f.trace.length > 0 && [el("h3", {}, "How your code reaches it"), el("pre", {class: "plain"}, f.trace.join("\n"))],
    f.pkg && el("p", {class: "msg"}, f.fixed ? `Fixed in ${f.fixed}. You have ${f.ver}.` : `No fixed version is listed. You have ${f.ver}.`),
    g && [el("h3", {}, "Why it matters"), el("p", {class: "prose"}, g.why), el("h3", {}, "How to fix it"), el("p", {class: "prose"}, g.fix),
      g.good && el("div", {class: "pair"}, g.bad && el("div", {}, "Risky", el("pre", {}, g.bad)), el("div", {}, "Safer", el("pre", {}, g.good)))],
    el("h3", {}, "Share or silence"),
    el("div", {class: "acts"}, el("button", {onclick: () => copy(asIssue(f), "Issue text copied")}, "Copy as issue"),
      el("button", {onclick: () => copy(waivers([f]), "Waiver copied")}, "Copy waiver"),
      f.cwe && el("a", {href: `https://cwe.mitre.org/data/definitions/${f.cwe}.html`, target: "_blank", rel: "noopener noreferrer"}, "Read about CWE-" + f.cwe)),
    el("p", {class: "facts"}, "A waiver goes in .scgate.yml. It covers this rule in this whole file and ends after 90 days."));
}
const asIssue = f => [`**${title(f)}** (${f.sev})`, "", f.msg, "", `Where: \`${f.path}:${f.line}\` ${github(f.path, f.line)}`, ...f.steps.map((s, i) => `${i + 1}. ${s.label}: \`${s.path}:${s.line}\``), f.guide ? "\n" + D.guides[f.guide].fix : ""].join("\n");

// ---- packages and checks ----
const newest = vs => vs.filter(Boolean).sort((a, b) => a.localeCompare(b, "en", {numeric: true})).pop();
function drawPackages() {
  const by = new Map();
  for (const f of items.filter(f => f.pkg && f.state !== "fixed")) { const k = f.pkg + " " + f.ver; by.has(k) ? by.get(k).push(f) : by.set(k, [f]); }
  $("n-packages").textContent = by.size;
  const rank = ["reachable", "possible", "unknown", "not_reachable"];
  const rows = [...by.values()].map(fs => ({fs, r: Math.min(...fs.map(f => rank.indexOf(f.reach)))})).sort((a, b) => a.r - b.r || SEV.indexOf(a.fs[0].sev) - SEV.indexOf(b.fs[0].sev));
  fill($("packages"), el("h2", {}, "Packages to upgrade"), el("p", {}, by.size ? "Sorted by whether your code calls the affected part, then by severity. One upgrade can close several advisories." :
    "deps" in D.scanners || !Object.keys(D.scanners).length ? "No package with a known problem was found." : "Packages were not checked in this scan. See the Checks tab."),
  by.size > 0 && el("div", {class: "scroll"}, el("table", {class: "grid"}, el("thead", {}, el("tr", {}, ["Package", "You have", "Upgrade to", "Worst", "Is it called?", "Advisories"].map(t => el("th", {}, t)))),
    el("tbody", {}, rows.map(({fs, r}) => el("tr", {}, el("td", {}, fs[0].pkg), el("td", {}, fs[0].ver), el("td", {}, newest(fs.map(f => f.fixed)) || "No fix yet"),
      el("td", {class: "sev " + fs[0].sev}, fs[0].sev), el("td", {}, REACH[rank[r]]),
      el("td", {}, fs.flatMap((f, i) => [i ? ", " : "", el("a", {href: "#" + f.id, onclick: e => { e.preventDefault(); on.state.add(f.state); tab("findings"); draw(); open(f); }}, f.rule)]))))))));
}
function drawChecks() {
  const failed = D.errors.map(e => { const i = e.indexOf(": "); return [e.slice(0, i), e.slice(i + 2)]; });
  const ran = Object.entries(D.scanners);
  $("n-checks").textContent = D.errors.length ? D.errors.length + " failed" : "";
  fill($("checks"), el("h2", {}, "What ran"), el("p", {}, "A check that did not finish is a failure, not a pass. Findings are this tool's opinion until someone confirms them."),
    el("div", {class: "scroll"}, el("table", {class: "grid"}, el("thead", {}, el("tr", {}, el("th", {}, "Check"), el("th", {}, "Result"), el("th", {class: "num"}, "Found"))),
      el("tbody", {}, ran.map(([k, n]) => el("tr", {}, el("td", {}, SCANNER[k] || k), el("td", {class: "good"}, "Finished"), el("td", {class: "num"}, String(n)))),
        failed.map(([k, why]) => el("tr", {}, el("td", {}, SCANNER[k] || k), el("td", {class: "bad"}, "Did not finish: " + why), el("td", {class: "num"}, "")))))),
    el("h2", {}, "Findings by status"),
    el("table", {class: "grid"}, el("thead", {}, el("tr", {}, el("th", {}, "Status"), SEV.map(s => el("th", {class: "num"}, s[0].toUpperCase() + s.slice(1))))),
      el("tbody", {}, Object.entries(STATE).filter(([k]) => items.some(f => f.state === k)).map(([k, t]) => el("tr", {}, el("td", {}, t), SEV.map(s => el("td", {class: "num"}, String(items.filter(f => f.state === k && f.sev === s).length))))))));
}
function tab(name) {
  for (const b of document.querySelectorAll("[data-tab]")) b.dataset.tab === name ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current");
  for (const id of ["findings", "packages", "checks"]) $(id).hidden = id !== name;
}
function draw() { drawFilters(); drawRows(); drawPicked(); drawDetail(); }

// ---- start ----
document.title = (D.repo || "scan") + " - scgate";
$("repo").textContent = D.repo || "Scan report";
$("meta").textContent = [D.commit && "Commit " + D.commit.slice(0, 7), "scanned " + D.when].filter(Boolean).join(", ");
const blocks = items.filter(f => f.state === "blocking").length;
$("verdict").textContent = D.errors.length ? "Incomplete: " + D.errors.length + (D.errors.length === 1 ? " check" : " checks") + " did not finish" : D.passed ? "Passed" : D.compared ? `Blocked by ${blocks}` : `${blocks} would block a merge`;
$("verdict").className = D.passed ? "good" : "bad";
$("n-findings").textContent = items.filter(f => f.state === "blocking" || f.state === "review").length;
for (const b of document.querySelectorAll("[data-tab]")) b.addEventListener("click", () => tab(b.dataset.tab));
$("q").addEventListener("input", e => { query = e.target.value.trim().toLowerCase(); drawFilters(); drawRows(); });
$("group").addEventListener("change", drawRows);
$("toggle-filters").addEventListener("click", () => $("findings").classList.toggle("filters"));
$("csv").addEventListener("click", () => {
  // a leading = + - @ would run as a formula in a spreadsheet
  const cell = v => { let s = String(v ?? ""); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replaceAll('"', '""') + '"'; };
  const rows = items.filter(f => passes(f)).map(f => [f.sev, title(f), f.rule, f.path, f.line, STATE[f.state], f.reach, f.cwe && "CWE-" + f.cwe, TRIAGE[note(f).s], note(f).r, note(f).n, f.msg]);
  save("scgate-findings.csv", [["Severity", "Problem", "Rule", "File", "Line", "Status", "Reach", "CWE", "Decision", "Reason", "Note", "Message"], ...rows].map(r => r.map(cell).join(",")).join("\r\n"), "text/csv");
});
addEventListener("keydown", e => {
  if (e.ctrlKey || e.metaKey || e.altKey || /INPUT|SELECT|TEXTAREA/.test(e.target.tagName) || $("findings").hidden) return;
  if (e.key === "/") { e.preventDefault(); $("q").focus(); }
  const step = {j: 1, k: -1}[e.key];
  if (step && shown.length) { const f = shown[Math.min(Math.max(shown.indexOf(chosen) + step, 0), shown.length - 1)]; open(f, true); document.querySelector(".row.on")?.scrollIntoView({block: "nearest"}); }
});
drawPackages(); drawChecks();
const linked = items.find(f => "#" + f.id === location.hash);
if (linked) on.state.add(linked.state);
draw();
if (linked || (shown.length && innerWidth > 760)) open(linked || shown[0], true);

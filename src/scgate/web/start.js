"use strict";
const $ = id => document.getElementById(id);
const STEP = {download: "Downloading the code", semgrep: "Checking code rules", flow: "Following request data through the code", bandit: "Running Bandit", authz: "Comparing login checks",
  secrets: "Looking for credentials", iac: "Checking server setup files", deps: "Checking packages. The first time can take a few minutes", report: "Writing the dashboard"};
const cell = (tag, ...kids) => { const n = document.createElement(tag); n.append(...kids); return n; };
const say = (text, bad) => { $("progress").textContent = text; $("progress").className = bad ? "bad" : ""; };

async function past() {
  const list = await (await fetch("/api/past")).json();
  if (!list.length) { $("past").textContent = "None yet. Your first scan will show up here."; return; }
  const table = cell("table", cell("thead", cell("tr", ...["Repository", "Commit", "Would block", "To review", "Checks"].map(t => cell("th", t)))),
    cell("tbody", ...list.map(r => { const a = cell("a", r.repo); a.href = "/report/" + r.id;
      return cell("tr", cell("td", a), cell("td", r.commit), cell("td", String(r.block)), cell("td", String(r.review)), cell("td", r.failed ? r.failed + " did not finish" : "All finished")); })));
  table.className = "grid"; $("past").replaceChildren(table);
}
async function watch(id) {
  const began = Date.now();
  for (;;) {
    const job = await (await fetch("/api/scan/" + id)).json();
    if (job.error) throw new Error(job.error);
    if (job.done) { location.href = "/report/" + id; return; }
    say(`${STEP[job.step] || job.step}… ${Math.round((Date.now() - began) / 1000)}s`);
    await new Promise(r => setTimeout(r, 700));
  }
}
$("form").addEventListener("submit", async e => {
  e.preventDefault(); $("go").disabled = true; say("Starting");
  try {
    const r = await fetch("/api/scan", {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({link: $("link").value})});
    const job = await r.json();
    if (!r.ok) throw new Error(job.error);
    await watch(job.id);
  } catch (err) { say(err.message, true); }
  $("go").disabled = false;
});
past();

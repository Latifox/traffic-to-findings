import { checkReport, parseEvidence, redact } from "./engine.mjs";
import { CHECK_COUNT, draft, parseMarkdown, scan } from "./scan.mjs";
import { HAR } from "./data.mjs";

const $ = (id) => document.getElementById(id);
/** Text only: captured traffic is untrusted, so nothing here ever becomes HTML. */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k in node ? (node[k] = v) : node.setAttribute(k, v);
  node.append(...children.filter((c) => c != null));
  return node;
}
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const SURE = { shown: "Shown in the traffic", test: "Needs a test" };
const LABEL = { supported: "Backed by traffic", contradicted: "Traffic says otherwise", unsupported: "No proof found", judgement: "A person has to judge this", unchecked: "Not checked" };
let evidence = [], findings = [], scope = [], at = 0;

/** Backticks become code, everything else stays text. */
const rich = (t) => redact(t).split(/(`[^`]+`)/).map((p) => (/^`.+`$/.test(p) ? el("code", {}, p.slice(1, -1)) : p));
function marked(text, needles) {
  let parts = [redact(text)];
  for (const n of needles.map(redact).filter((x) => x.length > 2)) parts = parts.flatMap((p) => { if (typeof p !== "string") return [p]; const i = p.indexOf(n); return i < 0 ? [p] : [p.slice(0, i), el("mark", {}, n), p.slice(i + n.length)]; });
  return parts;
}

/** A waveform: answers go up from the line, requests go down, both on a log scale. */
function drawWire() {
  const lit = new Set(findings[at]?.evidence), size = (t) => Math.log2(t.length + 1);
  const scale = (side) => { const all = evidence.map((e) => size(e[side])), low = Math.min(...all), span = Math.max(...all) - low || 1; return (e) => 0.18 + (0.82 * (size(e[side]) - low)) / span; };
  const up = scale("response"), down = scale("request");
  $("wire").replaceChildren(...evidence.slice(0, 400).map((e) => {
    const a = el("i", { className: "up" }), q = el("i", { className: "down" }), owner = findings.findIndex((f) => f.evidence.includes(e.id));
    const b = el("button", { type: "button", className: lit.has(e.id) ? "lit" : "", title: redact(`${e.method} ${e.host}${e.path}`) }, el("span", { className: "code" }, String(e.status || "–")), a, q, el("small", {}, e.method));
    a.style.height = `${8 * up(e)}rem`; q.style.height = `${4 * down(e)}rem`;
    b.setAttribute("aria-label", redact(`${e.id}, ${e.method} ${e.path}, status ${e.status}. ${owner < 0 ? "No finding" : findings[owner].title}`));
    b.onclick = () => { if (owner >= 0) pick(owner); };
    return el("li", {}, b);
  }));
}
function drawFindings() {
  $("findings").replaceChildren(...findings.map((f, i) => {
    const b = el("button", { type: "button" }, el("span", { className: `sev ${f.severity}` }, f.severity), el("b", {}, f.title), el("small", {}, `${SURE[f.sure]}, ${f.evidence.join(" and ")}`));
    b.setAttribute("aria-pressed", String(i === at)); b.onclick = () => pick(i, true); return el("li", {}, b);
  }));
}
function drawDetail() {
  const f = findings[at];
  if (!f) return $("detail").replaceChildren(el("h2", {}, "None of the checks found anything"), el("p", {}, "That only covers what was captured. Capture more of the application, with two different accounts if you can, and open it again."));
  const claims = checkReport(parseMarkdown(draft([f], scope)), evidence)[0].claims;
  const spans = (e, side) => claims.filter((c) => c.evidence.includes(e.id) && c.span?.side === side).map((c) => c.span.text);
  $("detail").replaceChildren(
    el("h2", {}, f.title), el("p", {}, `${f.severity}, CVSS ${f.score.toFixed(1)}. CWE-${f.cwe}.`), el("p", { className: "text" }, ...rich(f.text)),
    el("p", { className: "next" }, `${f.sure === "test" ? "Test this next: " : "Look further: "}${f.next}`),
    ...f.evidence.map((id) => evidence.find((e) => e.id === id)).flatMap((e) => [el("h3", {}, `${e.id}, request and answer`),
      el("div", { className: "flow" }, el("pre", { tabIndex: 0 }, ...marked(e.request.slice(0, 3000), spans(e, "request"))), el("pre", { tabIndex: 0 }, ...marked(e.response.slice(0, 3000), spans(e, "response"))))]),
  );
}
function pick(i, focus) { at = i; drawWire(); drawFindings(); drawDetail(); if (focus) $("findings").querySelectorAll("button")[i].focus(); }

function drawReport() {
  let results;
  try { results = checkReport(parseMarkdown($("text").value), evidence); } catch (e) { $("tally").textContent = e.message; return $("claims").replaceChildren(); }
  const all = results.flatMap(({ finding, claims }) => claims.map((c) => ({ ...c, finding: finding.title }))), bad = all.filter((c) => c.verdict === "contradicted" || c.verdict === "unsupported");
  $("tally").textContent = bad.length ? `${plural(bad.length, "claim")} of ${all.length} not backed by the traffic` : `All ${all.length} claims are backed or waiting for a person`;
  if (!bad.length && all.every((c) => c.verdict === "supported")) $("tally").textContent = `All ${all.length} claims are backed by the traffic`;
  const rank = { contradicted: 0, unsupported: 0, judgement: 1, unchecked: 2, supported: 3 };
  $("claims").replaceChildren(...all.sort((a, b) => rank[a.verdict] - rank[b.verdict]).map((c) => el("div", { className: `claim ${c.verdict}` }, el("code", {}, redact(c.text)), el("small", {}, redact(`${LABEL[c.verdict]}. ${c.why}. In “${c.finding}”.`)))));
}
const redraft = () => { $("text").value = draft(findings, scope); drawReport(); };

function load(text) {
  const next = parseEvidence(text);
  evidence = next; findings = scan(evidence); at = 0; scope = [...new Set(evidence.map((e) => e.host))]; $("error").textContent = "";
  $("headline").textContent = `${plural(evidence.length, "request")}, ${plural(findings.length, "draft finding")}.`;
  pick(0); redraft();
}
$("file").onchange = async (ev) => { const f = ev.target.files[0]; if (!f) return; try { if (f.size > 5e7) throw new Error("This file is larger than 50 MB."); load(await f.text()); } catch (e) { $("error").textContent = e instanceof SyntaxError ? "This file is not valid JSON." : e.message; } ev.target.value = ""; };
let timer; $("text").oninput = () => { clearTimeout(timer); timer = setTimeout(drawReport, 200); };
$("redraft").onclick = redraft;
$("save").onclick = () => { const url = URL.createObjectURL(new Blob([redact($("text").value)], { type: "text/markdown" })); el("a", { href: url, download: "draft-report.md" }).click(); setTimeout(() => URL.revokeObjectURL(url), 1000); };
$("count").textContent = CHECK_COUNT;
load(HAR);

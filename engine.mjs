// Checks the concrete claims in a pentest report against captured HTTP traffic.
// Deterministic on purpose: the same report and evidence always give the same verdicts.

const METHODS = "GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS";
const FIELDS = ["title", "desc", "poc", "ref"];
export const MAX_BODY = 1_000_000;

/* ---------- evidence ---------- */

const SENSITIVE_HEADER = /^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token)\s*:\s*)(.+)$/gim;
const SENSITIVE_VALUE = /((?:"|\b)(?:password|passwd|pwd|secret|token|access_token|refresh_token|api_?key|client_secret)"?\s*[=:]\s*"?)([^"&\s,}]{3,})/gi;
const JWT = /\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*/g;
export const redact = (s) => s.replace(SENSITIVE_HEADER, "$1[redacted]").replace(SENSITIVE_VALUE, "$1[redacted]").replace(JWT, "[redacted token]");

const headersText = (list) => (list ?? []).map((h) => `${h.name}: ${h.value}`).join("\n");

function exchange(id, method, url, status, reqHead, reqBody, resHead, resBody) {
  const u = new URL(url);
  const request = `${method} ${u.pathname}${u.search} HTTP/1.1\n${reqHead}${reqBody ? `\n\n${reqBody}` : ""}`.slice(0, MAX_BODY);
  const response = `HTTP/1.1 ${status}\n${resHead}${resBody ? `\n\n${resBody}` : ""}`.slice(0, MAX_BODY);
  return { id, method, host: u.hostname.toLowerCase(), path: u.pathname, search: u.search, status: Number(status) || 0, request, response, credentialed: /^(authorization|cookie|x-api-key|x-auth-token)\s*:/im.test(reqHead) };
}

export function parseHar(text) {
  const entries = JSON.parse(text)?.log?.entries;
  if (!Array.isArray(entries)) throw new Error("This JSON has no log.entries, so it is not a HAR file.");
  return entries.flatMap((e, i) => {
    try {
      const body = e.response?.content ?? {};
      const resBody = body.encoding === "base64" ? decode64(body.text) : body.text ?? "";
      return [exchange(`E${i + 1}`, e.request.method.toUpperCase(), e.request.url, e.response.status, headersText(e.request.headers), e.request.postData?.text ?? "", headersText(e.response.headers), resBody)];
    } catch { return []; }
  });
}
function decode64(s) {
  try { return new TextDecoder().decode(Uint8Array.from(atob(s ?? ""), (c) => c.charCodeAt(0))); } catch { return ""; }
}

/** Raw HTTP: a request followed by its response, pairs repeated. */
export function parseRaw(text) {
  const start = new RegExp(`^(?:${METHODS}) \\S+ HTTP/\\d`, "gm");
  const at = [...text.replace(/\r\n/g, "\n").matchAll(start)].map((m) => m.index);
  const clean = text.replace(/\r\n/g, "\n");
  return at.flatMap((from, i) => {
    const block = clean.slice(from, at[i + 1]);
    const split = block.search(/^HTTP\/\d(?:\.\d)? \d{3}/m);
    const req = (split < 0 ? block : block.slice(0, split)).trimEnd();
    const res = split < 0 ? "" : block.slice(split).trimEnd();
    const [head, ...body] = req.split("\n\n");
    const [line, ...headers] = head.split("\n");
    const [method, target] = line.split(" ");
    const host = /^host:\s*(\S+)/im.exec(head)?.[1] ?? "unknown.invalid";
    const [resHead = "", ...resBody] = res.split("\n\n");
    try {
      return [exchange(`E${i + 1}`, method, target.startsWith("http") ? target : `https://${host}${target}`, /^HTTP\/\S+ (\d{3})/.exec(resHead)?.[1] ?? 0, headers.join("\n"), body.join("\n\n"), resHead.split("\n").slice(1).join("\n"), resBody.join("\n\n"))];
    } catch { return []; }
  });
}

export function parseEvidence(text) {
  const list = text.trimStart().startsWith("{") ? parseHar(text) : parseRaw(text);
  if (!list.length) throw new Error("No HTTP requests found. Paste a HAR file, or raw requests that start with a line like GET /path HTTP/1.1.");
  return list;
}

export async function fingerprint(e) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${e.request}\n\n${e.response}`));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/* ---------- report ---------- */

export function parseReport(text) {
  const data = typeof text === "string" ? JSON.parse(text) : text;
  if (data?.encrypted_data) throw new Error("This report is encrypted. Export it as plain JSON first.");
  const vulns = Array.isArray(data) ? data : data?.report_vulns;
  if (!Array.isArray(vulns) || !vulns.length) throw new Error('No findings found. Expected a "report_vulns" list.');
  return { raw: data, name: data.report_name ?? "Untitled report", scope: String(data.report_scope ?? ""), findings: vulns.map((v) => ({ ...v, text: Object.fromEntries(FIELDS.map((f) => [f, typeof v[f] === "string" ? v[f] : ""])) })) };
}

const HOST = /(\*\.)?\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b/gi;
export function scopeHosts(scope) {
  return [...new Set((scope.match(HOST) ?? []).map((h) => h.toLowerCase()))];
}
const inScope = (host, hosts) => hosts.some((h) => (h.startsWith("*.") ? host.endsWith(h.slice(1)) : host === h));

/* ---------- CVSS 3.1 base score, from the FIRST specification ---------- */

const W = { AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 }, UI: { N: 0.85, R: 0.62 }, CIA: { H: 0.56, L: 0.22, N: 0 }, PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } } };
const roundUp = (x) => { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };
export function parseVector(v) {
  const m = /^CVSS:3\.[01]\/(.+)$/.exec((v ?? "").trim());
  return m ? Object.fromEntries(m[1].split("/").map((p) => p.split(":"))) : null;
}
export function baseScore(v) {
  const c = parseVector(v);
  if (!c || !["U", "C"].includes(c.S)) return null;
  const iss = 1 - (1 - W.CIA[c.C]) * (1 - W.CIA[c.I]) * (1 - W.CIA[c.A]);
  const impact = c.S === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  const sum = impact + 8.22 * W.AV[c.AV] * W.AC[c.AC] * W.PR[c.S][c.PR] * W.UI[c.UI];
  if (Number.isNaN(sum)) return null;
  return impact <= 0 ? 0 : roundUp(Math.min(c.S === "U" ? sum : 1.08 * sum, 10));
}
export const rating = (s) => (s === 0 ? "Info" : s < 4 ? "Low" : s < 7 ? "Medium" : s < 9 ? "High" : "Critical");

/* ---------- claims ---------- */

const PATTERNS = [
  ["request", new RegExp(`\\b(${METHODS})\\s+((?:https?:\\/\\/[^\\s\`"'<>]+)|\\/[^\\s\`"'<>]*)`, "g")],
  ["request", /\bcurl\b[^\n]*?(https?:\/\/[^\s'"`]+)[^\n`]*/g],
  ["status", /\b(?:HTTP(?:\/\d(?:\.\d)?)?|status(?:\s+code)?(?:\s+of)?|return(?:s|ed)?|respon(?:ds|ded)(?:\s+with)?|answer(?:s|ed)(?:\s+with)?)[\s:]+(?:an?\s+)?(?:HTTP\s+)?([1-5]\d\d)\b/gi],
  ["param", /`([\w.[\]-]+)`\s+(?:query\s+|body\s+|request\s+)?(?:parameter|field|header|cookie)\b|\b(?:parameter|field|header|cookie)\s+`([\w.[\]-]+)`/gi],
  ["cve", /\bCVE-\d+-\d+\b/gi],
  ["quote", /`(?!https?:\/\/\S+`)([^`\n]{4,})`/g],
  ["url", /https?:\/\/[^\s`"'<>]+/g],
  ["impact", /\b(?:could|may|might|potentially|possibly|would)\b[^.\n]*\b(?:lead|allow|result|enable|compromise|execut|escalat|access|expose|leak)\w*[^.\n]*/gi],
];
const trimUrl = (s) => s.replace(/[.,;:!?)\]*]+$/, "").replace(/^([^{]*)\}+$/, "$1");
const hostOf = (url) => { try { return new URL(url).hostname.toLowerCase(); } catch { return null; } };

export function extractClaims(finding) {
  const claims = [];
  for (const field of FIELDS) {
    const text = finding.text[field];
    const taken = [];
    const add = (type, start, end, data) => {
      if (taken.some(([a, b]) => start < b && end > a)) return;
      taken.push([start, end]);
      claims.push({ type, field, start, end, text: text.slice(start, end), ...data });
    };
    // Reference links point at other people's sites, so only CVE numbers are read there.
    for (const [type, re] of PATTERNS) {
      if (field === "ref" && type !== "cve") continue;
      for (const m of text.matchAll(re)) {
        if (type === "request") {
          const curl = m[0].startsWith("curl");
          const target = trimUrl(curl ? m[1] : m[2]);
          const method = curl ? /\s(?:-X|--request)[\s=]*([A-Z]+)/.exec(m[0])?.[1] ?? (/\s(?:-d|--data\S*|-F|--form)\b/.test(m[0]) ? "POST" : "GET") : m[1];
          const start = curl ? m.index + m[0].indexOf(m[1]) : m.index;
          add("request", start, curl ? start + target.length : m.index + m[0].lastIndexOf(m[2]) + target.length, { method, target });
        } else if (type === "url") { const t = trimUrl(m[0]); add("url", m.index, m.index + t.length, { target: t }); }
        else if (type === "status") add("status", m.index, m.index + m[0].length, { status: Number(m[1]) });
        else if (type === "param") add("param", m.index, m.index + m[0].length, { name: m[1] ?? m[2] });
        else if (type === "quote") add("quote", m.index, m.index + m[0].length, { quote: m[1] });
        else add(type, m.index, m.index + m[0].length, {});
      }
    }
    // Lines inside fenced blocks are presented as captured traffic, so each one has to be there.
    for (const block of text.matchAll(/```[^\n]*\n([\s\S]*?)```/g)) {
      let at = block.index + block[0].indexOf("\n") + 1;
      for (const line of block[1].split("\n")) {
        const quote = line.trim();
        const start = at + line.indexOf(quote);
        if (quote.length >= 4) add("quote", start, start + quote.length, { quote });
        at += line.length + 1;
      }
    }
  }
  const order = (c) => FIELDS.indexOf(c.field) * 1e9 + c.start;
  return claims.sort((a, b) => order(a) - order(b));
}

/* ---------- checking ---------- */

const squash = (s) => s.replace(/\s+/g, " ").trim();
const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };

function locate(target, method, evidence) {
  const absolute = /^https?:/i.test(target);
  let u;
  try { u = new URL(target, "https://placeholder.invalid"); } catch { return { exact: [], samePath: [], otherMethod: [] }; }
  const want = safeDecode(u.pathname).split("/");
  // "/orders/{id}" stands for any order, as it does in API documentation.
  const samePathAs = (path) => { const have = safeDecode(path).split("/"); return have.length === want.length && want.every((w, i) => w === have[i] || (/^\{[^}]+\}$/.test(w) && have[i])); };
  const onPath = evidence.filter((e) => samePathAs(e.path) && (!absolute || e.host === u.hostname.toLowerCase()));
  const sameQuery = onPath.filter((e) => { const q = new URLSearchParams(e.search); return [...u.searchParams].every(([k, v]) => q.getAll(k).includes(v)); });
  return { exact: sameQuery.filter((e) => !method || e.method === method), samePath: onPath, otherMethod: sameQuery.filter((e) => method && e.method !== method) };
}
function findQuote(quote, evidence) {
  // Authors shorten long quotes with "...", so each remaining part has to appear, in order.
  const parts = squash(quote).split(/\s?(?:\.{3}|…)\s?/).filter((p) => p.length >= 4);
  if (!parts.length) return null;
  const inOrder = (text) => { let at = 0; return parts.every((p) => { const i = text.indexOf(p, at); at = i + p.length; return i >= 0; }); };
  for (const e of evidence) for (const side of ["response", "request"]) if (inOrder(squash(e[side]))) return { e, side };
  return null;
}

const verdict = (c, v, why, evidence = [], span = null) => Object.assign(c, { verdict: v, why, evidence: evidence.map((e) => e.id), span });

/** verdicts: supported | contradicted | unsupported | judgement | unchecked */
export function checkFinding(finding, evidence, scope) {
  const claims = extractClaims(finding);
  const matched = new Map();
  let last = null, field = null;

  for (const c of claims) {
    if (c.field !== field) { field = c.field; last = null; }
    if (c.type === "request" || c.type === "url") {
      const { exact, samePath, otherMethod } = locate(c.target, c.method, evidence);
      last = exact;
      exact.forEach((e) => matched.set(e.id, e));
      if (exact.length) verdict(c, "supported", `Captured in ${exact.map((e) => e.id).join(", ")}`, exact);
      else if (otherMethod.length) verdict(c, "contradicted", `Captured as ${[...new Set(otherMethod.map((e) => e.method))].join(", ")}, not ${c.method}`, otherMethod);
      else if (samePath.length) verdict(c, "unsupported", "The path was captured, but never with these parameters", samePath);
      else verdict(c, "unsupported", "No captured request goes to this address");
    } else if (c.type === "status") c.bound = last;
  }
  const own = [...matched.values()];
  for (const c of claims) {
    if (c.type === "status") {
      const pool = c.bound ?? own;
      const ok = pool.filter((e) => e.status === c.status);
      if (ok.length) verdict(c, "supported", `${ok[0].id} returned ${c.status}`, ok, { side: "response", text: String(c.status) });
      else if (pool.length) verdict(c, "contradicted", `The captured response was ${[...new Set(pool.map((e) => e.status || "missing"))].join(", ")}`, pool, { side: "response", text: String(pool[0].status) });
      else verdict(c, "unsupported", "No captured request backs this status code");
      delete c.bound;
    } else if (c.type === "param") {
      const re = new RegExp(`(^|[?&"'\\s;{,])${c.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["']?\\s*[=:]`, "im");
      const hit = own.find((e) => re.test(e.request) || re.test(e.response));
      if (hit) verdict(c, "supported", `Present in ${hit.id}`, [hit], { side: re.test(hit.request) ? "request" : "response", text: c.name });
      else verdict(c, "unsupported", own.length ? "Not present in the requests this finding refers to" : "This finding has no captured request to check it against", own);
    } else if (c.type === "quote") {
      const hit = findQuote(c.quote, own);
      const elsewhere = hit ? null : findQuote(c.quote, evidence);
      if (hit) verdict(c, "supported", `Found in the ${hit.side} of ${hit.e.id}`, [hit.e], { side: hit.side, text: c.quote });
      else if (elsewhere) verdict(c, "unsupported", `Only found in ${elsewhere.e.id}, which this finding does not refer to`, [elsewhere.e], { side: elsewhere.side, text: c.quote });
      else verdict(c, "unsupported", "This text does not appear in any captured traffic");
    } else if (c.type === "cve") {
      const year = Number(c.text.split("-")[1]);
      if (!/^CVE-\d{4}-\d{4,}$/i.test(c.text) || year < 1999) verdict(c, "contradicted", "Not a valid CVE number");
      else verdict(c, "unchecked", "The format is valid. Look it up: this tool works offline");
    } else if (c.type === "impact") verdict(c, "judgement", "A possible impact, not an observed one. A person has to judge it");
  }

  const extra = [];
  const note = (type, text, v, why, ev = []) => extra.push(verdict({ type, field: null, text }, v, why, ev));
  const hosts = new Set(claims.filter((c) => /^https?:/i.test(c.target ?? "")).map((c) => hostOf(c.target)).filter(Boolean).concat(own.map((e) => e.host)));
  for (const h of hosts) {
    if (!scope.length) note("scope", h, "unchecked", "The report lists no hosts in its scope");
    else if (inScope(h, scope)) note("scope", h, "supported", "Listed in the report's scope");
    else note("scope", h, "contradicted", "Not listed in the report's scope");
  }
  const vector = finding.cvss_vector, stated = finding.cvss === "" || finding.cvss == null ? null : Number(finding.cvss);
  if (vector) {
    const score = baseScore(vector);
    if (score === null) note("cvss", vector, "unchecked", "Only CVSS 3.0 and 3.1 base vectors are checked");
    else {
      if (stated !== null) note("cvss", `Score ${finding.cvss}`, score === stated ? "supported" : "contradicted", `The vector works out to ${score.toFixed(1)}`);
      if (parseVector(vector).PR === "N" && own.length && own.every((e) => e.credentialed)) note("cvss", "No privileges required", "unsupported", "Every captured request for this finding carried credentials", own);
    }
  }
  const score = stated ?? (vector ? baseScore(vector) : null);
  if (finding.severity && score !== null && !Number.isNaN(score)) note("severity", finding.severity, rating(score) === finding.severity ? "supported" : "contradicted", `${score.toFixed(1)} is rated ${rating(score)}`);
  if (!own.length) note("evidence", "Captured traffic", "unsupported", "None of the captured traffic is tied to this finding");
  return [...claims, ...extra].map((c, i) => ({ ...c, id: i }));
}

export const needsReview = (c) => ["contradicted", "unsupported", "judgement"].includes(c.verdict);
export const isFlagged = (c) => c.verdict === "contradicted" || c.verdict === "unsupported";

export function checkReport(report, evidence) {
  const scope = scopeHosts(report.scope);
  return report.findings.map((finding) => ({ finding, claims: checkFinding(finding, evidence, scope) }));
}

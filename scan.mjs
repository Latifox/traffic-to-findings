// Reads captured HTTP traffic and drafts findings from it. Passive: it sends nothing.
import { baseScore, rating, redact } from "./engine.mjs";

const header = (e, side, name) => new RegExp(`^${name}:[ \\t]*(.*)$`, "im").exec(e[side].split("\n\n")[0])?.[1]?.trim() ?? null;
const body = (e, side) => e[side].split("\n\n").slice(1).join("\n\n");
const params = (e) => [...new URLSearchParams(e.search)];
const json = (t) => { try { return JSON.parse(t); } catch { return null; } };
const ok = (e) => e.status >= 200 && e.status < 300;
const host = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch { return null; } };
const who = (e) => header(e, "request", "authorization") ?? header(e, "request", "cookie") ?? header(e, "request", "x-api-key");
const ID = /^(\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{24})$/i;
const shape = (e) => `${e.method} ${e.host}${e.path.split("/").map((p) => (ID.test(p) ? "{id}" : p)).join("/")}`;
const group = (list, key) => { const m = new Map(); for (const x of list) { const k = key(x); if (k != null) m.set(k, [...(m.get(k) ?? []), x]); } return [...m.values()]; };
const SECRET_PARAM = /^(access_?token|token|api_?key|password|passwd|secret|session(id)?|jwt)$/i;
/** The address as it goes into a report: parameters that carry a secret are left out. */
const ref = (e) => { const q = e.search.slice(1).split("&").filter((p) => p && !SECRET_PARAM.test(p.split("=")[0])).join("&"); return `\`${e.method} https://${e.host}${e.path}${q && `?${q}`}\``; };
const quote = (s, max = 90) => "`" + redact(s).replace(/`/g, "'").split("\n")[0].trim().slice(0, max) + "`";
const first = (re, s) => re.exec(s)?.[0] ?? null;

/** sure: "shown" when the traffic itself proves it, "test" when a person still has to confirm it. */
const CHECKS = [
  { id: "object-access", cwe: 639, vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", sure: "test", title: "One login reads several users' records",
    next: "Sign in as a second user and ask for the first user's record. If it comes back, the check is missing.",
    run: (all) => group(all.filter((e) => ok(e) && e.method === "GET" && who(e) && e.path.split("/").some((p) => ID.test(p))), (e) => `${shape(e)} ${who(e)}`)
      .filter((g) => new Set(g.map((e) => e.path)).size > 1).map((g) => ({ on: g.slice(0, 3), text: `The same login asked for different records and got them: ${g.slice(0, 3).map((e) => `${ref(e)} returned ${e.status}`).join(", and ")}.` })) },
  { id: "no-login", cwe: 306, vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", sure: "test", title: "Same answer with and without a login",
    next: "Check whether the data is meant to be public. If not, the endpoint does not check the login.",
    run: (all) => group(all.filter((e) => ok(e) && json(body(e, "response"))), (e) => `${e.method} ${e.host}${e.path}${e.search}`).flatMap((g) => { const a = g.find(who), b = g.find((e) => !who(e)); return a && b && body(a, "response") === body(b, "response") ? [{ on: [b, a], text: `${ref(b)} returned ${b.status} without any login, with the same body as the request that had one.` }] : []; }) },
  { id: "self-promotion", cwe: 915, vector: "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", sure: "test", title: "The server accepts a privileged field from the user",
    next: "Read the account again after the change. If the new role is still there, the field was really stored.",
    run: (all) => all.flatMap((e) => { const q = json(body(e, "request")), r = json(body(e, "response")); if (!ok(e) || !/^(POST|PUT|PATCH)$/.test(e.method) || !q || !r) return [];
      const k = Object.keys(q).find((k) => /^(role|roles|is_?admin|admin|permissions?|verified|balance|credits?|plan)$/i.test(k) && JSON.stringify(q[k]) === JSON.stringify(r[k])); return k ? [{ on: [e], text: `${ref(e)} sent ${quote(`"${k}":${JSON.stringify(q[k])}`)} and returned ${e.status} with the same value.` }] : []; }) },
  { id: "reflected-html", cwe: 79, vector: "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", sure: "test", title: "Input comes back as HTML",
    next: "Confirm in a browser that a harmless script runs, and check whether a content security policy stops it.",
    run: (all) => all.flatMap((e) => /html/i.test(header(e, "response", "content-type") ?? "") ? params(e).filter(([, v]) => /<[a-z][^>]*>/i.test(v) && body(e, "response").includes(v)).map(([k, v]) => ({ on: [e], text: `${ref(e)} put the \`${k}\` parameter into the page without encoding: ${quote(v)}.` })) : []) },
  { id: "open-redirect", cwe: 601, vector: "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N", sure: "shown", title: "The site redirects to any address in the link",
    next: "Check whether the login flow passes a token along with the redirect. That would raise the severity.",
    run: (all) => all.flatMap((e) => { const to = header(e, "response", "location"), h = to && host(to); if (!(e.status >= 300 && e.status < 400) || !h || h === e.host) return []; const p = params(e).find(([, v]) => host(v) === h); return p ? [{ on: [e], text: `${ref(e)} returned ${e.status} and sent the browser to another site with ${quote(`Location: ${to}`)}, taken from the \`${p[0]}\` parameter.` }] : []; }) },
  { id: "open-cors", cwe: 942, vector: "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N", sure: "test", title: "Other websites can read answers as the user",
    next: "From a page on another site, request something private with credentials and see whether the browser hands it over.",
    run: (all) => group(all.filter((e) => { const o = header(e, "request", "origin"), a = header(e, "response", "access-control-allow-origin"); return o && a === o && host(o) !== e.host && /true/i.test(header(e, "response", "access-control-allow-credentials") ?? ""); }), (e) => e.host).map((g) => ({ on: g.slice(0, 3), text: `${ref(g[0])} returned ${g[0].status} and allowed the foreign origin with credentials: ${quote(`Access-Control-Allow-Origin: ${header(g[0], "request", "origin")}`)}.` })) },
  { id: "account-probing", cwe: 204, vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", sure: "shown", title: "Login errors reveal which accounts exist",
    next: "Check whether a lockout or rate limit slows down repeated guesses.",
    run: (all) => group(all.filter((e) => e.method === "POST" && /(login|signin|sign-in|auth|session|forgot|reset)/i.test(e.path) && e.status >= 400 && e.status < 500), (e) => `${e.host}${e.path}`).flatMap((g) => { const b = g.find((e) => e.status !== g[0].status || body(e, "response") !== body(g[0], "response")); return b && /(no such|not found|unknown|does ?n.t exist|wrong password|incorrect password|not registered)/i.test(body(g[0], "response") + body(b, "response")) ? [{ on: [g[0], b], text: `${ref(g[0])} answers ${quote(body(g[0], "response"))} for one account and ${quote(body(b, "response"))} for another.` }] : []; }) },
  { id: "database-error", cwe: 89, vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", sure: "test", title: "Input reaches a database query",
    next: "Confirm with a pair of requests that should differ only if the input changes the query. Agree the limits with the client first.",
    run: (all) => all.flatMap((e) => { const m = first(/(syntax error at or near[^\n}]{0,40}|you have an error in your sql syntax|unclosed quotation mark|ORA-\d{5}|sqlite3?\.OperationalError|SQLSTATE\[\w+\])/i, body(e, "response")), p = params(e).find(([, v]) => /['"\\;]/.test(v)); return m && p ? [{ on: [e], text: `${ref(e)} returned ${e.status} with a database error after a quote in the \`${p[0]}\` parameter: ${quote(m)}.` }] : []; }) },
  { id: "stack-trace", cwe: 209, vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", sure: "shown", title: "Errors show internal code",
    next: "Read the trace for library versions and file paths that help elsewhere.",
    run: (all) => all.flatMap((e) => { const m = first(/(Traceback \(most recent call last\)|^\s+at [\w$.]+\([\w$]+\.java:\d+\)|^\s+at .+\.(?:js|ts):\d+:\d+|Fatal error: .+ on line \d+)/m, body(e, "response")); return m ? [{ on: [e], text: `${ref(e)} returned ${e.status} with ${quote(m)}.` }] : []; }) },
  { id: "internal-data", cwe: 200, vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", sure: "shown", title: "Internal details are public",
    next: "Check what else the same place exposes, and whether the address is reachable from outside.",
    run: (all) => all.flatMap((e) => { if (!ok(e) || who(e)) return []; const b = body(e, "response"), m = first(/\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s"'<]+/i, b); if (m) return [{ on: [e], text: `${ref(e)} returned ${e.status} without a login and contains ${quote(m)}.` }];
      if (/\.map$/.test(e.path) && /"sources"/.test(b)) return [{ on: [e], text: `${ref(e)} returned ${e.status}, so the original source code can be rebuilt from this map.` }];
      return /\/(\.git\/(config|HEAD)|\.env|phpinfo\.php|server-status)$/.test(e.path) ? [{ on: [e], text: `${ref(e)} returned ${e.status} without a login.` }] : []; }) },
  { id: "secret-in-url", cwe: 598, vector: "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", sure: "shown", title: "A secret travels in the address",
    next: "Check whether the address also lands in logs or is sent to other sites as the referrer.",
    run: (all) => all.flatMap((e) => params(e).filter(([k, v]) => SECRET_PARAM.test(k) && v.length >= 6).slice(0, 1).map(([k]) => ({ on: [e], text: `\`${e.method} https://${e.host}${e.path}\` carries the \`${k}\` parameter in its address.` }))) },
  { id: "weak-cookie", cwe: 1004, vector: "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", sure: "shown", title: "The session cookie lacks protection",
    next: "Confirm that this cookie carries the session by removing it from a signed-in request.",
    run: (all) => group(all.filter((e) => /^(sid|sess|session|auth|token|jwt|connect\.sid|phpsessid|jsessionid)[\w.-]*=/i.test(header(e, "response", "set-cookie") ?? "")), (e) => e.host + header(e, "response", "set-cookie").split("=")[0]).flatMap((g) => { const c = header(g[0], "response", "set-cookie"), miss = ["HttpOnly", "Secure", "SameSite"].filter((f) => !new RegExp(`;\\s*${f}\\b`, "i").test(c)); return miss.length ? [{ on: [g[0]], text: `${ref(g[0])} sets the \`${c.split("=")[0]}\` cookie without ${miss.join(", ").replace(/, ([^,]+)$/, " or $1")}.` }] : []; }) },
];

const ORDER = ["Critical", "High", "Medium", "Low", "Info"];
/** Drafts are sorted by severity, and proven ones come before those that still need a test. */
export function scan(evidence) {
  return CHECKS.flatMap((c) => { const hits = c.run(evidence), vector = `CVSS:3.1/${c.vector}`, score = baseScore(vector); return hits.map((h) => ({ id: c.id, title: c.title, cwe: c.cwe, vector, score, severity: rating(score), sure: c.sure, next: c.next, text: h.text, evidence: h.on.map((e) => e.id) })); })
    .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || (a.sure > b.sure ? 1 : a.sure < b.sure ? -1 : 0));
}
export const CHECK_COUNT = CHECKS.length;

/** A report in Markdown that the claim checker can read back. */
export function draft(findings, scope) {
  return [`# Draft report\n\nScope: ${scope.join(", ")}`, ...findings.map((f) => `## ${f.title}\n\nSeverity: ${f.severity}\nCVSS: ${f.score.toFixed(1)} ${f.vector}\nWeakness: CWE-${f.cwe}\n\n${f.text}\n\n${f.sure === "test" ? "Still to confirm: " : "Next: "}${f.next}`)].join("\n\n") + "\n";
}

/** Reads the same Markdown: one finding per second-level heading. */
export function parseMarkdown(text) {
  const parts = text.replace(/\r\n/g, "\n").split(/^## +/m), head = parts.shift(), line = (s, k) => new RegExp(`^${k}:[ \\t]*(.+)$`, "im").exec(s)?.[1].trim() ?? "";
  if (!parts.length) throw new Error("No findings found. Start each finding with a line such as: ## Title");
  return { name: /^# +(.+)$/m.exec(head)?.[1] ?? "Report", scope: line(head, "scope"), findings: parts.map((p) => {
    const at = p.indexOf("\n"), title = at < 0 ? p : p.slice(0, at), rest = at < 0 ? "" : p.slice(at + 1), cvss = line(rest, "cvss");
    return { title, severity: line(rest, "severity"), cvss: /^\d+(\.\d+)?/.exec(cvss)?.[0] ?? "", cvss_vector: /CVSS:3\.[01]\/\S+/.exec(cvss)?.[0] ?? "", text: { title, desc: rest.replace(/^(severity|cvss|weakness):.*$/gim, "").trim(), poc: "", ref: "" } };
  }) };
}

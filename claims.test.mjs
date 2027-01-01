import { test } from "node:test";
import assert from "node:assert/strict";
import { baseScore, checkReport, extractClaims, parseEvidence, parseReport, redact, scopeHosts } from "./engine.mjs";
import { DEMO, FINDINGS, HAR, report } from "./data.mjs";
import { bench } from "./bench.mjs";

const ev = parseEvidence(HAR);
const check = (patch, scope) => checkReport(parseReport({ ...report([{ title: "", desc: "", poc: "", ref: "", ...patch }]), ...(scope === undefined ? {} : { report_scope: scope }) }), ev)[0].claims;
const one = (patch, type, scope) => check(patch, scope).find((c) => c.type === type);

test("CVSS 3.1 scores match published examples", () => {
  for (const [v, s] of [
    ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8], ["AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10], ["AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1],
    ["AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8], ["AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0], ["AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9], ["AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4],
  ]) assert.equal(baseScore(`CVSS:3.1/${v}`), s, v);
  assert.equal(baseScore("CVSS:4.0/AV:N"), null);
  assert.equal(baseScore("CVSS:3.1/AV:N/S:U"), null);
});

test("requests, methods, status codes and quotes", () => {
  assert.equal(one({ poc: "GET /v1/orders/1043" }, "request").verdict, "supported");
  assert.equal(one({ poc: "POST /v1/orders/1043" }, "request").verdict, "contradicted");
  assert.equal(one({ poc: "GET /nope" }, "request").verdict, "unsupported");
  assert.equal(one({ poc: "GET /v1/orders/1043 returned 200" }, "status").verdict, "supported");
  assert.equal(one({ poc: "GET /v1/orders/1043 returned 500" }, "status").verdict, "contradicted");
  assert.equal(one({ poc: "It returned 200." }, "status").verdict, "unsupported");
  assert.equal(one({ poc: "GET /v1/orders/1043 shows `jon@customer.example`" }, "quote").verdict, "supported");
  const other = one({ poc: "GET /v1/orders/1042 shows `jon@customer.example`" }, "quote");
  assert.equal(other.verdict, "unsupported");
  assert.match(other.why, /Only found in E2/);
});

test("placeholders, shortened quotes and quoted headers", () => {
  assert.equal(one({ poc: "`DELETE /v1/reviews/{id}`" }, "request").verdict, "supported");
  assert.equal(one({ poc: "`DELETE /v9/{id}`" }, "request").verdict, "unsupported");
  assert.equal(one({ poc: 'GET /v1/orders/1043 has `"customer":"jon@..."`' }, "quote").verdict, "supported");
  assert.equal(one({ poc: 'GET /v1/orders/1043 has `"customer":"ceo@..."`' }, "quote").verdict, "unsupported");
  assert.equal(one({ poc: "`....`" }, "quote").verdict, "unsupported");
  const redirect = check({ poc: "GET /login?next=https%3A%2F%2Fother.example sends `Location: https://other.example`." });
  assert.ok(redirect.every((c) => c.verdict === "supported"));
});

test("each status code is tied to the request before it", () => {
  const s = check({ poc: "GET /v1/orders/1042 returned 200. GET /v1/products?sort=price%27 returned 200." }).filter((c) => c.type === "status");
  assert.deepEqual(s.map((c) => c.verdict), ["supported", "contradicted"]);
});

test("curl methods and claim positions", () => {
  const t = "curl -X PUT https://api.shop.example/v1/users/7.";
  const [c] = extractClaims(parseReport(report([{ poc: t }])).findings[0]);
  assert.equal(c.method, "PUT");
  assert.equal(c.target, "https://api.shop.example/v1/users/7");
  const [d] = extractClaims(parseReport(report([{ poc: "curl -d a=b https://api.shop.example/v1/login" }])).findings[0]);
  assert.equal(d.method, "POST");
  for (const f of parseReport(DEMO).findings) for (const k of extractClaims(f)) assert.equal(f.text[k.field].slice(k.start, k.end), k.text);
});

test("scope, scores and login requirements", () => {
  const poc = "GET https://www.shop.example/debug/health";
  assert.equal(one({ poc }, "scope").verdict, "supported");
  assert.equal(one({ poc }, "scope", "*.shop.example").verdict, "supported");
  assert.equal(one({ poc }, "scope", "other.example").verdict, "contradicted");
  assert.equal(one({ poc }, "scope", "").verdict, "unchecked");
  assert.deepEqual(scopeHosts("*.a.example, b.example"), ["*.a.example", "b.example"]);
  const pr = check({ poc: "GET /v1/orders/1043", cvss: 7.5, severity: "High", cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" });
  assert.ok(pr.some((c) => c.text === "No privileges required" && c.verdict === "unsupported"));
});

test("possible impact always goes to a person", () => {
  assert.equal(one({ desc: "This could allow an attacker to take over accounts." }, "impact").verdict, "judgement");
});

test("raw HTTP is accepted as evidence", () => {
  const raw = "GET /a?x=1 HTTP/1.1\r\nHost: h.example\r\n\r\nHTTP/1.1 200 OK\r\nX: y\r\n\r\nbody one\r\nPOST /b HTTP/1.1\r\nHost: h.example\r\n\r\nk=v\r\nHTTP/1.1 302 Found\r\n\r\n";
  const list = parseEvidence(raw);
  assert.deepEqual(list.map((e) => [e.method, e.path, e.status]), [["GET", "/a", 200], ["POST", "/b", 302]]);
  assert.match(list[0].response, /body one/);
  assert.match(list[1].request, /k=v/);
});

test("secrets are redacted", () => {
  const t = redact('Authorization: Bearer abc123\nCookie: sid=zzz\n\n{"password":"hunter22","ok":1} eyJhbGciOi.eyJzdWIi.sig');
  for (const s of ["abc123", "zzz", "hunter22", "eyJhb"]) assert.ok(!t.includes(s), s);
  assert.match(t, /"ok":1/);
});

test("bad input fails clearly", () => {
  assert.throws(() => parseReport('{"encrypted_data":"x"}'), /encrypted/);
  assert.throws(() => parseReport("{}"), /No findings/);
  assert.throws(() => parseEvidence("hello"), /No HTTP requests/);
  assert.throws(() => parseEvidence('{"a":1}'), /not a HAR/);
  check({ poc: "GET http://[bad and `x".repeat(50), desc: "GET //" });
});

test("tidy true findings raise no alarms, and the benchmark runs", () => {
  assert.equal(FINDINGS.length, 10);
  assert.deepEqual(bench().tidyTrue.flagged, 0);
});

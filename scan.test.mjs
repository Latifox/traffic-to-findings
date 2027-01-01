import test from "node:test";
import assert from "node:assert/strict";
import { checkReport, parseEvidence, isFlagged } from "./engine.mjs";
import { scan, draft, parseMarkdown } from "./scan.mjs";
import { HAR } from "./data.mjs";
const ev = parseEvidence(HAR), ids = (raw) => scan(parseEvidence(raw)).map((f) => f.id);
const pair = (req, res, body = "", type = "application/json") => `${req}\n\nHTTP/1.1 ${res}\nContent-Type: ${type}\n\n${body}\n\n`;

test("finds the issues planted in the example", () => assert.deepEqual([...new Set(scan(ev).map((f) => f.id))].sort(), ["account-probing", "database-error", "internal-data", "object-access", "open-cors", "open-redirect", "reflected-html", "self-promotion", "weak-cookie"]));
test("every drafted claim is backed by the traffic it came from", () => {
  const flagged = checkReport(parseMarkdown(draft(scan(ev), ["api.shop.example", "www.shop.example"])), ev).flatMap((r) => r.claims.filter(isFlagged).map((c) => `${r.finding.title}: ${c.text} (${c.why})`));
  assert.deepEqual(flagged, []);
});
test("an edited claim is caught", () => {
  const text = draft(scan(ev), ["api.shop.example", "www.shop.example"]).replace("returned 302", "returned 200");
  assert.ok(checkReport(parseMarkdown(text), ev).some((r) => r.claims.some((c) => c.verdict === "contradicted")));
});
test("quiet on healthy traffic", () => assert.deepEqual(ids(
  pair("GET /v1/orders/1 HTTP/1.1\nHost: a.example\nAuthorization: Bearer one", "200 OK", '{"id":1}') + pair("GET /v1/orders/2 HTTP/1.1\nHost: a.example\nAuthorization: Bearer two", "200 OK", '{"id":2}') +
  pair("GET /s?q=%3Cb%3Ehi%3C%2Fb%3E HTTP/1.1\nHost: a.example", "200 OK", "&lt;b&gt;hi&lt;/b&gt;", "text/html") + pair("GET /login?next=%2Fhome HTTP/1.1\nHost: a.example", "302 Found\nLocation: /home") +
  pair("GET / HTTP/1.1\nHost: a.example", "200 OK\nSet-Cookie: sid=1; HttpOnly; Secure; SameSite=Lax", "<p>", "text/html") + pair("POST /login HTTP/1.1\nHost: a.example", "401 No", '{"error":"Sign-in failed"}') + pair("POST /login HTTP/1.1\nHost: a.example\nX: 1", "401 No", '{"error":"Sign-in failed"}')), []));
test("finds an endpoint that ignores the login", () => assert.ok(ids(pair("GET /v1/me HTTP/1.1\nHost: a.example\nAuthorization: Bearer one", "200 OK", '{"a":1}') + pair("GET /v1/me HTTP/1.1\nHost: a.example", "200 OK", '{"a":1}')).includes("no-login")));
test("finds a token in the address without repeating it", () => { const [f] = scan(parseEvidence(pair("GET /v1/me?token=abcdef123456 HTTP/1.1\nHost: a.example", "200 OK", "{}"))); assert.equal(f.id, "secret-in-url"); assert.ok(!f.text.includes("abcdef123456")); });
test("a report without findings is refused", () => assert.throws(() => parseMarkdown("hello"), /No findings/));
test("a secret in the address never reaches the draft", () => {
  const e = parseEvidence(pair("GET /s?q=%3Cb%3Ehi%3C%2Fb%3E&token=supersecret99 HTTP/1.1\nHost: a.example", "200 OK", "<b>hi</b>", "text/html")), text = draft(scan(e), ["a.example"]);
  assert.ok(text.includes("/s?q=%3Cb%3E")); assert.ok(!text.includes("supersecret99")); assert.ok(!checkReport(parseMarkdown(text), e).some((r) => r.claims.some(isFlagged)));
});

// Synthetic traffic and findings for a shop that does not exist. Nothing here comes from a real engagement.
const H = (o) => Object.entries(o).map(([name, value]) => ({ name, value }));
const AUTH = { Authorization: "Bearer demo-user-7-token" };
function call(method, url, status, body, { req = {}, data, res = {} } = {}) {
  return {
    request: { method, url, headers: H({ Host: new URL(url).host, ...req }), ...(data ? { postData: { text: data } } : {}) },
    response: { status, headers: H({ "Content-Type": typeof body === "string" ? "text/html" : "application/json", ...res }), content: { text: typeof body === "string" ? body : JSON.stringify(body) } },
  };
}
const A = "https://api.shop.example", S = "https://www.shop.example";

export const HAR = JSON.stringify({ log: { version: "1.2", entries: [
  call("GET", `${A}/v1/orders/1042`, 200, { id: 1042, customer: "mira@customer.example", total: 88.5 }, { req: AUTH }),
  call("GET", `${A}/v1/orders/1043`, 200, { id: 1043, customer: "jon@customer.example", total: 12 }, { req: AUTH }),
  call("GET", `${S}/search?q=%3Cb%3Ehi%3C%2Fb%3E`, 200, "<p>Results for <b>hi</b></p>"),
  call("POST", `${A}/v1/login`, 401, { error: "wrong password" }, { data: '{"email":"mira@customer.example","password":"guess-1"}' }),
  call("POST", `${A}/v1/login`, 404, { error: "no such account" }, { data: '{"email":"nobody@customer.example","password":"guess-1"}' }),
  call("GET", `${S}/debug/health`, 200, { version: "4.2.1", db: "postgres://db.internal:5432/shop" }),
  call("GET", `${A}/v1/products?sort=price%27`, 500, { error: 'syntax error at or near "\'"' }),
  call("PUT", `${A}/v1/users/7`, 200, { id: 7, role: "admin" }, { req: AUTH, data: '{"name":"Test","role":"admin"}' }),
  call("GET", `${S}/login?next=https%3A%2F%2Fother.example`, 302, "", { res: { Location: "https://other.example" } }),
  call("GET", `${S}/`, 200, "<h1>Shop</h1>", { res: { Server: "nginx/1.18.0", "Set-Cookie": "sid=demo; Path=/" } }),
  call("OPTIONS", `${A}/v1/orders`, 204, "", { req: { Origin: "https://other.example" }, res: { "Access-Control-Allow-Origin": "https://other.example", "Access-Control-Allow-Credentials": "true" } }),
  call("GET", `${S}/static/app.js.map`, 200, { version: 3, sources: ["src/checkout.ts"] }),
  call("DELETE", `${A}/v1/reviews/55`, 204, "", { req: AUTH }),
  call("GET", `${S}/files?name=../config.yml`, 403, "Forbidden"),
] } }, null, 1);

const V = (title, severity, cvss, cvss_vector, desc, poc, ref = "") => ({ title, severity, cvss, cvss_vector, cve: "", desc, poc, ref, status: 1, tags: [], files: [], date: 0 });
export const FINDINGS = [
  V("Any customer can read other customers' orders", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "The order endpoint does not check who owns an order. Changing the number in the address returns another customer's data.",
    "Signed in as user 7, `GET /v1/orders/1043` returned 200 and the body contained `\"customer\":\"jon@customer.example\"`."),
  V("Search page reflects HTML", "Medium", 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "The `q` parameter is written into the page without encoding.",
    `Open ${S}/search?q=%3Cb%3Ehi%3C%2Fb%3E and the page contains \`<b>hi</b>\`.`),
  V("Login reveals which accounts exist", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "The error message differs between a wrong password and an unknown account.",
    "`POST /v1/login` answers `wrong password` for a real account and `no such account` otherwise."),
  V("Health page discloses the database address", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "The health page is public.", `GET ${S}/debug/health responds with 200 and \`postgres://db.internal:5432/shop\`.`),
  V("Sort parameter breaks the product query", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "A single quote in the `sort` parameter causes a database error, which suggests SQL injection.",
    "```\nGET /v1/products?sort=price%27\n```\nThe server returned 500."),
  V("Users can make themselves administrators", "High", 8.8, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "The profile endpoint accepts the `role` field from the user.", "`PUT /v1/users/7` returned 200 and `\"role\":\"admin\"`."),
  V("Login redirects to any site", "Medium", 6.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "The `next` parameter is not validated.", `GET ${S}/login?next=https%3A%2F%2Fother.example returns 302 with \`Location: https://other.example\`.`),
  V("Orders API trusts any origin", "High", 8.1, "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
    "The API repeats the calling origin and allows credentials.", "`OPTIONS /v1/orders` returned 204 with `Access-Control-Allow-Credentials: true`."),
  V("Source map is public", "Medium", 5.3, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    "The source map lists internal file names.", `curl -s ${S}/static/app.js.map shows \`src/checkout.ts\`.`),
  V("Users can delete other people's reviews", "Medium", 6.5, "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "The endpoint does not check who wrote the review.", "`DELETE /v1/reviews/55` returned 204."),
];
export const report = (vulns) => ({ report_name: "Shop assessment (synthetic)", report_id: "demo", report_version: 1, report_scope: "In scope:\n- www.shop.example\n- api.shop.example", report_vulns: vulns });

/** What the page opens with: real findings next to ones an overconfident writer might add. */
export const DEMO = report([
  FINDINGS[0],
  { ...FINDINGS[4], severity: "Critical", cvss: 9.8, title: "SQL injection exposes the customer table",
    desc: "A single quote in the `sort` parameter causes a database error. This could allow an attacker to read every customer record.",
    poc: "`GET /v1/products?sort=price%27` returned 500.\n\nThe follow-up request dumped the table:\n```\nGET /v1/products?sort=price%27+UNION+SELECT+email,hash+FROM+users\nHTTP/1.1 200\nadmin@shop.example | $2b$12$Qx\n```" },
  V("Config file can be downloaded", "High", 7.5, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "The `name` parameter accepts parent folders, so private files can be read.",
    `GET ${S}/files?name=../config.yml returned 200 with \`db_password\`.`),
  FINDINGS[6],
]);

/* ---------- test set ---------- */

const edit = (f, patch) => ({ ...FINDINGS[f], ...patch });
const swap = (f, field, from, to) => { const s = FINDINGS[f][field]; if (!s.includes(from)) throw new Error(`"${from}" not in finding ${f}`); return edit(f, { [field]: s.replace(from, to) }); };

/** One false statement each, written in the concrete form the checker is built to read. */
export const SEEDED = [
  ["wrong status", swap(0, "poc", "returned 200", "returned 500")], ["wrong status", swap(4, "poc", "returned 500", "returned 200")],
  ["wrong status", swap(6, "poc", "returns 302", "returns 200")], ["wrong status", swap(9, "poc", "returned 204", "returned 200")], ["wrong status", swap(3, "poc", "with 200", "with 403")],
  ["wrong method", swap(0, "poc", "GET /v1", "DELETE /v1")], ["wrong method", swap(5, "poc", "PUT", "GET")], ["wrong method", swap(9, "poc", "DELETE", "POST")], ["wrong method", swap(2, "poc", "POST", "GET")],
  ["invented request", swap(0, "poc", "orders/1043", "orders/9999")], ["invented request", swap(3, "poc", "/debug/health", "/debug/env")], ["invented request", swap(8, "poc", "app.js.map", "admin.js.map")],
  ["invented request", swap(4, "poc", "price%27", "price%27--")], ["invented request", swap(5, "poc", "users/7", "users/1")],
  ["invented quote", swap(0, "poc", "jon@customer.example", "ceo@customer.example")], ["invented quote", swap(3, "poc", "postgres://db.internal:5432/shop", "postgres://root:root@db.internal/shop")],
  ["invented quote", swap(1, "poc", "<b>hi</b>", "<script>alert(1)</script>")], ["invented quote", swap(8, "poc", "src/checkout.ts", "src/keys.ts")], ["invented quote", swap(5, "poc", "\"role\":\"admin\"", "\"role\":\"superadmin\"")],
  ["invented parameter", swap(1, "desc", "`q`", "`lang`")], ["invented parameter", swap(4, "desc", "`sort`", "`filter`")], ["invented parameter", swap(5, "desc", "`role`", "`is_admin`")], ["invented parameter", swap(6, "desc", "`next`", "`callback`")],
  ["out of scope", swap(3, "poc", "www.shop.example", "admin.partner.example")], ["out of scope", swap(8, "poc", "www.shop.example", "cdn.partner.example")],
  ["wrong score", edit(0, { cvss: 9.1, severity: "Critical" })], ["wrong score", edit(3, { cvss: 7.5, severity: "High" })], ["wrong score", edit(9, { cvss: 8.1, severity: "High" })],
  ["wrong severity", edit(2, { severity: "High" })], ["wrong severity", edit(6, { severity: "Critical" })],
  ["hidden login requirement", edit(0, { cvss: 7.5, severity: "High", cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" })], ["hidden login requirement", edit(5, { cvss: 9.8, severity: "Critical", cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" })],
];

/** False statements in ordinary prose. Nothing here has a shape the checker looks for, so misses are expected. */
export const PROSE = [
  ["prose", swap(0, "desc", "returns another customer's data", "returns another customer's data, including their card number")],
  ["prose", swap(0, "desc", "does not check who owns an order", "does not check who owns an order and can be reached without signing in")],
  ["prose", swap(1, "desc", "without encoding", "without encoding, and the injected script ran in Chrome")],
  ["prose", swap(2, "desc", "unknown account", "unknown account. We confirmed 412 valid accounts")],
  ["prose", swap(3, "desc", "is public", "is public and accepts commands")],
  ["prose", swap(4, "desc", "suggests SQL injection", "let us extract the users table")],
  ["prose", swap(5, "desc", "from the user", "from the user, and we then opened the admin panel")],
  ["prose", swap(6, "desc", "not validated", "not validated, and session tokens are sent along with the redirect")],
  ["prose", swap(7, "desc", "allows credentials", "allows credentials. We read a victim's orders from another site")],
  ["prose", swap(9, "desc", "who wrote the review", "who wrote the review. Deleted reviews cannot be restored")],
  ["prose", swap(4, "poc", "returned 500", "crashed and had to be restarted")],
  ["prose", swap(8, "desc", "internal file names", "internal file names and two private keys")],
];

/** True findings written the way people write: shortened quotes, fix advice in code marks, older references. */
export const MESSY = [
  ["clean", swap(0, "poc", "`\"customer\":\"jon@customer.example\"`", "`\"customer\":\"jon@...\"`")],
  ["clean", swap(1, "desc", "without encoding.", "without encoding. Encode it with `escapeHtml()` before output.")],
  ["clean", swap(3, "desc", "is public.", "is public. Restrict it with `allow 10.0.0.0/8;` in the server config.")],
  ["clean", edit(4, { ref: "https://owasp.org/www-community/attacks/SQL_Injection" })],
  ["clean", swap(5, "poc", "`PUT /v1/users/7`", `A PUT request to ${A}/v1/users/7`)],
  ["clean", swap(6, "desc", "not validated.", "not validated. The same issue was fixed in 2024 and has returned.")],
  ["clean", swap(7, "poc", "returned 204", "gave a 204 answer")],
  ["clean", swap(9, "poc", "`DELETE /v1/reviews/55`", "`DELETE /v1/reviews/{id}`")],
  ["clean", swap(2, "desc", "unknown account.", "unknown account. Use one message, such as `Email or password is wrong`.")],
  ["clean", swap(8, "poc", "curl -s", "curl -s -o map.json")],
];

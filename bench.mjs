// node bench.mjs  -> prints the results and writes results.json
import { checkReport, isFlagged, parseHar, parseReport } from "./engine.mjs";
import { FINDINGS, HAR, MESSY, PROSE, SEEDED, report } from "./data.mjs";

const evidence = parseHar(HAR);
const flagged = (finding) => checkReport(parseReport(report([finding])), evidence)[0].claims.filter(isFlagged);

/** 95% Wilson interval: the sets are small, so a bare percentage would overstate certainty. */
function wilson(k, n) {
  const z = 1.96, p = k / n, d = 1 + (z * z) / n;
  const mid = (p + (z * z) / (2 * n)) / d, half = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, mid - half), Math.min(1, mid + half)].map((x) => Math.round(x * 100));
}
const row = (k, n) => ({ flagged: k, total: n, percent: Math.round((k / n) * 100), interval: wilson(k, n) });
const run = (set) => set.map(([kind, f]) => ({ kind, title: f.title, flags: flagged(f) }));

export function bench() {
  const seeded = run(SEEDED), prose = run(PROSE), messy = run(MESSY), clean = run(FINDINGS.map((f) => ["clean", f]));
  const hit = (rows) => rows.filter((r) => r.flags.length).length;
  const kinds = [...new Set(seeded.map((r) => r.kind))].map((kind) => { const rows = seeded.filter((r) => r.kind === kind); return { kind, ...row(hit(rows), rows.length) }; });
  return {
    concreteFalse: row(hit(seeded), seeded.length), proseFalse: row(hit(prose), prose.length),
    tidyTrue: row(hit(clean), clean.length), messyTrue: row(hit(messy), messy.length), kinds,
    misses: [...seeded, ...prose].filter((r) => !r.flags.length).map((r) => `${r.kind}: ${r.title}`),
    falseAlarms: [...clean, ...messy].filter((r) => r.flags.length).map((r) => `${r.title}: ${r.flags.map((f) => f.text).join("; ")}`),
  };
}

if (typeof process !== "undefined" && process.argv[1]?.endsWith("bench.mjs")) {
  const { writeFileSync } = await import("node:fs");
  const out = bench();
  writeFileSync(new URL("results.json", import.meta.url), JSON.stringify(out, null, 2) + "\n");
  console.log(JSON.stringify(out, null, 1));
}

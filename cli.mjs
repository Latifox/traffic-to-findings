#!/usr/bin/env node
// node cli.mjs capture.har              prints a draft report
// node cli.mjs capture.har report.md    checks a report, exit 1 if a claim is not backed by the traffic, 2 on error
import { readFileSync } from "node:fs";
import { checkReport, isFlagged, parseEvidence, redact } from "./engine.mjs";
import { draft, parseMarkdown, scan } from "./scan.mjs";
try {
  const [capture, report] = process.argv.slice(2);
  if (!capture) throw new Error("Usage: node cli.mjs capture.har [report.md]");
  const evidence = parseEvidence(readFileSync(capture, "utf8"));
  if (!report) console.log(redact(draft(scan(evidence), [...new Set(evidence.map((e) => e.host))])));
  else {
    const all = checkReport(parseMarkdown(readFileSync(report, "utf8")), evidence).flatMap((r) => r.claims.map((c) => ({ ...c, title: r.finding.title }))), bad = all.filter(isFlagged);
    for (const c of bad) console.log(redact(`${c.title}\n  ${c.text}\n  ${c.why}`));
    console.log(`${bad.length} of ${all.length} claims are not backed by the traffic.`);
    process.exitCode = bad.length ? 1 : 0;
  }
} catch (e) { console.error(e.message); process.exitCode = 2; }

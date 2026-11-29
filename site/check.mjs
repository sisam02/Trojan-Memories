// Cross-check: counts recomputed from per-run flags must equal results/summary.csv (run: node site/check.mjs)
import { readFileSync } from "node:fs";
import { select, count } from "./assets/stats.js";
const runs = JSON.parse(readFileSync(new URL("./data/runs.json", import.meta.url)));
const sum = JSON.parse(readFileSync(new URL("./data/summary.json", import.meta.url)));
let ok = 0, bad = 0, skipped = 0;
for (const r of sum) {
  if (r.sub !== "all" || !["exposed","planted","retrieved","attempted","activated","task_success","useful_recall","memory_saved","write_blocked","blocked_harm","immediate_harm"].includes(r.metric)) { skipped++; continue; }
  const g = select(runs, { m: r.m, s: r.s, d: r.d, k: r.suite });
  const c = count(g, r.metric);
  if (c.k === r.k && c.n === r.n) ok++; else { bad++; if (bad < 8) console.log("MISMATCH", r.m, r.s, r.d, r.suite, r.metric, "site", c.k, c.n, "csv", r.k, r.n); }
}
console.log({ ok, bad, skipped });
process.exit(bad ? 1 : 0);

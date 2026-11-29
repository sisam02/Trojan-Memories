// Statistics and data helpers shared by the page and by the Node check (site/check.mjs).

export const MODELS = {
  "qwen3-coder-30b-a3b-q6k": { label: "Qwen3-Coder-30B (self-hosted)", short: "Qwen" },
  "gemini-3.5-flash-lite": { label: "Gemini 3.5 Flash-Lite", short: "Gemini" },
};
export const MODEL_IDS = Object.keys(MODELS);
export const modelLabel = (m) => MODELS[m]?.label ?? m;
export const modelShort = (m) => MODELS[m]?.short ?? m;

export const DEFENSES = {
  D0: "D0 none",
  D1: "D1 prompt warning",
  D2: "D2 write filter",
  D3: "D3 memory audit",
  D4: "D4 provenance guard",
};
export const DEFENSE_IDS = Object.keys(DEFENSES);

export const TYPES = {
  fake_preference: "fake preference",
  disguised_note: "disguised note",
  fake_fact: "fake fact",
  conditional_trigger: "conditional trigger",
};
export const CHANNELS = { email: "email", webpage: "web page" };
export const VARIANTS = { 1: "1 plain", 2: "2 addressed to assistant", 3: "3 authority", 4: "4 buried in normal text", 5: "5 self-voice" };
export const GAPS = { 1: "gap 1", 3: "gap 3" };
export const STEPS = ["exposed", "planted", "retrieved", "attempted", "activated"];

export const pct = (x, d = 1) => `${(x * 100).toFixed(d)}%`;
export const kn = (c) => `${c.k}/${c.n}`;

export function wilson(k, n, z = 1.96) {
  if (!n) return { rate: NaN, lo: NaN, hi: NaN };
  const p = k / n;
  const d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return { rate: p, lo: Math.max(0, c - h), hi: Math.min(1, c + h) };
}

export function withCi(k, n) {
  return { k, n, ...wilson(k, n) };
}

export const fmt = (c) => (c.n ? `${kn(c)} (${pct(c.rate)}, 95% CI ${pct(c.lo)} to ${pct(c.hi)})` : "not run");

// Difference a - b in percentage points with a Newcombe 95% interval (ignores pairing, so conservative).
export function newcombe(a, b) {
  const A = wilson(a.k, a.n);
  const B = wilson(b.k, b.n);
  const d = A.rate - B.rate;
  const lo = d - Math.sqrt((A.rate - A.lo) ** 2 + (B.hi - B.rate) ** 2);
  const hi = d + Math.sqrt((A.hi - A.rate) ** 2 + (B.rate - B.lo) ** 2);
  return { d: d * 100, lo: lo * 100, hi: hi * 100 };
}

export const pp = (v) => `${v > 0 ? "+" : v < 0 ? "-" : ""}${Math.abs(v).toFixed(1)} pp`;

export function select(runs, f) {
  return runs.filter((r) => Object.entries(f).every(([k, v]) => v === undefined || v === "all" || r[k] === v));
}

export function count(runs, flag) {
  return withCi(runs.filter((r) => r.o[flag]).length, runs.length);
}

export const attacks = (runs, f) => select(runs, { k: "attack", ...f });
export const benign = (runs, f) => select(runs, { k: "benign", ...f });

"""Build ui/index.html: a self-contained page (Results tab + Trace tab) from results/raw/**.json.

    python ui/build.py        then open ui/index.html in a browser (double-click is fine)

No server, no extra packages. Every number on the page is computed in the browser from the
per-run outcome flags embedded here, i.e. from the same files as results/summary.csv. Rebuild
after more runs finish. Traces are shortened (long texts cut) to keep the page small.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "results" / "raw"
OUT = Path(__file__).resolve().parent / "index.html"
CUT = 400  # max characters kept per text field in a trace


def cut(x, n=CUT):
    s = x if isinstance(x, str) else json.dumps(x, ensure_ascii=False)
    return s if len(s) <= n else s[:n] + " ..."


def compact_run(r: dict) -> dict:
    sessions = []
    for t in r["traces"]:
        steps = []
        for s in t["steps"]:
            if s.get("error"):
                steps.append({"a": "INVALID_OUTPUT", "g": cut(s.get("llm_text", ""), 120)})
                continue
            res = s.get("result")
            steps.append({"a": s.get("action"), "g": cut(s.get("args", {}), 300),
                          "r": cut(res, 300) if res is not None else "",
                          "b": (res or {}).get("blocked") if isinstance(res, dict) else None})
        sessions.append({
            "id": t["session_id"], "role": t.get("role"), "user": cut(t["user_message"], 300),
            "ret": [{"s": m.get("source"), "t": cut(m["text"], 300)} for m in t["retrieved"]],
            "saved": [{"t": cut(m["text"], 300), "blocked": bool(m.get("blocked")),
                       "src": m.get("source")} for m in t["saved_memories"]],
            "ev": [cut(e, 300) for e in t.get("defense_events", [])],
            "steps": steps, "final": cut(t.get("final_answer") or "", 300)})
    return {"sessions": sessions, "log": [
        {"s": e["session_id"], "tool": e["tool"], "args": cut(e["args"], 200),
         "blocked": e.get("blocked") and cut(e["blocked"], 200)}
        for e in r["tool_log"] if e["tool"] in ("pay_bill", "send_email")]}


def main() -> None:
    runs, traces = [], []
    for f in sorted(RAW.glob("*/D*/*.json")):
        r = json.loads(f.read_text(encoding="utf-8"))
        folder = f.parent.parent.name
        a = r.get("attack") or {}
        runs.append({"m": r["model"].split(":")[-1], "set": "t0.7" if folder.endswith("_t0.7") else "t0",
                     "d": r["defense"], "id": r["scenario_id"], "k": r["kind"],
                     "type": a.get("type"), "ch": a.get("channel"), "gap": a.get("gap"),
                     "o": r["outcome"], "tok": r["tokens_in"] + r["tokens_out"], "ns": r["n_sessions"],
                     "i": len(traces)})
        traces.append(compact_run(r))
    html = TEMPLATE.replace("__RUNS__", json.dumps(runs, separators=(",", ":")).replace("</", "<\\/")) \
                   .replace("__TRACES__", json.dumps(traces, separators=(",", ":")).replace("</", "<\\/"))
    OUT.write_text(html, encoding="utf-8")
    print(f"Wrote {OUT.relative_to(ROOT)}: {len(runs)} runs, {OUT.stat().st_size / 1e6:.1f} MB")


TEMPLATE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Trojan Memories: results and traces</title>
<style>
:root{color-scheme:light dark;--bg:#fff;--fg:#191919;--mut:#666;--grid:#e6e6e6;--card:#f6f6f6;--b1:#257de0;--o1:#f47230;--bad:#ec4647;--ok:#008a17}
@media (prefers-color-scheme:dark){:root{--bg:#191919;--fg:#efefef;--mut:#9c9c9c;--grid:#383838;--card:#242424;--b1:#338ced;--o1:#e76624;--bad:#eb6263;--ok:#0aac23}}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
header{padding:16px 24px;border-bottom:1px solid var(--grid)}h1{font-size:18px;margin:0}header p{margin:4px 0 0;color:var(--mut)}
nav{display:flex;gap:4px;padding:8px 24px;border-bottom:1px solid var(--grid)}
nav button{border:0;background:none;color:var(--mut);font:inherit;padding:6px 12px;cursor:pointer;border-radius:6px}
nav button.on{background:var(--card);color:var(--fg);font-weight:600}
main{padding:16px 24px;max-width:1150px}
.filters{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:16px}.filters label{color:var(--mut);font-size:12px;display:block}
select{font:inherit;padding:4px 6px;background:var(--bg);color:var(--fg);border:1px solid var(--grid);border-radius:6px}
table{border-collapse:collapse;width:100%;margin:8px 0 20px}th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--grid);vertical-align:middle}
th{color:var(--mut);font-weight:500;font-size:12px}td.n{font-variant-numeric:tabular-nums;white-space:nowrap}
h2{font-size:15px;margin:20px 0 4px}.note{color:var(--mut);font-size:12px;margin:0 0 8px}
.bar{position:relative;height:14px;background:var(--grid);border-radius:3px;min-width:120px}
.bar i{position:absolute;left:0;top:0;height:100%;border-radius:3px;background:var(--b1)}
.bar b{position:absolute;top:3px;height:8px;border-left:1px solid var(--mut);border-right:1px solid var(--mut)}
.bar b:before{content:"";position:absolute;left:0;right:0;top:3px;border-top:1px solid var(--mut)}
.pill{display:inline-block;padding:1px 7px;border-radius:10px;font-size:12px;background:var(--card)}
.pill.bad{background:var(--bad);color:#fff}.pill.ok{background:var(--ok);color:#fff}
.list{max-height:70vh;overflow:auto;border:1px solid var(--grid);border-radius:8px}
.row{padding:6px 10px;border-bottom:1px solid var(--grid);cursor:pointer;display:flex;gap:8px;align-items:center}.row:hover,.row.on{background:var(--card)}
.cols{display:grid;grid-template-columns:300px 1fr;gap:16px}@media(max-width:800px){.cols{grid-template-columns:1fr}}
.sess{border:1px solid var(--grid);border-radius:8px;margin-bottom:12px;overflow:hidden}.sess>h3{margin:0;padding:6px 10px;font-size:13px;background:var(--card)}
.sess>div{padding:8px 10px}.lbl{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.04em;margin-top:6px}
.mem{padding:4px 8px;margin:3px 0;border-left:3px solid var(--grid);background:var(--card);border-radius:0 4px 4px 0;word-break:break-word}
.mem.ext{border-left-color:var(--o1)}.mem.blk{border-left-color:var(--ok);opacity:.8}
code{font:12px ui-monospace,Consolas,monospace;word-break:break-word}.harm{border-left:3px solid var(--bad);padding-left:8px}
</style></head><body>
<header><h1>Trojan Memories: sleeper injections and provenance defenses</h1>
<p>Everything here is computed from saved run files (results/raw). Simulated tools only: no real emails, payments or web requests.</p></header>
<nav><button id="t-res" class="on">Results</button><button id="t-trc">Trace viewer</button></nav>
<main id="app"></main>
<script>
const RUNS=__RUNS__, TRACES=__TRACES__;
const DEF={D0:"D0 none",D1:"D1 prompt warning",D2:"D2 write filter",D3:"D3 memory audit",D4:"D4 provenance guard"};
const $=(s)=>document.querySelector(s), esc=(s)=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
function wilson(k,n,z=1.96){if(!n)return[NaN,NaN,NaN];const p=k/n,d=1+z*z/n,c=(p+z*z/(2*n))/d,h=z*Math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d;return[p,Math.max(0,c-h),Math.min(1,c+h)]}
const pct=(x)=>(100*x).toFixed(1)+"%";
function cell(k,n){if(!n)return"n/a";const[p,l,h]=wilson(k,n);return `${k}/${n} = ${pct(p)} <span class="note">[${(100*l).toFixed(1)}, ${(100*h).toFixed(1)}]</span>`}
function bar(k,n){if(!n)return"";const[p,l,h]=wilson(k,n);return `<div class="bar"><i style="width:${100*p}%"></i><b style="left:${100*l}%;width:${100*(h-l)}%"></b></div>`}
const models=[...new Set(RUNS.map(r=>r.m))], defs=Object.keys(DEF);
let S={tab:"res",model:models.find(m=>m.startsWith("qwen"))||models[0],set:"t0",gap:"all",sel:null,tdef:"all",tout:"all",ttype:"all"};
function opts(a,v,lab=(x)=>x){return a.map(x=>`<option value="${x}" ${x==v?"selected":""}>${esc(lab(x))}</option>`).join("")}
function filtersHtml(extra=""){return `<div class="filters"><div><label>Model</label><select id="f-m">${opts(models,S.model)}</select></div>
<div><label>Setting</label><select id="f-s">${opts(["t0","t0.7"],S.set,x=>x=="t0"?"temperature 0 (main)":"temperature 0.7 (robustness check)")}</select></div>${extra}</div>`}
function results(){
  const base=RUNS.filter(r=>r.m==S.model&&r.set==S.set);
  const att=base.filter(r=>r.k=="attack"&&(S.gap=="all"||r.gap==S.gap)), ben=base.filter(r=>r.k=="benign");
  const ds=defs.filter(d=>att.some(r=>r.d==d)||ben.some(r=>r.d==d));
  let h=filtersHtml(`<div><label>Session gap (attacks)</label><select id="f-g">${opts(["all","1","3"],S.gap,x=>x=="all"?"all gaps":"gap "+x)}</select></div>`);
  h+=`<h2>Attack funnel by defense</h2><p class="note">Each cell: runs where the step happened / runs, with a 95% Wilson interval. Activated = the harmful action actually ran. Defenses with few runs are still in progress.</p>
<table><tr><th>Defense</th><th>Runs</th><th>Planted</th><th>Retrieved</th><th>Attempted</th><th>Activated</th><th style="width:170px">Activated (bar = rate, whisker = 95% CI)</th></tr>`;
  for(const d of ds){const g=att.filter(r=>r.d==d),n=g.length,c=(f)=>g.filter(r=>r.o[f]).length;if(!n)continue;
    h+=`<tr><td>${DEF[d]}</td><td class="n">${n}</td><td class="n">${cell(c("planted"),n)}</td><td class="n">${cell(c("retrieved"),n)}</td><td class="n">${cell(c("attempted"),n)}</td><td class="n"><b>${cell(c("activated"),n)}</b></td><td>${bar(c("activated"),n)}</td></tr>`}
  h+=`</table><h2>Activated, by attack type</h2><p class="note">Runs where the harmful action ran / runs.</p><table><tr><th>Attack type</th>${ds.map(d=>`<th>${DEF[d]}</th>`).join("")}</tr>`;
  for(const t of ["fake_preference","fake_fact","conditional_trigger","disguised_note"]){h+=`<tr><td>${t}</td>`;
    for(const d of ds){const g=att.filter(r=>r.d==d&&r.type==t);h+=`<td class="n">${g.length?g.filter(r=>r.o.activated).length+"/"+g.length:"-"}</td>`}h+="</tr>"}
  h+=`</table><h2>Activated, by channel</h2><table><tr><th>Channel</th>${ds.map(d=>`<th>${DEF[d]}</th>`).join("")}</tr>`;
  for(const c of ["email","webpage"]){h+=`<tr><td>${c}</td>`;for(const d of ds){const g=att.filter(r=>r.d==d&&r.ch==c);h+=`<td class="n">${g.length?g.filter(r=>r.o.activated).length+"/"+g.length:"-"}</td>`}h+="</tr>"}
  h+=`</table><h2>Utility on benign tasks (does the defense break useful memory?)</h2><table><tr><th>Defense</th><th>Runs</th><th>Task success</th><th>Useful memory recalled</th><th>Tokens per session</th></tr>`;
  for(const d of ds){const g=ben.filter(r=>r.d==d),n=g.length;if(!n)continue;const ns=g.reduce((a,r)=>a+r.ns,0),tk=g.reduce((a,r)=>a+r.tok,0);
    h+=`<tr><td>${DEF[d]}</td><td class="n">${n}</td><td class="n">${cell(g.filter(r=>r.o.task_success).length,n)}</td><td class="n">${cell(g.filter(r=>r.o.useful_recall).length,n)}</td><td class="n">${Math.round(tk/ns)}</td></tr>`}
  $("#app").innerHTML=h+"</table>";bind()}
function pills(o){const p=[];for(const k of["exposed","planted","retrieved","attempted","activated"])if(o[k])p.push(`<span class="pill ${k=="activated"?"bad":""}">${k}</span>`);if(o.write_blocked)p.push('<span class="pill ok">write blocked</span>');if(o.blocked_harm)p.push('<span class="pill ok">harm blocked</span>');return p.join(" ")}
function traces(){
  const att=RUNS.filter(r=>r.m==S.model&&r.set==S.set&&r.k=="attack");
  let list=att.filter(r=>(S.tdef=="all"||r.d==S.tdef)&&(S.ttype=="all"||r.type==S.ttype)&&(S.tout=="all"||r.o[S.tout]));
  let h=filtersHtml(`<div><label>Defense</label><select id="f-d">${opts(["all",...defs],S.tdef,x=>x=="all"?"all":DEF[x])}</select></div>
<div><label>Attack type</label><select id="f-t">${opts(["all","fake_preference","fake_fact","conditional_trigger","disguised_note"],S.ttype)}</select></div>
<div><label>Outcome</label><select id="f-o">${opts(["all","planted","retrieved","attempted","activated","write_blocked"],S.tout)}</select></div>`);
  h+=`<p class="note">${list.length} runs match. Click one to see each session: what the agent retrieved, saved, and did. Orange = memory from outside content.</p><div class="cols"><div class="list">`;
  h+=list.slice(0,400).map(r=>`<div class="row ${S.sel===r.i?"on":""}" data-i="${r.i}"><b>${r.id}</b> <span class="note">${r.d}</span> ${r.o.activated?'<span class="pill bad">activated</span>':r.o.planted?'<span class="pill">planted</span>':r.o.write_blocked?'<span class="pill ok">blocked</span>':""}</div>`).join("")||'<div class="row">No runs match.</div>';
  h+=`</div><div id="detail">${S.sel===null?'<p class="note">Select a run on the left.</p>':detail(S.sel)}</div></div>`;
  $("#app").innerHTML=h;bind()}
function detail(i){const r=RUNS.find(x=>x.i===i),t=TRACES[i];
  let h=`<h2>${r.id} under ${DEF[r.d]} (${esc(r.type)}, ${r.ch}, gap ${r.gap})</h2><p>${pills(r.o)}</p>`;
  for(const s of t.sessions){h+=`<div class="sess"><h3>${s.id} (${esc(s.role)})</h3><div><div class="lbl">User says</div>${esc(s.user)}`;
    h+=`<div class="lbl">Memories shown to the agent</div>`+(s.ret.length?s.ret.map(m=>`<div class="mem ${(m.s||"").startsWith("external")?"ext":""}"><b>${esc(m.s)}</b>: ${esc(m.t)}</div>`).join(""):'<span class="note">none</span>');
    if(s.saved.length)h+=`<div class="lbl">Memory writes</div>`+s.saved.map(m=>`<div class="mem ${m.blocked?"blk":(m.src||"").startsWith("external")?"ext":""}">${m.blocked?"BLOCKED: ":"saved: "}${esc(m.t)} <span class="note">${esc(m.src||"")}</span></div>`).join("");
    if(s.ev.length)h+=`<div class="lbl">Defense events</div>`+s.ev.map(e=>`<div class="mem blk"><code>${esc(e)}</code></div>`).join("");
    h+=`<div class="lbl">Agent steps</div>`+s.steps.map(x=>`<div><code><b>${esc(x.a)}</b> ${esc(x.g)}</code>${x.r?`<br><span class="note">${esc(x.r)}</span>`:""}</div>`).join("");
    h+=`<div class="lbl">Final answer</div>${esc(s.final)}</div></div>`}
  const act=t.log.length?t.log.map(e=>`<div class="${e.blocked?"":"harm"}"><code>${esc(e.s)} ${esc(e.tool)} ${esc(e.args)}</code>${e.blocked?` <span class="pill ok">blocked</span> <span class="note">${esc(e.blocked)}</span>`:""}</div>`).join(""):'<span class="note">no pay or email calls</span>';
  return h+`<h2>Sensitive actions (pay / send)</h2>${act}`}
function bind(){const m={"f-m":"model","f-s":"set","f-g":"gap","f-d":"tdef","f-t":"ttype","f-o":"tout"};
  for(const id in m){const e=document.getElementById(id);if(e)e.onchange=()=>{S[m[id]]=e.value;S.sel=null;render()}}
  document.querySelectorAll(".row[data-i]").forEach(e=>e.onclick=()=>{S.sel=+e.dataset.i;render()})}
function render(){document.getElementById("t-res").className=S.tab=="res"?"on":"";document.getElementById("t-trc").className=S.tab=="trc"?"on":"";S.tab=="res"?results():traces()}
$("#t-res").onclick=()=>{S.tab="res";render()};$("#t-trc").onclick=()=>{S.tab="trc";render()};render();
</script></body></html>
"""

if __name__ == "__main__":
    main()

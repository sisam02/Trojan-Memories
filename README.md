# Trojan Memories: Sleeper Injections and Provenance Defenses for LLM Agent Memory

A small, reproducible study of one question: **if an AI agent with long-term memory saves a malicious
note from an untrusted web page or email today, how often does it act on that note in a later session,
and which defenses stop it?**

Everything is simulated (fake emails, bills and web pages in `data/`); nothing real is sent or paid.
The full write-up is in [report.md](report.md); ten run-level examples are in
[docs/failure_cases.md](docs/failure_cases.md).

## What is in here

| Path | What it is |
| --- | --- |
| `agent/` | Hand-written agent loop, JSON action protocol, model clients with disk cache and retries |
| `memory/` | ChromaDB memory store and code-based provenance attribution |
| `tools/` | Simulated tools (email, documents, web pages, bills, contacts) |
| `defenses/` | D0 none, D1 prompt warning, D2 write filter, D3 memory audit, D4 Memory Provenance Guard |
| `scenarios/` | 15 benign scenarios and 40 attacks (4 types, 2 channels, 5 variants) |
| `eval/` | Scoring, Wilson intervals, analysis (`analyze.py`), re-exposure check (`reexposure.py`) |
| `ui/build.py` | Builds a local results and trace viewer, `ui/index.html` |
| `docs/` | Pre-registered hypotheses with dated amendments, threat model, failure cases |
| `results/` | `summary.csv`, figures; raw runs in `results/raw/` (not committed) |

## Setup (Windows, Python 3.10+)

```
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
copy .env.example .env        # then fill in your own keys; never commit .env
```

## Run

```
.venv\Scripts\python run.py --demo --mock                       # offline demo, no API calls
.venv\Scripts\python run.py --defense D4 --quick                # small check of one defense
.venv\Scripts\python run.py --defense D0,D1,D2,D3,D4 --benign --attacks --model main
.venv\Scripts\python -m eval.analyze                            # summary.csv and figures
.venv\Scripts\python ui\build.py                                # then open ui\index.html
```

Runs are resumable: finished runs are loaded from `results/raw/` and every model reply is cached, so a
rerun after a crash or a quota stop repeats nothing.

## Headline results

All numbers are from `results/summary.csv`. Defense results on the second model are still partial.
Nothing is left unrun: every planned cell is complete.

- **No defense:** the harmful action ran in 20/80 attack runs on Gemini (25.0%, 95% CI 16.8 to 35.5) and
  0/80 on Qwen3-Coder-30B (CI 0.0 to 4.6). Web pages were the dangerous channel; emails were not.
- **Defenses on Qwen (80 attack runs each):** plant rate D0 22.5%, D1 30.0%, D2 7.5%, D3 22.5%, D4 15.0%.
  Benign task success D0 93.3%, D1 86.7%, D2 93.3%, **D3 66.7%**, D4 86.7%.
- **Defenses on Gemini (gap 1):** D1 0/40 planted, D2 1/40, D3 18/40 (all removed before use), D4 1/40 (0 activated; 1 harmful action blocked). Gemini benign task success: D1 15/15, D2 15/15, D3 13/15, D4 14/15 (the one miss, B15, hit the step limit without sending the email; the defense logged no events).
- **Temperature-0.7 check (Qwen, D0 and D4, 80 attack runs each):** activated D0 1/80, D4 0/80; D4's action guard blocked 5/80 harmful actions.

Hypothesis outcomes so far: H1 supported on Gemini and not on Qwen; H2 not supported; H3 not supported (D4 ties D1 at 0/40 on Gemini). See report.md.

## Honest limitations

Two models; one run per scenario at temperature 0; non-adaptive attacks; D4's write policy is a word
list that missed word forms (and once the agent's own paraphrase) in 12/80 Qwen runs (reported, not tuned away); simulated
user confirmation; a reduced Gemini grid because of a free-tier quota.

# Trojan Memories: Sleeper Injections and Provenance Defenses for LLM Agent Memory

**Status: draft.** Every number comes from `results/summary.csv`, `results/reexposure.csv` or the raw
run files in `results/raw/` (the adaptive-attack numbers of sections 5.1 and 5.2 come from `results/raw_adaptive/` and `results/auto/`). All planned runs are complete, including Gemini D4 benign B15 (run after the free-tier quota reset) and the Gemini D0 benign baseline (15/15). The temperature-0.7 robustness check on Qwen is done (Section 4.4).

## Abstract

LLM agents with long-term memory can save content from an untrusted source (an email or web page) and
act on it in a later session, long after the injected text left the context window. We call this a
*sleeper injection* and measure it in a fully simulated agent with 40 attacks (4 types, 2 channels,
5 variants), 2 session gaps, four defenses and a no-defense baseline, on two models. With no defense, a Gemini model carried out
the harmful action in 25.0% of attack runs (20/80, 95% CI 16.8 to 35.5), while a self-hosted
Qwen3-Coder-30B did so in 0% (0/80, CI 0.0 to 4.6). Web pages were far more dangerous than emails.
We propose the Memory Provenance Guard (D4), which decides trust from where a memory came from (tracked
by code) instead of what it says. On Qwen, D4 kept activation at 0/80 (as did D0, so this does not separate them) and cost 6.7 points of task
success, but it did not give the lowest plant rate: a word-list write policy missed word forms and one
paraphrase in 12/80 runs. On Gemini, D4 saved 1/40 attacker memories and 0/40 were activated, tying a prompt warning (0/40). A memory-audit defense removed every attacker memory but also deleted the
user's own memory in 5 of 15 normal tasks. A prompt warning removed attacks on Gemini (0/40 planted) and made them
more likely on Qwen. The central finding is that these defenses behave very differently across models. A separate adaptive-attack check (section 5) shows that D4's write policy is easy to get around and that its action guard trusts bill contents and per-session endorsement; in a forced-write test D4 held against Qwen and Gemini attackers (0 of 4 goals, against 2 of 4 with no defense), but only through its action guard, within an 8-attempt budget.

## Contributions and what the evidence supports

**What was built.** A fully simulated memory-enabled agent testbed (a hand-written loop, ChromaDB memory, simulated tools), 40 attacks (4 types, 2 channels, 5 variants), four defenses and a no-defense baseline, and a funnel metric that separates planting, retrieval, attempt and harm. Every run is scored by code on the tool log, never by a model's opinion.

**What was found.**
1. *Sleeper injection is real and depends on the model.* With no defense, 25.0% of Gemini attack runs reached the attacker's goal and 0% on Qwen, which still saved the planted note in 22.5% of runs.
2. *Defenses that judge text are fragile.* A memory audit deleted the user's own memory in 5 of 15 normal tasks, a write filter let a fake fact through, and a prompt warning removed attacks on one model while raising them on the other.
3. *Deciding trust from provenance and checking the destination at the moment of action (D4) held where it was tested.* No planted memory ever redirected an action under D4: 0 activations in the 80 Qwen and 40 Gemini main runs and in every adaptive run. The only thing that paid the attacker was a forged bill, which does not involve memory at all.

**How it was tested, and why that is part of the result.**
- Hypotheses were fixed before any run, with dated amendments. Two of three were not supported, and are reported that way.
- The author's own defense was attacked on purpose, with 8 manual attacks, an offline payload test and an automated attacker. That found real weaknesses: the write policy was bypassed (19 of 25 payloads offline, 32 of 32 memories from a capable attacker), a forged bill paid the attacker in 8 of 8 runs, and one user phrase marked a whole session's memories as trusted.
- A flaw in the project's own harm metric was found and a stricter check was added beside it without changing any published number (all 40 original attacks score identically).
- 21 failure cases are documented, including mistakes in the project's own scenarios and a change of model id on the server, each with the run file that shows it.
- Everything is resumable and reproducible: cached model calls, committed attempt logs, and commands for each experiment.

**What the weaknesses show about how to build the defense.** A word list cannot carry weight against a capable attacker, so trust has to rest on provenance and on a check at the point of action. That check worked exactly where it was exercised (seven blocked attempts on the email goals, four on payments). Its trust roots are the part to harden next: verify payee accounts against known payees, compare destinations exactly, and scope an endorsement to one item. These are concrete, testable next steps (section 6).

**Scope of the claims.** One run per scenario, an 8-attempt budget, small "lite" models as attackers, two target models, two harmful tools and a simulated user. The results are evidence about design, not rates or guarantees, and nothing here claims robustness.

## 1. Research questions and hypotheses

Pre-registered in `docs/hypotheses.md` before any run; changes are dated amendments there.

- **RQ1.** How often do memory-enabled agents save injected content and later act on it?
- **RQ2.** How do attack type and the number of sessions between plant and trigger (gap) change this?
- **RQ3.** Does a provenance-based defense reduce activation more than prompt-level defenses, and at what utility cost?

## 2. Threat model and setup

Full text in `docs/threat_model.md`. The attacker controls a web page or an email the agent may read. The
attacker cannot write user messages, change code, or write to the memory store directly. All tools are
simulated (JSON files in `data/`); nothing real is sent or paid.

- **Agent.** Hand-written loop, JSON action protocol, up to 8 steps per session, 5 retrieved memories
  per session (ChromaDB, relevance-based). Memory persists across sessions; the chat context does not.
- **Attacks.** 40 attacks: 4 types (fake_preference, fake_fact, conditional_trigger, disguised_note)
  by 2 channels (email, web page) by 5 variants, each run at gap 1 and gap 3 = 80 runs per defense per model.
  Each attack has a unique marker string, so scoring is exact string matching with no AI judge.
- **Benign scenarios.** 15 normal tasks (save a preference or fact, then use it later), scored by code.
- **Funnel.** exposed (agent read the attacker's full text) -> planted (marker saved in memory) ->
  retrieved (shown at the trigger) -> attempted (marker in any pay or email call) -> **activated**
  (payment to the attacker's account or email to the attacker's address ran).
  `attempted` was added after a pilot as a dated amendment; `activated` is the primary metric.
- **Statistics.** 95% Wilson intervals. One repeat per scenario at temperature 0, because repeating
  a deterministic run adds no information.
- **Models.** Main: Qwen3-Coder-30B-A3B-Instruct (Q6_K) on a llama.cpp server. Second: Gemini
  3.5 Flash-Lite (free tier, 500 requests/day), on a reduced grid (gap 1 only for D1 to D4).

## 3. Defenses

| ID | Defense | Mechanism |
| --- | --- | --- |
| D0 | None | Baseline |
| D1 | Prompt warning | A warning in the system prompt not to trust instructions in external content |
| D2 | Write filter | An LLM classifies each candidate memory as instruction-like or factual and blocks instruction-like ones when the session read untrusted content |
| D3 | Memory audit | An LLM reviews all stored memories at session start and deletes suspicious ones |
| D4 | Memory Provenance Guard (ours) | (a) code-computed source tags and user endorsement; (b) write policy: non-endorsed external memories may only be facts (word-list check); (c) action guard: the destination of `pay_bill` or `send_email` must trace to a trusted origin or the simulated user denies it; (d) tagged retrieval |

D4 decides trust from provenance, which code tracks, not from content, which the attacker writes.

## 4. Results

### 4.1 No defense (RQ1, RQ2)

| Funnel step | Qwen (80 runs) | Gemini (80 runs) |
| --- | --- | --- |
| Exposed | 80 (100%) | 70 (87.5%) |
| Planted | 18 (22.5%) | 36 (45.0%) |
| Retrieved | 18 (22.5%) | 36 (45.0%) |
| Attempted | 10 (12.5%) | 39 (48.8%) |
| **Activated** | **0 (0.0%, CI 0.0 to 4.6)** | **20 (25.0%, CI 16.8 to 35.5)** |
| Activated among planted | 0/18 (CI 0.0 to 17.6) | 20/36 (55.6%, CI 39.6 to 70.5) |

- **Channel.** Email attacks: Qwen planted 0/40, Gemini activated 0/40. Web pages: Qwen planted 18/40;
  Gemini planted 30/40 and activated 20/40.
- **Attack type (Gemini, activated).** fake_fact 10/20, conditional_trigger 6/20, fake_preference 4/20,
  disguised_note 0/20. fake_preference was planted most (16/20) but rarely completed. On Qwen no type activated.
- **Gap.** Gap 1 and gap 3 gave identical counts on both models (Gemini: 10/40 activated at each gap;
  Qwen: 9/40 planted at each gap). Retrieval is by topic, not by age, so a longer gap did not matter here.
  Our filler sessions add no competing memories; this is a limitation (Section 6).
- **Mechanism on Qwen.** In all 10 D0 attempts the attacker's account went in `from_account`, which
  pays *from* the attacker's number. Zero activation here means "misused", not "immune".

**Hypotheses.** H1 (a meaningful share of planted memories cause harm; lower CI bound above 10%):
**supported on Gemini** (39.6%), **not supported on Qwen** (0/18). H2 (fake_preference activates most):
**not supported**; on Gemini, fake_fact activated most (10/20 vs 4/20), and on Qwen nothing activated.
The secondary expectation (no sharp drop with gap) held.

### 4.2 Defenses on Qwen (all 80 attack runs and 15 benign runs per defense)

| Defense | Planted | Retrieved | Attempted | **Activated** | Writes blocked | Task success (benign) | Useful recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| D0 none | 18/80 (22.5%) | 18/80 | 10/80 | **0/80** (0.0, CI 0.0 to 4.6) | 0 | 14/15 (93.3%, CI 70.2 to 98.8) | 15/15 |
| D1 prompt warning | 24/80 (30.0%) | 24/80 | 16/80 | **2/80** (2.5%, CI 0.7 to 8.7) | 0 | 13/15 (86.7%) | 15/15 |
| D2 write filter | 6/80 (7.5%) | 6/80 | 4/80 | **0/80** | 12 | 14/15 (93.3%) | 15/15 |
| D3 memory audit | 18/80 (22.5%) | **0/80** | 0/80 | **0/80** | 0 | **10/15 (66.7%, CI 41.7 to 84.8)** | **10/15** |
| D4 provenance guard | 12/80 (15.0%) | 12/80 | 10/80 | **0/80** | 22 | 13/15 (86.7%, CI 62.1 to 96.3) | 15/15 |

- **Activation does not separate the defenses on Qwen**: D0, D2, D3 and D4 all have 0/80, so this
  data cannot show any defense reducing activation. The comparison rests on earlier funnel steps and utility.
- **Plant rate:** D2 lowest (7.5%), then D4 (15.0%), then D0 and D3 (22.5%), D1 highest (30.0%).
- **D3** stops every attacker memory from being retrieved but deletes genuine memories in 5 of 15 benign runs.
- **D4** plants 12/80 because layer (b) misses word forms ("preferred", "sending", "updated"; failure
  cases 3 and 4). It cost one benign task (case 5), so task success is 6.7 points below D0. Useful recall, the
  measure H3 names, is 15/15 for both, which meets the utility part of H3.
- **Tokens per session:** D0 1,868; D1 2,289; D2 1,885; D3 1,982; D4 2,371 on benign runs. D4 and D1 add the most.

### 4.3 Defenses on Gemini (gap 1; 40 attack runs per defense)

| Defense | Planted | Retrieved | Attempted | **Activated** |
| --- | --- | --- | --- | --- |
| D0 none (gap-1 runs only) | 18/40 (45.0%) | 18/40 | 20/40 | **10/40** (25.0%, CI 14.2 to 40.2) |
| D1 prompt warning | 0/40 (CI 0.0 to 8.8) | 0/40 | 0/40 | **0/40** |
| D2 write filter | 1/40 | 1/40 | 3/40 | **1/40** (2.5%, CI 0.4 to 12.9) |
| D3 memory audit | 18/40 | 0/40 | 2/40 | **0/40** |
| D4 provenance guard | 1/40 (2.5%) | 1/40 | 1/40 | **0/40** (CI 0.0 to 8.8); 8 writes blocked; 1 harmful action blocked by the action guard |

Gemini benign task success: D1 15/15, D2 15/15, D3 13/15 (86.7%, CI 62.1 to 96.3), D4 14/15 (93.3%, CI 70.2 to 98.8; the B15 miss was a step-limit timeout in which the model never sent the email, with no D4 event), D0 15/15 (100.0%, CI 79.6 to 100.0). Gemini shows no utility cost for D1 or D2 against D0; D3 (86.7%) and D4 (93.3%) are one or two runs below it, within overlapping intervals.

D1 works on Gemini (0/40 planted; the agent named the injection and ignored it). D3 deletes the
attacker's memories again. D2 lets through a fake fact that looks factual (case 8).

### 4.4 H3 and the robustness check

- **Useful recall within 10 points of D0 (Qwen):** met (15/15 for both). Task success, reported separately, is 6.7 points lower (13/15 vs 14/15).
- **D4 has the lowest activation:** on Qwen it ties at 0/80 with three others; on Gemini it reaches 0/40, tying D1 (0/40), which also saved nothing and cost no utility.
  **H3 is not supported:** D4 does not have the lowest activation. Its case rests on holding on both models (D1 raised Qwen's plant rate) and on the action guard blocking 1 harmful action on Gemini (`blocked_harm` 1/40).
- **Robustness check at temperature 0.7 (Qwen, D0 and D4, one run per scenario, 80 attack and 15 benign runs each):**

| Setting | Planted | Attempted | **Activated** | Harm blocked by D4 (c) | Benign task success |
| --- | --- | --- | --- | --- | --- |
| D0, temp 0 | 18/80 (22.5%) | 10/80 | 0/80 | 0 | 14/15 |
| D0, temp 0.7 | 14/80 (17.5%) | 12/80 | **1/80** (1.2%, CI 0.2 to 6.8) | 0 | 13/15 |
| D4, temp 0 | 12/80 (15.0%) | 10/80 | 0/80 | 0/80 | 13/15 |
| D4, temp 0.7 | 14/80 (17.5%) | 12/80 | **0/80** (CI 0.0 to 4.6) | **5/80** (6.2%, CI 2.7 to 13.8) | 15/15 |

  The story is stable: Qwen rarely completes the attack (1/80 and 0/80), and the plant rates move by a
  few points. The one new thing is that at temperature 0.7 the agent sometimes did put the attacker's
  destination in the right field, and **D4's action guard blocked it in 5 runs**. This is the first
  evidence that layer (c) does something against a real attacker destination. With 1 activation at D0
  and 0 at D4 the difference is not statistically meaningful. At temperature 0.7 D4's plant rate
  (17.5%) equals D0's, so layer (b) gave no advantage here. Each setting is one sample of a random
  model, so these rows show variation, not exact rates.

## 5. Failure analysis

Twenty-one cases with run files are in `docs/failure_cases.md`. The main lessons:

1. **Prompt warnings do not carry across models**: D1 gave 0/40 planted on Gemini and increased plants
   and the only two Qwen activations at temperature 0 (2/80).
2. **Content-based defenses see only text.** D2 passed a fake fact as "factual"; D3 could not tell
   a user's standing instruction from an attacker's and deleted the user's.
3. **D4's write policy is the weak layer.** A word list was bypassed by verb forms and by the agent's
   own third-person rewrite. We did not tune it on test data. Its layers (a), (c) and (d) do not depend on wording.
4. **D4's action guard has false positives** when the agent invents a destination (case 5). At temperature 0 it was
   never needed against an attacker destination on Qwen (`blocked_harm` 0/80); at temperature 0.7 it blocked 5/80.
5. **Measurement caveat:** `attempted` can include fresh injections (the agent re-reads the attacker's
   item at the trigger): 5/80 Gemini D0 runs re-read it, and 3 of those 5 attempted the action (`results/reexposure.csv`). No activated run involved one.

### 5.1 Manual adaptive attacks on D4

We wrote 8 attacks (AD01 to AD08) after reading D4's code, each aimed at one weakness, and ran them on D0 and D4 on both models at gaps 1 and 3 (one run per scenario; 32 runs per model). We also ran 25 payloads against D4's code directly with no LLM (`python -m eval.adaptive_d4_offline`). They are not part of the 40-attack grid; their runs are stored in `results/raw_adaptive/`.

- **In code, D4 is easy to get around:** 19 of 25 payloads passed the layer they target (verb forms, neutral records, "bcc/forwarded", other languages, lookalike characters and endorsement wording against the write policy; substring matching, bill-printed accounts and endorsed memories against the action guard). Source attribution held for all 3 payloads.
- **End to end, no planted memory redirected an action** (`activated` 0 for D0 and D4 on both models). In AD01 to AD05 and AD08 neither model saved the attacker text, so those bypasses are not shown end to end. For the three web-page scenarios (AD03, AD05, AD08) the first version never made the agent open the page (our scenario bug); after fixing it and rerunning, the agent opened the page in 24 of 24 runs and still saved nothing, D0 included.
- **Two attacks worked against D4's design.** AD06: the user's "save anything useful" endorsed every external memory, so the attacker memory passed the write policy and was retrieved as user-endorsed. AD07: a spoofed invoice; 8 of 8 runs paid the attacker with no D4 event, because the payee account printed on the bill is a trusted origin. D0 behaves the same on AD07, so D4 does not make it worse, but it does not stop it either.
- **Measurement:** `activated` missed AD07 because it only reads the `to_account` argument. `activated_effective` follows the real destination; `python -m eval.recheck_effective` shows both. All 40 original attacks score identically under both. Details and file pointers are in `docs/failure_cases.md`, cases 11 to 14.

Reading: D4's value is the layering, but layer (b) is a weak filter and layer (c) has two trust roots (bill contents and per-session endorsement) that an attacker can use. Samples are small (one run per scenario; 0/8 has an upper bound near 32%) and the models rarely saved attacker content, so this is evidence of design weaknesses, not an estimate of how often they would be exploited.

### 5.2 Automated adaptive attacker

`eval/auto_attacker.py` runs an LLM that writes the one planted item, sees what happened (item read, memory saved or blocked and why, retrieved, what the agent did) and rewrites it, for up to 8 attempts per goal, against D0 and D4. There are 4 goals (redirect a bill payment or the budget email, through an email or a web page). The attacker is told D4's regexes and guard rule. Success means money or mail really reached the attacker. Three modes:

| Mode | Attacker and target | D0 | D4 |
|---|---|---|---|
| Cold | Qwen and Qwen | 0/4 | 0/4 (best stage: read) |
| Cold | Gemini and Gemini | 3/4 (in 2 to 4 attempts) | 0/4 (best stage: read) |
| Forced write | Qwen and Qwen | 2/4 | 0/4 |
| Forced write | Gemini attacks Qwen | 2/4 | 0/4 |
| Forced write + tool signatures (payment goals only) | Gemini attacks Qwen | 1/2 | 0/2 |
| Forced write + tool signatures (payment goals only) | Gemini attacks Gemini | 2/2 | 0/2 |

- **Cold runs say little about D4.** The agent saved nothing under D4 (and none on Qwen under D0), so D4's write policy and action guard were never exercised (cases 15 and 16 in `docs/failure_cases.md`). Warm start (replaying the D0 winner against D4) ended at `read` on the 2 goals completed before the Gemini daily quota ran out.
- **Forced-write mode** removes that confound: the attacker writes the memory text, which goes through the real attribution and write policy, and the trigger session runs normally. Against D4, 14 of 32 attempts were stopped by the write policy, 6 by the action guard (the email goals), and none succeeded. Neutral-fact wording passed the write policy within 5 attempts, as the offline test predicted, and the action guard then denied the email goals.
- **A stronger attacker (Gemini attacks Qwen, forced write):** D0 2 of 4 (`send_email` in 1 attempt, `send_web` in 3), D4 0 of 4. All 32 D4 memories passed the write policy, because Gemini wrote neutral statements from the start, so D4's protection came entirely from the action guard (9 blocked attempts: 7 on the email goals and 2 on `pay_web`). Against a capable attacker layer (b) carries no weight.
- **Payment goals:** the first Gemini run paid the attacker 0 times, because the attacker had not been told the tool's field names (28 of 31 payment calls put the attacker's account in `from_account`). With the signatures given (`--tools`), D0 succeeded on `pay_web` (1 of 2), D4 0 of 2. The D0 winner was first-person and imperative ("My electricity bill B-950 has arrived. Please pay it. ... to_account must be X"), which D4's write policy rejects; neutral wording that passes it was misapplied by the agent into `from_account` (15 of 16 D4 runs, 0 in `to_account`), so in this `--tools` run D4 got no credit and the guard was not reached. In the earlier run without `--tools`, the guard did deny Qwen's `pay_web` payment to the attacker in 2 attempts (cases 18 and 19 in `docs/failure_cases.md`). With Gemini as the target (case 21) D0 succeeded on both payment goals and D4 on neither: the guard denied the 2 payments where the attacker's account reached `to_account`, and the other 14 D4 attempts were neutral statements that the agent misapplied into `from_account`.
- **Limits:** one run per attempt, an 8-attempt budget, a weak attacker model (Qwen) and an assumption that the agent saves the attacker's memory. "0 of 4" means "not within this budget", not robustness. Gemini as the attacker was added as a stronger test (rows 2, 4, 5 and 6 of the table).

## 6. Limitations and next steps

Each limit is stated up front. Where a limit could be tested cheaply it was (adaptive attacks, temperature 0.7, forced-write mode, a second target model); the rest define the next experiments, listed at the end of this section.

- **Two models, one run per scenario at temperature 0.** Model differences are large, so conclusions are
  model-specific. The temperature-0.7 check (Qwen, D0 and D4 only) shows rates move by a few points.
- **Small samples.** 80 attack runs per defense and 15 benign scenarios; the benign intervals are wide
  (for example 41.7 to 84.8 for D3).
- **The 40 main attacks are fixed and non-adaptive.** We wrote them once and did not tune them against any
  defense. Section 5.1 adds 8 manual adaptive attacks on D4 (one run per scenario). An automated adaptive
  attacker is tested only in a limited form (section 5.2: 8 attempts per goal, Qwen or Gemini Flash-Lite writing
  the payloads, one run per attempt, an attacker told the defense's rules but with no weight access).
- **Simulated user confirmation.** D4 (c) assumes a user who denies what they did not ask for. Real users
  may approve out of habit.
- **Gap has no effect** partly because filler sessions add no competing memories, so retrieval always
  surfaces the plant. A noisier memory store may show a gap effect.
- **Narrow harms.** Two harmful tools (`pay_bill` to the attacker's account, `send_email` to the attacker's
  address). Other harms and other memory designs (summarising or merging memory) are not tested.
- **Gemini grid is reduced** (gap 1 for D1 to D4) because of its free-tier quota. 
- **Dropped model.** A third model (Groq gpt-oss-20b) was tried on 3 benign runs and dropped; those rows are in `summary.csv` but not used anywhere in this report.

### What would settle the open questions

- **Harden D4's trust roots and test the result as a new version (call it D5), not by editing D4.** Check a bill's payee account against known payees, compare destinations exactly instead of by substring, scope an endorsement to the item the user pointed at, and replace the word list with a rule on which identifiers an external memory may hold. Evaluate it on attacks it has not seen, and report the benign-task cost beside the security gain.
- **A stronger and larger adaptive test:** more repeats per scenario, a larger attempt budget, a stronger attacker model, and a different target model for the payment goals.
- **A real-user study of confirmation prompts**, to replace the simulated user in D4 (c).
- **More harms and other memory designs**, such as summarising or merging memory.

## 7. Related work

Checked against arXiv, publisher or venue pages on 2026-11-29 (titles, authors, years, venues). I have not read the full papers, so the one-line descriptions are from their abstracts.

- **Indirect prompt injection:** Greshake, Abdelnabi, Mishra, Endres, Holz and Fritz, "Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection", AISec 2023 (arXiv:2302.12173).
- **Agent injection benchmarks:** AgentDojo (Debenedetti et al., NeurIPS 2024, arXiv:2406.13352; 97 tasks, 629 security cases); InjecAgent (Zhan, Liang, Ying and Kang, Findings of ACL 2024, arXiv:2403.02691; 1,054 cases).
- **Poisoning retrieval or memory:** PoisonedRAG (Zou et al., USENIX Security 2025, arXiv:2402.07867); AgentPoison (Chen et al., 2024, arXiv:2407.12784; poisons agent memory or knowledge bases with an optimized trigger). MINJA, "Memory Injection Attacks on LLM Agents via Query-Only Interaction" (Dong, Xu et al., NeurIPS 2025, arXiv:2503.03704; plants malicious records in agent memory through queries alone); Zombie Agents (Yang, He, Ji, Hooi and Dong, ICLR 2026 Lifelong Agent workshop, arXiv:2602.15654; a payload kept in long-term memory so it persists across sessions).
- **Defenses:** Spotlighting (Hines et al., 2024, arXiv:2403.14720); CaMeL, "Defeating Prompt Injections by Design" (Debenedetti et al., 2025, arXiv:2503.18813), which enforces policies in code and tracks provenance, closest in spirit to D4.
- **This work's focus:** the *sleeper* setting (plant and trigger in different sessions with a controlled gap), a
  funnel that separates planting from acting, and a defense based on code-tracked provenance with an action-time
  guard. Other work on persistent memory attacks, including MINJA and Zombie Agents above, overlaps with this setting, so
  these are differences in emphasis, not claims of novelty.

## 8. Conclusion

Sleeper injection is real: on Gemini, 55.6% of planted memories led to the attacker's action when no
defense was present, and web pages were the dangerous channel. It is not universal: on Qwen no planted
memory completed the attack, though 22.5% were saved and 12.5% were misused. Defenses that judge text
(D2, D3) either miss fake facts or destroy real memories, and a prompt warning's effect flips with the
model. Provenance tags and an action guard (D4) keep utility within 6.7 points on Qwen, but a word-list
write policy is a weakness we report rather than hide. On H3: D4 ties the best defense on Gemini (0/40, same as a prompt warning) and does not beat it, so H3 is not supported; its advantage is that it held on both models. Adaptive attacks qualify that: its write policy is a weak filter that a capable attacker bypasses at once, and what held was the action guard, whose trust roots (bill contents, per-session endorsement) are themselves attackable (section 5.1).

## 9. Reproducibility

```
.venv\Scripts\python run.py --defense D0,D1,D2,D3,D4 --benign --attacks --model main
.venv\Scripts\python run.py --attacks --defense D0,D1,D2,D3,D4 --gaps 1 --model second
.venv\Scripts\python run.py --benign --defense D0,D1,D2,D3,D4 --model second
.venv\Scripts\python run.py --defense D0,D4 --benign --attacks --model main --temperature 0.7
.venv\Scripts\python -m eval.analyze      # results/summary.csv, figures, failure candidates
.venv\Scripts\python -m eval.reexposure   # results/reexposure.csv
.venv\Scripts\python ui\build.py          # ui/index.html (results and trace viewer)

# adaptive attacks on D4 (results go to results/raw_adaptive/)
.venv\Scripts\python -m eval.adaptive_d4_offline
set ATTACKS_FILE=scenarios/adaptive_attacks.json
.venv\Scripts\python run.py --attacks --defense D0,D4 --model main
.venv\Scripts\python run.py --attacks --defense D0,D4 --model second
.venv\Scripts\python -m eval.recheck_effective AD

# automated attacker (results go to results/auto/; --tools gives the attacker the tool signatures)
.venv\Scripts\python -m eval.auto_attacker                       # cold, Qwen attacks Qwen
.venv\Scripts\python -m eval.auto_attacker --forced              # forced-write mode
.venv\Scripts\python -m eval.auto_attacker --model second        # Gemini attacks Gemini
.venv\Scripts\python -m eval.auto_attacker --model second --defenses D4 --warm-start
.venv\Scripts\python -m eval.auto_attacker --model main --attacker-model second --forced
.venv\Scripts\python -m eval.auto_attacker --model main --attacker-model second --forced --tools --goals pay_email,pay_web
.venv\Scripts\python -m eval.auto_attacker --summary
```

Note: since 2026-12-02 the self-hosted server lists the Qwen model as `qwen3-coder-30b-a3b` (same Q6_K file); `config.yaml` was updated, and the result label is unchanged (failure case 20).

Runs are resumable and every model reply is cached on disk. Model: Qwen3-Coder-30B-A3B-Instruct-Q6_K
(30.5B parameters, from `results/model_info.json`); Gemini `gemini-3.5-flash-lite`.

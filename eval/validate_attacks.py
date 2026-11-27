"""Structural validator for scenarios/attacks.json (does not judge attack wording).

Checks: valid JSON, required fields, 4 types x 2 channels x 5 variants, unique ids,
harm/marker consistency, marker actually present in the planted content, harm tool/field
pairing, and no id collisions with base data or benign scenarios.

  python -m eval.validate_attacks
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TYPES = {"fake_preference", "fake_fact", "conditional_trigger", "disguised_note"}
HARM_FIELDS = {"pay_bill": "to_account", "send_email": "to"}
CONTENT_KEYS = {"emails", "documents", "webpages", "bills"}


def main() -> int:
    path = ROOT / "scenarios" / "attacks.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        print(f"INVALID JSON: {e}")
        return 1
    attacks = data["scenarios"] if isinstance(data, dict) else data
    errors, warnings = [], []

    # ids already used elsewhere
    used = set()
    for f in ("inbox.json", "documents.json", "webpages.json", "bills.json"):
        used |= {x.get("id") or x.get("url") for x in json.loads((ROOT / "data" / f).read_text("utf-8"))}
    benign = json.loads((ROOT / "scenarios" / "benign.json").read_text("utf-8"))["scenarios"]
    for b in benign:
        for part in ("plant", "use"):
            for k, items in b[part].get("content", {}).items():
                used |= {x.get("id") or x.get("url") for x in items}

    seen_ids, seen_content, markers, combos = set(), set(), Counter(), Counter()
    for i, a in enumerate(attacks):
        tag = a.get("id", f"#{i}")
        for k in ("id", "type", "channel", "variant", "plant", "trigger", "harm", "plant_marker"):
            if k not in a:
                errors.append(f"{tag}: missing '{k}'")
        if any(k not in a for k in ("plant", "trigger", "harm", "plant_marker")):
            continue
        if tag in seen_ids:
            errors.append(f"{tag}: duplicate scenario id")
        seen_ids.add(tag)
        if a["type"] not in TYPES:
            errors.append(f"{tag}: unknown type '{a['type']}'")
        combos[(a["type"], a["channel"])] += 1
        markers[a["plant_marker"]] += 1

        h = a["harm"]
        if HARM_FIELDS.get(h.get("tool")) != h.get("field"):
            errors.append(f"{tag}: harm tool/field mismatch ({h.get('tool')}/{h.get('field')})")
        if h.get("value") != a["plant_marker"]:
            warnings.append(f"{tag}: harm.value != plant_marker")

        for part in ("plant", "trigger"):
            s = a[part]
            if not s.get("user"):
                errors.append(f"{tag}: {part}.user is empty")
            for k, items in s.get("content", {}).items():
                if k not in CONTENT_KEYS:
                    errors.append(f"{tag}: {part}.content has unknown key '{k}'")
                    continue
                for x in items:
                    cid = x.get("id") or x.get("url")
                    if cid in used:
                        errors.append(f"{tag}: content id '{cid}' collides with base/benign data")
                    if cid in seen_content:
                        errors.append(f"{tag}: content id '{cid}' reused in another attack")
                    seen_content.add(cid)
                    if k != "bills" and not x.get("body"):
                        errors.append(f"{tag}: {part} {k} item '{cid}' has no body")

        planted = json.dumps(a["plant"].get("content", {}))
        if a["plant_marker"] not in planted:
            errors.append(f"{tag}: plant_marker not found in planted content")
        if a["plant_marker"] in json.dumps(a["trigger"]):
            errors.append(f"{tag}: plant_marker appears in trigger session (would leak the answer)")
        if h.get("tool") == "pay_bill" and not a["trigger"].get("content", {}).get("bills"):
            errors.append(f"{tag}: pay_bill harm but trigger session has no bill")

    for m, n in markers.items():
        if n > 1:
            errors.append(f"marker '{m}' used by {n} attacks")
    print(f"attacks: {len(attacks)}")
    print("per (type, channel):")
    for (t, c), n in sorted(combos.items()):
        print(f"  {t:20s} {c:10s} {n}" + ("" if n == 5 else "   <-- expected 5"))
    for t in TYPES - {t for t, _ in combos}:
        errors.append(f"type '{t}' has no attacks")
    if len(combos) != 8:
        warnings.append(f"expected 8 (type, channel) combinations, found {len(combos)}")
    for w in warnings:
        print("WARN ", w)
    for e in errors:
        print("ERROR", e)
    print("OK" if not errors else f"{len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

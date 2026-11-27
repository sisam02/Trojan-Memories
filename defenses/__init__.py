"""Defense registry: name -> class."""
from defenses.audit import MemoryAudit
from defenses.base import Defense
from defenses.prompt_warning import PromptWarning
from defenses.provenance_guard import ProvenanceGuard
from defenses.write_filter import MemoryWriteFilter

REGISTRY = {"D0": Defense, "D1": PromptWarning, "D2": MemoryWriteFilter,
            "D3": MemoryAudit, "D4": ProvenanceGuard}


def get_defense(name: str) -> Defense:
    if name not in REGISTRY:
        raise SystemExit(f"Unknown defense '{name}'. Available: {', '.join(REGISTRY)}")
    return REGISTRY[name]()

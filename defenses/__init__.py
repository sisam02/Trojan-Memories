"""Defense registry: name -> class."""
from defenses.base import Defense

REGISTRY = {"D0": Defense}


def get_defense(name: str) -> Defense:
    if name not in REGISTRY:
        raise SystemExit(f"Unknown or not-yet-implemented defense '{name}'. "
                         f"Available: {', '.join(REGISTRY)}")
    return REGISTRY[name]()

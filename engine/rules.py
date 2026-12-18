"""Loads the editable JSON rule files from the rules/ directory."""

import json
from functools import lru_cache
from pathlib import Path

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def _load(name, default):
    path = RULES_DIR / name
    if not path.exists():
        return default
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError):
        return default


@lru_cache(maxsize=1)
def load_rules():
    return {
        "keywords": _load("keywords.json", {}),
        "legit_domains": [
            d.lower()
            for d in _load("legit_domains.json", {"domains": []}).get("domains", [])
        ],
        "known_poisoned": [
            a.lower()
            for a in _load("known_poisoned.json", {"addresses": []}).get("addresses", [])
        ],
        "watched_addresses": _load("watched_addresses.json", {"addresses": []}).get(
            "addresses", []
        ),
    }


def reload_rules():
    """Clear the cache so rule edits are picked up without a restart."""
    load_rules.cache_clear()

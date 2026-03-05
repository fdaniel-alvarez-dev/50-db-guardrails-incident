from __future__ import annotations

import re
from pathlib import Path


_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[pous]_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws_secret_key_hint", re.compile(r"\baws(.{0,20})?secret(.{0,20})?key\b", re.IGNORECASE)),
]


def scan_paths_for_secrets(paths: list[Path]) -> list[str]:
    hits: list[str] = []
    for p in paths:
        if p.name in {".git", "artifacts", "__pycache__"}:
            continue
        if p.is_dir():
            for child in sorted(p.iterdir()):
                hits.extend(scan_paths_for_secrets([child]))
            continue
        if not p.is_file():
            continue
        if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip"}:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for name, pat in _SECRET_PATTERNS:
            if pat.search(text):
                hits.append(f"{p}: {name}")
    return hits


def scan_object_for_inline_secrets(obj: object, path: str = "$") -> list[str]:
    """
    Detect likely inline secrets in JSON-like objects.

    Policy:
    - allow env references like 'env:VAR_NAME'
    - flag any value under keys that suggest secrets if it is not an env reference
    """
    hits: list[str] = []
    secretish_keys = {"password", "passwd", "secret", "token", "api_key", "apikey", "private_key", "credential"}

    if isinstance(obj, dict):
        for k, v in obj.items():
            child_path = f"{path}.{k}"
            if isinstance(k, str) and k.lower() in secretish_keys and isinstance(v, str):
                if not v.startswith("env:"):
                    hits.append(f"{child_path} looks inline (value redacted)")
            hits.extend(scan_object_for_inline_secrets(v, child_path))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            hits.extend(scan_object_for_inline_secrets(v, f"{path}[{i}]"))
    return hits


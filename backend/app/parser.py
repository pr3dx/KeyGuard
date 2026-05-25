import math
import re
from dataclasses import dataclass
from typing import Optional
from .patterns import COMPILED_PATTERNS, SENSITIVE_VAR_NAMES, KeyPattern


@dataclass
class DetectedKey:
    var_name: str
    value: str
    masked_value: str
    line_number: int
    pattern_id: Optional[str]
    key_name: str
    service: str
    severity: str
    revoke_url: str
    description: str
    entropy: float
    confidence: str


def calculate_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def mask_value(value: str) -> str:
    if len(value) <= 8:
        return "••••••••"
    return value[:6] + "••••••••••" + value[-4:]


def is_sensitive_var_name(name: str) -> bool:
    lower = name.lower()
    return any(hint in lower for hint in SENSITIVE_VAR_NAMES)


def parse_env_content(content: str) -> list[DetectedKey]:
    detected = []
    seen = set()

    for line_num, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.strip()

        if not line or line.startswith("#"):
            continue

        eq_idx = line.find("=")
        if eq_idx == -1:
            continue

        var_name = line[:eq_idx].strip()
        raw_value = line[eq_idx + 1:].strip()

        if (raw_value.startswith('"') and raw_value.endswith('"')) or \
           (raw_value.startswith("'") and raw_value.endswith("'")):
            raw_value = raw_value[1:-1]

        if not raw_value or len(raw_value) < 8:
            continue

        if var_name in seen:
            continue
        seen.add(var_name)

        entropy = calculate_entropy(raw_value)

        matched_pattern = None
        for pattern, compiled_re in COMPILED_PATTERNS:
            if compiled_re.search(raw_value) or compiled_re.search(line):
                matched_pattern = pattern
                break

        name_is_sensitive = is_sensitive_var_name(var_name)

        qualifies = (
            matched_pattern is not None
            or (name_is_sensitive and entropy > 3.0)
            or (entropy > 4.5 and len(raw_value) > 20)
        )

        if not qualifies:
            continue

        if matched_pattern:
            severity = matched_pattern.severity
            confidence = "high"
            key_name = matched_pattern.name
            service = matched_pattern.service
            revoke_url = matched_pattern.revoke_url
            description = matched_pattern.description
            pattern_id = matched_pattern.id
        elif name_is_sensitive:
            severity = "medium"
            confidence = "medium"
            key_name = "Sensitive variable"
            service = "Unknown"
            revoke_url = ""
            description = f"'{var_name}' has a sensitive name and high entropy value."
            pattern_id = None
        else:
            severity = "low"
            confidence = "low"
            key_name = "High-entropy string"
            service = "Unknown"
            revoke_url = ""
            description = "High-entropy string that may be a secret."
            pattern_id = None

        detected.append(DetectedKey(
            var_name=var_name,
            value=raw_value,
            masked_value=mask_value(raw_value),
            line_number=line_num,
            pattern_id=pattern_id,
            key_name=key_name,
            service=service,
            severity=severity,
            revoke_url=revoke_url,
            description=description,
            entropy=round(entropy, 2),
            confidence=confidence,
        ))

    return detected
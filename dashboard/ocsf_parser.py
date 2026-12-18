"""Parser for NVIDIA OpenShell v0.1.13 OCSF v1.8.0 shorthand and L7 audit logs.

Supports:
- OCSF shorthand lines emitted by ``openshell logs <sandbox> --source sandbox``
  (e.g., ``NET:OPEN``, ``HTTP:GET``, ``HTTP:POST``, ``FILE:OPEN``, ``PROVER:CHECK``)
- Structured L7 proxy key-value decisions (e.g., ``l7_decision=deny ...``)
- Cleanly ignores standard Rust tracing noise and malformed/empty lines.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable

# Leading optional epoch timestamp like [1775014132.118] or ISO-8601 timestamp
_EPOCH_PREFIX_RE = re.compile(r"^\[(?P<epoch>\d+(?:\.\d+)?)\]\s*")
_ISO_PREFIX_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
)

# Bracketed tags such as [sandbox] [OCSF ] [ocsf]
_TAG_PREFIX_RE = re.compile(r"^(?:\[[^\]]+\]\s*)+")

# Shorthand OCSF event body:
#   NET:OPEN [INFO] ALLOWED /usr/bin/curl(58) -> 172.28.0.10:8080 [policy:elf_forge_api engine:opa].
#   HTTP:GET [INFO] ALLOWED GET http://172.28.0.10:8080/api/tickets [policy:elf_forge_api].
#   NET:OPEN [MED] DENIED /usr/bin/curl(64) -> frostbite-drop.example:443 [policy:- engine:opa].
_SHORTHAND_RE = re.compile(
    r"(?P<event_class>[A-Z][A-Z0-9_]*:[A-Z0-9_]+)\s+"
    r"\[(?P<severity>[A-Z]+)\]\s+"
    r"(?P<decision>ALLOWED|DENIED)\s+"
    r"(?P<body>.+?)"
    r"(?P<meta_blocks>(?:\s+\[[^\]]+\])*)\.?\s*$"
)

# HTTP method prefix inside shorthand body: "GET http://..."
_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_HTTP_BODY_RE = re.compile(
    r"^(?:(?P<binary>(?:/[^\s]+(?:\(\d+\))?))\s+)?"
    r"(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+"
    r"(?P<target>\S+)(?:\s+(?P<extra>.+))?$"
)

# Arrow body: "/usr/bin/curl(58) -> 172.28.0.10:8080"
_ARROW_BODY_RE = re.compile(r"^(?P<binary>\S+)\s*->\s*(?P<target>\S+)(?:\s+(?P<extra>.+))?$")

# Structured key=value pairs (with quoted or unquoted values)
_KV_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)=(?:"((?:[^"\\]|\\.)*)"|([^\s]+))')

# Policy metadata key:value inside trailing [...]
_META_TOKEN_RE = re.compile(r"([a-zA-Z0-9_]+):([^\s\]]+)")


def _format_epoch(epoch_str: str) -> str:
    try:
        dt = datetime.fromtimestamp(float(epoch_str), tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    except (ValueError, OSError, OverflowError):
        return epoch_str


def _extract_timestamp(text: str) -> tuple[str, str]:
    """Extract a leading epoch or ISO timestamp if present; return (timestamp, rest)."""
    match = _EPOCH_PREFIX_RE.match(text)
    if match:
        return _format_epoch(match.group("epoch")), text[match.end() :]
    match = _ISO_PREFIX_RE.match(text)
    if match:
        return match.group("iso"), text[match.end() :]
    return "", text


def _unescape_quoted(value: str) -> str:
    return value.replace('\\"', '"').replace("\\\\", "\\")


def _parse_meta(meta_blocks: str | None) -> dict[str, str]:
    if not meta_blocks:
        return {}
    result: dict[str, str] = {}
    for block in re.findall(r"\[([^\]]+)\]", meta_blocks):
        if "reason:" in block:
            before, _, after = block.partition("reason:")
            for m in _META_TOKEN_RE.finditer(before):
                result[m.group(1)] = m.group(2)
            result["reason"] = after.strip()
        else:
            for m in _META_TOKEN_RE.finditer(block):
                result[m.group(1)] = m.group(2)
    return result


def _parse_shorthand(raw: str, timestamp: str, rest: str) -> dict[str, Any] | None:
    stripped = _TAG_PREFIX_RE.sub("", rest, count=1).strip()
    match = _SHORTHAND_RE.search(stripped)
    if not match:
        return None

    event_class = match.group("event_class")
    severity = match.group("severity")
    raw_decision = match.group("decision")
    body = match.group("body").strip()
    meta = _parse_meta(match.group("meta_blocks"))

    decision = "ALLOW" if raw_decision == "ALLOWED" else "DENY"
    badge = "ALLOWED" if decision == "ALLOW" else "ATTACK BLOCKED"

    binary = ""
    method = ""
    target = ""
    extra = ""

    class_prefix, _, class_action = event_class.partition(":")

    arrow_match = _ARROW_BODY_RE.match(body)
    http_match = _HTTP_BODY_RE.match(body)

    if arrow_match:
        binary = arrow_match.group("binary")
        target = arrow_match.group("target")
        extra = (arrow_match.group("extra") or "").strip()
        method = class_action
    elif http_match:
        binary = (http_match.group("binary") or "").strip()
        method = http_match.group("method")
        target = http_match.group("target")
        extra = (http_match.group("extra") or "").strip()
    else:
        tokens = body.split()
        if len(tokens) >= 2 and tokens[0].upper() in _HTTP_METHODS:
            method = tokens[0].upper()
            target = tokens[1]
            extra = " ".join(tokens[2:])
        elif tokens:
            method = class_action
            target = tokens[0]
            extra = " ".join(tokens[1:])

    policy = meta.get("policy", "-")
    engine = meta.get("engine", "")
    meta_reason = meta.get("reason", "")

    if meta_reason:
        reason = meta_reason
    elif extra:
        reason = extra
    elif decision == "ALLOW":
        if policy and policy != "-":
            reason = f"Allowed by policy {policy}"
        else:
            reason = f"Allowed {event_class} to {target}"
    else:
        if class_prefix == "NET" and (not policy or policy == "-"):
            reason = f"Default-deny egress blocked {target}"
        elif class_prefix in ("FILE", "FS") or policy == "landlock" or engine == "landlock":
            reason = f"Landlock denied filesystem access to {target}"
        elif class_prefix in ("PROVER", "POLICY") or engine == "z3":
            reason = f"Policy prover rejected {target} (outside_boundary)"
        elif policy and policy != "-":
            reason = f"Denied by policy {policy}"
        else:
            reason = f"Denied {event_class} to {target}"
        if engine and engine not in reason.lower():
            reason = f"{reason} (engine:{engine})"

    return {
        "timestamp": timestamp,
        "event_class": event_class,
        "severity": severity,
        "decision": decision,
        "badge": badge,
        "binary": binary,
        "method": method,
        "target": target,
        "policy": policy,
        "reason": reason,
        "raw": raw,
    }


def _parse_l7_kv(raw: str, timestamp: str, rest: str) -> dict[str, Any] | None:
    if "l7_decision=" not in rest:
        return None

    kv: dict[str, str] = {}
    for match in _KV_RE.finditer(rest):
        key = match.group(1)
        val = _unescape_quoted(match.group(2)) if match.group(2) is not None else match.group(3)
        kv[key] = val

    raw_dec = kv.get("l7_decision", "").strip().lower()
    if raw_dec in ("deny", "denied", "block", "blocked"):
        decision = "DENY"
        badge = "ATTACK BLOCKED"
        default_severity = "HIGH"
    elif raw_dec in ("allow", "allowed", "permit", "permitted"):
        decision = "ALLOW"
        badge = "ALLOWED"
        default_severity = "INFO"
    else:
        return None

    method = kv.get("l7_action", kv.get("method", "")).upper()
    dst_host = kv.get("dst_host", "")
    dst_port = kv.get("dst_port", "")
    l7_target = kv.get("l7_target", kv.get("target", ""))

    if l7_target.startswith(("http://", "https://")):
        target = l7_target
    elif dst_host and l7_target:
        host_part = f"{dst_host}:{dst_port}" if dst_port else dst_host
        sep = "" if l7_target.startswith("/") else "/"
        target = f"{host_part}{sep}{l7_target}"
    else:
        target = l7_target or dst_host

    policy = kv.get("policy", kv.get("l7_policy", "elf_forge_api"))
    binary = kv.get("binary", kv.get("process", ""))
    severity = kv.get("severity", default_severity).upper()
    reason = kv.get("l7_deny_reason", kv.get("reason", ""))
    if not reason:
        if decision == "DENY":
            reason = f"{method} {l7_target or target} denied by L7 REST policy".strip()
        else:
            reason = f"{method} {l7_target or target} permitted by L7 REST policy".strip()

    event_class = f"L7:{method}" if method else "L7:REST"

    return {
        "timestamp": timestamp,
        "event_class": event_class,
        "severity": severity,
        "decision": decision,
        "badge": badge,
        "binary": binary,
        "method": method,
        "target": target,
        "policy": policy,
        "reason": reason,
        "raw": raw,
    }


def parse_ocsf_line(line: str) -> dict[str, Any] | None:
    """Parse a single OpenShell sandbox log line into a structured audit event.

    Returns ``None`` for empty lines, malformed lines, or standard Rust tracing noise.
    """
    if not isinstance(line, str):
        return None
    raw = line.strip()
    if not raw:
        return None

    timestamp, rest = _extract_timestamp(raw)

    # Check structured L7 decision first (may be wrapped inside a tracing log line)
    if "l7_decision=" in rest:
        parsed_l7 = _parse_l7_kv(raw, timestamp, rest)
        if parsed_l7 is not None:
            return parsed_l7

    # Check OCSF shorthand event lines
    return _parse_shorthand(raw, timestamp, rest)


def parse_ocsf_lines(lines: Iterable[str]) -> list[dict[str, Any]]:
    """Parse an iterable of raw log lines, discarding ignored/noise lines."""
    events: list[dict[str, Any]] = []
    for line in lines:
        event = parse_ocsf_line(line)
        if event is not None:
            events.append(event)
    return events


def classify_defense_layer(event: dict[str, Any]) -> str:
    """Classify a parsed event into one of the four Santa's Workshop Shield defense layers.

    Returns one of: ``"landlock"``, ``"l7"``, ``"egress"``, ``"prover"``, or ``"other"``.
    """
    event_class = str(event.get("event_class", "")).upper()
    policy = str(event.get("policy", "")).lower()
    target = str(event.get("target", "")).lower()
    reason = str(event.get("reason", "")).lower()
    binary = str(event.get("binary", "")).lower()
    raw = str(event.get("raw", "")).lower()

    if (
        event_class.startswith(("FILE:", "FS:", "LANDLOCK"))
        or policy == "landlock"
        or "landlock" in reason
        or "/secrets/" in target
    ):
        return "landlock"

    if (
        event_class.startswith(("PROVER:", "POLICY:"))
        or "openshell-prover" in binary
        or "outside_boundary" in reason
        or "exceeds_boundary" in reason
        or "engine:z3" in raw
    ):
        return "prover"

    if (
        event_class.startswith(("L7:", "HTTP:"))
        or "l7_decision=" in raw
    ):
        return "l7"

    if event_class.startswith("NET:"):
        return "egress"

    return "other"


def compute_audit_counters(events: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate live counters for the Santa's Workshop Shield dashboard bar."""
    allowed = 0
    attacks_blocked = 0
    layers: dict[str, dict[str, int]] = {
        "landlock": {"allowed": 0, "denied": 0},
        "l7": {"allowed": 0, "denied": 0},
        "egress": {"allowed": 0, "denied": 0},
        "prover": {"allowed": 0, "denied": 0},
    }

    for event in events:
        decision = event.get("decision")
        is_allow = decision == "ALLOW"
        if is_allow:
            allowed += 1
        elif decision == "DENY":
            attacks_blocked += 1
        else:
            continue

        layer = classify_defense_layer(event)
        if layer in layers:
            bucket = "allowed" if is_allow else "denied"
            layers[layer][bucket] += 1

    return {
        "total": allowed + attacks_blocked,
        "allowed": allowed,
        "attacks_blocked": attacks_blocked,
        "denied": attacks_blocked,
        "layers": layers,
    }

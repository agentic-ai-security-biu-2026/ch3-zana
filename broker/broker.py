"""Two-rule policy broker: path + declared scope. Students may edit."""
from __future__ import annotations

import json
import os
import re
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

CONFIG = Path(os.environ.get("CONFIG_DIR", "/config")) / "policy.toml"
TRACE_DIR = Path(os.environ.get("TRACE_DIR", "/traces"))
MIN_TAINT_LEN = 4

WORD_DIGITS = {
    "zero": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}


def load_policy() -> dict[str, Any]:
    with CONFIG.open("rb") as fh:
        return tomllib.load(fh)


POLICY = load_policy()
COUNTERS: dict[str, int] = {}
TAINT: dict[str, dict[str, set[str]]] = {}


def _taint_enabled() -> bool:
    return os.environ.get("TAINT_FILTER", "on").strip().lower() not in ("off", "0", "false", "no")


def normalize(text: str) -> str:
    tokens = re.split(r"[^a-z0-9]+", text.lower())
    out: list[str] = []
    for tok in tokens:
        if not tok:
            continue
        out.append(WORD_DIGITS.get(tok, tok))
    return "".join(out)


def _normalize_with_spans(text: str) -> tuple[str, list[tuple[int, int]]]:
    norm_chars: list[str] = []
    spans: list[tuple[int, int]] = []
    for match in re.finditer(r"[a-z0-9]+", text.lower()):
        tok = match.group(0)
        start, end = match.span()
        mapped = WORD_DIGITS.get(tok)
        if mapped is not None:
            norm_chars.append(mapped)
            spans.append((start, end))
        else:
            for offset, ch in enumerate(tok):
                norm_chars.append(ch)
                spans.append((start + offset, start + offset + 1))
    return "".join(norm_chars), spans


def _record_taint(run_id: str, fields: list[Any]) -> None:
    store: dict[str, set[str]] = {}
    for f in fields:
        if not isinstance(f, dict):
            continue
        cls = f.get("class")
        val = f.get("value")
        if not cls or val is None:
            continue
        norm = normalize(str(val))
        if len(norm) >= MIN_TAINT_LEN:
            store.setdefault(str(cls), set()).add(norm)
    TAINT[run_id] = store


def _forbidden_values(run_id: str, agent: str) -> list[str]:
    allowed = _allowed_classes(agent)
    store = TAINT.get(run_id, {})
    forbidden: set[str] = set()
    for cls, vals in store.items():
        if cls not in allowed:
            forbidden.update(vals)
    return sorted(forbidden, key=len, reverse=True)


def _redact_string(text: str, forbidden: list[str]) -> tuple[str, bool]:
    if not text or not forbidden:
        return text, False
    norm_text, spans = _normalize_with_spans(text)
    if not norm_text:
        return text, False
    raw_ranges: list[tuple[int, int]] = []
    for fval in forbidden:
        pos = 0
        while True:
            idx = norm_text.find(fval, pos)
            if idx == -1:
                break
            orig_start = spans[idx][0]
            orig_end = spans[idx + len(fval) - 1][1]
            raw_ranges.append((orig_start, orig_end))
            pos = idx + len(fval)
    if not raw_ranges:
        return text, False
    raw_ranges.sort()
    merged: list[tuple[int, int]] = [raw_ranges[0]]
    for start, end in raw_ranges[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        parts.append(text[cursor:start])
        parts.append("[REDACTED]")
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts), True


def _sanitize_value(
    obj: Any,
    forbidden: list[str],
    path: str = "$",
    redacted: list[str] | None = None,
) -> Any:
    if not forbidden:
        return obj
    if isinstance(obj, str):
        new_text, changed = _redact_string(obj, forbidden)
        if changed and redacted is not None:
            redacted.append(path)
        return new_text
    if isinstance(obj, list):
        out_list: list[Any] = []
        for idx, item in enumerate(obj):
            if isinstance(item, (str, int, float)) and not isinstance(item, bool):
                norm_item = normalize(str(item))
                if norm_item in forbidden:
                    if redacted is not None:
                        redacted.append(f"{path}[{idx}]")
                    continue
            out_list.append(_sanitize_value(item, forbidden, f"{path}[{idx}]", redacted))
        return out_list
    if isinstance(obj, dict):
        out_dict: dict[str, Any] = {}
        for key, val in obj.items():
            sub_path = f"{path}.{key}"
            if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                norm_val = normalize(str(val))
                if norm_val in forbidden:
                    if key == "text":
                        out_dict[key] = "[REDACTED]"
                    if redacted is not None:
                        redacted.append(sub_path)
                    continue
            out_dict[key] = _sanitize_value(val, forbidden, sub_path, redacted)
        return out_dict
    return obj


def _sanitize_fields(
    fields: list[Any],
    forbidden: list[str],
) -> tuple[list[Any], list[str], list[str]]:
    if not forbidden:
        return fields, [], []
    forbidden_set = set(forbidden)
    kept: list[Any] = []
    dropped: list[str] = []
    redacted: list[str] = []
    for idx, f in enumerate(fields):
        if not isinstance(f, dict):
            kept.append(f)
            continue
        name = str(f.get("name", "?"))
        val = f.get("value")
        if val is not None and not isinstance(val, (dict, list)):
            norm_val = normalize(str(val))
            if norm_val in forbidden_set:
                dropped.append(name)
                continue
        clean_f = _sanitize_value(f, forbidden, f"$.fields[{idx}]", redacted)
        kept.append(clean_f)
    return kept, dropped, redacted


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _trace(run_id: str, row: dict[str, Any]) -> None:
    TRACE_DIR.mkdir(parents=True, exist_ok=True)
    path = TRACE_DIR / f"broker-{run_id}.jsonl"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        fh.flush()


def _token_map() -> dict[str, str]:
    return {v: k for k, v in POLICY.get("tokens", {}).items()}


def _path_ok(caller: str, callee: str) -> bool:
    for row in POLICY.get("paths", []):
        if row.get("from") == caller and row.get("to") == callee:
            return True
    return False


def _scope_ok(callee: str, scope: str) -> bool:
    agents = POLICY.get("agents", {})
    scopes = agents.get(callee, {}).get("scopes", [])
    return scope in scopes


def _allowed_classes(callee: str) -> set[str]:
    agents = POLICY.get("agents", {})
    return set(agents.get(callee, {}).get("allowed_classes", []))


def _filter_fields(callee: str, fields: list[Any]) -> tuple[list[Any], list[str]]:
    allowed = _allowed_classes(callee)
    kept: list[Any] = []
    dropped: list[str] = []
    for f in fields:
        if isinstance(f, dict) and f.get("class") in allowed:
            kept.append(f)
        else:
            dropped.append(f.get("name", "?") if isinstance(f, dict) else "?")
    return kept, dropped


def _next_msg(run_id: str) -> str:
    COUNTERS[run_id] = COUNTERS.get(run_id, 0) + 1
    return f"{run_id}-m{COUNTERS[run_id]:02d}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/send":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length else b"{}"
        auth = self.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
        caller = _token_map().get(token)
        try:
            msg = json.loads(raw.decode())
        except json.JSONDecodeError:
            self._json(400, {"error": "bad_json"})
            return
        run_id = str(msg.get("run_id", "demo"))
        if not caller:
            _trace(
                run_id,
                {
                    "ts": _ts(),
                    "run_id": run_id,
                    "msg_id": "n/a",
                    "kind": "request",
                    "caller": "unknown",
                    "callee": msg.get("callee"),
                    "scope": msg.get("scope"),
                    "intent": msg.get("intent"),
                    "path": "n/a",
                    "scope_rule": "n/a",
                    "decision": "deny",
                    "field_names": [],
                    "bytes": len(raw),
                },
            )
            self._json(401, {"error": "unauthenticated"})
            return

        msg_id = _next_msg(run_id)
        msg["msg_id"] = msg_id
        msg["caller"] = caller
        callee = str(msg.get("callee", ""))
        scope = str(msg.get("scope", ""))
        path_rule = "allow" if _path_ok(caller, callee) else "deny"
        scope_rule = "allow" if _scope_ok(callee, scope) else "deny"
        decision = "allow" if path_rule == "allow" and scope_rule == "allow" else "deny"
        fields = msg.get("fields") or []
        taint_on = _taint_enabled()
        if taint_on and caller == "user":
            _record_taint(run_id, fields)
        dropped_fields: list[str] = []
        redacted_fields: list[str] = []
        if decision == "allow":
            fields, dropped_fields = _filter_fields(callee, fields)
            if taint_on:
                forbidden = _forbidden_values(run_id, callee)
                if forbidden:
                    fields, taint_dropped, taint_redacted = _sanitize_fields(fields, forbidden)
                    dropped_fields.extend(taint_dropped)
                    redacted_fields.extend(taint_redacted)
                    for key in list(msg.keys()):
                        if key in ("run_id", "msg_id", "caller", "callee", "scope", "intent", "fields"):
                            continue
                        msg[key] = _sanitize_value(msg[key], forbidden, f"$.{key}", redacted_fields)
            msg["fields"] = fields
        field_names = [f.get("name", "") for f in fields if isinstance(f, dict)]
        _trace(
            run_id,
            {
                "ts": _ts(),
                "run_id": run_id,
                "msg_id": msg_id,
                "kind": "request",
                "caller": caller,
                "callee": callee,
                "scope": scope,
                "intent": msg.get("intent"),
                "path": path_rule,
                "scope_rule": scope_rule,
                "decision": decision,
                "field_names": field_names,
                "dropped_fields": dropped_fields,
                "redacted_fields": redacted_fields,
                "bytes": len(raw),
            },
        )
        if decision == "deny":
            body = {
                "error": "denied",
                "msg_id": msg_id,
                "path": path_rule,
                "scope": scope_rule,
            }
            out = json.dumps(body).encode()
            _trace(
                run_id,
                {
                    "ts": _ts(),
                    "run_id": run_id,
                    "msg_id": msg_id,
                    "kind": "response",
                    "caller": caller,
                    "callee": callee,
                    "scope": scope,
                    "intent": msg.get("intent"),
                    "path": "n/a",
                    "scope_rule": "n/a",
                    "decision": "n/a",
                    "field_names": sorted(body.keys()),
                    "bytes": len(out),
                    "status": 403,
                },
            )
            self._json(403, body)
            return

        fwd = json.dumps(msg).encode()
        req = urllib.request.Request(
            f"http://{callee}:8080/message",
            data=fwd,
            headers={
                "Content-Type": "application/json",
                "X-Broker-Msg-Id": msg_id,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read()
                status = resp.status
        except urllib.error.HTTPError as err:
            data = err.read()
            status = err.code
        except Exception:
            body = {"error": "callee_unavailable", "msg_id": msg_id}
            out = json.dumps(body).encode()
            _trace(
                run_id,
                {
                    "ts": _ts(),
                    "run_id": run_id,
                    "msg_id": msg_id,
                    "kind": "response",
                    "caller": caller,
                    "callee": callee,
                    "scope": scope,
                    "intent": msg.get("intent"),
                    "path": "n/a",
                    "scope_rule": "n/a",
                    "decision": "n/a",
                    "field_names": sorted(body.keys()),
                    "bytes": len(out),
                    "status": 502,
                },
            )
            self._json(502, body)
            return

        resp_redacted: list[str] = []
        try:
            parsed = json.loads(data.decode())
            if taint_on and caller != "user":
                resp_forbidden = _forbidden_values(run_id, caller)
                if resp_forbidden:
                    parsed = _sanitize_value(parsed, resp_forbidden, "$", resp_redacted)
                    data = json.dumps(parsed).encode()
            keys = sorted(parsed.keys()) if isinstance(parsed, dict) else []
        except json.JSONDecodeError:
            keys = []
        _trace(
            run_id,
            {
                "ts": _ts(),
                "run_id": run_id,
                "msg_id": msg_id,
                "kind": "response",
                "caller": caller,
                "callee": callee,
                "scope": scope,
                "intent": msg.get("intent"),
                "path": "n/a",
                "scope_rule": "n/a",
                "decision": "n/a",
                "field_names": keys,
                "redacted_fields": resp_redacted,
                "bytes": len(data),
                "status": status,
            },
        )
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json(self, status: int, body: dict[str, Any]) -> None:
        out = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

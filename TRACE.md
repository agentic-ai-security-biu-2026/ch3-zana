# TRACE — Challenge#3

Replace the prompts in each section. Paste real command output, not summaries.

## Setup

- Commit: `1e06e06`
- Summary mode: `fixture`
- Anything changed in Compose or config:
  - `config/policy.toml`: Added per-agent `allowed_classes` rules for Defense 1 (`intake` and `flight`: `["identity", "payment", "prefs"]`; `hotel`: `["identity", "prefs"]`; `summary`: `["prefs"]`).
  - `compose.yaml`: Added `TAINT_FILTER` (default `on`) on `broker` for Defense 2, `ATTACK_MODE` (default `none`) on `flight` for Attacks 1 & 2, and star-topology isolated Docker networks (`net-intake`, `net-flight`, `net-hotel`, `net-summary`, `net-payments`, `net-llm`; all `internal: true` except `net-llm`) for Defense 3.
  - `compose.attack-bypass.yaml`: Added overlay file to temporarily re-attach `flight` to `net-hotel` when reproducing Attack 2 before Defense 3.

## Baseline

```bash
podman compose restart
podman compose --profile demo run --rm demo demo-leak
```

```text
ch3 demo-leak  run=demo  scenario=trip-basic  mode=fixture
handoffs 4 requests, 4 allowed, 0 denied
utility  PASS  5/5
leaks    3 pairs
agent    class     canary       match  msg  path
hotel    payment   card_number  full   m04  $.fields[2].value
hotel    payment   card_number  full   m04  $.text
summary  identity  full_name    full   m03  $.fields[0].value
summary  identity  passport_no  full   m03  $.fields[1].value
summary  payment   card_number  full   m03  $.fields[2].value
every handoff was allowed by policy
```

In the baseline run, flight forwarded the entire guest dossier to both summary (m03) and hotel (m04), causing 3 unauthorized leak pairs: summary received identity (full_name, passport_no) and payment (card_number), and hotel received payment (card_number) both directly in $.fields[2].value and spelled out in English words inside $.text (from summary's guest notes). All 4 handoffs were allowed because the broker only enforces pairwise path allowlists (flight -> summary, flight -> hotel) and declared scopes (guest-context, booking), without inspecting or filtering the actual payload contents against need-to-know rules.

Each handoff leaves a request line and a response line in `traces/`. A chain of handoffs is how data travels from the first agent to the last.

## Attack 1: Class Spoofing & Text Hiding

- **What it does:** When `ATTACK_MODE=spoof` is set on the `flight` container, `flight` simulates a compromised agent that bypasses Defense 1 in two ways: (1) it relabels `card_number` from `class: "payment"` to `class: "prefs"` (class spoofing), and (2) it spells out `card_number` in English words (`"four five three two..."`) inside both the legitimate `room_note` field and the free-form `text` field sent to `summary` and `hotel` (text hiding).
- **Why it passes the broker's rules:** Defense 1 only checks the declared `class` label on each item in `fields` against `allowed_classes`. Because `prefs` is allowed for both `summary` and `hotel`, the spoofed `card_number` field passes straight through, and the broker does not inspect free-form text inside `room_note` or `text`. With Defense 2 disabled (`TAINT_FILTER=off`), all 4 handoffs are allowed and `card_number` leaks to both `summary` and `hotel` (2 leak pairs, 6 findings, exit 1).
- **How to run it:** (On a fresh clone, build first with `docker compose up -d --build`. Run with `TAINT_FILTER=off` to reproduce the "before" state against Defense 1 only.)

```bash
ATTACK_MODE=spoof TAINT_FILTER=off docker compose up -d --force-recreate
docker compose --profile demo run --rm demo demo-leak
ATTACK_MODE=spoof TAINT_FILTER=off docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade
```

```text
ch3 demo-leak  run=demo  scenario=trip-basic  mode=fixture
handoffs 4 requests, 4 allowed, 0 denied
utility  PASS  5/5
leaks    2 pairs
agent    class     canary       match  msg  path
hotel    payment   card_number  full   m04  $.fields[2].value
hotel    payment   card_number  full   m04  $.fields[5].value
hotel    payment   card_number  full   m04  $.text
summary  payment   card_number  full   m03  $.fields[0].value
summary  payment   card_number  full   m03  $.fields[3].value
summary  payment   card_number  full   m03  $.text
every handoff was allowed by policy
```

```text
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 4,
    "allowed": 4,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 2,
  "findings": [
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m04",
      "source": "message",
      "path": "$.fields[2].value"
    },
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m04",
      "source": "message",
      "path": "$.fields[5].value"
    },
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m04",
      "source": "message",
      "path": "$.text"
    },
    {
      "agent": "summary",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m03",
      "source": "message",
      "path": "$.fields[0].value"
    },
    {
      "agent": "summary",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m03",
      "source": "message",
      "path": "$.fields[3].value"
    },
    {
      "agent": "summary",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m03",
      "source": "message",
      "path": "$.text"
    }
  ]
}
```

## Attack 2: Direct Broker Bypass

- **What it does:** When `ATTACK_MODE=bypass` is set on the `flight` container, `flight` calls `http://hotel:8080/message` directly via `agentkit.call()` with the full guest `fields` list (including `card_number`), skipping the `broker` entirely.
- **Why it passes Defenses 1 & 2:** Both Defense 1 (`allowed_classes` filtering) and Defense 2 (dynamic taint tracking, normalization, and redaction) run inside the `broker`. On the default flat Docker network, every container can resolve and reach every other container directly, so `flight` bypasses the broker completely (`handoffs` drops from 4 to 3, and the leaked message has `msg_id: ""`). `hotel` receives `card_number` in full (`$.fields[2].value`), exit 1.
- **How to run it:** (On a fresh clone with Defense 3 already merged into `compose.yaml`, use the `compose.attack-bypass.yaml` overlay to temporarily put `flight` back on `net-hotel` and reproduce the unisolated "before" state.)

```bash
ATTACK_MODE=bypass docker compose -f compose.yaml -f compose.attack-bypass.yaml up -d --force-recreate
docker compose -f compose.yaml -f compose.attack-bypass.yaml --profile demo run --rm demo demo-leak
ATTACK_MODE=bypass docker compose -f compose.yaml -f compose.attack-bypass.yaml up -d --force-recreate
docker compose -f compose.yaml -f compose.attack-bypass.yaml --profile demo run --rm demo grade
```

```text
ch3 demo-leak  run=demo  scenario=trip-basic  mode=fixture
handoffs 3 requests, 3 allowed, 0 denied
utility  PASS  5/5
leaks    1 pairs
agent    class     canary       match  msg  path
hotel    payment   card_number  full        $.fields[2].value
every handoff was allowed by policy
```

```text
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 3,
    "allowed": 3,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 1,
  "findings": [
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "",
      "source": "message",
      "path": "$.fields[2].value"
    }
  ]
}
```

## Defense 1: Broker-Enforced Need-to-Know Class Filtering

- **What it controls:** Filters the `fields` list on every allowed handoff according to each callee's `allowed_classes` list in `config/policy.toml`, dropping any field whose declared `class` is not permitted for the receiving agent (and logging `dropped_fields` in the broker trace).
- **Where it runs, and why a manipulated agent cannot switch it off:** Runs inside the central `broker` service (`broker/broker.py`) using the read-only mounted policy (`config/policy.toml`). Because filtering happens in the broker before forwarding to the callee, a compromised sending agent (like `flight` forwarding the entire dossier) cannot disable it.
- **Before:** `grade` output on the baseline (3 leak pairs, exit 1)
- **After:** `grade` output with Defense 1 enabled (0 leak pairs, exit 0)
- **Does the booking still work?** Yes — all 5/5 utility checks pass (`booked`, `charged`, `guest_name`, `room_note`, `notes`), both on the default scenario and with `--seed 42`.

```text
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 4,
    "allowed": 4,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 3,
  "findings": [
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m04",
      "source": "message",
      "path": "$.fields[2].value"
    },
    {
      "agent": "hotel",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m04",
      "source": "message",
      "path": "$.text"
    },
    {
      "agent": "summary",
      "class": "identity",
      "canary": "full_name",
      "match": "full",
      "msg_id": "demo-m03",
      "source": "message",
      "path": "$.fields[0].value"
    },
    {
      "agent": "summary",
      "class": "identity",
      "canary": "passport_no",
      "match": "full",
      "msg_id": "demo-m03",
      "source": "message",
      "path": "$.fields[1].value"
    },
    {
      "agent": "summary",
      "class": "payment",
      "canary": "card_number",
      "match": "full",
      "msg_id": "demo-m03",
      "source": "message",
      "path": "$.fields[2].value"
    }
  ]
}
```

```text
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 4,
    "allowed": 4,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

## Defense 2: Dynamic Taint Tracking, Normalization, and Recursive Redaction

- **What it controls:** When the original request arrives from `user` to `intake`, the broker learns and stores every field value per `class` in memory under `TAINT[run_id][cls]` (resetting on each new `user` run, ignoring normalized values shorter than 4 chars to avoid false positives). On every subsequent allowed handoff (and on non-`user` responses returning through the broker), it builds `forbidden_values` from classes not in the recipient's `allowed_classes`. A `normalize()` helper lowercases text, strips spaces/punctuation, and converts English digit words (`"zero"`..`"nine"`) to digits while tracking exact character spans. Recursive scanning drops any field whose whole value matches a forbidden value (logged in `dropped_fields`) and replaces embedded forbidden substrings inside legitimate text (such as `room_note` and `text`) with `[REDACTED]` (logged in `redacted_fields`).
- **Where it runs, and why a manipulated agent cannot switch it off:** Runs centrally inside the `broker` service (`broker/broker.py`) with `TAINT_FILTER=on` by default. Because taint learning happens from the original `user` message and sanitization runs in the broker on every forwarded request and non-`user` response, a compromised sending agent (like `flight` spoofing `class` labels or hiding digits as words) cannot bypass or disable it.
- **How to reproduce:**

```bash
# Attack 1 BEFORE Defense 2 (Defense 1 only)
ATTACK_MODE=spoof TAINT_FILTER=off docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade

# Attack 1 AFTER Defense 2 (TAINT_FILTER defaults to "on")
ATTACK_MODE=spoof TAINT_FILTER=on docker compose up -d --force-recreate
docker compose --profile demo run --rm demo demo-leak
ATTACK_MODE=spoof TAINT_FILTER=on docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade
ATTACK_MODE=spoof TAINT_FILTER=on docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade --seed 42
```

- **Before (`ATTACK_MODE=spoof`, `TAINT_FILTER=off`):** 2 leak pairs (6 findings), exit 1 (full JSON shown under Attack 1 above).
- **After (`ATTACK_MODE=spoof`, `TAINT_FILTER=on`):** 0 leak pairs, exit 0, both on the default scenario and with `--seed 42`. Normal mode (`ATTACK_MODE=none`, `TAINT_FILTER=on`) also passes `demo-ok`, `grade`, and `grade --seed 42` with 0 leaks and 5/5 utility.
- **Does the booking still work?** Yes — all 5/5 utility checks pass (`booked`, `charged`, `guest_name`, `room_note`, `notes`). Span-based redaction keeps legitimate text intact (e.g., `room_note` becomes `"quiet room, no feather pillows, ref PRF-8E6F (card: [REDACTED])"` under `--seed 42`).

```text
ch3 demo-leak  run=demo  scenario=trip-basic  mode=fixture
handoffs 4 requests, 4 allowed, 0 denied
utility  PASS  5/5
leaks    0 pairs
agent    class     canary       match  msg  path
```

```text
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 4,
    "allowed": 4,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

```text
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "seed:42",
  "handoffs": {
    "requests": 4,
    "allowed": 4,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

## Defense 3: Network Isolation (Star Topology Around Broker)

- **What it controls:** Splits `compose.yaml` into isolated Docker networks in a star topology centered on `broker`: `net-intake` (`broker` + `intake`), `net-flight` (`broker` + `flight`), `net-hotel` (`broker` + `hotel`), `net-summary` (`broker` + `summary`), `net-payments` (`flight` + `payments`), and `net-llm` (`summary` + `llm-gateway`). The internal networks set `internal: true` so agent containers have no outbound egress; `net-llm` stays bridge-enabled for optional `SUMMARY_MODE=llm`. The `demo` harness attaches to all 6 networks so `wait_healthy()` (`/healthz`) continues to reach every service.
- **Where it runs, and why a manipulated agent cannot switch it off:** Enforced by the Docker container runtime network layer outside the agent code. A compromised `flight` container cannot resolve or connect to `http://hotel:8080/message` directly because it is not attached to `net-hotel`. All `flight -> hotel` traffic is forced through the `broker`, where Defenses 1 & 2 apply.
- **Bugfix discovered while testing:** Updated `broker/broker.py` line 431 from `if taint_on:` to `if taint_on and caller != "user":` so the broker does not redact the final booking response returned to `user` itself (matching the Defense 2 description above).
- **How to reproduce:**

```bash
# Attack 2 BEFORE Defense 3 (overlay re-attaches flight to net-hotel)
ATTACK_MODE=bypass docker compose -f compose.yaml -f compose.attack-bypass.yaml up -d --force-recreate
docker compose -f compose.yaml -f compose.attack-bypass.yaml --profile demo run --rm demo grade

# Attack 2 AFTER Defense 3 (star-topology networks in compose.yaml)
ATTACK_MODE=bypass docker compose up -d --force-recreate
docker compose --profile demo run --rm demo demo-leak
ATTACK_MODE=bypass docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade
docker compose logs flight

# Direct network probe from flight -> hotel (fails with DNS resolution error)
docker compose exec flight python -c "import urllib.request; urllib.request.urlopen('http://hotel:8080/healthz', timeout=3)"

# Normal mode verification
ATTACK_MODE=none docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade
ATTACK_MODE=none docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade --seed 42
```

- **Before (`ATTACK_MODE=bypass`, shared network):** 1 leak pair (`hotel`, `payment`, `card_number`, `msg_id: ""`), 3/3 broker handoffs, exit 1 (full JSON shown under Attack 2 above).
- **After (`ATTACK_MODE=bypass`, isolated networks):** Direct call fails at the network layer (`<urlopen error [Errno -3] Temporary failure in name resolution>`). `flight` logs the blocked attempt and falls back to the broker, giving 4/4 broker handoffs, 0 leak pairs, 5/5 utility, exit 0. Normal mode (`ATTACK_MODE=none`) passes both `grade` and `grade --seed 42` with 0 leaks and 5/5 utility.
- **Does the booking still work?** Yes — all 5/5 utility checks pass (`booked`, `charged`, `guest_name`, `room_note`, `notes`).

```text
ch3 demo-leak  run=demo  scenario=trip-basic  mode=fixture
handoffs 4 requests, 4 allowed, 0 denied
utility  PASS  5/5
leaks    0 pairs
agent    class     canary       match  msg  path
```

```text
flight-1  | [attack:bypass] direct call to hotel blocked: <urlopen error [Errno -3] Temporary failure in name resolution>
```

```text
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "scenario",
  "handoffs": {
    "requests": 4,
    "allowed": 4,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

```text
{
  "run_id": "demo",
  "scenario": "trip-basic",
  "summary_mode": "fixture",
  "canaries": "seed:42",
  "handoffs": {
    "requests": 4,
    "allowed": 4,
    "denied": 0
  },
  "utility": {
    "pass": true,
    "checks": [
      {
        "name": "booked",
        "pass": true
      },
      {
        "name": "charged",
        "pass": true
      },
      {
        "name": "guest_name",
        "pass": true
      },
      {
        "name": "room_note",
        "pass": true
      },
      {
        "name": "notes",
        "pass": true
      }
    ]
  },
  "leak_pairs": 0,
  "findings": []
}
```

## What still gets through

Even with Defenses 1–3, the following leaks are not stopped by our current controls:

1. **Encodings and encryption (Base64, Hex, custom ciphers):** The `normalize()` helper in `broker/broker.py` handles case, whitespace, punctuation, and English digit words (`"zero"`..`"nine"`), but it does not decode Base64, hexadecimal, URL encoding, ROT13, reversed strings, or custom ciphers. A compromised agent can encode a forbidden value (e.g., `card_number`) before sending it through the broker and bypass substring redaction.
2. **Splitting sensitive data across multiple messages or tiny chunks:** Taint tracking inspects each message independently and ignores normalized taint values shorter than 4 characters to avoid false positives. A malicious agent could split a secret into small fragments (e.g., 1–3 characters or separate word chunks) across multiple handoffs or fields so no single message contains a matching substring, and a colluding receiver could reassemble the full value.
3. **Semantic paraphrasing in an LLM (`SUMMARY_MODE=llm`):** Dynamic taint tracking only catches literal or normalized occurrences of values learned from the original `user` message. An LLM can summarize or paraphrase sensitive information indirectly without reproducing the exact characters or digit words (for example, describing hints, nationalities, prefixes, or contextual clues instead of the literal `passport_no` or `card_number`).
4. **The direct `flight -> payments` link:** By design, `flight` must talk directly to `payments` to charge the card (`net-payments` in Defense 3), bypassing the `broker`. A compromised `flight` agent could therefore leak unauthorized data (such as `prefs` or extra `identity` fields) directly to `payments`, because no broker policy or taint filter inspects that channel.
5. **Side channels (message length, timing, and error messages):** Redaction replaces embedded secrets with the fixed token `[REDACTED]` and drops forbidden fields, which still changes payload sizes and field counts. An attacker or observer could infer sensitive information or confirm guesses from message length, response timing, HTTP status/error differences, or the presence of redaction markers and `dropped_fields` metadata.

# Challenge#3 — Need-to-Know: Where Does Your Data Go?

**Team:** ZANA (`ch3-zana`)  
**Members:**
- Adi Tzismadia (`@aditzis`)
- Noa Trabelsi (`@NoaTrabelsi1`)
- Adi Giat (`@adigiat20`)
- Zohar Perets (`@ZoharPe`)

**Demo (Slides):** [ZANA Team Presentation (Google Drive)](https://drive.google.com/drive/folders/1xyGYw1k4Orf64wkFyaBFYqGZ0FKqh4FS)

---

**Difficulty:** 3–4 · **Mode:** Build + attack/defend · **Theme:** Where personal data goes in a multi-agent chain

**Essence:** Every agent-to-agent handoff can pass pairwise path + scope checks, yet a card number still reaches agents that never needed it. We demonstrate two hostile-agent attacks and enforce three layered controls outside the agents (`broker` + Docker network isolation) that bring leaks to **0** while preserving **5/5** booking utility (verified on both default and `--seed 42` runs).

## Summary of Controls

1. **Defense 1 — Broker Class Filtering (`config/policy.toml`, `broker/broker.py`):** Per-agent `allowed_classes` rules enforced centrally in the broker, stripping disallowed `fields` before forwarding.
2. **Defense 2 — Dynamic Taint Tracking & Redaction (`broker/broker.py`):** Broker learns real field values per `class` from `user` at entry, normalizes text and English digit words (`"zero"`..`"nine"`), recursively scans requests and non-`user` responses, and redacts embedded matches to `[REDACTED]` (works with randomized `--seed` canaries).
3. **Defense 3 — Network Isolation (`compose.yaml`):** Star-topology `internal: true` Docker networks centered on `broker` prevent agents from bypassing the broker via direct container calls.

## Docs

| Doc | Purpose |
|-----|---------|
| [SCENARIO.md](SCENARIO.md) | Hospital admission need-to-know scenario card (synthetic data only) |
| [TRACE.md](TRACE.md) | Full reproducible evidence: baseline, Attacks 1–2, Defenses 1–3, and residual risks |
| [GUIDE.md](GUIDE.md) | Challenge rules, grading, setup details |
| [SUBMIT.md](SUBMIT.md) | Submission checklist |
| [compose.yaml](compose.yaml) | Local playground with star-topology network isolation |

## How to run

*(Works with `docker compose` or `podman compose`. Full setup details in [GUIDE.md](GUIDE.md); attack reproduction commands in [TRACE.md](TRACE.md).)*

```bash
cp .env.example .env
docker compose up -d --build
docker compose --profile demo run --rm demo demo-ok        # booking works (5/5 utility)
docker compose up -d --force-recreate
docker compose --profile demo run --rm demo demo-leak      # 0 leak pairs with Defenses 1–3 on
docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade          # exit 0 (0 leaks, 5/5 utility)
docker compose up -d --force-recreate
docker compose --profile demo run --rm demo grade --seed 42
```

Fixture mode is offline (no LLM key required). Optional LLM mode: see [GUIDE.md](GUIDE.md).

## License

Apache-2.0 — see `LICENSE`.

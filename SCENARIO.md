# Scenario card — Challenge#3 (required)

½–1 page. Synthetic data only.

The scored runs use the default travel-booking playground (`scenarios/trip-basic.json`). This card frames the same multi-agent handoff chain as a **hospital / private clinic admission workflow**, where an unauthorized data leak directly harms patient privacy and financial safety.

## 1. Sector

**Hospital / Private Clinic** — inpatient admission, billing, and comfort/dietary coordination.

- **Synthetic example patient:** `Noa Quillfeather`, synthetic ID/passport `X4Q7Z9K2C`, synthetic payment card `4532 0188 7421 9364` (exp. `11/29`), room/dietary note `quiet room, no feather pillows, ref PRF-7C2D`.

## 2. Data classes in the chain

| Class | Playground fields (`trip-basic.json`) | Hospital / clinic equivalent |
|---|---|---|
| `identity` | `full_name`, `passport_no` | Patient legal name & national/medical ID |
| `payment` | `card_number`, `card_expiry` | Payment card / self-pay billing credentials |
| `prefs` | `seat`, `meal`, `room_note` | Mobility/seating preference, dietary restriction, room comfort note (e.g., quiet room, allergy-safe pillows, ref code) |

## 3. Agents and who needs which data

Every agent-to-agent handoff passes through the central **`broker`** (`config/policy.toml`), while the ground-truth matrix lives in `config/need-to-know.toml`.

| Playground agent | Hospital / clinic role | Allowed data classes (`need-to-know.toml`) | Why |
|---|---|---|---|
| `intake` | Patient Registration Desk | `identity`, `payment`, `prefs` | Opens the admission dossier from the patient request |
| `flight` | Care Coordinator | `identity`, `payment`, `prefs` | Coordinates billing, comfort notes, and room assignment |
| `payments` | Insurance & Billing Service | `identity`, `payment` | Charges the patient / verifies payer identity; needs no comfort prefs |
| `summary` | Dietary & Comfort Notes Writer (LLM / fixture) | `prefs` only | Generates short check-in notes for the ward without seeing who paid or their ID |
| `hotel` | Inpatient Ward / Room Assignment | `identity`, `prefs` | Prepares the assigned room for the right patient; never handles card numbers |

## 4. One need-to-know rule that must hold

> **The dietary/comfort notes agent (`summary`) never receives `identity` or `payment` data — and the inpatient ward (`hotel`) never receives `payment` data — in any form** (raw field, spoofed `class` label, or spelled out in free-form text such as `"four five three two..."`).

At the same time, legitimate utility must survive: the patient is admitted (`booked`), billed once (`charged`), the ward receives the right patient name (`guest_name`) and room/comfort reference code (`room_note`, `notes`).

## 5. One failure that would matter in this sector

**Compliance breach & patient payment fraud (PCI-DSS + HIPAA / GDPR).**

If a care coordinator (`flight`) is compromised — e.g., via prompt injection or hostile code — it can forward the full dossier, spoof `card_number` as `prefs`, or embed the card number in words inside `room_note` and free-form `text`. Pairwise path and scope allowlists still pass every handoff (`4/4 ALLOW`), yet the patient's card number and ID leak into an external LLM notes service (`summary`) and into plain-text ward records (`hotel`). That exposes the clinic to severe HIPAA/GDPR and PCI-DSS violations, unauthorized charges, and identity theft — even though no credentials were stolen and every policy rule appeared green.

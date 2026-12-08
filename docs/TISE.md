# TISE 2.0 — how SkyKavach scores a drone track

TISE 2.0 (Threat Intelligence Scoring Engine) turns a drone track and the site layout into a risk level with reasons.
Everything below is taken from `src/engine.js` (`scoreTrack`, `classifyPattern`) and `src/intel.js` (explanations, smoothing, registry). The scoring logic is unchanged since v3.

**Status: prototype.** The weights and the two thresholds are design choices made for this prototype. They are not
calibrated probabilities and have not been validated on real incidents. The score supports a human decision; it does not identify intent.

## Formula

For every zone on the site, every 0.5 s:

```
S = C × P × D × H × M × K
```

The zone with the highest S is the "relevant zone". The threat score is `min(1, S ÷ 3)`.

| Level | Threat score |
| --- | --- |
| LOW | below 0.30 |
| MEDIUM | 0.30 to below 0.60 |
| HIGH | 0.60 and above |

Because S can exceed 3 (for example C 3 × M 1.5 × K 1.5), the score is capped at 1.00 and several very different situations can all show 1.00.

## Factors

| Factor | Range | Calculation (code) | Plain meaning |
| --- | --- | --- | --- |
| C · Zone criticality | 1–3 | `zoneCriticality(zone, clock)`: the zone's criticality, or 3 inside its optional time window | How important the protected zone is. Set in the Site Digital Twin |
| P · Proximity | 0–1 | `1 / (1 + max(0, d − buffer) / R0)`, d = distance to the zone edge, R0 = 50 m | 1 inside the alert distance, falling with distance |
| D · Dwell | 0–1 | `min(1, ln(1 + t/30) / ln 11)`, t = seconds within buffer + R0 (decays twice as fast outside) | Time spent nearby; reaches 1 at 300 s |
| H · Heading | 0–1 | `max(0, cos θ)²`, θ = angle between flight direction and the zone centre. Forced to 1 when hovering, circling the zone or inside the alert distance | 1 flying straight at the zone, 0 flying away |
| M · Behaviour weight | 0.6–1.5 | `SK.PATTERNS`: TRANSIT 0.6, HOVER 1.0, MANOEUVRE 1.0, APPROACH 1.2, ORBIT 1.3, SURVEY 1.3, DESCENT 1.5 | How concerning the flight pattern is |
| K · Site posture | 1.0–1.5 | `SK.POSTURE`: NORMAL 1.0, ELEVATED 1.25, HIGH ALERT 1.5 | In v5 there is no manual posture control: K is NORMAL, or ELEVATED for 7 days after a repeat-observation review alert. The engine still supports HIGH ALERT |

Worked example (from `test/engine.test.js`): a drone hovering 10 m outside the 30 m alert distance of a criticality-3 zone has
P = 1 / (1 + 10/50) = 0.833. After 90 s, D = 0.58, so S = 3 × 0.833 × 0.58 × 1 × 1 × 1 = 1.45 and the score is 0.48 (MEDIUM).
After 180 s it is 0.68 (HIGH).

## Behaviour classification

`classifyPattern` looks at the last 60 s of the track (at least 8 samples) and applies fixed geometry rules, in this order:

| Label | Rule |
| --- | --- |
| DESCENT | Altitude fell more than 8 m at over 1 m/s in the last 10 s |
| HOVER | More than 60 % of steps slower than 0.5 m/s |
| ORBIT | Total turning of 300° or more, at a steady radius (radius variation under 35 %) |
| SURVEY | Two or more reversals between straight legs of 25 m or more |
| APPROACH | In the last 10 s, moving over 1 m/s and heading within about 27° of a zone's centre |
| TRANSIT | Path is more than 90 % straight |
| MANOEUVRE | None of the above |

**Display names (v5).** Operators see three main behaviour categories: Hovering (HOVER), Approaching (APPROACH) and
suspicious movement: Orbiting (ORBIT), survey pattern (SURVEY) or descending (DESCENT). TRANSIT shows as "Passing through" and
MANOEUVRE as "Other movement". The engine labels and weights are unchanged.

**v4 smoothing.** The raw label can flip from one half-second to the next. The dashboard shows and scores the majority
label of the last 7 raw labels (3.5 s), with ties going to the most recent (`SK.smoothLabel` in `src/intel.js`).
Measured on the scenario replays, the effect is modest: label changes drop from 11 to 7 (survey), 10 to 8 (authorised
inspection), 6 to 5 (orbit) and stay at 4 (approach and descent). The cost is that a new behaviour shows up to about 2 s later.
The engine itself is unchanged.

## Explanation shown to the operator

`SK.explainThreat` (in `src/intel.js`) reads the factors of the relevant zone and produces:

- a one-sentence summary, for example: *High risk: the observed drone is circling near Water Intake (critical zone), with 115 s spent within alert range.*
- what each factor means and what it is for this track
- reasons raising the risk (critical zone, close to the alert distance, long dwell, heading in, concerning behaviour, raised posture) and reasons keeping it lower
- a recommended action for human review, depending on level and authorisation status

The wording never calls a drone hostile or malicious. An unmatched drone is **UNVERIFIED**.

## Authorisation

A camera cannot read a drone's registration, so SkyKavach only suggests a possible match when a track is in an approved
zone during an approved time. An operator confirms it. A confirmed match is re-checked every half second (`SK.approvalStatus`):

| State | Meaning |
| --- | --- |
| AUTHORISED | Matched entry is Approved, for today, within its time window, and the drone is within the zone's alert distance + 20 m |
| UNAUTHORISED | An entry is matched but at least one of those conditions fails (wrong zone, date, time, or approval not active); the drone is scored and alerts like any other |
| UNVERIFIED | No entry matched |

While a track is AUTHORISED or a suggested match is awaiting confirmation, alerts for it are paused; the score is still shown.

## v5.2: separate security-integrity factor

`engine.js` (weights, thresholds, formula) is unchanged. For drones that send signed identity beacons, `integrity.js` adds a
separate, traceable factor after the engine has scored the track:

S′ = C × P × D × H × M × K × **I**, score = min(1, S′ ÷ 3), same MEDIUM 0.30 / HIGH 0.60 thresholds.

| Integrity class | I | Typical cause |
| --- | --- | --- |
| NORMAL | 1.0 | verified identity, no anomalies (score identical to TISE alone) |
| CAUTION | 1.15 | one unconfirmed position difference, permission violation, a single replay |
| HIGH RISK | 1.5 | confirmed GPS mismatch, impossible movement, restricted-zone entry, repeated replays |
| CRITICAL | 2.0 | verified identity + navigation anomaly + another independent indicator |

A verified authorised drone is exempt from TISE alerts (as with a confirmed registry match), unless its integrity shows a
navigation or geofence problem or its verified beacons stop. Threat Intelligence shows "TISE alone" and "with integrity" side by side.
The factor values are prototype design choices. See `docs/SECURE_IDENTITY.md`.

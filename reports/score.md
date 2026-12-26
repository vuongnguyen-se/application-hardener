# Aegis Baseline vs Hardened Score Report

- **Generated (UTC)**: `2026-12-24T15:23:27Z`
- **Target**: `localhost`
- **Tool**: `aegis-audit` `0.1.0`
- **Score**: **33** → **100** (**+67** percentage points; threshold >= 40: **MET**)

Weights: `critical=5`, `high=3`, `medium=2`, `low=1` (max 96; skips excluded from numerator and denominator; ties round half up).

## Results by Category

| Group | Before pass/total | Skip | After pass/total | Skip | Δ pass |
| --- | ---: | ---: | ---: | ---: | ---: |
| NET | 1/4 | 0 | 4/4 | 0 | +3 |
| TLS | 4/6 | 0 | 6/6 | 0 | +2 |
| HDR | 1/9 | 0 | 9/9 | 0 | +8 |
| HTTP | 4/9 | 1 | 9/9 | 0 | +5 |
| ISO | 1/3 | 1 | 3/3 | 0 | +2 |
| LOG | 0/3 | 1 | 3/3 | 0 | +3 |

## Status Transitions

- **fail → pass** (Improvements): NET-01, NET-02, NET-04, TLS-01, TLS-02, HDR-01, HDR-02, HDR-03, HDR-04, HDR-05, HDR-06, HDR-07, HDR-08, HTTP-01, HTTP-02, HTTP-04, HTTP-08, ISO-02, LOG-01, LOG-02
- **skip → pass** (Coverage gained): HTTP-07, ISO-01, LOG-03
- **pass → fail** (Regressions): —
- **fail → skip** (Unverified after): —
- **pass → skip** (Coverage lost): —
- **skip → fail** (New failures): —

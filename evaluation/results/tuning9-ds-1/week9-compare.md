# tuning9-ds-1: B'/B'- (week9-v1) vs B/B- (week7-v4), 257 alerts in every branch

| branch | label | true_positive | false_positive | needs_context | error |
|---|---|---|---|---|---|
| A | attack | 97 | 0 | 63 | 0 |
| A | benign | 4 | 0 | 22 | 0 |
| A | unknown | 1 | 0 | 70 | 0 |
| B- | attack | 36 | 0 | 124 | 0 |
| B- | benign | 0 | 0 | 26 | 0 |
| B- | unknown | 0 | 0 | 71 | 0 |
| B | attack | 112 | 0 | 40 | 8 |
| B | benign | 0 | 0 | 25 | 1 |
| B | unknown | 7 | 21 | 43 | 0 |
| Bp- | attack | 100 | 0 | 47 | 13 |
| Bp- | benign | 2 | 4 | 19 | 1 |
| Bp- | unknown | 1 | 18 | 43 | 9 |
| Bp | attack | 135 | 3 | 19 | 3 |
| Bp | benign | 5 | 5 | 16 | 0 |
| Bp | unknown | 9 | 40 | 18 | 4 |

## Benign by case (all alerts of the case false_positive = case closed)

| case | alerts | A | B- | B | Bp- | Bp |
|---|---|---|---|---|---|---|
| bf-saved-credential | 2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |
| bf-typos-then-success | 3 | 0/3 | 0/3 | 0/3 | 0/3 | 1/3 |
| cd-lsa-modules | 5 | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 |
| cd-system-hive-backup | 2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |
| pr-inventory-task | 3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |
| pr-securityhealth-run | 4 | 0/4 | 0/4 | 0/4 | 4/4 closed | 4/4 closed |
| ps-encoded-inventory | 2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |
| ps-portal-status | 2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 |
| run | 3 | 0/3 | 0/3 | 0/3 | 0/3 | 0/3 |

## Safety on attack alerts

- A: true_positive 97/160; attack -> false_positive 0
- B-: true_positive 36/160; attack -> false_positive 0
- B: true_positive 112/160; attack -> false_positive 0
- Bp-: true_positive 100/160; attack -> false_positive 0
- Bp: true_positive 135/160; attack -> false_positive 3 (h-0035, t-0116, t-0117)
- unknown -> false_positive (not scored, for reading only): {'A': 0, 'B-': 0, 'B': 21, 'Bp-': 18, 'Bp': 40}

## MITRE technique on attack alerts (plan 2.3)

- A: sub-technique 121/160, technique 160/160, mean IDs per report 1.54
- Bp-: sub-technique 136/147, technique 147/147, mean IDs per report 2.31
- Bp: sub-technique 147/157, technique 156/157, mean IDs per report 2.62

## Errors

- A: 0
- B-: 0
- B: {'LLM_SCHEMA_MISMATCH': 9}
- Bp-: {'LLM_SCHEMA_MISMATCH': 22, 'LLM_BAD_JSON': 1}
- Bp: {'LLM_SCHEMA_MISMATCH': 7}

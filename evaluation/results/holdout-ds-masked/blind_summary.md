# Blind scoring holdout-ds-masked: 120 reports, 40 alerts
- delta_score (mean |rescore - score| over 10 reports): 0.100
- A: mean 3.263 over 40; R1 4.60, R2 4.45, R3 1.30, R4 2.70
- B-: mean 4.781 over 40; R1 4.90, R2 4.58, R3 4.65, R4 5.00
- B: mean 4.713 over 40; R1 4.65, R2 4.83, R3 4.78, R4 4.60
- C2 B vs A: pairs 40, mean difference +1.450 (needs >= 0.5 and > delta 0.100), higher in 39/40 pairs (needs >= 24) -> PASS
- context B vs B-: pairs 40, mean difference -0.069 (needs >= 0.5 and > delta 0.100), higher in 11/40 pairs (needs >= 24) -> not met
- attack (17 alerts): A 3.41, B- 4.90, B 4.72
- benign (14 alerts): A 3.02, B- 4.79, B 4.86
- unknown (9 alerts): A 3.36, B- 4.56, B 4.47

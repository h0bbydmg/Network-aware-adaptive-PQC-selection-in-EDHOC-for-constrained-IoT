# ML-KEM-1024 as an adaptive candidate (Phase 1 replay)

E_k = {'ML-KEM-512': 2, 'ML-KEM-768': 4, 'ML-KEM-1024': 4}, c_k = {'ML-KEM-768': 30.8, 'ML-KEM-1024': 35.6}

Decisions, two-candidate set (rows) vs three-candidate set (columns):

three       ML-KEM-1024  ML-KEM-512
two                                
ML-KEM-512            0        1257
ML-KEM-768         1103           0

Share of decisions where the three-candidate policy picks ML-KEM-1024 exactly when the two-candidate policy picks ML-KEM-768: 100.0%

Phase 1 share of handshakes within the budget:

 latency_ms  loss_pct  ML-KEM-768  ML-KEM-1024  1024 - 768
         10         0       100.0        100.0         0.0
         10         5        83.3         76.7        -6.6
         10        10        56.7         60.0         3.3
         10        20        40.0         46.7         6.7
         10        30        23.3         10.0       -13.3
         50         0       100.0        100.0         0.0
         50         5        80.0         86.7         6.7
         50        10        80.0         83.3         3.3
         50        20        53.3         46.7        -6.6
         50        30        13.3         20.0         6.7
        100         0       100.0        100.0         0.0
        100         5        86.7         76.7       -10.0
        100        10        63.3         63.3         0.0
        100        20        53.3         40.0       -13.3
        100        30        23.3         13.3       -10.0
        150         0       100.0        100.0         0.0
        150         5        83.3         83.3         0.0
        150        10        70.0         66.7        -3.3
        150        20        36.7         43.3         6.6
        150        30        13.3         23.3        10.0

Overall: {'ML-KEM-768': {'within_B': 63.0, 'ci': [59.1, 66.8]}, 'ML-KEM-1024': {'within_B': 62.0, 'ci': [58.1, 65.8]}}
Share with >= 1 retransmission: {'ML-KEM-768': 37.0, 'ML-KEM-1024': 38.0}


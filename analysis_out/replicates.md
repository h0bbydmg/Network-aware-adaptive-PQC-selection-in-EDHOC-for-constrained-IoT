### Confirmatory (new independent runs)

runs: sweep_phase2_seed20261212.csv, sweep_phase2_seed20261213.csv

                          run     seed condition_order  adaptive_passive within B  adaptive_passive n  static_ML-KEM-512 within B  static_ML-KEM-512 n  static_ML-KEM-768 within B  static_ML-KEM-768 n  passive cat-3 ML-KEM share  passive cat-3 and within B
sweep_phase2_seed20261212.csv 20261212          random                       74.0                 600                        79.7                  600                        60.7                  600                        49.8                        40.0
sweep_phase2_seed20261213.csv 20261213          random                       73.2                 600                        76.3                  600                        65.2                  600                        49.7                        39.8

- adaptive_passive: within B 73.6% (n = 1200); cat-3 ML-KEM parameter set 49.8%, cat-3 set and within B 39.9%
- static_ML-KEM-512: within B 78.0% (n = 1200)
- static_ML-KEM-768: within B 62.9% (n = 1200)

- passive_minus_static_512: -4.4 points, cluster-bootstrap 95% CI [-7.8, -0.9] (40 blocks); run-level t 95% CI [-20.3, +11.5] (2 runs); noninferiority at -7.5 points: NOT established
- passive_minus_static_768: +10.7 points, cluster-bootstrap 95% CI [+6.9, +14.4] (40 blocks); run-level t 95% CI [-23.2, +44.5] (2 runs)

### All runs of the final policy (supplementary)

runs: sweep_phase2_seed20261122.csv, sweep_phase2_seed20261212.csv, sweep_phase2_seed20261213.csv

                          run     seed condition_order  adaptive_passive within B  adaptive_passive n  static_ML-KEM-512 within B  static_ML-KEM-512 n  static_ML-KEM-768 within B  static_ML-KEM-768 n  passive cat-3 ML-KEM share  passive cat-3 and within B
sweep_phase2_seed20261122.csv 20261122             NaN                       74.5                 600                        77.7                  600                        63.0                  600                        54.2                        44.0
sweep_phase2_seed20261212.csv 20261212          random                       74.0                 600                        79.7                  600                        60.7                  600                        49.8                        40.0
sweep_phase2_seed20261213.csv 20261213          random                       73.2                 600                        76.3                  600                        65.2                  600                        49.7                        39.8

- adaptive_passive: within B 73.9% (n = 1800); cat-3 ML-KEM parameter set 51.2%, cat-3 set and within B 41.3%
- static_ML-KEM-512: within B 77.9% (n = 1800)
- static_ML-KEM-768: within B 62.9% (n = 1800)

- passive_minus_static_512: -4.0 points, cluster-bootstrap 95% CI [-7.2, -0.8] (60 blocks); run-level t 95% CI [-7.6, -0.4] (3 runs); noninferiority at -7.5 points: ESTABLISHED
- passive_minus_static_768: +10.9 points, cluster-bootstrap 95% CI [+7.9, +14.1] (60 blocks); run-level t 95% CI [+4.2, +17.7] (3 runs)

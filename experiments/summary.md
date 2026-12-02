# Synthetic experiment over 10 seeds (120 assets each, no Claude)

| Metric | Mean | 95% CI | SD | Min–max |
|---|---|---|---|---|
| Discover: rules-only recall | 0.606 | 0.593 – 0.619 | 0.018 | 0.581 – 0.641 |
| Discover: rules+ML recall | 0.864 | 0.853 – 0.874 | 0.015 | 0.839 – 0.890 |
| Discover: rules+ML precision | 1.000 | 1.000 – 1.000 | 0.000 | 1.000 – 1.000 |
| Discover: classifier held-out accuracy | 0.814 | 0.779 – 0.849 | 0.049 | 0.717 – 0.870 |
| Score: migration-time MAE, model (years) | 0.9 | 0.8 – 0.9 | 0.1 | 0.8 – 1.0 |
| Score: migration-time MAE, median baseline (years) | 1.9 | 1.9 – 2.0 | 0.1 | 1.8 – 2.1 |
| Score: P90 coverage | 0.864 | 0.846 – 0.882 | 0.025 | 0.830 – 0.905 |
| Score: precision@k, AI | 0.959 | 0.949 – 0.970 | 0.014 | 0.933 – 0.980 |
| Score: precision@k, shelf life only | 0.685 | 0.658 – 0.713 | 0.039 | 0.640 – 0.754 |
| Score: precision@k, random | 0.412 | 0.384 – 0.440 | 0.039 | 0.356 – 0.474 |
| Score: Spearman, AI | 0.973 | 0.964 – 0.982 | 0.012 | 0.951 – 0.989 |
| Score: Spearman, shelf life only | 0.458 | 0.398 – 0.517 | 0.083 | 0.352 – 0.615 |
| Migrate: phase-1 actions missing 2030 (3 workstreams) | 79.4 | 75.1 – 83.7 | 6.0 | 68.0 – 90.0 |
| Migrate: phase-1 actions missing 2030 (50 workstreams) | 49.9 | 45.5 – 54.3 | 6.1 | 40.0 – 61.0 |
| Migrate: phase-1 actions total | 80.8 | 76.8 – 84.8 | 5.6 | 71.0 – 91.0 |
| Timeline: assets P>=0.5, optimistic | 58.5 | 54.7 – 62.3 | 5.3 | 50.0 – 67.0 |
| Timeline: assets P>=0.5, midpoint | 52.7 | 49.0 – 56.4 | 5.1 | 45.0 – 62.0 |
| Timeline: assets P>=0.5, pessimistic | 44.6 | 41.6 – 47.6 | 4.2 | 39.0 – 50.0 |
| Timeline: retention flags, midpoint | 36.9 | 33.2 – 40.6 | 5.1 | 30.0 – 43.0 |

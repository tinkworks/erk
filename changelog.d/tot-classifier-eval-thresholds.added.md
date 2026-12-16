- `erk-eval corpus --margin-threshold M` evaluates the #23 corpus at a tot operating margin
  threshold (keep when `score >= logistic(M)`, no confidence floor), so threshold sweeps are
  reproducible; default seed eval is unchanged and no model ships.

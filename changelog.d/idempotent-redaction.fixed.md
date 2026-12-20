- Redacting a text a second time could still change it: a bounded reader (a YAML anchor skipped for
  at most 128 bytes, for one) could end inside a placeholder and take the rest of it for a new value.
  A placeholder is now one opaque piece: a hit inside one is dropped, and a hit that cuts into one
  covers it whole. This holds for placeholders in the input as for those erk wrote. erk stays a best
  effort, not a guarantee.

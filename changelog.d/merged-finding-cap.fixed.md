- Scanning now fails closed when fixed-point redaction would merge or widen a finding beyond the
  bounded match span, instead of reporting a finding wider than the streaming carry can trail.

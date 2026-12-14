- Finds provider keys with a fixed format and redacts them: cloud, source host, payment,
  chat and AI provider keys (`ghp_`, `AKIA`, `sk_live_`, `xoxb-`, `sk-ant-` and more), JWTs and PEM
  private key blocks. The list is in `crates/erk-scan/README.md`. A key in a format erk does not
  know passes through; erk is a best effort, not a guarantee.

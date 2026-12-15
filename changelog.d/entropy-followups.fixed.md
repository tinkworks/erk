- Base64 of a PEM block that is neither a certificate, a public key nor a private key (an
  `API KEY`, `OPENSSH KEY` or `PGP MESSAGE` block, as kubeconfig or a Kubernetes secret may hold
  it) is read decoded, as the same block is in plain text, and redacted whole when it holds a
  random token. Base64 of certificates and public keys is still left alone.
- A secret that two touching findings cover only together joins them into one finding again,
  rather than leaving two side by side.

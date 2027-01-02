- In a diff that is read as plain text, an ordinary word alone on the line after a long line of base64 was sometimes
  redacted, as the `+` or `-` before each line was counted as part of the base64.

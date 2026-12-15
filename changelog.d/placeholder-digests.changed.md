- A placeholder now names the secret it replaced without revealing it: `[ERK:github-pat:3f9a0c21]`
  rather than `[ERK:github-pat]`. The same secret gets the same placeholder everywhere one scanner
  redacts it, and different secrets almost never share one, so a redacted transcript still shows
  which values were the same. The 8 hex digits are a digest under a random key that is never shown;
  they reveal neither the secret nor its length. Text redacted before this change still redacts to
  itself.
- A quoted value that is only a placeholder with blanks around it (`"token": "[ERK:…] "`) is no
  longer redacted a second time.

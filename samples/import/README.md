# Sample import files (fake secrets)

For trying the import UI. None of these secrets belong to real accounts.

| File | What it tests |
| --- | --- |
| `accounts.txt` | otpauth link list: TOTP, SHA-256/8 digits/60 s, HOTP (counter 7), Steam |
| `backup.2fas` | plain 2FAS backup, 5 accounts (GitHub duplicates `accounts.txt`) |
| `backup-encrypted.2fas` | password-protected 2FAS backup, password `sample password` |
| `slack-qr.png` | single-account QR code |
| `google-authenticator-export-qr.png` | Google Authenticator export QR (3 accounts) |
| `google-authenticator-export.txt` | the same export as an `otpauth-migration://` link (copy, then "Paste Link or QR Image") |

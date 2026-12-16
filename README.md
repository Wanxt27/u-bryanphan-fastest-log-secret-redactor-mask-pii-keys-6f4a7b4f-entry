# Latin1 Lightning Redactor

Entry for [Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f) on make.fun: `main.ts` reads the log in `/input/<id>.in`, masks API keys, email addresses and 16-digit card numbers in the brief's exact order, and writes the sanitized text byte-for-byte to `/output/<id>.out`. It works on the raw bytes as latin1 (every pattern character is ASCII, so non-ASCII bytes pass through untouched) and scans for emails by their '@' signs instead of retrying a greedy pattern at every position.

![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)
![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Wanxt27/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f-entry/rank.svg)
![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Wanxt27/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f-entry/reward.svg)

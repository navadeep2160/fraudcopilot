# Weeks 1-2 spikes (APK layer)

| # | Task | Owner | Done |
|---|------|-------|------|
| 0 | AndroZoo application (faculty sponsor) + written approval for malware handling | | [ ] |
| 1 | Isolated VM (no shared folders, no personal data); repo on Git; `pytest` green | | [ ] |
| S1 | MH-1M download; list its feature names; check parity with `extract.py` | | [ ] |
| S2 | Run `extract.py` on 20 benign + 20 known-malware APKs; save `features.json` per APK | | [ ] |
| S3 | Local LLM test on 5 code slices (can your hardware run it?) | | [ ] |
| S4 | Dropper carving: build 3 harmless test droppers (plain, XOR, AES); recursion to depth 3 | | [ ] |
| S5 | Stage 0: collect 50 malicious-APK URLs (feeds) + 50 genuine download pages; write data card | | [ ] |
| S6 | Tune thresholds: entropy (7.0), rho_miss (0.3), domain-entropy rule (flags readable names; needs fix) | | [ ] |

## Known limitations of v0 (fix in order)
1. Domain-entropy rule fires on readable names like `sbi-kyc-update` -> use a character-model or drop it.
2. Stage 0 is passive-only: no WHOIS / TLS age / feed lookups yet (placeholder evidence is written).
3. Official-source KB is a 10-entry starter list: verify every entry from primary sources and grow it.
4. ATT&CK ids are data: verify each against attack.mitre.org/matrices/mobile.
5. Fusion is additive points: replace with logistic stacking + conformal abstention after baselines exist.

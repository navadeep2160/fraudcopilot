# Verified build status

Test run recorded on 2027-01-01. Passed 144, skipped 0, failed 0.

## Trained historical reference models

| Model | Training records | Data SHA-256 | Model SHA-256 |
|---|---:|---|---|
| apk | 277 | `affc0a17a9536e47c8e29335193f14aa2dad94d00ababf25f561fc71414e6cd5` | `df8ff722352daa420a4f91a025b421e557e2ca4954a3d2c31f991a97f89283eb` |
| message | 490 | `1c49b872ef562542e8318be5614c336542e4c21292ef35ee2be6f84aa53ae239` | `1143338db1b46a3394100a4462d41fbe6126c999ad6e302068f9f1aefacfb97b` |
| offer | 10933 | `f16bb321da9fb38afb9a028a63a7d9d480889beda9342735927f00f4b2bd15ec` | `8f3f724bbff8ddf8d093ec4c84a6158ea93805cb419f52b580043ca58bd2e562` |
| support | 9945 | `d5f179e7075168aeb96f46fe8a581e67fdc60918683fc65a7bed38b11c194ccf` | `fa2757090ad50c00e35efc3e6240cf165b083b83fa268d86139d77070489519b` |
| url | 302 | `8470f21a5d363a57f0a2c136577d28d71b4cfaa69e41ae6bac031c194bcb59d6` | `dcc58057fe1111d69df5ba7ba38aeb2ae2769f1c8a831dd46e7861b735cad1d5` |

## Reproduction inputs

- `data/demo/cases.json` · `9cdbbc6d43c5dd9ea24a5672cf98ad22dd848fce5a0df07a6647680e09bcf1af`
- `data/demo/historical_partition.csv` · `8845a6e4fcc76a2bfabce713c88a39aaeb0919378f85b37afd188c69c00ba318`
- `data/demo/offer_reference.json` · `67c947b13fb17c2bd4609248cba5dc6a32ff1f7278e42041ae49a6a216506bd3`
- `data/demo/reference_registry.json` · `d81c928126cb992678882f048403b92ddf4573585c1e18ecc6a074190818d651`
- `knowledge/attack_techniques.json` · `7aa603231bbb7099ff37191b794a620ec93b3550b9bd09d40fc1a9ec7948ef53`
- `knowledge/claims.json` · `683a45a6a92e9b6d5925129623a5f13dda0b667a1b72af90ff1c0872cae30d61`
- `knowledge/iocs.json` · `14870bbda1188043cdefc582c769df699e50b25ab88ab97faba9ad7d3f3b78e4`
- `knowledge/official_india.json` · `1ae3aca23468ff3512da6617bb53acfa905dfa341663f0b1a364b89656446e53`
- `knowledge/rbi_sources.json` · `96e370b29cc4da64e6128d5b8749aba8307c05761ce2917775edf474ab0d2ff7`
- `knowledge/scenarios.json` · `1ea2189971fede1ebf907860b3326bc2d9976912a49eac41b2bc04f0d480544a`
- `knowledge/sources.json` · `f34e8df8aeca6d7296934e9e704b5350e1a1ee97319503e09df1306e73e1f7f4`
- `reports/sliding_full.csv` · `adcec240e06dc75735cd655bcd07197eb899fc754880bbfaea1a4ea259dc1235`
- `src/fraudcopilot/features/spec_v1.json` · `66a7fd01eba3bc1cfe2b9a933ef062790f0b2d9a4a83572643c01868a016c697`
- `tests/fixtures/inventory.b64` · `31f8215f0a3599979d674766fbef8e861cc354b7ff92997983a1f3d9771d1d4a`

Independent fraud performance is **NOT YET MEASURED**. Workspace CPU model responses and rejected citations appear in [the live release guide](docs/PC_RUNBOOK.md).

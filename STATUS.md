# Verified build status

Test run recorded on 2026-12-26. Passed 79, skipped 4, failed 0.

## Trained historical reference models

| Model | Training records | Data SHA-256 | Model SHA-256 |
|---|---:|---|---|
| apk | 277 | `affc0a17a9536e47c8e29335193f14aa2dad94d00ababf25f561fc71414e6cd5` | `df8ff722352daa420a4f91a025b421e557e2ca4954a3d2c31f991a97f89283eb` |
| message | 490 | `1c49b872ef562542e8318be5614c336542e4c21292ef35ee2be6f84aa53ae239` | `1143338db1b46a3394100a4462d41fbe6126c999ad6e302068f9f1aefacfb97b` |
| support | 9945 | `d5f179e7075168aeb96f46fe8a581e67fdc60918683fc65a7bed38b11c194ccf` | `fa2757090ad50c00e35efc3e6240cf165b083b83fa268d86139d77070489519b` |
| url | 302 | `8470f21a5d363a57f0a2c136577d28d71b4cfaa69e41ae6bac031c194bcb59d6` | `dcc58057fe1111d69df5ba7ba38aeb2ae2769f1c8a831dd46e7861b735cad1d5` |

## Reproduction inputs

- `data/demo/cases.json` · `9cdbbc6d43c5dd9ea24a5672cf98ad22dd848fce5a0df07a6647680e09bcf1af`
- `data/demo/historical_partition.csv` · `8845a6e4fcc76a2bfabce713c88a39aaeb0919378f85b37afd188c69c00ba318`
- `data/demo/reference_registry.json` · `d81c928126cb992678882f048403b92ddf4573585c1e18ecc6a074190818d651`
- `knowledge/attack_techniques.json` · `240ed0aa513b4e3ea93a40b7063d748d091a1979b1b95627f5ef9e0ce388fbd3`
- `knowledge/claims.json` · `c979c4ada54895434af3d70594824a034783ef73a09d349bd54cf1ed3f48f4f2`
- `knowledge/iocs.json` · `14870bbda1188043cdefc582c769df699e50b25ab88ab97faba9ad7d3f3b78e4`
- `knowledge/scenarios.json` · `9c9a782716da18031173aa5ecedac785cde6e3dfb7bdc1cb9c137e0f2ae10298`
- `knowledge/sources.json` · `fb0bb221a6faee7b636e31e0f5582b0668b95f4aaa5378a11af3eaba8101df31`
- `reports/sliding_full.csv` · `adcec240e06dc75735cd655bcd07197eb899fc754880bbfaea1a4ea259dc1235`
- `src/fraudcopilot/features/spec_v1.json` · `66a7fd01eba3bc1cfe2b9a933ef062790f0b2d9a4a83572643c01868a016c697`
- `tests/fixtures/inventory.b64` · `31f8215f0a3599979d674766fbef8e861cc354b7ff92997983a1f3d9771d1d4a`

Field fraud performance and local-LLM judgement are **NOT YET MEASURED**.

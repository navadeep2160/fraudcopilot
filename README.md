# Fraud Copilot

Fraud Copilot checks Android APKs, offers and listings, QR images, UPI instructions, websites and messages before installation or payment. A separate recovery workflow provides dated RBI guidance and reporting drafts. Each assessment preserves the supporting observations and identifies missing evidence.

**[Install on your PC and verify all four modules, the VM and the local 7B model](docs/PC_RUNBOOK.md).** The runbook includes the model pack, terminal commands for Ubuntu/WSL and Compose, held-out performance, and unfinished field validation. The [earlier guide](docs/RELEASE_V2.md) records the two Astra prompt packs. The latest native tests include twelve additional real F-Droid APKs, a verified live LLM citation and an independently held-out recruitment-ad evaluation.

## Which website contains these features?

The private FraudShield Site originally published on 9 December 2026 runs its browser-based prototype. It checks pasted website addresses, app listings and decoded QR destinations, and includes an RBI host-identity example. Its deployed version 1 does not call the Python job API.

The web app in this release branch runs the FastAPI job queue, APK VM inspection, QR image decoder, fitted reference models when configured, and dated RBI recovery with PDF and JSON drafts. Running this service requires the Linux host and companion assets described below. Pushing this branch does not deploy a Linux worker to the existing Site.

The [implementation audit](docs/IMPLEMENTATION_AUDIT.md) traces the results for each module with the model pack enabled and disabled. The [clean verification record](verification/clean-web-rbi.json) covers the release source, browser forms, recovery exports, local analyst review and regression tests. The [RBI register](knowledge/rbi_sources.json) contains the eight official URLs and snapshot digests. The raw HTML archive and model weights are distributed separately.

## Run the private service

Complete the [PC setup and model verification](docs/PC_RUNBOOK.md#run-on-windows-or-linux) once. On subsequent starts, run these commands from your checkout:

```bash
source scripts/pc-env.sh
.venv/bin/python -m uvicorn fraudcopilot.live.app:create_app --factory --host 127.0.0.1 --port 8765 --no-access-log
```

Open [the private interface](http://127.0.0.1:8765). The analyst console uses the key in `workspace/analyst.key`. [Measured holdouts](verification/reference-holdout.json) · [Offer evaluation](verification/offer-holdout.json) · [Live VM and 7B review](verification/pc-llm.json)

## Verify or rebuild

```bash
make test quality reproduce status
FC_REFERENCE_INPUTS="$PWD/fraudcopilot-reference/inputs" make reproduce
```

Install JDK 21 and Android Build Tools’ `apksigner` for the offline signature checks. Optional JADX and Apktool provide additional views on trusted offline cases. Use the private `Fraud_Copilot_PC_Models.zip` companion for all five historical reference classifiers and the QR detector. The [model register](data/demo/reference_registry.json) pins the individual model and data digests. [Literature audit](docs/LITERATURE_AUDIT.md) · [Offline analyst commands](docs/PROJECT.md) · [Build status](STATUS.md)

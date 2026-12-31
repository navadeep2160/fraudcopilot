# Fraud Copilot

Fraud Copilot checks Android APKs, offers and listings, QR images, UPI instructions, websites and messages before installation or payment. A separate recovery workflow provides dated RBI guidance and reporting drafts. Each assessment preserves the supporting observations and identifies missing evidence.

**Start with the [end-to-end project guide](docs/RELEASE_V2.md)** for the architecture, trained models, datasets, live timings, deployment instructions and the status of both Astra prompt packs. The [verification receipts](verification/) include an external F-Droid APK and two actual local language-model runs. Independent Indian banking-fraud accuracy remains unmeasured.

## Run the private service

Use Python 3.12 on Linux. The Android guest needs QEMU, a bootable x86-64 Linux kernel, static BusyBox and the compiled inspector. The guide contains the complete VM setup. Keep extracted model weights and citizen uploads outside Git.

```bash
make setup
export PYTHONPATH=src
export FC_CASE_KEY="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export FC_REFERENCE_MODELS="$PWD/fraudcopilot-reference/models"
.venv/bin/python -m uvicorn fraudcopilot.live.app:create_app --factory \
  --host 127.0.0.1 --port 8765 --no-access-log
```

Open [the private interface on the machine running the service](http://127.0.0.1:8765). The citizen form accepts submissions directly. The analyst console uses the value of `FC_CASE_KEY`. To run the container configuration, use `docker compose up --build` with the same environment. The checked acceptance run used native Linux and software-emulated QEMU.

## Verify or rebuild

```bash
make test quality reproduce status
FC_REFERENCE_INPUTS="$PWD/fraudcopilot-reference/inputs" make reproduce
```

Install JDK 21 and Android Build Tools’ `apksigner` for the offline signature checks. Optional JADX and Apktool provide additional views on trusted offline cases. The companion `Fraud_Copilot_Reference_Models.zip` contains the four fitted reference classifiers and their rebuild inputs. The [model register](data/demo/reference_registry.json) pins the individual model and data digests. [Literature audit](docs/LITERATURE_AUDIT.md) · [Offline analyst commands](docs/PROJECT.md) · [Build status](STATUS.md)

# Fraud Copilot

Fraud Copilot investigates an Android APK before installation and checks offers, QR images, UPI instructions, websites and messages offline. Each report distinguishes observed evidence from missing coverage. The local analyst interface records cases and maintains a review queue.

## Run the project

Use Python 3.12 and JDK 21. Android SDK Build Tools supply `apksigner`. Optional JADX and Apktool add decompiler views. Missing tools are recorded in the case.

```bash
make setup
make test
make quality
make reproduce
make status
```

The demonstration uses a signed, harmless team fixture. Results are written to `results/generated/`. The historical model pack supplies the inputs and trained weights for an additional offline run. From the repository directory, extract the companion ZIP and run:

```bash
FC_REFERENCE_INPUTS="$PWD/fraudcopilot-reference/inputs" make reproduce
export FC_REFERENCE_MODELS="$PWD/fraudcopilot-reference/models"
export PYTHONPATH=src
.venv/bin/python -m fraudcopilot.cli citizen url https://example.org/
.venv/bin/python -m fraudcopilot.cli citizen upi 'upi://pay?pa=sample@demo&am=125&cu=INR'
```

For the private interface, create a local access key and open the printed loopback address on the same computer.

```bash
export FC_CASE_KEY="$(.venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(24))')"
printf '%s\n' "$FC_CASE_KEY"
PYTHONPATH=src .venv/bin/python -m fraudcopilot.cases.interface serve
```

Open **http://127.0.0.1:8765**. Enter the key in the local form. Upload an APK or QR image, or paste an offer, message, UPI instruction or URL. The interface shows the assessment, the supporting evidence and the review queue.

[End-to-end implementation and research guide](docs/PROJECT.md) · [Generated verification status](STATUS.md) · [Limitations](LIMITATIONS.md) · [Changes by work package](CHANGELOG.md)

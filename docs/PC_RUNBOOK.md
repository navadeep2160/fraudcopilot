# Fraud Copilot on your PC

**Verification dates · 1–2 January 2027.** The private web service accepts real submissions. On the verification machine, real APK bytes went through HTTP, a job queue, a network-isolated Linux guest, binary XML/DEX extraction, a fitted classifier and an evidence report. A separate analyst request reached a local 7B model and returned a verified byte-offset citation. Indian banking-fraud accuracy, transaction outcomes and human analyst effectiveness remain unmeasured. Watch for the difference between a job completing and an answer being correct.

## What runs in each module

| Module | What runs on your input | Learning, fixed logic and limits |
|---|---|---|
| M-A · APK | The server hashes the original file. A disposable QEMU guest parses the manifest, permissions and DEX. For bounded methods it exports normal control-flow edges and invoke-expression syntax trees with register arguments. The host validates the evidence and scores supported features. | Logistic regression fitted on 277 TUANDROMD profiles. Optional case-matched threat indicators and analyst evidence add independent signals. The graph and AST are partial. Exceptions, native code, hidden payloads and runtime actions can remain unobserved. Signature and fuller decompiler checks belong to the trusted offline analyst pipeline. |
| M-B · Recruitment offers and suspicious listings | Submitting an English offer runs a hash-checked recruitment classifier plus exact quoted lure checks. The report displays the learned score and source. | Logistic regression with word unigrams/bigrams, trained on 10,933 EMSCAD advertisements and calibrated on 1,257. A real held-out fraudulent ad received only 0.079 and a Low-indicators report. Confirmed Indian mule-account outcomes remain unavailable. |
| M-C · QR and UPI | The pinned WeChat QR localization network and an independent OpenCV decoder read uploaded QR images. Each decoded URL or payment URI goes to its respective input parser. For UPI the service displays the encoded payee, amount, currency and warnings. | QR localization uses pretrained deep-learning weights. UPI syntax and warning checks are deterministic. A supervised UPI trainer and inference path exist. This pack contains **no fitted UPI fraud checkpoint**. It supplies no recipient-identity or transaction-outcome probability. |
| M-D · Websites, links and messages | Local URL parsing, lexical features, sender/brand comparisons and an official-domain directory. English text can use the historical SMS classifier. Reports expose the matched rule or model digest. No submitted destination needs to be opened. | PhiUSIIL logistic regression fitted on 302 URLs and English SMS spam logistic regression fitted on 490 messages. Historical scores are displayed as supporting context. Unrepresented URL path strata abstain. Hindi, Telugu and Hinglish have rule coverage and no independently evaluated field classifier in this pack. |
| Recovery and Indian RBI | Date, bank category and case facts select a cited direction. English free text can also receive a Banking77 support-topic prediction. PDF and JSON exports preserve the recovery information. | Five-way logistic classifier fitted on 9,945 Banking77 records. Liability and reporting guidance uses explicit rules. The user’s bank determines the case facts. The app consumes the source register included in Git. The separate RBI ZIP contains the archived originals for checking that register. |

### How the tiers combine

Each piece of evidence carries its source, type, location and identifier. Parser observations, directory matches, learned scores and imported observations remain distinguishable. Risk points follow a hand-configured policy by default. High starts at 70 and Medium at 40. Weak positive evidence can return Warning signs. A successfully inspected input with few indicators can return Low-indicators. An unusable input can return Needs Verification. A known-bad indicator supplies a risk floor. Statistical contributions are capped at 25 points. These numbers are **triage points**. The model-specific holdouts below do not calibrate those points into a fraud probability. A partial report still routes to review.

On APKs the analyst can request local code review. The reviewer gets bounded instructions and candidate witnesses, can ask for a method, CFG/AST, callers, callees, API sites or a bounded slice, and returns evidence IDs, methods and byte offsets. The verifier checks coordinates against the dossier and requires a majority. The agent has no shell or arbitrary network tool. In the final controlled benchmark it answered from supplied evidence and issued **zero extra tool reads**. Static references describe code present in the APK. An imported, digest-bound external trace is a separate tier. Submitted APKs are never installed or executed by this service.

### Does enabling the pack actually change a verdict?

I repeated all 15 inputs from the earlier audit with the pack enabled and disabled through separate HTTP workers. All 30 completed. With the pack on, nine returned Low-indicators, four returned Warning signs and two returned Recovery guidance. With it off, the small F-Droid APK changed from Low-indicators to Needs Verification. The points were identical across those 15 pairs. Model outputs varied, including 0.673 for the genuine SBI domain and 0.507 for its lookalike. The lower risk band on the real domain came from the directory check.

To exercise the learned positive branch, I then took the first source-labelled, held-out fraudulent job ad with a model score of at least 0.8. Both runs had **zero regex hits**. Its 0.904 score contributed 20.2 points and changed the verdict from Low-indicators to Warning signs. This deliberately selected example demonstrates the wiring. The full 2,371-ad holdout below measures performance and includes all misses. [Paired results](../verification/pc-paired-submissions.json) · [Positive branch](../verification/pc-offer-model-effect.json)

## Measured results

| Test population | Result | Interpretation |
|---|---|---|
| 373 distinct, unambiguous, reserved TUANDROMD profiles | 57/74 malware profiles detected, 6/299 benign profiles flagged. Balanced accuracy 87.5%. | Historical feature profiles. No raw field-malware detection rate. |
| 98 reserved domain-disjoint PhiUSIIL URLs | 91 scored, 7 abstained. All 26 positives and 65 negatives among the scored examples were classified correctly. | Small, selected holdout. The earlier SBI/lookalike ranking failure still matters. An official-domain match and a lexical score answer different questions. |
| 4,560 distinct English SMS profiles outside training and near-duplicate filters | 296/492 spam detected. 17/4,068 non-spam flagged. Balanced accuracy 79.9%. | Spam labels. India-specific financial fraud and multilingual accuracy require their own evaluation. |
| 2,371 held-out EMSCAD ad descriptions | 47/132 fraud ads detected and 13/2,239 legitimate ads flagged. Average precision 0.541, balanced accuracy 67.5%. | 85 fraudulent ads missed. Groups use company profiles or descriptions. Related campaigns with different identifiers may remain. |
| 3,049 reserved Banking77 examples | Macro F1 0.898 over five grouped support topics. | Measures topic routing only. |
| 12 additional real F-Droid APKs, each at most 1.5 MB | All 12 completed through HTTP and QEMU. Each produced a model result and invoke-expression nodes. | This tested ingestion and inspection. F-Droid origin is not independent malware ground truth. The live upload limit is 8 MiB. |
| Signed project fixture and local Qwen2.5-Coder-7B Q4_K_M | A valid live citation after the prompt correction. Five ballots each on an empty control, one citation task and one injected-text variant: zero invented citations on the empty control and 5/5 valid on each positive control. | The two positive controls share a method. They establish coordinate handling on this fixture. The human-labelled method benchmark is outstanding. |
| Three-minute repeated URL run | 162 completed, zero request errors, p95 0.153 s. | Single sequential URL client; a production soak remains outstanding. |
| Concurrent HTTP jobs | 50/50 small submissions completed under one second on the verification host. p95 0.452 s. | Submission through SSE completion and report retrieval. APK VM and LLM time are separate. |

The native regression run passed 144 tests, including the trusted benign APK test with JADX, Apktool and apksigner installed. Ruff, the configured mypy target and reproduction also passed. The earlier recordings, including the failed 7B review, remain in Git. The controlled benchmark used local **llama.cpp**. A second end-to-end run used **Ollama 0.40.26** and the published `qwen2.5-coder:7b` tag. Its manifest digest starts `dae161e27b0e`. The real model returned a verified citation in 37.3 seconds. The same run loaded the five reference classifiers and the QR network. [Ollama receipt](../verification/pc-ollama.json). The same Ollama model reviewed Red Screen v3 from F-Droid. The guest exported 24 static witnesses and six methods with CFGs. The model returned an empty claim list after 68.6 seconds and requested no extra tool reads. This independent APK result establishes that the review ran. It supplies no positive evidence about the model’s ability to explain that app. [External APK review](../verification/pc-ollama-fdroid.json). Machine speed and model packaging can change results. [Holdouts](../verification/reference-holdout.json) · [Offers](../verification/offer-holdout.json) · [Actual offers and neural QR](../verification/pc-model-wiring.json) · [APK cohort](../verification/fdroid-cohort.json) · [Live analyst check](../verification/pc-llm.json) · [First attempt](../verification/pc-llm-initial.json) · [7B benchmark](../verification/qwen7-final.json)

## Run on Windows or Linux

The native commands target **Ubuntu 24.04 x86-64**. Windows users can run the same commands inside WSL2. Save the supplied `Fraud_Copilot_PC_Models.zip` in Downloads. Optionally save `RBI_Primary_Source_Snapshots.zip` there too. The earlier four-model ZIP lacks the recruitment model and neural QR files.

**Windows only, from Administrator PowerShell** if Ubuntu 24.04 is not already installed:

```powershell
wsl --install -d Ubuntu-24.04
wsl -l -v
wsl -d Ubuntu-24.04
```

Complete the first Ubuntu account setup if requested. In Ubuntu, run the following blocks in order. WSL2 software emulation works without passing a physical KVM device through to the guest. The 7B model download is about 4.7 GB. Its measured server peak in the fixture benchmark was around 4.6 GiB, in addition to the service, guest and operating system. Native Linux and WSL installation steps still require verification on your actual PC.

**1. Prepare the checkout and Python environment.** The commands use a fresh directory so they preserve any earlier clone.

```bash
sudo apt-get update
sudo apt-get install -y git make python3.12-venv build-essential golang-go \
  qemu-system-x86 linux-image-virtual busybox-static unzip curl \
  openjdk-21-jre-headless apksigner zstd
git clone https://github.com/navadeep2160/fraudcopilot.git "$HOME/fraudcopilot-pc"
cd "$HOME/fraudcopilot-pc"
git rev-parse HEAD
make setup PYTHON=python3.12
mkdir -p workspace
```

**2. Locate the companion and verify every file.** On WSL the block checks the current Windows account's Downloads directory if necessary. If you saved it elsewhere, set `DOWNLOADS` to that directory first.

```bash
DOWNLOADS="${DOWNLOADS:-$HOME/Downloads}"
if [[ ! -f "$DOWNLOADS/Fraud_Copilot_PC_Models.zip" ]] && command -v powershell.exe >/dev/null; then
  WIN_PROFILE="$(powershell.exe -NoProfile -Command '$env:USERPROFILE' | tr -d '\r')"
  DOWNLOADS="$(wslpath "$WIN_PROFILE")/Downloads"
fi
test -f "$DOWNLOADS/Fraud_Copilot_PC_Models.zip" &&
  echo "5c54da73a68b21460dbb5ef2e967244fb5d7d6107dc942c17634deaf73ac7882  $DOWNLOADS/Fraud_Copilot_PC_Models.zip" | sha256sum -c - &&
  unzip -oq "$DOWNLOADS/Fraud_Copilot_PC_Models.zip" -d workspace &&
  (cd workspace/fraudcopilot-reference && sha256sum -c SHA256SUMS)
```

**3. Build the private VM inspector and verify the analysis stack.** The command copies the distro guest kernel to a readable local path. Use this kernel on WSL as well. The normal WSL kernel path belongs to the host environment.

```bash
cd "$HOME/fraudcopilot-pc"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o workspace/guest-inspect lab/inspect.go
GUEST_KERNEL="$(find /boot -maxdepth 1 -name 'vmlinuz-*-generic' | sort -V | tail -1)"
test -n "$GUEST_KERNEL" && sudo install -m 0444 "$GUEST_KERNEL" workspace/guest-kernel
source scripts/pc-env.sh
test -r "$FC_VM_KERNEL" && test -x "$FC_VM_INSPECTOR" && test -x "$FC_VM_BUSYBOX"
.venv/bin/python scripts/verify_pc.py --out workspace/pc-without-llm.json
cat workspace/pc-without-llm.json
```

Check for `guest: inspected`, an APK model, nonzero CFG and AST counts, and passing model checks. The UPI field model should say unavailable with this pack. If the expected kernel is absent, check `ls -l /boot/vmlinuz-*` and complete the Ubuntu kernel package installation before continuing.

**4. Install and start the local model, then start the website.** Run Ollama inside the same Ubuntu environment as the native service so their loopback interfaces match. Install Ollama using its official Linux installer.

```bash
curl -fsSL https://ollama.com/install.sh -o /tmp/fraudcopilot-install-ollama.sh
sh /tmp/fraudcopilot-install-ollama.sh
if ! curl -fsS http://127.0.0.1:11434/api/tags >/dev/null; then
  OLLAMA_HOST=127.0.0.1:11434 nohup ollama serve >workspace/ollama.log 2>&1 &
fi
for i in $(seq 1 60); do
  curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1 && break
  sleep 1
done
ollama pull qwen2.5-coder:7b
ollama list
source scripts/pc-env.sh
.venv/bin/python -m uvicorn fraudcopilot.live.app:create_app --factory \
  --host 127.0.0.1 --port 8765 --no-access-log
```

**5. Verify the service you just started.** Leave the first terminal running. Open a second Ubuntu terminal.

```bash
cd "$HOME/fraudcopilot-pc"
source scripts/pc-env.sh
curl -fsS http://127.0.0.1:8765/health
.venv/bin/python scripts/verify_pc.py --url http://127.0.0.1:8765 --require-llm \
  --out workspace/pc-end-to-end.json
cat workspace/pc-end-to-end.json
```

Open **http://127.0.0.1:8765** in your PC browser. Submit an APK, a QR image, a UPI request, a URL, a message, an offer or a recovery case. The analyst console accepts the key in `workspace/analyst.key`. The full check exits with a failure when a required model fails, the VM supplies no graph, or the local model returns no valid citation. An inconclusive model review is a real outcome. The normal citizen response is independent of analyst inference. Press Ctrl+C in the service terminal to stop the site.

### Reproduce the exact 7B backend used in the recorded test

This native CPU path uses the same llama.cpp build, GGUF file and inference settings as the recorded run. It is an alternative for step 4. Complete steps 1–3 first. Run these commands in a model terminal and leave it open. The binary targets x86-64 Linux.

```bash
cd "$HOME/fraudcopilot-pc"
mkdir -p workspace/local-llm
cd workspace/local-llm
curl -fLsS --retry 3 -C - -o llama.tar.gz 'https://github.com/ggml-org/llama.cpp/releases/download/b13741/llama-b13741-bin-ubuntu-openvino-2026.5.1-x64.tar.gz'
curl -fLsS --retry 3 -C - -o qwen.gguf 'https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF/resolve/13fb94bfda8c8cf22497dc57b78f391a9acb426a/qwen2.5-coder-7b-instruct-q4_k_m.gguf'
echo '2cfe6ea0af7a62c3fae962785ef4b6d43fe05c523ad37ecbab35fdbba48ba5e7  llama.tar.gz' | sha256sum -c - &&
  echo '509287f78cb4d4cf6b3843734733b914b2c158e43e22a7f4bf5e963800894d3c  qwen.gguf' | sha256sum -c - &&
  tar -xzf llama.tar.gz &&
  ./llama-b13741/llama-server -m qwen.gguf --alias qwen2.5-coder:7b \
    --host 127.0.0.1 --port 18080 -c 2048 -b 32 -ub 16 --no-warmup --no-repack \
    --device none -t 4 --parallel 1 --n-gpu-layers 0
```

In the web-service terminal run:

```bash
cd "$HOME/fraudcopilot-pc"
export FC_LOCAL_BACKEND=llamacpp
source scripts/pc-env.sh
.venv/bin/python -m uvicorn fraudcopilot.live.app:create_app --factory --host 127.0.0.1 --port 8765 --no-access-log
```

Run step 5 in a third terminal. For the standalone benchmark, also set `FC_LOCAL_BACKEND=llamacpp` in the terminal running `scripts/benchmark_local.py`.

### Docker Compose option

On a host with Docker Engine and Compose v2, use this instead of starting the native website on the same port. Complete the model-pack extraction first. The container builds its own Linux guest. The optional Ollama service shares the web service's network namespace so model requests stay on loopback. Its weights persist in a named volume.

```bash
cd "$HOME/fraudcopilot-pc"
source scripts/pc-env.sh
docker compose --profile llm config --quiet
docker compose --profile llm up --build -d --wait --wait-timeout 120
docker compose exec ollama ollama pull qwen2.5-coder:7b
docker compose exec fraudcopilot python scripts/verify_pc.py \
  --url http://127.0.0.1:8765 --require-llm --out workspace/compose-check.json
docker compose exec fraudcopilot cat workspace/compose-check.json
docker compose --profile llm down
```

The native measurements above came from a machine without a Docker daemon. GitHub Actions independently built the container, waited for its application health check, and passed a signed fixture through HTTP and the real QEMU guest. [Container verification run](https://github.com/navadeep2160/fraudcopilot/actions/runs/53242694757). The personal-host check additionally exercises private model weights and the local LLM.

### Check the eight RBI source snapshots

If you also downloaded the RBI ZIP, the following checks all eight original files against the application’s official-source register. The application can generate dated guidance using its local register even when RBI is offline.

```bash
.venv/bin/python - "$DOWNLOADS/RBI_Primary_Source_Snapshots.zip" <<'PYTHON'
import hashlib, json, sys, zipfile
from pathlib import Path
registry = json.loads(Path("knowledge/rbi_sources.json").read_text())
with zipfile.ZipFile(sys.argv[1]) as archive:
    for category, source in registry.items():
        actual = hashlib.sha256(archive.read(source["file"])).hexdigest()
        assert actual == source["sha256"], category
        print(category, "verified")
PYTHON
```

## Reproduce the measurements

```bash
cd "$HOME/fraudcopilot-pc"
source scripts/pc-env.sh
.venv/bin/python scripts/fetch_fdroid.py --n 12 --max-mb 1.5 --seed 2160 --out workspace/fdroid
.venv/bin/python scripts/verify_pc.py --cohort workspace/fdroid --out workspace/fdroid-check.json
.venv/bin/python scripts/verify_reference_holdout.py "$FC_REFERENCE_MODELS" "$FC_REFERENCE_INPUTS" --out workspace/holdout.json
.venv/bin/python scripts/benchmark_local.py "$FC_LOCAL_MODEL" workspace/llm-benchmark.json
.venv/bin/python scripts/acceptance_live.py --out workspace/http-acceptance.json
.venv/bin/python scripts/replay_worker_restart.py --out workspace/restart.json
bash scripts/setup_tools.sh
export FC_JADX="$HOME/tools/jadx/bin/jadx" FC_APKTOOL="$HOME/tools/apktool.jar"
export FC_APKSIGNER="$(command -v apksigner)"
export FC_TEST_APK="$(find "$PWD/workspace/fdroid" -name '*.apk' | sort | head -1)"
env -u FC_REFERENCE_MODELS -u FC_LOCAL_MODEL make test quality
make reproduce status
```

To rerun the model comparison on exactly the audit APK (Red Screen v3), download this public F-Droid build and verify its digest first:

```bash
curl -fLsS --retry 2 'https://f-droid.org/repo/org.vi_server.red_screen_3.apk' -o workspace/red-screen.apk
echo '70e9b8490e5303210b93c7505e05f6b04724f20a426f5ac20c5d677b9147d085  workspace/red-screen.apk' | sha256sum -c - &&
  .venv/bin/python scripts/compare_live_models.py --apk workspace/red-screen.apk --out workspace/paired.json
```

To check accessibility on the local, running service, install Playwright and axe-core for the verification tools. The test loads axe-core only in the test browser.

```bash
sudo apt-get install -y npm
.venv/bin/python -m pip install playwright
.venv/bin/python -m playwright install --with-deps chromium
npm install --prefix workspace/qa axe-core@4.10.3
.venv/bin/python scripts/browser_acceptance.py http://127.0.0.1:8765 \
  --axe workspace/qa/node_modules/axe-core/axe.min.js --out workspace/browser-check.json
```

F-Droid's live index evolves. The cohort receipt pins the twelve original digests. The APK holdout is a different population. To reproduce the full English SMS measurement, supply the original `SMSSpamCollection` tab-separated file with SHA-256 `7d039a24a6083ed9ef0f806ebad56bbb976e3aeb8de05669173bfdc4996c239d` using `--sms`. The verifier rejects a different file. For the job-ad measurement obtain the original EMSCAD archive with the digest in the receipt and run:

```bash
curl -fLsS --retry 2 'https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip' -o workspace/sms-corpus.zip
unzip -p workspace/sms-corpus.zip SMSSpamCollection >workspace/sms-labelled.tsv
.venv/bin/python scripts/verify_reference_holdout.py "$FC_REFERENCE_MODELS" "$FC_REFERENCE_INPUTS" --sms workspace/sms-labelled.tsv --out workspace/full-holdout.json
curl -fLsS --retry 2 'https://raw.githubusercontent.com/ronankongala/Fake-Job-Posting-Detection/main/fake_job_postings.csv.zip' -o workspace/emscad.zip
.venv/bin/python scripts/train_offer_reference.py workspace/emscad.zip workspace/offer-refit
cat workspace/offer-refit/offer-evaluation.json
```

For new UPI, offer, message or URL field models, obtain independently labelled, dated records. The CSV header is `value,label,label_source,date,split,campaign,language`. Use binary confirmed outcomes, ISO timestamps with timezone, and the split values `fit`, `calibration` and `test`. Use separate campaigns for each partition and separate payees across UPI partitions. For messages/offers supply `en`, `hi`, `te` or `hinglish`. Never admit an uncertain case as a negative. Example commands once a qualifying private dataset exists:

```bash
.venv/bin/python -m fraudcopilot.shield.learned upi workspace/upi-labelled.csv workspace/upi-field.json
export FC_UPI_MODEL="$PWD/workspace/upi-field.json"
```

Restart the native service with this variable to load the fitted artifact. Other kinds use `FC_OFFER_MODEL`, `FC_URL_MODEL` or `FC_MESSAGE_MODEL`. Evaluate later time periods and publish false positives, missed cases, abstentions and coverage before using a model to support a deployment claim.

## Remaining work and accepted scope

| Audit item | Evidence now | Open acceptance condition |
|---|---|---|
| Verdict design | Triage, coverage and analyst referral displayed separately. Tests cover all four evidence bands under identical missing coverage. | Calibrate the overall decision against frozen Indian cases. |
| Data and training | Five fitted historical classifiers, pretrained QR vision, holdout receipts and one live false negative published. | Independently labelled future APK/URL/SMS cohorts, confirmed offers, UPI outcomes, case-level cutoffs and subgroup errors. |
| LLM quality | Actual 7B CPU inference with coordinate validation and rejection history. | Independent human-labelled methods, unseen apps and varied prompt-injection controls. |
| VM and dynamic evidence | Live diskless QEMU guest parses every APK; bounded CFG and invoke AST present on all twelve additional APKs. External trace importer available offline. | Live Android behaviour collection is outside the current submitted-APK design. No claim of Frida execution or runtime malware detection. |
| Bank signers | Enrollment now verifies the original APK signature with Android apksigner, records provenance and handles multiple enrolled fingerprints. | Populate from verified official installed artifacts and integrate verified identity into the live guest report. An empty registry cannot verify bank app identity. |
| RBI | Eight archived primary sources; seven changed in bytes on recheck. Two had identical visible text, five differed only in punctuation and file-size capitalization. One was byte-identical. Seven bank classes have the January 2027 rules. For the final quarter of 2026 the app also cites reviewed prior provisions for small finance, payments, regional rural, urban and rural co-operative banks, plus the earlier commercial provision. | Earlier Local Area Bank and out-of-scope dates require source review. The five added prior references are not part of the eight-file archive. Qualified reviewer sign-off remains open. |
| Languages | English spam holdout measured. Native-script inputs can be submitted. | Human-labelled, dated Hindi, Telugu and Hinglish cohorts with adjudication and per-language measurement. |
| Deployment | Native loopback service, software QEMU, local 7B and HTTP queue exercised. Chromium verified four submitted flows and narrow-screen layout. Axe 4.10.3 found zero automated WCAG A/AA violations across the seven intake forms; four views had one rule requiring manual review. | Personal PC/Compose, host-level packet capture, physical camera, screen-reader review and production load profile. |
| Release and research | README, runbook, test receipts and traceable paper register. Two unnamed slide citations now describe what can actually be identified. | Exact original slide attribution requires bibliographic details from the author. |
| Human study | Analyst case recording and evaluation templates in the repository. | Recruit independent reviewers, retain adjudications and run the presentation rehearsal. |

The earlier private ChatGPT Site is a browser prototype. GitHub contains the Python service described here. Running it locally serves this version at the loopback URL. A GitHub merge alone does not update the earlier hosted website.

[Earlier integrated guide and prompt-by-prompt coverage](RELEASE_V2.md) · [RBI register](../knowledge/rbi_sources.json) · [RBI change comparison](../verification/rbi-visible-diff.json) · [Literature audit](LITERATURE_AUDIT.md) · [Human review protocol](templates/REVIEW.md)

## Project review and rehearsal

The updated review deck puts the measured classifiers, VM output, LLM citations and field-evaluation limits on slides 22–25. For rehearsal, run the personal-PC acceptance command first. Open its receipt alongside the website. Submit a signed, independently sourced small APK, inspect one static witness, and request a local review. Decode a QR payment request and point out the difference between the fields that can be read and the recipient identity that remains unknown. Close with the missed fraudulent recruitment ad and the number of false positives and misses on the held-out dataset. Record the team’s actual rehearsal and analyst timings separately.

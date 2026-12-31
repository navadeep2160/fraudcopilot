# Fraud Copilot end-to-end project guide

## Abstract and problem statement

A person receiving an APK, payment code or urgent bank message needs to know exactly what the artifact shows before acting. Fraud Copilot accepts the original input on a private service, extracts evidence, applies fitted classifiers where the training target fits, and gives the person concrete next steps. It also helps prepare a complaint after a loss. This release measures the software and isolates its Android inputs. Independent Indian banking-fraud accuracy, payee ownership and legal entitlement remain unestablished.

## The existing system and the new service

The earlier analyst pipeline provides signed-APK checks, call graphs, decompiler views, stage lineage, external trace import, an evidence store and a case ledger. The new service adds transient citizen jobs, two worker threads so a VM job can run alongside text checks, an isolated Android parser, bounded local-model review of a live APK case, source-backed recovery and reporting exports. One Uvicorn process owns the SQLite queue. The HTTP server never follows a citizen-supplied URL.

```mermaid
flowchart TD
  I["Citizen intake"] --> Q["Private job queue"]
  Q --> A["Fresh APK guest"]
  Q --> B["Offer, message or URL check"]
  Q --> C["QR and UPI parser"]
  Q --> D["Recovery and RBI sources"]
  A --> E["Evidence and model scores"]
  B --> E
  C --> E
  D --> E
  E --> F["Citizen report"]
  E --> G["Analyst review"]
  G --> H["Local LLM reads and cites code"]
  G --> J["Saved case and reasoned label"]
```

### What multi-tier analysis means here

| Evidence | Where it runs | What it establishes |
|---|---|---|
| Original bytes and archive identity | Web intake, then fresh VM for APK | SHA-256 binds the submitted file to the VM output. Budgets limit decompression, files, RAM, CPU and time. |
| Android binary XML and permissions | In the VM, or in the trusted analyst CLI | Named Android permission declarations. A declaration can be unused. |
| DEX references and instructions | In the VM | The method table gives referenced APIs. The guest exports up to 24 ordinary invoke instructions with a DEX index, defining method index, byte offset and target name. Overloads can share a displayed target name. The original bytes and site coordinates identify the instruction. |
| Call paths, CFG and AST | Trusted offline analyst investigation | Androguard links readable methods and bounded basic blocks. Available decompiler syntax trees help interpret small methods. Missing or opaque code remains a coverage gap. Full CFG, AST, signing and nested-stage analysis are separate from the live guest projection. |
| Statistical evidence | Where a compatible model and supported input are available | The weights are fitted on named data. A historical score indicates similarity to the original task. A field model needs defensible labels, calibration and an independent evaluation. |
| Agent and knowledge base | Analyst CLI or local code-review API | The model chooses bounded read operations and proposes citations. The verifier accepts only displayed evidence IDs and actual method offsets with a strict majority. The scenario KB preserves source, scope and claim status. Invalid citations contribute no new evidence. |
| Independent observations and human review | Optional offline trace import and private analyst console | A trace binds observations to an artifact digest and collection context. A labelled case records the analyst’s reason and an audit event. A single analyst label remains subject to adjudication. |

For example, a permission to read SMS, an SMS API reference and a reachable call to that API have different evidentiary strength. They may describe the same capability. A VPA in a QR proves what address was encoded. It cannot establish who controls that account. A parser or decompiler error records missing coverage.

## Modules, models and data

The review deck defines four investigation modules. Recovery is a separate companion. A count of four fitted classifiers describes a different grouping.

| Module | Inputs and output | Learned component and boundary |
|---|---|---|
| M-A · APK | Original bytes into the diskless guest. A live report shows manifest and DEX observations, call excerpts, coverage gaps and a score when weights are supplied. | Logistic regression on 277 TUANDROMD training profiles with 90 permission/API features. Deeper CLI investigation supports an independently fitted field model and evidence fusion. |
| M-B · Offers and listings | Text spans identify fee or account-forwarding claims. An analyst can compare an annotated listing claim to a linked manifest offline. | The system records review leads. No independently trained mule-app or mule-account classifier is available. |
| M-C · QR and UPI | A local decoder reads a submitted image and routes its payload to the URI, web or payment checker. Payment fields include payee, amount and currency. | A web payload can reuse the URL model. UPI is a transparent parser. Real payment-fraud outcomes and payee identity are unavailable. |
| M-D · Messages and websites | Local lexical analysis, script warnings, claimed sender and official domain comparisons. | Logistic regression on 302 PhiUSIIL training URLs and hashed TF–IDF logistic regression on 490 English SMS Spam Collection training examples. The SMS reference abstains on other languages. The independent multilingual trainer requires campaign-disjoint labels. |
| Recovery | Incident date, bank type, bank classification, report timing, loss and recoveries. A PDF/JSON pack contains a timeline, attachment digests and reporting drafts. | Separate Banking77 logistic classifier trained on 9,945 records for five support topics. RBI guidance comes from dated rules. An English support-topic prediction does not decide liability. |

On the verification CPU all four refits matched their training data hashes and agreed with the frozen coefficients to within 1.32 × 10⁻¹². Floating-point differences changed the byte digests. Inference uses the original hash-checked weights. [Refit receipt](../verification/refit.json)

The [training registry](../data/demo/reference_registry.json) lists exact SHA-256 digests. [The offline rebuild script](../scripts/rebuild_reference_models.py) fits the models from the companion inputs. The field comparison supports logistic regression, linear SVM, random forest and histogram gradient boosting with optional LightGBM/XGBoost, five seeds, chronological calibration and abstention. Candidate implementations do not constitute a trained field checkpoint.

## Software, hardware and private deployment

Run commands from a checkout of `v2-integrated-review`. Use a Linux x86-64 system, Python 3.12 and the companion reference pack. APKs are treated as data, and the inspected app is never installed. Native verification used software CPU emulation. No KVM device or Android runtime was available.

```bash
make setup
export PYTHONPATH=src
. .venv/bin/activate
unzip -n /path/to/Fraud_Copilot_Reference_Models.zip
export FC_REFERENCE_MODELS="$PWD/fraudcopilot-reference/models"
export FC_REFERENCE_INPUTS="$PWD/fraudcopilot-reference/inputs"
# Debian x86-64 host provisioning
sudo apt-get install qemu-system-x86 busybox-static linux-image-cloud-amd64 golang-go
mkdir -p workspace
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o workspace/guest-inspect lab/inspect.go
export FC_VM_INSPECTOR="$PWD/workspace/guest-inspect"
export FC_VM_BUSYBOX="$(command -v busybox)"
# Use the readable kernel image installed by the previous command.
export FC_VM_KERNEL="$(ls -v /boot/vmlinuz-*-cloud-amd64 | tail -1)"
test -r "$FC_VM_KERNEL"
export FC_CASE_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
python -m uvicorn fraudcopilot.live.app:create_app --factory --host 127.0.0.1 --port 8765 --no-access-log
```

Open [the local citizen interface](http://127.0.0.1:8765). To review a case, enter the private `FC_CASE_KEY` from that shell in the analyst console. The Compose configuration packages a Linux kernel and inspector for software QEMU and mounts an external model directory read-only. Native Linux is the tested deployment. A permanently hosted URL and an executed Docker deployment are outstanding.

Each APK job boots a new 384 MiB, one-vCPU guest with no NIC, writable disk, shared folder or monitor. QEMU attaches a compressed initramfs containing a read-only input and trusted inspector. The guest checks its interfaces, runs DNS/HTTP/ICMP probes to a reserved address, and exports bounded records. A new boot resets guest memory per job. The host checks the digest, shape and bounds of the outputs. The host saw zero network devices attached by configuration. A host-side packet capture and a nested Android emulator were not part of acceptance.

```bash
# Run on your machine with an installed local Ollama model.
export FC_LOCAL_MODEL=your-installed-model
# Restart the service in this shell, submit an APK, then use the analyst code-review button.
# For a local llama.cpp server use FC_LOCAL_BACKEND=llamacpp and port 18080.
python scripts/benchmark_local.py "$FC_LOCAL_MODEL" workspace/llm-benchmark.json
```

The citizen interface does not wait for model generation. Each analyst code review has a one-at-a-time concurrency limit. Input strings and methods are untrusted data. The local model can request read-only method views. It has no shell, execution tool or URL-fetch tool.

## Reproduce the measurements

```bash
make test quality reproduce status
python scripts/acceptance_live.py --out workspace/local-acceptance.json
# Add --benign /path/to/app.apk --receipt /path/to/provenance.json for a pinned independent app.
python scripts/recheck_sources.py --out workspace/source-review.json --snapshot-dir workspace/sources
python scripts/dependency_inventory.py workspace/dependencies
```

The replay uses a private test database, real HTTP requests, server-sent events, JSON reports, a generated UPI QR and a signed authored APK. The optional external receipt must include the expected SHA-256. [Input provenance and timings](../verification/acceptance.json)

| Input or workload | Measured result |
|---|---|
| F-Droid Red Screen v3 | 7.033 s. The guest read 19 archive entries and 29 method references in one DEX, exported 24 invoke sites and scored 0.220 on the historical model. The verdict was Needs Verification. |
| Signed authored APK | 6.601 s, one exported invoke site. |
| Constructed Hindi message, URL, UPI, QR, offer | 0.332 s, 0.156 s, 0.155 s, 0.291 s and 0.144 s respectively. QR decoding returned a payment instruction. |
| Constructed recovery case | 0.149 s for 31 December 2026, 0.158 s for 1 January 2027. The service selected distinct regimes and returned source clauses. |
| 50 concurrent small requests | Before queue changes, 5/50 under one second and p95 1.278 s. After queue changes, 50/50 and p95 0.546 s. With the initial invoke-excerpt build, 30/50 and p95 1.075 s. After indexing by job type and waking its worker directly, 50/50 finished under one second, p95 0.890 s. Latency varied across runs. |
| Qwen2.5 0.5B, CPU | In two controlled citation conditions, 10 completed ballots proposed 10 citations. The verifier accepted zero. The plain benign condition timed out. |
| SmolLM2 135M, CPU | No usable ballot in the three controlled conditions. The recorded failures include timeouts and malformed model output. |

The final release replay processed all 9 inputs through the live service. Red Screen v3 took 8.488 s and returned 24 invoke sites. All 50 concurrent small requests completed under one second (p95 0.910 s, maximum 0.953 s). These measurements use this workspace and a private database. [Final release receipt](../verification/release-acceptance.json)

The load test times include client submission, queueing, receipt of the final event and fetching the report. The independent application is one F-Droid build. The fixtures provide functional checks. Neither population supports a claim about accuracy on Indian fraud. The output probabilities and risk points have different meanings. [Initial load run](../verification/acceptance-before.json) · [Queue change run](../verification/acceptance-after-queue.json) · [Invoke-excerpt replay](../verification/acceptance.json) · [Indexed-queue replay](../verification/acceptance-indexed.json) · [Qwen outputs](../verification/qwen-fixture.json) · [SmolLM outputs](../verification/smol-fixture.json)

A separate live analyst API call ran Qwen against the signed APK’s single validated guest excerpt. All three ballots cited evidence E-0001, DEX method 0, byte offset 4. It took 77.618 s. This is evidence of grounding on one simple case. The broader controls above demonstrate its limits. The mobile browser replay exercised message, QR, APK and RBI recovery at 390 × 844, checked form labels and found no horizontal overflow. [Live model receipt](../verification/live-code-review.json) · [Mobile browser receipt](../verification/mobile.json)

## RBI recovery and official identity

The engine selects the bank class and transaction date first. Before 1 January 2027, its implemented commercial-bank path uses the home branch’s working days after the bank alert. For the seven amended bank categories, it links outcomes to the appropriate numbered clauses. The small-value calculation requires the relevant classification, net loss, both reporting delays, customer status, prior claim and the bank’s bona-fide finding. An unknown input or unsupported earlier bank class produces an explicit question for verification. The affected bank decides liability. [Rule book for all eight sources](RBI_RULEBOOK.md) · [Primary-source register](../knowledge/rbi_sources.json) · [Rule implementation](../src/fraudcopilot/shield/rbi.py) · [Boundary tests](../tests/test_live_release.py)

A weekly GitHub Actions workflow can compare the registered official pages once the workflow is present on the default branch. The manual check preserves changed bytes for human review. A change in a page digest can come from the document or its surrounding site. Registry entries retain dates and source URLs. Official bank signing certificates are unverified until matched to trusted original artifacts. The reporting-pack endpoint prepares drafts locally without sending or filing a complaint. [Source review](../verification/source-review.json) · [Indian registry](../knowledge/official_india.json)

## Acceptance against the two Astra documents

| Prompt | Implemented or measured | Outstanding condition |
|---|---|---|
| 1 · Reconciliation | Cumulative branch, portable demo, tests and integrity register | Release remains a draft PR. |
| 2 · Literature | Audit of 37 named entries and linked materials, including works visible in the slides | Exact identity of slide entries 34 and 36 remains unresolved. |
| 3 · Data intake | Manifest, hash, time/group leakage checks and engine-count deferral policy | Independent labelled field cohort. |
| 4 · LLM benchmark | Two actual CPU models with raw output, timing and citation checks | User-laptop hardware measurement and annotated method gold standard. |
| 5 · Families | Source-backed scenarios for spyware, lockers, adware, mining and remote access | Paired 81-app resweep and independent family performance. |
| 6 · Dynamic tier | Parent-child evidence on readable material and imported trace validation | Protected-stage recovery and runtime execution are outside this implementation. |
| 7 · Training | Four dated-source historical references and field training/evaluation code | Frozen independent field evaluation by family and month. |
| 8 · Human work | Message and recovery spreadsheets (CSV), protocol, agreement and disagreement validation | Independent bilingual labels, adjudication and official-source sign-off. |
| 9 · Academic outputs | This report, measured acceptance records and a review deck with speaker notes | Final field-results section needs the study. |
| 10 · Critique | Review identified fixture promotion, fusion replay and overstated source-reading claims. The release addresses them through provenance checks, shared fusion policy and revised reading scope. | External replication or a fresh human review after each future change. |
| 11 · VM | Actual disposable QEMU guest, digest-bound output, limited resources and failed egress probes | Host packet capture and Android emulator execution. |
| 12 · Real data | One external F-Droid APK with recorded source/hash, existing corpus validators and historical training data | Independently labelled malware and matched benign pilot with dated splits. |
| 13 · Dynamic evidence | Static invoked-method excerpts from the guest and external trace import | Live Android instrumentation and protected-stage extraction. |
| 14 · Service | Private API, persistent queue, two class-specific workers, SSE, expiry, authorization, PDF and JSON, latency receipts | Compose execution, physical power-loss testing and load testing on the intended host. |
| 15 · Interfaces | Citizen intake, mobile layout, basic translated controls and analyst evidence, local model review, labels and exports | Human translation and full accessibility/user-study validation. |
| 16 · RBI | Date-aware guidance, seven amended source records, earlier commercial-bank rules and boundary arithmetic | Earlier entity-specific rules for other bank types and human sign-off. |
| 17 · Official registry | First-party domains, aliases, lookalike/script checks and scheduled-source workflow | Verified signing certificates and complete coverage of all institutions. |
| 18 · Evidence pack | Local PDF/JSON, transaction details, attachment hashes, conditional deadlines and reporting drafts | Human review of the hand-offs and legal wording. |
| 19 · Learning loop | Audited analyst labels, time-split training, a paired champion–challenger decision, atomic activation and rollback | Recurring deployment and a real candidate promotion on recent labelled field cases. |
| 20 · Hardening | Offline guest, strict output schema, size caps, per-job tokens, least-privilege container settings and Python dependency inventory | Production security validation and remaining advisory review. |
| 21 · End-to-end | API replay includes a real external APK, Hindi text, QR/UPI, URL, listing and both recovery regimes | Real adjudicated fraud, runtime-packed and independently confirmed bank-impersonation cases. |

The restart replay forcibly stopped the private test worker while the signed APK was running, reopened SQLite and observed queued, running, interrupted, running, complete in order. The job finished in 9.765 seconds including restart. A separate one-second VM timeout recorded a failure and a referral. The camera control uses the browser’s video capture and optional barcode detector, with local image decoding for the submitted frame. The browser replay used image upload. Physical camera behaviour still needs a device check. [Restart receipt](../verification/restart.json)

## Literature and conclusion

DREBIN motivates the separate permission and API views. TESSERACT and the work of Arp et al. motivate chronological and group-disjoint evaluation. LAMD and TraceRAG motivate method-level retrieval. CAMA motivates testing citation fidelity separately. KnowPhish motivates a dated brand directory, and QR studies motivate evaluating the decoded destination across renderings. The [complete literature register](LITERATURE_AUDIT.md) records each item’s reading scope and its connection to the design.

The defensible review claim is that a private system processes real inputs, preserves evidence and uncertainty, and can explain why it referred a case. The regression suite and model rebuild results are recorded in [STATUS.md](../STATUS.md) and the [refit receipt](../verification/refit.json). A claim about detecting fraud in the field needs independent outcomes and a frozen evaluation. [Verification status](../STATUS.md) · [Original analyst architecture and commands](PROJECT.md)

## Field model lifecycle

A trusted operator may point `FC_FIELD_MODEL` at a local registry’s `current` link. Both the analyst CLI and the VM feature-vector scorer support that artifact. The historical companion and the field registry are distinct. For a local field baseline, record the latest timestamp used for fitting, calibration or prior evaluation as `observed_through` in its registry. Initialise only with a model and provenance you have inspected.

```bash
python -m fraudcopilot.train.lifecycle workspace/registry init /path/to/trusted-field-baseline
python -m fraudcopilot.train.lifecycle workspace/registry compare window.csv review.json YYYY-MM
python -m fraudcopilot.train.lifecycle workspace/registry rollback
```

The comparison needs a sliding-window manifest containing fit, calibration and test partitions. The held-out month must come after all data used by the incumbent. A reviewer attests the exact manifest digest, population, protocol and reviewer identity. The trainer fits a challenger locally. Promotion requires a positive lower 95% campaign-group bootstrap bound on the reduction in Brier loss and no increase in observed false flags, false clearances or referrals. A file lock serialises decisions. Previous checkpoints are retained for rollback. Reusing the same month for another promotion decision is rejected. A separate later cohort is required for an independent published estimate. Promotion and rollback mechanics have regression tests. No field champion has been promoted.

## Security and operating limits

The Python SBOM and exact-version advisory inventory cover the application environment. The check found one active Pillow advisory affecting ImageMath operations. The QR path reads dimensions and uses OpenCV for decoding. The project does not call the affected ImageMath operation. The audit excludes the OS, browser, Go compiler and QEMU supply chain. The YAML configuration limits container privileges and resources. On-disk ephemeral data uses SQLite and a one-hour logical expiry. System backups, WAL files and forensic erasure require an operator retention policy. The service is intended for a private, single-user machine. The analyst key identifies a role shared by its holders. Saving a case defaults to evidence IDs, categories and scores. An analyst can explicitly retain the original case details. The daily intake view aggregates by UTC date and module, including historical score ranges, referrals and guest failures. [SBOM](../verification/sbom.json) · [Advisory inventory](../verification/python-advisories.json)

# Fraud Copilot | End-to-end implementation

## What is ready

This build starts from `main@a9865f8` in the team repository. Each WP has a cumulative branch. The application can run a private, pre-install investigation, export its evidence, import a separately collected trace and send a case for analyst review. The signed demonstration APK contains two readable methods. Generated results report exactly what the investigator found on that fixture.

The companion reference pack contains four fitted classifiers and the inputs for rebuilding them offline. The hash registry identifies every model and training input. These models predict historical malware, URL or spam resemblance, or a banking support topic. Independently adjudicated Indian banking-fraud performance remains **NOT YET MEASURED**. [Generated test and model register](../STATUS.md)

## Which techniques contribute

| Tier | Normal entry point | Evidence and decision |
|---|---|---|
| 0 · Intake | APK upload or CLI | Snapshot and hash original bytes. Check archive paths, duplicate names, entry count, expansion and total bytes. Record intake errors. |
| 1 · Fast static assessment | APK screen | Read manifest XML and permissions, verify the original signature with apksig, check published hashes and compare a registered identity. A fingerprinted field model can contribute capped risk. A reference model contributes an explicitly historical observation. An exact registered digest can flag early. A cleared fast path needs an in-range model decision, registered signer and complete checks. |
| 2 · Deep static investigation | Escalation or requested deep read | Read DEX call sites with Androguard, retain bounded control-flow blocks and available ASTs for small methods, and compare same-class rules with concrete call paths. Preserve readable nested APK/DEX identity and parentage. Unreadable content becomes failure evidence. |
| 3 · External trace | Optional local trace file | Validate the original digest, source, timestamp and the complete event list. Imported observations retain their collection context. |
| 4 · Local LLM | Set `FC_LOCAL_MODEL` to an installed Ollama model name | The loopback-only client ranks seed methods, offers five bounded reads, and validates citations to actual witness sites. Strict-majority acceptance applies across repeated responses. Unavailable inference produces a recorded fallback. |
| 5 · Analyst case | Local UI or cases CLI | Save JSON in SQLite, index the review queue and append audit records for intake and analyst labels. Audit verification checks the event chains, persisted report digests and queue state. |

An example shows why tiers are different. A permission in XML establishes a declaration. A DEX method-table entry identifies a reference. An instruction at a method offset identifies a call site. A bounded path connects static sites subject to the analysis assumptions. An external observation adds a specific collection event. The reviewer can inspect each location separately. Repetition of a permission by the model and the LLM supplies no independent corroboration. An unreadable method represents a coverage gap.

## The four investigative modules

| Module | Available behaviour | Training and limits |
|---|---|---|
| M-A · APK | Triage original bytes, signed identity, manifest and accessibility XML, DEX sites, stage tree, imported observations and linked explanations. | Fixed logistic reference on TUANDROMD training profiles. Field trainer compares manifest-permission LR, full LR, linear SVM, forest and boosting across five seeds. LightGBM and XGBoost are optional. The historical test split is spent. |
| M-B · Offers and app listings | Identify deposit or forwarding language by character span. Compare an explicitly annotated denial with the root manifest of the linked APK. | Leads remain unadjudicated. No mule outcome classifier was fitted. |
| M-C · QR and UPI | Decode a local image, handle rotation and inversion, parse the stated payment or route a web payload through the same URL checks. | A successful decode establishes the payload. Payee ownership, settlement and fraud outcomes are unverified. All renderings of a test payload refer to the same destination. |
| M-D · Websites and messages | Combine lexical, directory, script and language cues with applicable local classifiers. | Historical URL LR and English hashed TF–IDF spam LR are fitted. The historic URL model abstains on deep links lacking legitimate training support. The field trainer requires benign root and deep links in every URL partition, deduplicates and holds domains apart. The multilingual message trainer holds campaigns apart and exports results by language. |
| M-E · Recovery guide | Provide dated official-source steps and an optional English support-topic suggestion from a supplied description. | Five grouped Banking77 support topics. Source review, transaction outcomes and compensation decisions require human input. |

## Data and evaluation

TUANDROMD supplies tabular permission/API observations. PhiUSIIL supplies the historical URL pilot. The companion pack contains numerical URL features and opaque domain group IDs. The SMS inputs are hashed word counts. Banking77 is supplied as feature indices and grouped intent labels. Trained model weights stay outside Git. The code records the class target and digest alongside each checkpoint.

An independent APK manifest requires `sha256,path,label,label_source,first_seen_date,collection_date,family,campaign,signer_sha256,package,source,license_note,split`. Splits are `fit`, `calibration` and `test`. Dates include a timezone. The training CSV adds the binary columns in the versioned feature spec. The evaluator rejects digest overlaps, related groups across splits and time leakage. The trainer recomputes vector digests before checking signed near-duplicates. Selection uses a development block, then separate calibration and conformal blocks. Test data is used for reporting. Five-seed model selection and the monthly uncertainty-based labelling simulation are available for authorized dated data.

The frozen prediction evaluator expects `probability` and `outcome` columns. It exports overall, family and month measurements with calibration, referral, accepted error, low-false-alarm recall, Wilson intervals, grouped bootstrap and temporal stability. The paired-case exporter takes optional paths to actual variant reports, checks case identity and variant name, and calculates ablations, paired comparisons and per-tier timing. Missing variants and unmeasured field endpoints stay visible. The archived LAMDA drift chart can be regenerated from the supplied historical result CSV. Rebuilding the original LAMDA training run requires its external feature corpus.

## Analyst and citizen commands

Run from the repository root with `PYTHONPATH=src` and the project virtual environment active. The fixture and local commands below exercise the normal paths.

```bash
export PYTHONPATH=src
. .venv/bin/activate
mkdir -p workspace
base64 --decode tests/fixtures/inventory.b64 > workspace/inventory.apk
python -m fraudcopilot.cli investigate workspace/inventory.apk --deep --no-jadx --no-apktool
python -m fraudcopilot.cli citizen offer 'A registration fee is required'
python -m fraudcopilot.cli citizen message 'The payment is pending' --language en
python -m fraudcopilot.cli citizen recovery upi_dispute
python -m fraudcopilot.cases.interface verify
```

Deep investigations write `report.json` and `report.md` under the case directory. A report includes evidence IDs and locations, stage hashes, model versions where available, routing, uncertainty, tool coverage and KB claim details. Supply a local trace through `--trace`. In the UI the case is persisted automatically. CLI investigations can be imported with `cases.interface save`; subsequent labels require an analyst identity and source. [Trace format](DECISION_dynamic.md)

| Operator task | Entry point and required input |
|---|---|
| Corpus inventory | `scripts/ingest_apks.py` takes an approved local folder, independently supplied provenance CSV and output inventory. `scripts/catalogue.py` imports previously supplied AndroZoo or MalwareBazaar metadata. F-Droid acquisitions record verified hashes. |
| APK feature parity | `scripts/parity_check.py` takes a digest-bound paired CSV containing paths and the canonical feature columns. It reports each feature’s match rate. External vocabularies need an explicit corresponding column map. |
| Train field models | `python -m fraudcopilot.train.comparison` takes a dated feature manifest and output directory. Set `FC_FIELD_MODEL` to the trusted local result directory. The scorer checks checkpoint and feature-spec digests. |
| Calibrate evidence weights | `python -m fraudcopilot.train.evidence_fusion` takes a dated labelled case-report manifest and output JSON. Optional `FC_FUSION_MODEL` enables that fitted configuration. Default additive weights remain provisional. |
| Train URL or message model | `python -m fraudcopilot.shield.learned` takes task, CSV and output JSON. Required columns are `value,label,date,split,label_source`. Messages also require `language,campaign`. Supported language codes are en, hi, te and hinglish. Configure `FC_URL_MODEL` or `FC_MESSAGE_MODEL`. |
| Frozen field evaluation | `FC_EVALUATION_CSV` supplies dated predictions. `FC_PAIRED_CASES` supplies paired labelled reports. Run `make reproduce` to include them in generated results. |
| Human method study | `scripts/method_study.py` takes 50 independently annotated questions and associated case reports. Templates are under `results/generated/`. Script timing is scoring overhead. Analysts record their own review times. |

## Work package acceptance

| Packages | Implemented | Evidence still required |
|---|---|---|
| WP0–2 | Hashed input verification, clean setup, tests, CI, original-byte signature checks and explicit listing comparisons | Local production signer registry maintenance. |
| WP3–6 | Split and leakage tests, manifest tooling, feature spec, paired checks, calibration, five-seed comparison, abstention and offline reference training | Dated field labels, licensed paired extraction references, representative benign cohort and independent performance results. |
| WP7–10 | Call witnesses and baseline comparison, bounded readable stages, metadata screen, model cap, logistic fusion training and routing | Independent case-pair measurements for detection, false alarms and fitted fusion. |
| WP11–12 | Budgeted loopback LLM, verifier, method study harness, trace provenance and atomic import | Team-laptop LLM benchmark, human annotations and evaluation of live model claims. |
| WP13–14 | Citizen routes, honest model applicability, local authenticated interface, persistent queue and audit verification | Indian language annotations, verified recovery steps, independently adjudicated mule and payment cases. |
| WP15–16 | Reproduction, machine-readable tables, historical drift figure, templates, status generator and operating guides | Analyst study, final academic report, deck and team rehearsal. |

The corpus importer accepts previously supplied files or metadata. Opaque protected stages are referred without recovering their contents. The LLM has no installation or execution capability. The local audit chain detects accidental or ordinary tampering; an external immutable checkpoint would be needed to resist replacement of the entire database.

## Research choices

- DREBIN motivated explicit permission and API views. TESSERACT and Arp et al. motivated chronological partitions, group isolation and leakage tests. [DREBIN](https://www.ndss-symposium.org/wp-content/uploads/2017/09/11_3_1.pdf) · [TESSERACT](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) · [Arp et al.](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)
- LAMD and TraceRAG motivated method-centred retrieval. CAMA motivated separately scoring evidence fidelity. Application-level accuracy from those papers does not transfer to this prototype. [LAMD](https://arxiv.org/abs/2502.13055) · [TraceRAG](https://arxiv.org/abs/2509.08865) · [CAMA](https://arxiv.org/abs/2504.00694)
- CHABADA motivated comparing a listing with the manifest. KnowPhish motivated a dated first-party registry. SmishX motivated evaluating what a reader does with the explanation. [CHABADA](https://software.imdea.org/~alessandra.gorla/papers/Gorla-CHABADA-ICSE14.pdf) · [KnowPhish](https://www.usenix.org/conference/usenixsecurity24/presentation/li-yuexin) · [SmishX](https://www.usenix.org/conference/soups2025/presentation/wang)
- QR research informed rendering tests. The decoded destination is the relevant object for the web or payment checks. PhreshPhish provides a candidate source for future domain-disjoint evaluation. [CIC-Trap4Phish](https://www.unb.ca/cic/datasets/trap4phish2025.html) · [PhreshPhish](https://arxiv.org/abs/2507.10854)

## Literature register from the review deck

The audit checked the publisher page, abstract, dataset card or PDF excerpt shown below. Source availability and bibliographic detail are recorded in [the audit](LITERATURE_AUDIT.md). The project’s design choices are proposals unless a linked project result measures them.

| Entry | Material checked | Use in the project |
|---|---|---|
| 01 · DREBIN | PDF excerpt | Use explicit permission and API families for APK triage. The feature vocabulary and historical corpus differ from the paper. [source 1](https://www.ndss-symposium.org/wp-content/uploads/2017/09/11_3_1.pdf) |
| 02 · TESSERACT | Source page or abstract excerpt | Separate time periods and sampling populations. Enforce overlap checks and report the case mix by month. [source 1](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) |
| 03 · Chen, Ding and Wagner | Source page or abstract excerpt | Their initial classifier fell from 0.99 to 0.76 F1 over six months. Track subsequent cases prospectively and evaluate the cost of obtaining labels. [source 1](https://www.usenix.org/conference/usenixsecurity23/presentation/chen-yizheng) |
| 04 · Arp et al., ML in security | Source page or abstract excerpt | Audit duplicate groups, label dates, feature availability and endpoint choice. Reused historical test data needs an explicit label. [source 1](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) |
| 05 · MH-1M | Source page or abstract excerpt | Candidate for larger historical feature comparisons. Check licences, column definitions, dates and overlap before comparing it with TUANDROMD or LAMDA. [source 1](https://arxiv.org/abs/2511.00342) · [source 2](https://pubmed.ncbi.nlm.nih.gov/41476073/) |
| 06 · LAMDA | Source page or abstract excerpt | Use yearly blocks for drift analysis. The published coverage is 2013–2025 excluding 2015. The corpus is a candidate external dataset with a malware endpoint. [source 1](https://proceedings.iclr.cc/paper_files/paper/2026/hash/e25858a93f4efc2efb1391f4169c7c81-Abstract-Conference.html) · [source 2](https://huggingface.co/datasets/IQSeC-Lab/LAMDA) |
| 07 · LAMD | Source page or abstract excerpt | Focus the model on the context around an observed operation. Preserve evidence selection and omissions. [source 1](https://discovery.ucl.ac.uk/id/eprint/10216009/) |
| 08 · CAMA | Source page or abstract excerpt | Separate function-summary fidelity, citation accuracy and app classification. Evaluate ablation of names and context on labelled methods. [source 1](https://arxiv.org/abs/2504.00694) · [source 2](https://llmsc.github.io/archive/25/) |
| 09 · TraceRAG | Source page or abstract excerpt | Link retrieved evidence to concrete methods. Keep binary detection, a specific behaviour category and human feedback as three separate endpoints. [source 1](https://arxiv.org/abs/2509.08865) |
| 10 · AppPoet | Source page or abstract excerpt | Compare a permission-only baseline and full feature candidates. AppPoet remains an external comparison. [source 1](https://www.sciencedirect.com/science/article/pii/S0957417424024138) · [source 2](https://arxiv.org/abs/2404.18816) |
| 11 · MalParse | Source page or abstract excerpt | Hierarchical summaries may aid navigation. Every summary should retain the underlying evidence. Its reported 77% depends on its evaluation. [source 1](https://arxiv.org/abs/2501.04848) · [source 2](https://jamesghawaly.org/publication/2024-malparse-number-7) |
| 12 · MalLoc | Source page or abstract excerpt | Score method ranking separately from app-level detection. Test whether the analyst sees the relevant method within a fixed reading budget. [source 1](https://ieeexplore.ieee.org/document/11185931) · [source 2](https://arxiv.org/abs/2508.17856) |
| 13 · MARD | Source page or abstract excerpt | Bound read-only actions and keep evidence provenance. The implementation uses one local model client. [source 1](https://arxiv.org/abs/2604.25264) |
| 14 · EFF Android dropper analysis | Source page or abstract excerpt | A referenced manifest component missing from readable code is a scoped observation. The published case can supply context for review. [source 1](https://www.eff.org/deeplinks/2022/04/anatomy-android-malware-dropper) |
| 15 · MiningDropper | Source page or abstract excerpt | Record the parent and child stage, observed artifacts and vendor-specific scope of the sample count. [source 1](https://cyble.com/blog/miningdropper-global-modular-android-malware/) |
| 16 · Mamont | Source page or abstract excerpt | Compare the offered purpose and distribution channel with supported artifact observations. A parcel-tracking story alone has low specificity. [source 1](https://www.kaspersky.com/blog/mamont-banker-tracking-app/52786/) |
| 17 · RatOn | PDF excerpt | Record the family attribution as a vendor observation. Independent evidence is necessary for attributing a new submission. [source 1](https://web-assets.eset.com/fileadmin/ESET/INT/Landing/2025/Threat_Report_LP/H2-2025_Threat-Report.pdf) |
| 18 · Check Point prompt-injection report | Source page or abstract excerpt | Treat strings inside an APK as data. Restrict the model to known read-only operations and reject unsupported citations. [source 1](https://research.checkpoint.com/2025/ai-evasion-prompt-injection/) |
| 19 · SHAP | Source page or abstract excerpt | Separate the feature’s contribution to a fitted model from the Android capability to which it may relate. [source 1](https://proceedings.neurips.cc/paper/2017/hash/8a20a8621978632d76c43dfd28b67767-Abstract.html) |
| 20 · Wachter et al. | Source page or abstract excerpt | Counterfactual explanations are a distinct interpretability method. Use analyst error review to investigate conflicting evidence. [source 1](https://arxiv.org/abs/1711.00399) |
| 21 · Soi et al. | Source page or abstract excerpt | Examine explanations against method-level evidence. A model feature’s importance does not localise the harmful operation. [source 1](https://doi.org/10.1016/j.jisa.2023.103691) |
| 22 · CHABADA | PDF excerpt | Compare an app’s stated purpose with observed behaviour. The shipped comparison uses a human-coded verbatim claim and an exact root-manifest declaration. [source 1](https://software.imdea.org/~alessandra.gorla/papers/Gorla-CHABADA-ICSE14.pdf) |
| 23 · Sophos fake trading apps and Fool’s Gold | Source page or abstract excerpt | Preserve a source for distribution and hosting links. A reused host cannot by itself establish control of an app or its payee. [source 1](https://www.sophos.com/en-us/blog/fake-android-and-ios-apps-disguise-as-trading-and-cryptocurrency-apps) · [source 2](https://www.sophos.com/en-gb/blog/fools-gold-dissecting-a-fake-gold-market-pig-butchering-scam) |
| 24 · Elkan and Noto | PDF excerpt | A positive–unlabelled baseline needs assumptions about how positives were discovered. Retain unlabelled cases as unknown. [source 1](https://cseweb.ucsd.edu/~elkan/posonly.pdf) |
| 25 · Bekker et al. | Source page or abstract excerpt | Collect discovery channel, propensity information and a genuinely independent audit sample before claiming selection-bias correction in M-B. [source 1](https://people.cs.kuleuven.be/~pieter.robberechts/repo/Bekker2019_ECMLPKDD_SARPU.pdf) · [source 2](https://proceedings.mlr.press/v94/bekker18a.html) |
| 26 · Phishpedia | Source page or abstract excerpt | A claimed brand needs a reference identity. The project uses a dated domain directory and does not deploy the visual detector. [source 1](https://www.usenix.org/conference/usenixsecurity21/presentation/lin) |
| 27 · PhishIntention | Source page or abstract excerpt | Keep a brand mismatch separate from a credential-taking action. A pasted URL or QR need not expose any page content. [source 1](https://www.usenix.org/conference/usenixsecurity22/presentation/liu-ruofan) |
| 28 · KnowPhish | Source page or abstract excerpt | Use an auditable brand directory with aliases and freshness. Measure unknown-brand coverage separately from correct matches. [source 1](https://www.usenix.org/conference/usenixsecurity24/presentation/li-yuexin) |
| 29 · SmishX | Source page or abstract excerpt | Measure what users do after reading the explanation, including mistaken reassurance when a conclusion is wrong. [source 1](https://www.usenix.org/conference/soups2025/presentation/wang) · [source 2](https://www.usenix.org/sites/default/files/conference/protected-files/soups2025_slides_wang.pdf) |
| 30 · Trad and Chehab | Source page or abstract excerpt | Test the QR decoder under different renderings. A label for an encoded web address cannot establish payment authorisation. [source 1](https://arxiv.org/abs/2505.03451) |
| 31 · QRïS | Source page or abstract excerpt | Treat the reported 24-feature QR model as an image baseline. Measure whether different encodings of the same payload decode consistently. [source 1](https://arxiv.org/abs/2510.17175) |
| 32 · CIC-Trap4Phish | Source page or abstract excerpt | Keep decoded URL and image as related views. Place all encodings of the same destination in the same split. [source 1](https://www.unb.ca/cic/datasets/trap4phish2025.html) |
| 33 · Sahoo et al. | Source page or abstract excerpt | Label lexical, host and content evidence by availability. Offline FraudShield uses lexical and directory evidence from the submitted address. [source 1](https://arxiv.org/abs/1701.07179) |
| 34 · Tian et al. | Slide identity unresolved | Compare methods by the information they require. The slide calls this only a 2025 survey. [source 1](https://arxiv.org/abs/2504.16449) · [source 2](https://www.sciencedirect.com/science/article/pii/S1574013725000863) |
| 35 · URLNet | Source page or abstract excerpt | Consider a character/word CNN only after a fair comparison on future, domain-disjoint URLs. Keep each paper-specific AUC with its split. [source 1](https://arxiv.org/abs/1802.03162) |
| 36 · Unnamed UPI ML papers and forensic reviews | Slide identity unresolved | The slide gives no titles or identifiers. A synthetic deposit cannot establish real payment fraud. This module interprets the submitted payment request. [example deposit only](https://zenodo.org/records/18515643) |
| 37 · UCI SMS Spam Collection | Source page or abstract excerpt | Use the historical English spam target as a scoped baseline. Measure India-specific financial fraud and multilingual performance independently. [source 1](https://archive.ics.uci.edu/dataset/228/sms%2Bspam%2Bcollection) |

# Fraud Copilot | What actually runs, what is learned, and what is still open

**Implementation audit · 31 December 2026 · navadeep2160/fraudcopilot**

**The four investigation modules process real submissions through a private service. Four trained historical classifiers are available. The citizen’s verdict still comes primarily from fixed evidence and referral rules. Accuracy on independently confirmed Indian financial fraud is unknown.** The number of classifiers happens to be four. Their assignments are APK, URL, English SMS and banking support topic. Offers and UPI payments have no dedicated trained fraud classifier.

I checked the two Astra prompt packs against the release, read the decision paths, rebuilt the four models, verified the RBI archive, and sent 15 inputs through the HTTP service twice. The reviewed implementation is on the open draft PR #2, branch `v2-integrated-review`, at commit `4f8dd4aecb30b097ea1353a40490d1b99317abd1`. The default branch has not received this release. This audit makes no change to the application. [Reviewed source tree][tree] · [Pull request][pr] · [CI run][ci]

## 1. What each module does when a person submits something

| Entry point | What the program actually reads and returns | Where ML or the KB participates | What the result leaves open |
|---|---|---|---|
| **M-A · APK upload** | Hashes the original file, checks its digest against published indicators, and boots a fresh diskless Linux VM. A parser reads the Android manifest and DEX as data. The report lists observed permissions, referenced APIs and up to 24 method-call instructions with coordinates. | The optional historical model scores a 90-value feature vector. The KB can identify an exact published APK hash. An analyst can request a separate local LLM review of the exported instructions. | A listed permission shows a declaration. A DEX reference shows a name. An instruction shows a call in the file. None establishes that the call ran, what it transmitted, who signed the app on behalf of a bank, or whether the app committed fraud. |
| **M-B · Offer, listing or suspected mule recruitment** | Reads the supplied text and returns the exact matching phrase and character span. Two pattern groups look for upfront payments and receiving or forwarding funds. The offline listing tool can compare an analyst-supplied quote and permission with a linked app report. | The live offer route uses regular expressions. Its returned `mule_model` is literally `untrained`. The web form supplies the listing text only. | No independently trained mule detector, employer lookup, account ownership check or verified campaign outcome. An offer can evade these phrases or use one innocently. |
| **M-C · QR or UPI** | OpenCV decodes the submitted image. A web payload goes to the URL checker. A UPI payment payload goes to the same parser used for pasted UPI links. It reads payee address, displayed name, amount, currency and note, and flags issues such as repeated fields. | A decoded web URL can use the historical URL classifier and official-domain directory. UPI uses parameter parsing, format rules and wording patterns. There is no project-trained QR-image or UPI-fraud model. | A decoded amount is evidence of what the QR requested. The service has no bank-side payee verification, authorization, settlement or fraud outcome. |
| **M-D · Website URL or message** | Parses the submitted URL locally. Checks include host structure, brand aliases, official domain boundaries and lookalike characters. Messages are checked for phrases, sensitive-information requests and embedded links. | URLs can receive a historical phishing-resemblance score. Explicitly English SMS can receive a historical spam score. Embedded links in a message receive URL-rule checks. The brand comparison reads the local Indian organisation directory. | No visit to the submitted site, redirect observation, current page content or sender authentication. Hindi, Telugu and Hinglish coverage needs separately labelled evaluation. The English historical SMS model abstains on other language labels. |
| **Recovery · RBI and evidence pack** | Uses supplied facts such as incident date, bank type, reported classification, reporting delay and recoveries. Returns applicable source references, unknowns and conditional guidance. The pack can export a timeline, attachment hashes and reporting drafts as PDF/JSON. | An optional Banking77-derived model suggests a support topic from a description. A local source register selects the RBI document. Explicit Python rules choose the branch, clauses and calculations. | The software cannot decide a bank’s classification, confirm entitlement, file a complaint, prove an attachment is truthful or confirm that a bank received it. |

[Citizen routes][citizen] · [APK guest and evidence][guest] · [QR decoder][qr] · [UPI parser][upi] · [Message checks][message] · [RBI engine][rbi] · [Evidence pack][pack]

## 2. Direct test of the hardcoding concern

I started two fresh local HTTP services from the same code with separate temporary databases. Both used the same VM, KB and identical input bytes or text. The first used the hash-pinned reference model pack, the second had `FC_REFERENCE_MODELS` unset. Optional field and fusion models, the local LLM and the recovery review override were unset in both. Each submission went through job creation, queued/running/complete events and a fetched JSON report. One input was an externally sourced F-Droid APK. The remaining inputs were deliberately constructed controls.

**30 of 30 submissions completed. Every paired input kept the same risk points and the same citizen verdict, “Needs Verification.”** With the pack disabled, every historical score or topic shown below disappeared. The backend still produced input-dependent facts and rule points. Values are rounded for display.

| Paired input | What changed when the model pack was enabled | Risk points, enabled / disabled | Evidence that depended on the actual input |
|---|---|---:|---|
| F-Droid Red Screen v3 | APK score **0.219651** appeared. Evidence rows rose from 27 to 28. | 0 / 0 | Both VM runs returned 24 call sites from the same file. |
| Ordinary job description / fee-and-forward offer, two pairs | No model output for either offer. | 0 / 0 and **16 / 16** | The second text matched “registration fee” and “receive and forward”, worth 8 points each. |
| Pasted UPI amount 125 / 425, two pairs | No model output. | 0 / 0 for both | Changing only the amount changed the extracted amount from 125 to 425. |
| Generated QR containing the 125 UPI link | No model output. | 0 / 0 | The image decoder recovered the payment link and the same amount. |
| Listed SBI root domain | URL score **0.673197** appeared. | 0 / 0 | The directory returned an official-domain match. |
| Constructed SBI lookalike URL / a QR containing the same URL, two pairs | Both returned **0.507037**. | **10 / 10** for both | A brand warning appeared for the actual host, including when recovered from the QR. |
| Deep URL path | Historical scorer reported an unsupported path stratum. | 0 / 0 | No historical numeric score was emitted. |
| English appointment reminder / prize message, two pairs | SMS scores **0.088106** and **0.245374** appeared. | 0 / 0 for both | Changing the text changed the trained score. Neither input triggered a point-bearing rule. |
| Hindi OTP request | Historical scorer reported “requires English input”. | **35 / 35** | The OTP phrase rule accounted for the points. |
| Commercial-bank recovery, 31 Dec 2026 / 1 Jan 2027, two pairs | The description “I lost my debit card” produced the same topic, `lost_or_compromised`, in both date regimes. | 0 / 0 for both | The application selected the prior and amended branches respectively, with the same branch selection when the model was off. |

One result deserves particular attention. **The historical URL model scored the listed SBI domain higher than the constructed lookalike.** The directory and brand rule produced the meaningful distinction in this pair. This is a concrete reason to avoid interpreting the learned number as current fraud probability. Two URLs cannot estimate overall model error.

I also isolated the KB contribution at the URL-checker function, using a temporary empty directory file and leaving all code unchanged. For `sbi.bank.in`, the `official` observation disappeared. For `sbi.bank.in.example.invalid`, the `brand` warning disappeared and the lexical `subdomains` observation remained. The directory genuinely affects the result. Neither host was contacted. [HTTP replay helper][replay] · [Official-domain comparison][official] · [Historical prediction code][reference]

## 3. Exactly what was trained

| Fitted component | Preserved training input and records used | Learned computation and scope |
|---|---|---|
| APK | **277** historical TUANDROMD permission/API training profiles | Logistic regression on **64 permission and 26 API indicators**. The vocabulary is fixed. The weights and intercept were fitted. It estimates resemblance to historical malware-labelled profiles. |
| URL | **302** PhiUSIIL training URLs represented by derived lexical features | Logistic regression on ten scaled features, including length and host/path structure. Training used domain-group separation. A missing legitimate comparison group for deep paths causes abstention. |
| English message | **490** historical UCI SMS Spam Collection training profiles | Logistic regression over normalized, hashed words with TF–IDF weighting. The training label describes spam. Neither the corpus nor this release establishes accuracy on Indian banking fraud. |
| Recovery topic | **9,945** Banking77-derived training records | Multiclass logistic regression over hashed English unigrams and bigrams. Its outputs are lost/compromised, refund, transfer status, unrecognised transaction and other. The topic does not select an RBI rule or award an amount. |

I reran the rebuild from the four preserved inputs and compared it with the registered frozen weights. All four matched training provenance, model structure and coefficient tolerance. The largest absolute coefficient difference was **1.313 × 10⁻¹²**. The serialized files differed at the byte level, so the serving code uses the original hash-pinned weights. The counts above are the records actually fitted, rather than the full sizes of the source datasets. [Model registry][registry] · [Rebuild code][refitcode] · [Release refit receipt][refit]

The field-training code supports other models, calibration, dated splits and a champion/challenger comparison. The release provides no independently validated Indian fraud checkpoint, deployed learned fusion weights, or record of an actual field promotion. Earlier LAMDA experiments and archived drift results concern a separate historical task. They do not measure the live service. Qwen and SmolLM are pretrained language models used for local inference. This project did not train a deep network for the citizen verdict. [Training and field lifecycle][lifecycle] · [Archived historical results][historical]

## 4. How the tiers, LLM and KB fit together

| Stage | Live evidence and decision |
|---|---|
| 1. Intake and provenance | The private service queues a job. For an APK, the original bytes and their SHA-256 identify the input throughout processing. Malformed or incomplete processing is recorded. A parsing error contributes uncertainty. |
| 2. Independent ways to inspect the same APK | The guest reads binary manifest XML for declarations, the DEX method table for API references, and bounded invoke instructions for actual call locations. A digest comparison separately checks known published examples. Several signals can describe the same underlying capability. |
| 3. Statistical comparison | Available compatible weights consume only their declared features. The report preserves task and model identity. In the audited configuration, historical predictions have zero direct risk points. |
| 4. Deeper analyst investigation | Trusted offline tooling can inspect a signature, call graph, basic blocks/control-flow graph (CFG), and available syntax trees (ASTs) for readable methods. It supports readable nested-stage lineage and imports separately collected traces. The live guest exports a smaller projection. Its method entries explicitly contain an empty CFG and a null AST. There is no live Android execution or observed runtime behaviour from the upload. |
| 5. Bounded LLM review | An analyst can ask a local LLM to read the live excerpt after the citizen report exists. It sees selected instructions and evidence IDs, and can request method details, callers, callees, API matches or a bounded backward slice. The verifier checks the proposed evidence ID, method and byte offset and requires a majority. This review leaves the original citizen verdict intact. |
| 6. Decision and follow-up | Fixed fusion and coverage rules assemble evidence, points, uncertainty and a recommended next step. An analyst can save a case and record a reasoned label. Labels require independent review before supporting a field-performance claim. |

**What the LLM actually achieved.** In a recorded live analyst API call, Qwen2.5-0.5B cited the signed project fixture’s sole exported instruction, `E-0001`, `dex0/method0`, offset 4. Three ballots agreed, the call took **77.618 s**, and the receipt records **zero additional tool reads**. In two separate controlled benchmark conditions, Qwen proposed ten raw citations and zero were valid. Its benign condition timed out. SmolLM2-135M returned no usable ballot across the three conditions. The evidence supports local model execution and one correct exact-site citation. It does not establish reliable malicious-code interpretation. [Live LLM result][llmlive] · [Qwen benchmark][qwen] · [SmolLM benchmark][smol] · [Verifier][llmcode]

**What “uses the KB” means here.** The release contains **18 scenarios, 45 claim entries, 17 source records, 42 indicators**, 17 technique entries, **16 Indian organisations** and **8 RBI source records**. Ten of the 42 indicators are APK SHA-256 values. The live APK route checks that subset. The URL route looks up names, aliases and domain boundaries. The RBI engine reads the register for the selected source URL, date and digest. The LLM reviewer can retrieve a claim’s plain-language meaning by an evidence support key. Live invoke-site witnesses carry coordinates without a semantic support tag, which limits that lookup. No live vector search across all papers or RBI PDFs is demonstrated. The directory contains zero populated Android signer fingerprints. A source-backed scenario is background knowledge until evidence from this case supports it. [Knowledge records][kb] · [Live APK lookup][guest] · [LLM lookup and citation validation][llmcode]

## 5. Which values are hardcoded, and what they change

| Fixed part | Consequence |
|---|---|
| Report points and thresholds | Strong finding **35**, warning **10**, soft finding **5**. Each offer lead contributes **8**. Other severities default to zero in the citizen report. Medium starts at **40**, high at **70**. These are policy constants. A total of 35 is not a 35% probability. |
| Historical score versus final score | Historical rows display a prediction without assigning positive points. A separately configured field model can contribute a capped signal, up to **25** in the default fusion. A separately configured learned fusion artifact can change the base score. Neither was active in the paired test. |
| Exact indicator rule | A match to a published bad digest sets a minimum of **90**. The live APK route explicitly sets the verdict to **High** on an exact digest match. This requires equality with the actual submitted bytes and only covers listed hashes. No positive malicious sample was part of this audit. |
| Missing evidence and referral | Citizen routes always add a coverage gap, such as unknown sender, site ownership, payee identity or campaign outcome. The APK route records that runtime and publisher identity remain unverified. An escalated report with a gap displays “Needs Verification”. This explains why different evidence and point totals repeatedly yield the same verdict. |
| Templates, dictionaries and parser limits | Guidance sentences, offer phrases, shortener list, UPI syntax, RBI date/amount branches, case-handling text and the VM’s excerpt limit are programmed. The specific payee, amount, code offsets, matching spans, document reference and statistical output come from input, stored records or fitted weights. |
| Fixtures | The release replay includes an authored signed APK, generated QR and scripted examples. They exercise extraction, routing and UI behaviour. They lack independently adjudicated fraud outcomes. |

[Point assignment][report] · [Fusion and referral][fusion] · [APK exact-match override][guest]

## 6. RBI archive, real inputs and release verification

**RBI archive.** The ZIP is **415,098 bytes** and contains eight HTML snapshots plus `source_register.json`. All nine entries passed ZIP integrity checks, the register matched the repository copy, and all eight HTML files matched their registered SHA-256 digests. Archive SHA-256 is `cda3c15b241b413717697aed76a761b9a8d77a610bdab8b0247781edd03728fb`. The source register records retrieval on 30 December 2026. The owner-held ZIP is distributed separately. [Eight registered RBI sources][rbisources]

The code’s pre-2027 branch covers commercial banks. Its amended branch from 1 January 2027 covers commercial, small finance, payments, local area, regional rural, urban cooperative and rural cooperative banks. Other earlier bank categories return a review gap. The release exercised the date boundary with constructed cases. The audit verified the implementation and archived bytes. Formal interpretation, case-specific facts and human sign-off are still open. A recorded source recheck returned seven “review change”, six “observation only”, two “unavailable” and one “unchanged” across all checked URLs. A changed web-page hash triggers review and does not establish a legal change. [Rulebook][rulebook] · [Source recheck][sourcecheck]

| Verification | Result and scope |
|---|---|
| Release HTTP replay | **9 inputs**, all returned reports and “Needs Verification”. One independent F-Droid build and eight constructed inputs. The F-Droid file was 17,562 bytes, with 19 archive entries, one DEX, 29 method references and 24 exported invoke sites. It took **8.488 s**. The authored APK took **9.533 s**. The APKs had different historical scores. |
| Concurrency and job recovery | In the recorded run, **50/50 small requests** completed under one second, including queueing and JSON retrieval. p95 **0.910 s**, max **0.953 s**. A forced worker exit on the signed fixture recovered the interrupted job in **9.765 s**. A guest timeout produced an explicit referral. These figures are local measurements. |
| Browser | The recorded 390 × 844 browser run covered message, QR, APK and recovery forms, labelled controls and horizontal overflow. Physical phone-camera behaviour, accessibility with users and native-language review remain open. |
| Regression tests and CI | The published receipt records **131 passed, 4 skipped**. In this audit, the test suite with the known benign APK and an available Android signer produced **134 passed, 1 skipped, 1 warning**. The remaining integration test required JADX and Apktool. The tests include fixtures and synthetic ML inputs. GitHub verification succeeded on the reviewed PR revision. |
| Deployment | A private native Linux HTTP service and real disposable QEMU guest were exercised. The guest had no network interface beyond loopback and recorded failed DNS/HTTP/ICMP probes. Host packet capture, a permanent private deployment, a Compose run on the intended host and sustained production load validation remain open. |

The external APK used in both runs was F-Droid **Red Screen v3**, package `org.vi_server.red_screen`, digest `70e9b8490e5303210b93c7505e05f6b04724f20a426f5ac20c5d677b9147d085`. It establishes that the pipeline handles an independently obtained APK. It supplies neither a positive malware class nor a representative benign cohort. [Release HTTP receipt][acceptance] · [Restart receipt][restart] · [Mobile receipt][mobile] · [Build status][status]

## 7. Progress against both Astra prompt packs

| Requested work | What exists now | Remaining work |
|---|---|---|
| Part 1, prompts 1–3 · reconciliation, literature, data intake | Integrated branch, integrity register, inventory and leakage checks, 37 literature entries with reading scope recorded. | Merge/release decision, independent field cohort, and bibliographic resolution of entries 34 and 36. Many entries were checked via abstracts or excerpts. |
| Part 1, 4–6 · LLM, malware families, dynamic evidence | Local LLM benchmarks, sourced family scenarios, static code and import of external observations. | Independent method annotations, target-host timings, paired 81-app re-evaluation, and verified behavioural traces. |
| Part 1, 7–10 · training, human data, report and critique | Rebuildable historical models, field evaluation code, annotation protocols, project guide and review materials. | Independent labels, bilingual adjudication, frozen field evaluation and independent replication. |
| Part 2, 11–13 · VM, real data, dynamic analysis | Isolated static parser, a documented external APK and evidence tied to the exact submitted bytes. | Representative labelled cases, broader independent benign coverage and ground-truthed runtime observations. |
| Part 2, 14–15 · live service and interfaces | Private queue, progress events, citizen reports, analyst controls, exports, browser and restart checks. | Target-host deployment, sustained workloads, physical device and accessibility tests. |
| Part 2, 16–18 · RBI, official identity, victim hand-offs | Eight archived primary sources, date-aware guidance, local brand directory and exportable case drafts. | Domain/signer provenance, pre-2027 coverage for other bank types, human source sign-off and hand-off review. |
| Part 2, 19–21 · learning, hardening, acceptance | Label ledger, chronological comparison and rollback code, dependency inventory, real service replay and scoped tests. | Real field challenger and independent later test, operator security/retention validation, and adjudicated fraud cases across the four modules. |

[Detailed prompt-by-prompt release register][guide] · [Literature reading register][literature]

## 8. What to do next, in order

1. **Build the evidence needed to judge each module.** Collect consented or appropriately licensed, independently labelled cases. For APKs record original digest, collection date, family/campaign and label source. For offers record confirmed outcomes and legitimate offers. For URLs and messages collect legitimate deep links as well as phishing, with dated domains, campaigns and languages. For QR, group all renderings of a single destination together. Validate decoded payment fields separately from transaction outcomes. Preserve “unknown” as a label when an outcome cannot be verified.
2. **Freeze an independent evaluation before fitting field weights.** Separate older training, calibration and later test cohorts. Keep related apps, campaigns and domains on one side of each split. On the same cases compare rules only, KB only, historical baseline and the proposed field model plus evidence. Report false flags, missed fraud, referral rate, calibration, sample counts and uncertainty by module and language. Publish a probability only for a defined endpoint with evidence for its calibration.
3. **Validate APK and agent explanations against ground truth.** Have independent reviewers mark specific methods, byte offsets, behaviours and cases with insufficient evidence. Score correct citations, unsupported claims, effect of tool reads, timeouts and latency. Where authorized, use independently collected traces tied to the original digest to evaluate static claims. Keep the user-visible distinction between an observed call and observed execution.
4. **Close official-source and recovery gaps.** Review marked source changes, verify entries with first-party evidence, record reviewer/date, and test the earlier coverage by bank category. Have qualified reviewers check guidance, timelines and draft hand-offs. Keep unknown bank facts explicit. Confirmed account ownership would require an appropriate authorized data source.
5. **Validate the intended private deployment and only then publish field results.** Exercise real mobile capture, the selected deployment configuration, retention and restoration, expiry, concurrent APK workloads, and restart under load. Record software versions and machine details. Promote a field checkpoint only after its predeclared evaluation criteria pass. Keep the existing decline-to-decide path measurable.

### Repeat a quick model-on/model-off check

In the release checkout, activate the project environment and set `FC_REFERENCE_MODELS` to the extracted companion model directory. This short check calls the same report builder used by the job worker. The 30 submissions above additionally tested the HTTP queue and report download.

```bash
PYTHONPATH=src python - <<'PYTHON'
import os
from fraudcopilot.cases.interface import evaluate

pack = os.environ["FC_REFERENCE_MODELS"]
for key in ("FC_MESSAGE_MODEL", "FC_FUSION_MODEL"):
    os.environ.pop(key, None)
for enabled in (True, False):
    if enabled:
        os.environ["FC_REFERENCE_MODELS"] = pack
    else:
        os.environ.pop("FC_REFERENCE_MODELS", None)
    report = evaluate({"kind": "message", "language": "en",
                       "value": "Your appointment is tomorrow."})
    learned = report["result"].get("historical_reference") or {}
    print(enabled, learned.get("score"), report["risk"]["score"], report["risk"]["verdict"])
PYTHON
```

Expected with the registered pack: approximately `0.088106` for the historical score when enabled, and `None` when disabled. Both return zero risk points and “Needs Verification”. For the full queue/VM replay, the release guide gives the service configuration and the command accepting an external APK plus its provenance receipt. [Release instructions][guide] · [Release replay][replay]

**Project review wording.** “Fraud Copilot processes original submissions, extracts inspectable evidence, uses four reproducible historical classifiers for specific tasks, and provides source-linked guidance. The current citizen verdict is chiefly rule-driven. Detection performance on independently confirmed Indian fraud remains to be measured.”

[tree]: https://github.com/navadeep2160/fraudcopilot/tree/4f8dd4aecb30b097ea1353a40490d1b99317abd1
[pr]: https://github.com/navadeep2160/fraudcopilot/pull/2
[ci]: https://github.com/navadeep2160/fraudcopilot/actions/runs/52919045086
[citizen]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/shield/citizen.py
[guest]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/dyn/guest.py
[qr]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/shield/qr.py
[upi]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/shield/upi.py
[message]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/shield/message.py
[rbi]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/shield/rbi.py
[pack]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/live/pack.py
[replay]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/scripts/acceptance_live.py
[official]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/shield/official.py
[reference]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/features/reference.py
[registry]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/data/demo/reference_registry.json
[refitcode]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/scripts/rebuild_reference_models.py
[refit]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/verification/refit.json
[lifecycle]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/train/lifecycle.py
[historical]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/reports/sliding_full.csv
[llmlive]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/verification/live-code-review.json
[qwen]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/verification/qwen-fixture.json
[smol]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/verification/smol-fixture.json
[llmcode]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/llm/__init__.py
[kb]: https://github.com/navadeep2160/fraudcopilot/tree/4f8dd4aecb30b097ea1353a40490d1b99317abd1/knowledge
[report]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/shield/report.py
[fusion]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/src/fraudcopilot/fusion.py
[rbisources]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/knowledge/rbi_sources.json
[rulebook]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/docs/RBI_RULEBOOK.md
[sourcecheck]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/verification/source-review.json
[acceptance]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/verification/release-acceptance.json
[restart]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/verification/restart.json
[mobile]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/verification/mobile.json
[status]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/STATUS.md
[guide]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/docs/RELEASE_V2.md
[literature]: https://github.com/navadeep2160/fraudcopilot/blob/4f8dd4aecb30b097ea1353a40490d1b99317abd1/docs/LITERATURE_AUDIT.md

"""APK reverse-engineering investigation: structure -> manifest -> JADX/Apktool -> code-level behaviours -> dropper -> ML -> fusion -> package + report.
Every stage records its outcome; a failed tool lowers certainty (it never produces a 'safe' verdict)."""
from __future__ import annotations
import json, math, shutil, time, zipfile
from collections import Counter
from pathlib import Path
from .. import __version__
from ..evidence import EvidenceStore
from ..fusion import fuse
from ..pipeline import run_apk_stages
from . import tools, codescan, iocs, identity
from .. import kb

CODE_POINT_CAP = 60.0
ANS = "{http://schemas.android.com/apk/res/android}"


def _entropy(b: bytes) -> float:
    if not b: return 0.0
    n = len(b); return -sum((c / n) * math.log2(c / n) for c in Counter(b).values())


def manifest_info(apk_path: str) -> dict:
    from ..apk.extract import APK
    apk = APK(apk_path)
    man = apk.get_android_manifest_xml()
    comps = {"activities": [], "services": [], "receivers": [], "providers": []}
    for tag, key in (("activity", "activities"), ("activity-alias", "activities"), ("service", "services"), ("receiver", "receivers"), ("provider", "providers")):
        for e in man.iter(tag):
            actions = [a.get(ANS + "name") for f in e.iter("intent-filter") for a in f.iter("action") if a.get(ANS + "name")]
            cats = [c.get(ANS + "name") for f in e.iter("intent-filter") for c in f.iter("category") if c.get(ANS + "name")]
            exp = e.get(ANS + "exported")
            comps[key].append({"name": e.get(ANS + "name"), "exported": exp if exp is not None else ("implicit" if actions else "false"),
                               "permission": e.get(ANS + "permission"), "actions": actions, "categories": cats})
    cert = []
    try:
        for c in apk.get_certificates():
            cert.append({"subject": c.subject.human_friendly, "issuer": c.issuer.human_friendly, "sha256": c.sha256_fingerprint.replace(" ", "").lower(), "sha1": (getattr(c, "sha1_fingerprint", "") or "").replace(" ", "").lower()})
    except Exception:
        pass
    info = {"package": apk.get_package(), "app_name": apk.get_app_name(), "version_name": apk.get_androidversion_name(),
            "version_code": apk.get_androidversion_code(), "min_sdk": apk.get_min_sdk_version(), "target_sdk": apk.get_target_sdk_version(),
            "permissions": sorted(apk.get_permissions()), "components": comps, "certificates": cert,
            "signed_v1": bool(apk.is_signed_v1()), "signed_v2": bool(apk.is_signed_v2()), "signed_v3": bool(apk.is_signed_v3())}
    return info


def assets_inventory(apk_path: str, limit: int = 60) -> list:
    rows = []
    with zipfile.ZipFile(apk_path) as z:
        for i in z.infolist():
            if i.flag_bits & 1:
                continue
            if i.is_dir() or i.filename.endswith(".dex") or i.filename == "AndroidManifest.xml":
                continue
            head = z.open(i).read(65536) if i.file_size else b""
            rows.append({"name": i.filename, "size": i.file_size, "entropy": round(_entropy(head), 2), "magic": head[:4].hex()})
    rows.sort(key=lambda r: -r["size"])
    return rows[:limit]


def investigate(apk_path: str, out_root: str = "reports/investigations", work_root: str = "workspace", scorer=None, pre_text: str | None = None,
                use_jadx: bool = True, use_apktool: bool = True, jadx_timeout: int = 240, keep_workspace: bool = False, trace_path=None, force_deep=False) -> dict:
    t0 = time.time()
    store = EvidenceStore()
    work = Path(work_root); work.mkdir(parents=True, exist_ok=True)
    it, feats = run_apk_stages(store, apk_path, str(work / "quarantine"), pre_text, scorer)
    runs, manifest, assets, scan, scan_kind = [], {}, [], None, None
    sha12 = (it.sha256 or "unknown")[:12]
    wdir, odir = work / sha12, Path(out_root) / sha12
    odir.mkdir(parents=True, exist_ok=True)

    from ..routing import decide
    route=decide(it,feats,store,force_deep)
    deep_start = time.perf_counter()
    stages = {}
    graph = {"methods": {}, "witnesses": []}
    if route["deep"]:
        from .stages import inspect
        stages = inspect(it.quarantine_path, store, scorer=scorer)
        from .callgraph import apply
        graph = apply(it.quarantine_path, store)
        try:
            manifest = manifest_info(it.quarantine_path)
        except Exception as e:
            store.add("rule", "failure", f"Manifest inspection failed: {type(e).__name__}", location="manifest")
        try:
            from ..metadata import screen
            from ..re.identity import load_registry
            registry = [dict(record, brand=brand, signer_sha256=record.get("sha256", ""), namespace=record.get("namespace", record.get("package", ""))) for brand, records in load_registry().items() for record in records if isinstance(record, dict)]
            feats["metadata"] = screen(it.quarantine_path, manifest, feats.get("signature", {}), store, registry)
            assets = assets_inventory(it.quarantine_path)
        except Exception as e:
            store.add("rule", "failure", f"Asset inventory failed: {type(e).__name__}", location="assets")
        try:
            for ev in identity.check(manifest):
                store.add("static", "rule_hit", ev["value"], location="identity", points=ev["points"], supports=ev["supports"], note=ev["note"])
        except Exception as e:
            store.add("rule", "failure", "Identity check failed: " + type(e).__name__, location="identity")
        tool_apk = it.quarantine_path
        jr = None
        if use_jadx:
            jr = tools.run_jadx(tool_apk, wdir / "jadx", timeout=jadx_timeout); runs.append(jr)
            if jr.ok: scan, scan_kind = codescan.scan_tree(wdir / "jadx", "java"), "java"
        if use_apktool:
            ar = tools.run_apktool(tool_apk, wdir / "apktool"); runs.append(ar)
            if ar.ok and scan is None: scan, scan_kind = codescan.scan_tree(wdir / "apktool", "smali"), "smali"
        for r in runs:
            if not r.ok:
                store.add("rule", "failure", f"{r.tool} did not produce output: {r.note}", location=r.tool, note="Coverage reduced; recorded in the report.")
        if scan is None:
            store.add("rule", "failure", "No decompiler succeeded: code-level analysis NOT performed", location="reverse-engineering",
                      note="Static manifest/DEX features only. A verdict cannot be Low.")
        else:
            base = wdir / ("jadx" if scan_kind == "java" else "apktool")
            for beh, hits in sorted(scan.hits.items()):
                nfiles = len({h.file for h in hits})
                h0 = hits[0]
                store.add("static", "api", f"{beh}: {len(hits)}+ hit(s) in {nfiles} first-party class(es)", location=f"{h0.file}:{h0.line}", points=0,
                          note=f"{scan_kind}: {h0.text}")
            budget = CODE_POINT_CAP
            for cid, pts, meaning, claim, f, hh in codescan.find_chains(scan):
                p = min(pts, budget); budget -= p
                store.add("static", "rule_hit", f"{cid}: class {f} {meaning}", location=f"{f}:{hh[0].line}", points=p, supports=claim,
                          note="Co-occurrence in one first-party class; a sensitive API alone is not proof of intent. Review the code slice.")
    if route["deep"]:
        try:
            for url, where in iocs.find_iocs(it.quarantine_path):
                store.add("static", "url", f"connects to or mentions {url}", location=where, points=0, note="Presence is not proof of abuse.")
        except Exception as e:
            store.add("rule", "failure", f"URL extraction failed: {type(e).__name__}", location="iocs")
    if route["deep"]:
        try:
            for ev in kb.manifest_findings(manifest) + kb.asset_findings(it.quarantine_path) + kb.ioc_matches(manifest, it.sha256, it.quarantine_path):
                store.add("static", ev["type"], ev["value"], location=ev["location"], points=ev["points"], supports=ev["supports"], note=ev["note"])
        except Exception as e:
            store.add("rule", "failure", "Knowledge-base checks failed: " + type(e).__name__, location="kb")
    deep_end=time.perf_counter()
    imported = {"status":"not supplied"}
    if trace_path:
        from ..dyn.trace_import import attach
        imported = attach(trace_path,it.sha256,store)
    trace_end=time.perf_counter()
    from ..llm import review
    import os
    local_review = review(graph,store,os.getenv("FC_LOCAL_MODEL"))
    review_end=time.perf_counter()
    checks_completed = bool(it.ok and feats.get("parsed") and (scan is not None or route["decision"]=="cleared"))
    r = fuse(store, {"fraudcopilot": __version__, "stage": "reverse-engineering", **feats.get("model_versions",{}), "tools": [x.to_dict() for x in runs]},
             checks_completed=checks_completed)

    slices = []
    if scan is not None:
        base = wdir / ("jadx" if scan_kind == "java" else "apktool")
        for cid, pts, meaning, claim, f, hh in codescan.find_chains(scan)[:6]:
            for h in hh[:2]:
                slices.append({"chain": cid, "file": f, "line": h.line, "behavior": h.behavior, "code": codescan.slice_lines(base, scan_kind, f, h.line)})

    pkg = {"checks_completed":checks_completed,"routing":route,"imported_trace": imported, "local_review": local_review, "stages": stages, "deep_graph": graph, "sha256": it.sha256, "investigation_seconds": round(time.time() - t0, 1), "risk": r.to_dict(), "tool_runs": [x.to_dict() for x in runs],
           "manifest": manifest, "assets": assets, "code_scan": {"kind": scan_kind, "files_scanned": getattr(scan, "files_scanned", 0),
           "first_party_files": getattr(scan, "first_party_files", 0), "behaviors": {k: len(v) for k, v in (scan.hits if scan else {}).items()}},
           "code_slices": slices, "features": {k: v for k, v in feats.items() if k != "urls_in_code"}, "evidence": store.to_list()}
    pkg["tier_seconds"]={**feats.get("tier_seconds",{}),"2":deep_end-deep_start,"3":trace_end-deep_end,"4":review_end-trace_end}
    pkg["claim_details"] = {key:{**detail,"sources":[kb.sources().get(row["source"],{}) for row in detail.get("evidence",[])]}
                           for key,detail in kb.claims().items() if any(e.supports==key for e in store.all())}
    for name, obj in (("report.json",pkg),("manifest.json", manifest), ("permissions.json", manifest.get("permissions", [])), ("components.json", manifest.get("components", {})),
                      ("embedded_assets.json", assets), ("tool_runs.json", pkg["tool_runs"]), ("code_findings.json", {"summary": pkg["code_scan"], "slices": slices}),
                      ("evidence.json", pkg["evidence"]), ("risk_assessment.json", pkg["risk"]), ("final_investigation_report.json", pkg)):
        (odir / name).write_text(json.dumps(obj, indent=2, default=str))
    (odir / "report.md").write_text(render_report(pkg))
    if not keep_workspace and wdir.exists():
        shutil.rmtree(wdir, ignore_errors=True)
    pkg["package_dir"] = str(odir)
    return pkg


def render_report(p: dict) -> str:
    r, m, cs = p["risk"], p["manifest"], p["code_scan"]
    L = [f"# APK Investigation Report", "", f"- **SHA-256:** `{p['sha256']}`", f"- **Package:** {m.get('package','?')} ({m.get('app_name','?')}) v{m.get('version_name','?')}",
         f"- **Risk band:** **{r['band']}** (score {r['score']})", f"- **Analysis time:** {p['investigation_seconds']} s", ""]
    L += ["## Why", ""]
    ev = {e["id"]: e for e in p["evidence"]}
    for d in r["drivers"][:8]:
        e = ev[d]; L.append(f"- [{d}] +{e['points']:.0f}  {e['value']}  (`{e['location']}`)")
    if not r["drivers"]: L.append("- No scored indicators were found by these checks. This is not a guarantee of safety.")
    if r["uncertainty"]: L += ["", "## Uncertainty / not observed", ""] + [f"- {u}" for u in r["uncertainty"]]
    L += ["", "## Tools run", "", "| Tool | OK | Seconds | Version | Note |", "|---|---|---|---|---|"]
    L += [f"| {t['tool']} | {'yes' if t['ok'] else '**NO**'} | {t['seconds']} | {t['version']} | {t['note']} |" for t in p["tool_runs"]] or ["| (none) | | | | |"]
    L += ["", "## Code-level behaviours (first-party code only)", "", f"Scanned {cs['files_scanned']} files ({cs['first_party_files']} first-party) via {cs['kind']}.", ""]
    L += [f"- `{b}`: {n}+ hit(s)" for b, n in sorted(cs["behaviors"].items())] or ["- none"]
    if p["code_slices"]:
        L += ["", "## Behaviour chains and code slices", ""]
        for s in p["code_slices"]:
            L += [f"### {s['chain']} - `{s['file']}:{s['line']}` ({s['behavior']})", "", "```", s["code"], "```", ""]
    L += ["", "## Identity and connections", ""]
    L += [f"- Certificate: {c['subject']} | SHA-256 `{c['sha256']}`" for c in m.get("certificates", [])]
    L += [f"- {e['value']}  (`{e['location']}`)" for e in p["evidence"] if e["type"] == "url" or e["location"] == "identity"]
    perms = m.get("permissions", [])
    L += ["", "## Manifest", "", f"- Permissions ({len(perms)}): " + ", ".join(x.replace('android.permission.', '') for x in perms[:40]),
          f"- Components: " + ", ".join(f"{k} {len(v)}" for k, v in m.get("components", {}).items()),
          f"- Exported components: {sum(1 for v in m.get('components', {}).values() for c in v if c['exported'] in ('true','implicit'))}"]
    L += ["", "## Evidence", "", "| ID | Source | Type | Points | Evidence | Location |", "|---|---|---|---|---|---|"]
    L += [f"| {e['id']} | {e['source']} | {e['type']} | {e['points']:.0f} | {e['value'][:90]} | `{e['location'][:40]}` |" for e in p["evidence"] if e["points"] > 0 or e["type"] == "failure"]
    L += kb.render_references(p["evidence"])
    L += ["", "---", "*Static analysis only. Findings are evidence for an analyst to review, not a final verdict.*"]
    return "\n".join(L)

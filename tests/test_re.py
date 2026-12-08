import os
from pathlib import Path
import pytest
from fraudcopilot.re import codescan, tools

APK = Path(os.environ.get("FC_TEST_APK", "data/raw/benign/fdroid.apk"))


def write(root, rel, text):
    p = Path(root) / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)


def test_chain_needs_same_first_party_class(tmp_path):
    # SYNTHETIC code, written to exercise the rules (not a real sample)
    write(tmp_path, "sources/com/evil/Steal.java",
          "SmsMessage m = SmsMessage.createFromPdu(pdu);\nHttpURLConnection c = null;\n")
    write(tmp_path, "sources/com/evil/OnlyNet.java", "HttpURLConnection c;\n")
    write(tmp_path, "sources/androidx/lib/Lib.java", "SmsMessage.createFromPdu(p);\nHttpURLConnection c;\n")   # library: ignored
    cs = codescan.scan_tree(tmp_path, "java")
    chains = {c[0]: c for c in codescan.find_chains(cs)}
    assert "otp_exfiltration" in chains and chains["otp_exfiltration"][4] == "com/evil/Steal.java"
    assert cs.first_party_files == 2 and "androidx/lib/Lib.java" not in cs.per_file


def test_single_sensitive_api_is_not_a_chain(tmp_path):
    write(tmp_path, "sources/com/app/Reader.java", "SmsMessage.createFromPdu(p);\n")
    assert codescan.find_chains(codescan.scan_tree(tmp_path, "java")) == []


def test_smali_fallback_normalises_syntax(tmp_path):
    write(tmp_path, "smali/com/bad/Fwd.smali",
          "invoke-static {v0}, Landroid/telephony/SmsMessage;->createFromPdu([B)Landroid/telephony/SmsMessage;\n"
          "invoke-virtual {v1}, Landroid/telephony/SmsManager;->sendTextMessage(Ljava/lang/String;)V\n")
    ids = [c[0] for c in codescan.find_chains(codescan.scan_tree(tmp_path, "smali"))]
    assert "sms_read_and_send" in ids


def test_overlay_and_dynamic_loading_chains(tmp_path):
    write(tmp_path, "sources/com/x/A.java", "class A extends AccessibilityService { int t = TYPE_APPLICATION_OVERLAY; }\n")
    write(tmp_path, "sources/com/x/B.java", "new DexClassLoader(p); Cipher.getInstance(\"AES\");\n")
    ids = {c[0] for c in codescan.find_chains(codescan.scan_tree(tmp_path, "java"))}
    assert {"overlay_credential_theft", "decrypt_and_load"} <= ids


needs_tools = pytest.mark.skipif(not (APK.exists() and tools.find_tool("jadx") and tools.find_tool("apktool")), reason="needs a benign APK plus jadx and apktool")


@needs_tools
def test_end_to_end_package(tmp_path):
    from fraudcopilot.re.investigate import investigate
    r = investigate(str(APK), out_root=str(tmp_path / "out"), work_root=str(tmp_path / "ws"))
    assert all(t["ok"] for t in r["tool_runs"]) and r["risk"]["band"] != "High"
    for f in ("manifest.json", "evidence.json", "risk_assessment.json", "report.md", "final_investigation_report.json"):
        assert (Path(r["package_dir"]) / f).exists()


@pytest.mark.skipif(not APK.exists(), reason="needs a benign APK")
def test_no_tools_means_not_low(tmp_path):
    from fraudcopilot.re.investigate import investigate
    r = investigate(str(APK), out_root=str(tmp_path / "out"), work_root=str(tmp_path / "ws"), use_jadx=False, use_apktool=False)
    assert r["risk"]["band"] == "Needs Verification"
    assert any("NOT performed" in e["value"] for e in r["evidence"])

"""Code-level behaviour search over decompiled Java (JADX) or smali (Apktool). Deterministic: patterns + co-occurrence in the SAME class.
Single behaviours are informational (many legitimate apps read SMS or use the network). Fraud-intent evidence comes from CHAINS
(e.g. SMS read + network in one first-party class). Library code (androidx, okhttp, google...) is excluded from chains."""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from pathlib import Path

BEHAVIORS = {
    "sms_read": [r"SmsMessage\.createFromPdu", r"content://sms", r"Telephony\.Sms", r"provider\.Telephony", r"SMS_RECEIVED"],
    "sms_send": [r"sendTextMessage\(", r"sendMultipartTextMessage\(", r"sendDataMessage\("],
    "sms_abort": [r"abortBroadcast\("],
    "notification_listener": [r"NotificationListenerService", r"onNotificationPosted"],
    "accessibility": [r"AccessibilityService", r"onAccessibilityEvent", r"performGlobalAction"],
    "overlay": [r"TYPE_APPLICATION_OVERLAY", r"TYPE_SYSTEM_ALERT", r"TYPE_SYSTEM_OVERLAY"],
    "dynamic_loading": [r"DexClassLoader", r"InMemoryDexClassLoader"],
    "reflection": [r"Class\.forName\(", r"\.getDeclaredMethod\("],
    "exec": [r"Runtime\.getRuntime\(\)\.exec", r"ProcessBuilder"],
    "crypto": [r"Cipher\.getInstance", r"SecretKeySpec"],
    "network": [r"HttpURLConnection", r"OkHttpClient", r"java\.net\.Socket", r"HttpClient", r"URLConnection"],
    "webview_js": [r"setJavaScriptEnabled", r"addJavascriptInterface"],
    "device_admin": [r"DevicePolicyManager", r"DeviceAdminReceiver"],
    "install_packages": [r"PackageInstaller", r"vnd\.android\.package-archive"],
    "telegram_c2": [r"api\.telegram\.org/bot"],
}
# (chain id, required behaviours in one class, points, plain-language meaning, claim supported)
CHAINS = [
    ("otp_exfiltration", {"sms_read", "network"}, 20, "reads incoming SMS and has network access in the same class", "otp_interception"),
    ("sms_read_and_send", {"sms_read", "sms_send"}, 0, "accesses the SMS store and sends SMS in the same class (normal for messaging apps; no forwarding shown)", "sms_read_and_send"),
    ("sms_suppression", {"sms_read", "sms_abort"}, 25, "reads incoming SMS and aborts the broadcast, hiding it from the user", "sms_suppression"),
    ("overlay_credential_theft", {"accessibility", "overlay"}, 25, "accessibility service and screen overlay in the same class", "overlay_attack"),
    ("notification_exfiltration", {"notification_listener", "network"}, 15, "reads notifications and has network access in the same class", "notification_access"),
    ("decrypt_and_load", {"dynamic_loading", "crypto"}, 25, "decrypts data and loads code at runtime in the same class", "dropper_loader"),
    ("download_and_load", {"dynamic_loading", "network"}, 25, "downloads data and loads code at runtime in the same class", "dropper_loader"),
    ("telegram_exfil_channel", {"telegram_c2"}, 12, "references the Telegram Bot API (commonly abused as an exfiltration channel)", "exfil_channel"),
]
LIB_PREFIXES = ("android/", "androidx/", "kotlin/", "kotlinx/", "com/google/", "com/android/", "com/squareup/", "okhttp3/", "okio/", "org/apache/",
                "org/jetbrains/", "com/facebook/", "io/reactivex/", "retrofit2/", "com/bumptech/", "org/json/", "org/slf4j/", "com/fasterxml/",
                "javax/", "j$/", "dagger/", "coil/", "io/ktor/", "com/airbnb/", "org/greenrobot/", "com/jakewharton/", "org/bouncycastle/",
                "com/github/", "io/grpc/", "com/crashlytics/", "com/firebase/", "org/chromium/", "org/koin/")
_COMPILED = {k: re.compile("|".join(v)) for k, v in BEHAVIORS.items()}


@dataclass
class Hit:
    behavior: str
    file: str
    line: int
    text: str


@dataclass
class CodeScan:
    files_scanned: int = 0
    first_party_files: int = 0
    hits: dict = field(default_factory=dict)        # behavior -> [Hit] (first-party only, capped)
    per_file: dict = field(default_factory=dict)    # first-party file -> {behavior: first Hit}
    kind: str = "java"


def is_library(rel: str) -> bool:
    return rel.replace("\\", "/").startswith(LIB_PREFIXES)


def scan_tree(root: Path, kind: str = "java", max_files: int = 30000, max_hits_per_behavior: int = 25) -> CodeScan:
    ext = "*.java" if kind == "java" else "*.smali"
    cs = CodeScan(kind=kind)
    base = root / "sources" if kind == "java" else root
    if not base.exists():
        return cs
    smali_dirs = None
    for p in base.rglob(ext):
        if cs.files_scanned >= max_files:
            break
        rel = p.relative_to(base).as_posix()
        if kind == "smali":                       # smali/, smali_classes2/ ... -> strip the first path component
            rel = rel.split("/", 1)[1] if "/" in rel else rel
        cs.files_scanned += 1
        lib = is_library(rel)
        if not lib:
            cs.first_party_files += 1
        try:
            text = p.read_text(errors="ignore")
        except Exception:
            continue
        if kind == "smali":
            text = text.replace(";->", ".").replace("/", ".")
        for i, line in enumerate(text.splitlines(), 1):
            if line.lstrip().startswith("import "):
                continue
            for beh, rx in _COMPILED.items():
                if rx.search(line):
                    if lib:
                        continue
                    h = Hit(beh, rel, i, line.strip()[:160])
                    cs.per_file.setdefault(rel, {}).setdefault(beh, h)
                    lst = cs.hits.setdefault(beh, [])
                    if len(lst) < max_hits_per_behavior:
                        lst.append(h)
    return cs


def find_chains(cs: CodeScan):
    """Return [(chain_id, points, meaning, claim, file, [Hit...])] using co-occurrence in one first-party class; best (first) file per chain."""
    out = []
    for cid, need, pts, meaning, claim in CHAINS:
        for f, behs in sorted(cs.per_file.items()):
            if need <= set(behs):
                out.append((cid, pts, meaning, claim, f, [behs[b] for b in sorted(need)]))
                break
    return out


def slice_lines(root: Path, kind: str, rel: str, line: int, ctx: int = 4) -> str:
    base = root / "sources" if kind == "java" else root
    p = base / rel
    if kind == "smali" and not p.exists():
        for d in sorted(root.glob("smali*")):
            if (d / rel).exists():
                p = d / rel; break
    try:
        lines = p.read_text(errors="ignore").splitlines()
    except Exception:
        return ""
    a, b = max(0, line - 1 - ctx), min(len(lines), line + ctx)
    return "\n".join(f"{n+1:5d}  {lines[n]}" for n in range(a, b))


# --- India banking-fraud rule pack ---
BEHAVIORS.update({"vpn": [r"extends VpnService", r"VpnService\.prepare\("],
                  "firebase_db": [r"FirebaseDatabase\.getInstance\(", r"firebaseio\.com"],
                  "call_forward": [r'"\*{1,2}21\*']})
CHAINS.extend([
    ("sms_to_firebase", {"sms_read", "firebase_db"}, 20, "accesses SMS and uses a Firebase database in the same class", "otp_interception"),
    ("vpn_with_installer", {"vpn", "install_packages"}, 20, "runs a VPN and installs packages in the same class", "defense_evasion"),
    ("decrypt_and_install", {"crypto", "install_packages"}, 20, "uses decryption APIs and installs packages in the same class", "dropper_loader"),
    ("call_forwarding_code", {"call_forward"}, 15, "contains a call-forwarding dial code", "call_forwarding"),
])
_COMPILED = {k: re.compile("|".join(v)) for k, v in BEHAVIORS.items()}


# --- Rule from the Party report: installing apps while naming the Play Store package ---
BEHAVIORS["play_store_pkg"] = [r'"com\.android\.vending"']
CHAINS.append(("installer_spoofing", {"play_store_pkg", "install_packages"}, 20,
               "names the Play Store package and installs packages in the same class", "installer_spoofing"))
_COMPILED = {k: re.compile("|".join(v)) for k, v in BEHAVIORS.items()}

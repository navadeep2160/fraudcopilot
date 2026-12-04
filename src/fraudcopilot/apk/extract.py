"""Stage 2 + 5: static feature extraction (androguard) and fraud-intent rules.
If parsing fails we record a 'failure' evidence item: failure is evidence, never 'benign'."""
from __future__ import annotations
import re, zipfile
from ..evidence import EvidenceStore

try:                                    # androguard 4.x
    from androguard.core.apk import APK
except Exception:                       # older layout
    try:
        from androguard.core.bytecodes.apk import APK
    except Exception:
        APK = None

try:                                    # androguard logs very verbosely via loguru
    from loguru import logger as _lg
    _lg.remove()
except Exception:
    pass

URL_BYTES = re.compile(rb"https?://[\x21-\x7e]{4,200}")

# permission -> (points, supports, attck). ATT&CK ids kept as data: VERIFY against attack.mitre.org/matrices/mobile
PERM_RULES = {
    "android.permission.READ_SMS": (8, "otp_interception", "T1636.004"),
    "android.permission.RECEIVE_SMS": (8, "otp_interception", "T1636.004"),
    "android.permission.SEND_SMS": (6, "sms_abuse", None),
    "android.permission.SYSTEM_ALERT_WINDOW": (8, "overlay_attack", "T1417.002"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (12, "accessibility_abuse", None),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": (8, "notification_access", "T1517"),
    "android.permission.BIND_DEVICE_ADMIN": (10, "device_admin", "T1626.001"),
    "android.permission.REQUEST_INSTALL_PACKAGES": (8, "second_stage_install", None),
    "android.permission.READ_CONTACTS": (3, "contact_harvest", None),
    "android.permission.READ_CALL_LOG": (4, "call_log_access", None),
}


def _dex_class_names(apk) -> set[str]:
    names: set[str] = set()
    try:
        from androguard.core.dex import DEX
        for raw in apk.get_all_dex():
            d = DEX(raw)
            names |= {c.get_name() for c in d.get_classes()}
    except Exception:
        return set()
    return names


def extract(path: str, store: EvidenceStore) -> dict:
    feats: dict = {"parsed": False}
    if APK is None:
        store.add("rule", "failure", "androguard not installed; manifest not parsed", location="extract")
        return feats
    try:
        apk = APK(path)
        if not apk.is_valid_APK() or not apk.get_package():
            raise ValueError("manifest empty or invalid")
        feats.update(parsed=True, package=apk.get_package(), app_name=apk.get_app_name(),
                     permissions=sorted(apk.get_permissions()))
    except Exception as e:
        store.add("rule", "failure", f"Manifest parse failed: {type(e).__name__}", location="extract",
                  points=10, note="Corrupt/obfuscated manifest is itself suspicious.")
        return feats

    perms = set(feats["permissions"])
    for perm, (pts, supports, attck) in PERM_RULES.items():
        if perm in perms:
            store.add("static", "permission", perm, location="manifest", points=pts, supports=supports, attck=attck,
                      note="Weak signal alone; permissions are only one input.")
    if {"android.permission.READ_SMS", "android.permission.RECEIVE_SMS"} & perms and \
       {"android.permission.BIND_ACCESSIBILITY_SERVICE", "android.permission.SYSTEM_ALERT_WINDOW"} & perms:
        store.add("rule", "rule_hit", "SMS access combined with accessibility/overlay capability", location="manifest",
                  points=20, supports="otp_interception_overlay_combo", attck="T1636.004")

    # components in manifest vs code (missing-component ratio rho_miss)
    comps = set()
    try:
        comps = {"L" + c.replace(".", "/") + ";" for c in
                 apk.get_activities() + apk.get_services() + apk.get_receivers() + apk.get_providers()}
    except Exception:
        pass
    code = _dex_class_names(apk)
    feats["n_components"] = len(comps)
    if comps and code:
        missing = comps - code
        rho = len(missing) / len(comps)
        feats["rho_miss"] = round(rho, 3)
        if rho >= 0.3 and len(comps) >= 3:
            store.add("static", "component", f"{len(missing)}/{len(comps)} manifest components not defined in DEX (rho_miss={rho:.2f})",
                      location="manifest vs dex", points=min(30, rho * 50), supports="possible_dropper",
                      note="Components may be loaded from a hidden payload. TUNE threshold on benign apps.")

    # URLs in dex files (raw regex: cheap and parser-independent)
    urls: set[str] = set()
    try:
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.endswith(".dex"):
                    urls |= {m.decode("ascii", "ignore") for m in URL_BYTES.findall(z.read(n))}
    except Exception:
        pass
    feats["urls_in_code"] = sorted(urls)[:200]
    return feats

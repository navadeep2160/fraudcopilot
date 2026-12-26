"""Collect cheap, inspectable metadata without visiting any destination."""

from pathlib import Path
import re
import zipfile
from lxml import etree
from ..re.identity import brand_of

ANDROID = "{http://schemas.android.com/apk/res/android}"


def access_record(raw):
    if raw.lstrip().startswith(b"<"):
        root = etree.fromstring(
            raw, parser=etree.XMLParser(resolve_entities=False, no_network=True)
        )
    else:
        from androguard.core.axml import AXMLPrinter

        root = AXMLPrinter(raw).get_xml_obj()
    if root is None:
        raise ValueError("Unreadable resource XML")
    if root.tag != "accessibility-service":
        return None
    return {
        "isAccessibilityTool": root.get(ANDROID + "isAccessibilityTool"),
        "canRetrieveWindowContent": root.get(ANDROID + "canRetrieveWindowContent"),
    }


def screen(path, manifest, signature, store, registry=()):
    label = manifest.get("app_name", "") or ""
    package = manifest.get("package", "") or ""
    brand = brand_of(label)
    components = [
        c for family in manifest.get("components", {}).values() for c in family
    ]
    names = {c.get("name", "") for c in components}
    signers = (
        set(signature.get("signers", []))
        if signature.get("status") == "verified"
        else set()
    )
    result = {
        "brand_named": int(bool(brand)),
        "component_count": len(components),
        "repeated_components": len(components) - len(names),
        "shared_signer": 0,
        "shared_namespace": 0,
        "brand_package_mismatch": 0,
        "accessibility_configs": 0,
        "exports": sum(c.get("exported") == "true" for c in components),
    }
    for record in registry:
        if record.get("package") == package:
            continue
        if record.get("signer_sha256") in signers:
            result["shared_signer"] = 1
        if record.get("namespace") and any(
            n.startswith(record["namespace"] + ".") for n in names
        ):
            result["shared_namespace"] = 1
        if brand and record.get("brand") == brand and record.get("package"):
            result["brand_package_mismatch"] = 1
    configs = []
    try:
        with zipfile.ZipFile(path) as archive:
            for i in archive.infolist():
                if not re.fullmatch(r"res/xml[^/]*/[^/]+\.xml", i.filename):
                    continue
                if i.file_size > 1024**2:
                    raise ValueError("XML resource budget exceeded")
                config = access_record(archive.read(i))
                if config is not None:
                    configs.append(dict(location=i.filename, **config))
                    store.add(
                        "static",
                        "metadata",
                        "Accessibility service configuration",
                        location=i.filename,
                        supports="accessibility_configuration",
                    )
    except (
        OSError,
        ValueError,
        RuntimeError,
        etree.XMLSyntaxError,
        zipfile.BadZipFile,
    ) as exc:
        store.add(
            "static",
            "failure",
            f"Resource scan incomplete: {type(exc).__name__}",
            location="res/xml",
        )
    result["accessibility_configs"] = len(configs)
    for k in (
        "shared_signer",
        "shared_namespace",
        "repeated_components",
        "brand_package_mismatch",
    ):
        if result[k]:
            store.add(
                "static",
                "metadata",
                k.replace("_", " "),
                location="manifest / local registry",
                points=2,
                supports="metadata_review",
            )
    return {"vector": result, "accessibility": configs}

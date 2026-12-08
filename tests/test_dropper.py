import io, os, random, struct, zipfile
from fraudcopilot.evidence import EvidenceStore
from fraudcopilot.apk.dropper import scan_apk_entries


def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F; n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n: return bytes(out)


def make_dex(classes_and_methods):
    """Minimal DEX with only string/type/method tables (enough for our reader)."""
    strings = []
    def sid(s):
        if s not in strings: strings.append(s)
        return strings.index(s)
    types, methods = [], []
    for cls, meth in classes_and_methods:
        ti = len(types); types.append(sid(cls)); methods.append((ti, sid(meth)))
    n_s, n_t, n_m = len(strings), len(types), len(methods)
    str_off, typ_off = 0x70, 0x70 + 4 * n_s
    meth_off = typ_off + 4 * n_t
    data_off = meth_off + 8 * n_m
    blobs, offs, cur = [], [], data_off
    for s in strings:
        b = uleb(len(s)) + s.encode() + b"\x00"; offs.append(cur); blobs.append(b); cur += len(b)
    head = bytearray(0x70); head[:8] = b"dex\n035\x00"
    struct.pack_into("<IIII", head, 0x38, n_s, str_off, n_t, typ_off)
    struct.pack_into("<II", head, 0x58, n_m, meth_off)
    body = b"".join(struct.pack("<I", o) for o in offs) + b"".join(struct.pack("<I", t) for t in types)
    body += b"".join(struct.pack("<HHI", ti, 0, ni) for ti, ni in methods)
    return bytes(head) + body + b"".join(blobs)


def apk(tmp_path, entries):
    p = tmp_path / "t.apk"
    with zipfile.ZipFile(p, "w") as z:
        for n, d in entries.items(): z.writestr(n, d)
    return str(p)


def inner_zip(names):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n in names: z.writestr(n, b"x" * 100)
    return b.getvalue()


_rng = random.Random(5)
NOISE = bytes(_rng.getrandbits(8) for _ in range(6000))
LOADER = make_dex([("Ldalvik/system/DexClassLoader;", "<init>")])
PLAIN = make_dex([("Landroid/app/Activity;", "onCreate")])


def run(tmp_path, entries):
    s = EvidenceStore(); scan_apk_entries(apk(tmp_path, entries), s); return s


def test_entropy_alone_is_informational(tmp_path):
    s = run(tmp_path, {"classes.dex": PLAIN, "assets/data.dat": NOISE})
    assert not s.has_support("payload_not_observed")
    assert sum(e.points for e in s.all()) == 0


def test_entropy_plus_runtime_loader_blocks_low(tmp_path):
    s = run(tmp_path, {"classes.dex": LOADER, "assets/data.dat": NOISE})
    assert s.has_support("payload_not_observed") and s.has_support("dynamic_code_loading")


def test_data_zip_ignored_but_apk_zip_flagged(tmp_path):
    s = run(tmp_path, {"classes.dex": PLAIN, "assets/fonts.zip": inner_zip(["a.ttf", "b.ttf"])})
    assert not s.has_support("embedded_payload")
    s = run(tmp_path, {"classes.dex": PLAIN, "assets/p.bin": inner_zip(["AndroidManifest.xml", "classes.dex"])})
    assert s.has_support("embedded_payload")


def test_xor_hidden_apk_flagged_but_xor_data_zip_not(tmp_path):
    xor = lambda b: bytes(x ^ 0x5A for x in b)
    s = run(tmp_path, {"classes.dex": PLAIN, "assets/x.bin": xor(inner_zip(["AndroidManifest.xml", "classes.dex"]))})
    assert s.has_support("embedded_payload")
    s = run(tmp_path, {"classes.dex": PLAIN, "assets/y.bin": xor(inner_zip(["a.txt", "b.txt"]))})
    assert not s.has_support("embedded_payload")


def test_known_compressed_formats_skipped_and_points_capped(tmp_path):
    gz = b"\x1f\x8b\x08" + NOISE
    s = run(tmp_path, {"classes.dex": LOADER, "assets/a.bin": gz})
    assert not s.has_support("payload_not_observed")
    many = {f"assets/p{i}.bin": inner_zip(["AndroidManifest.xml"]) for i in range(8)}; many["classes.dex"] = PLAIN
    assert sum(e.points for e in run(tmp_path, many).all()) <= 60

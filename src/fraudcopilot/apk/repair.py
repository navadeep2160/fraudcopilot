"""Some malware marks ZIP entries as encrypted although they are readable, which breaks parsers. Tools read a repaired copy; the original is never changed."""
import zipfile


def repaired_path(src):
    try:
        with zipfile.ZipFile(src) as z:
            infos = z.infolist()
            if not any(i.flag_bits & 0x1 for i in infos):
                return str(src)
            for i in infos:
                i.flag_bits &= ~0x1
            dst = str(src) + ".repaired.zip"
            with zipfile.ZipFile(dst, "w") as o:
                for i in infos:
                    if not i.is_dir():
                        o.writestr(i.filename, z.read(i), compress_type=i.compress_type)
        return dst
    except Exception:
        return str(src)

"""URLs showing where an app may send data or fetch settings. Presence is not proof of abuse."""
import re, zipfile
RX = re.compile(rb"https?://(?:[A-Za-z0-9-]+\.)+(?:firebaseio\.com|firebasedatabase\.app|vercel\.app)[A-Za-z0-9./_-]*"
                rb"|https?://raw\.githubusercontent\.com/[A-Za-z0-9./_-]+|https?://api\.telegram\.org/bot")

def find_iocs(path, limit=30):
    seen = {}
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            i.flag_bits &= ~0x1
            n = i.filename
            if i.file_size > 20_000_000 or not (n.endswith(".dex") or n == "resources.arsc" or n.startswith("assets/")):
                continue
            for m in RX.finditer(z.read(i)):
                seen.setdefault(m.group().decode(), n)
    return sorted(seen.items())[:limit]

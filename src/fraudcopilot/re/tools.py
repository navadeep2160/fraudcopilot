"""Locate and run external reverse-engineering tools (JADX, Apktool) with time limits. Failure is recorded, never hidden."""
from __future__ import annotations
import os, shutil, subprocess, time
from dataclasses import dataclass, asdict
from pathlib import Path


@dataclass
class ToolRun:
    tool: str
    ok: bool
    seconds: float = 0.0
    version: str = ""
    note: str = ""
    def to_dict(self): return asdict(self)


def find_tool(name: str):
    """Return a command prefix list for 'jadx' or 'apktool', or None. Order: env FC_JADX/FC_APKTOOL, PATH, ~/tools."""
    env = os.environ.get("FC_" + name.upper())
    home = Path.home() / "tools"
    cands = []
    if env: cands.append(env)
    if shutil.which(name): cands.append(shutil.which(name))
    if name == "jadx": cands += [str(home / "jadx" / "bin" / "jadx")]
    if name == "apktool": cands += [str(home / "apktool.jar"), str(home / "apktool" / "apktool.jar")]
    for c in cands:
        if c and Path(c).exists():
            return ["java", "-jar", c] if c.endswith(".jar") else [c]
    return None


def _run(cmd, timeout, env=None):
    t = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr, time.time() - t
    except subprocess.TimeoutExpired:
        return -9, "", "timeout", time.time() - t
    except Exception as e:
        return -1, "", f"{type(e).__name__}: {e}", time.time() - t


def version(cmd) -> str:
    rc, out, err, _ = _run(cmd + ["--version"], 30)
    return (out or err).strip().splitlines()[0] if (out or err).strip() else ""


def run_jadx(apk: str, out_dir: Path, timeout: int = 240, threads: int = 4, xmx: str = "3g"):
    cmd = find_tool("jadx")
    if not cmd:
        return ToolRun("jadx", False, note="jadx not found (set FC_JADX or install under ~/tools/jadx)")
    out_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, JAVA_OPTS=f"-Xmx{xmx}")
    rc, _, err, sec = _run(cmd + ["-q", "--no-res", "-j", str(threads), "-d", str(out_dir), apk], timeout, env)
    n = sum(1 for _ in (out_dir / "sources").rglob("*.java")) if (out_dir / "sources").exists() else 0
    ok = n > 0
    note = f"{n} Java files" + ("" if rc == 0 else f" (exit {rc}: partial decompilation is normal; {err.strip()[:80]})")
    if rc == -9: note = f"timeout after {timeout}s; {n} files written"
    return ToolRun("jadx", ok, round(sec, 1), version(cmd), note)


def run_apktool(apk: str, out_dir: Path, timeout: int = 180):
    cmd = find_tool("apktool")
    if not cmd:
        return ToolRun("apktool", False, note="apktool not found (set FC_APKTOOL or put apktool.jar in ~/tools)")
    rc, _, err, sec = _run(cmd + ["d", "-f", "-q", "-o", str(out_dir), apk], timeout)
    n = sum(1 for _ in out_dir.rglob("*.smali")) if out_dir.exists() else 0
    ok = n > 0
    note = f"{n} smali files" + ("" if rc == 0 else f" (exit {rc}: {err.strip()[:100]})")
    if rc == -9: note = f"timeout after {timeout}s"
    return ToolRun("apktool", ok, round(sec, 1), version(cmd), note)

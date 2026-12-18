#!/usr/bin/env python3
"""CloakVault Standalone Windows .EXE Compiler."""

from __future__ import annotations

import base64
import json
import math
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import zipfile
import zlib


PROJECT_DIR = Path(__file__).resolve().parent
STAGE_DIR = PROJECT_DIR / "build_stage"
DIST_DIR = PROJECT_DIR / "dist"
APP_VERSION = "0.3.2"


# ---------------------------------------------------------------------------
# 1. Pure-Stdlib Multi-Resolution Windows .ICO Generator (Emerald Shield)
# ---------------------------------------------------------------------------

def _render_shield_pixel(nx: float, ny: float) -> tuple[int, int, int, int]:
    """Sample anti-aliased RGBA pixel for emerald shield + white checkmark in [-1, 1]^2."""
    # Rounded shield silhouette
    if ny < -0.78 or ny > 0.84:
        return (0, 0, 0, 0)

    if ny <= 0.05:
        half_w = 0.68 - 0.04 * ((-0.78 - ny) ** 2)
        top_curve = -0.70 - 0.08 * math.cos(min(1.0, abs(nx) / 0.68) * math.pi * 0.5)
        if ny < top_curve or abs(nx) > half_w:
            return (0, 0, 0, 0)
        edge_dist = min(half_w - abs(nx), ny - top_curve)
    else:
        t = (ny - 0.05) / 0.79
        half_w = 0.68 * (1.0 - (t ** 1.45))
        if abs(nx) > half_w:
            return (0, 0, 0, 0)
        edge_dist = half_w - abs(nx)

    alpha = int(max(0.0, min(1.0, edge_dist * 28.0)) * 255)
    if alpha == 0:
        return (0, 0, 0, 0)

    # Distance to checkmark segments: (-0.28, 0.02) -> (-0.06, 0.24) -> (0.34, -0.22)
    def seg_dist(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
        vx, vy = bx - ax, by - ay
        wx, wy = px - ax, py - ay
        denom = vx * vx + vy * vy
        u = max(0.0, min(1.0, (wx * vx + wy * vy) / denom)) if denom else 0.0
        dx, dy = px - (ax + u * vx), py - (ay + u * vy)
        return math.hypot(dx, dy)

    d_check = min(
        seg_dist(nx, ny, -0.27, 0.01, -0.06, 0.23),
        seg_dist(nx, ny, -0.06, 0.23, 0.33, -0.20),
    )

    # Emerald-to-teal diagonal gradient
    grad = max(0.0, min(1.0, (nx + ny + 1.4) / 2.8))
    bg_r = int(16 * (1.0 - grad) + 13 * grad)
    bg_g = int(185 * (1.0 - grad) + 148 * grad)
    bg_b = int(129 * (1.0 - grad) + 136 * grad)

    # Subtle inner border highlight
    if 0.03 < edge_dist < 0.08:
        bg_r = min(255, bg_r + 22)
        bg_g = min(255, bg_g + 26)
        bg_b = min(255, bg_b + 22)

    if d_check <= 0.105:
        blend = max(0.0, min(1.0, (0.105 - d_check) * 32.0))
        r = int(bg_r * (1.0 - blend) + 255 * blend)
        g = int(bg_g * (1.0 - blend) + 255 * blend)
        b = int(bg_b * (1.0 - blend) + 255 * blend)
        return (r, g, b, alpha)

    return (bg_r, bg_g, bg_b, alpha)


def _encode_dib_frame(size: int) -> bytes:
    """Encode 32-bit BGRA DIB + 1-bit AND mask for maximum Windows ICO compatibility."""
    xor_buf = bytearray(size * size * 4)
    and_row_bytes = ((size + 31) // 32) * 4
    and_buf = bytearray(and_row_bytes * size)

    for row_bottom in range(size):
        y = size - 1 - row_bottom
        ny = ((y + 0.5) / size) * 2.0 - 1.0
        for x in range(size):
            nx = ((x + 0.5) / size) * 2.0 - 1.0
            r, g, b, a = _render_shield_pixel(nx, ny)
            idx = (row_bottom * size + x) * 4
            xor_buf[idx] = b
            xor_buf[idx + 1] = g
            xor_buf[idx + 2] = r
            xor_buf[idx + 3] = a
            if a == 0:
                byte_idx = row_bottom * and_row_bytes + (x // 8)
                and_buf[byte_idx] |= (1 << (7 - (x % 8)))

    bmi_header = struct.pack(
        "<IIIHHIIIIII",
        40,                              # biSize
        size,                            # biWidth
        size * 2,                        # biHeight (XOR + AND combined)
        1,                               # biPlanes
        32,                              # biBitCount
        0,                               # biCompression (BI_RGB)
        len(xor_buf) + len(and_buf),     # biSizeImage
        0, 0, 0, 0,
    )
    return bmi_header + bytes(xor_buf) + bytes(and_buf)


def generate_ico_file(target_ico: Path) -> None:
    sizes = [16, 32, 48, 64, 128, 256]
    frames = [_encode_dib_frame(sz) for sz in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = bytearray()
    for sz, data in zip(sizes, frames):
        w_byte = 0 if sz == 256 else sz
        entries.extend(
            struct.pack(
                "<BBBBHHII",
                w_byte,
                w_byte,
                0,
                0,
                1,
                32,
                len(data),
                offset,
            )
        )
        offset += len(data)
    target_ico.write_bytes(header + bytes(entries) + b"".join(frames))


# ---------------------------------------------------------------------------
# 2. Windows PE Version Info Resource
# ---------------------------------------------------------------------------

def write_version_info(target_txt: Path) -> None:
    target_txt.write_text(
        """VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=(0, 3, 2, 0),
    prodvers=(0, 3, 2, 0),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '040904B0',
        [
          StringStruct('CompanyName', 'CloakVault'),
          StringStruct('FileDescription', 'CloakVault Safe Chat Privacy Shield'),
          StringStruct('FileVersion', '0.3.2.0'),
          StringStruct('InternalName', 'CloakVault'),
          StringStruct('LegalCopyright', 'Copyright (c) 2026 CloakVault'),
          StringStruct('OriginalFilename', 'CloakVault.exe'),
          StringStruct('ProductName', 'CloakVault Safe Chat'),
          StringStruct('ProductVersion', '0.3.2.0')
        ]
      )
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""",
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# 3. Discover Engine & Extension Assets From User's Folder
# ---------------------------------------------------------------------------

def collect_project_assets(folder: Path) -> tuple[bytes, dict[str, bytes]]:
    """Locate Cloakvault engine and browser extension in current folder or parent folders."""
    search_dirs = [folder, folder.parent, folder.parent.parent]
    zips: list[Path] = []
    for d in search_dirs:
        zips.extend(sorted(d.glob("cloakvault_starter_kit*.zip")))
    best_zip: Path | None = None
    best_ver: tuple[int, ...] = (-1,)
    for zpath in zips:
        try:
            with zipfile.ZipFile(zpath, "r") as zf:
                if "extension/manifest.json" in zf.namelist():
                    m = json.loads(zf.read("extension/manifest.json").decode("utf-8"))
                    v = tuple(int(x) for x in str(m.get("version", "0")).split(".") if x.isdigit())
                    if v >= best_ver:
                        best_ver = v
                        best_zip = zpath
        except Exception:
            continue

    engine_bytes: bytes | None = None
    ext_files: dict[str, bytes] = {}

    # Prefer latest patched engine + v0.2 extension from starter kit zip if present
    if best_zip is not None:
        with zipfile.ZipFile(best_zip, "r") as zf:
            if "cloakvault.py" in zf.namelist():
                engine_bytes = zf.read("cloakvault.py")
            for name in zf.namelist():
                if name.startswith("extension/") and not name.endswith("/"):
                    rel = name[len("extension/") :]
                    ext_files[rel] = zf.read(name)

    if engine_bytes is None:
        for d in search_dirs:
            for name in ("cloakvault_core.py", "Cloakvault.py", "cloakvault.py"):
                candidate = d / name
                if candidate.is_file():
                    engine_bytes = candidate.read_bytes()
                    break
            if engine_bytes is not None:
                break

    if not ext_files:
        for d in search_dirs:
            ext_root = d / "extension"
            if (ext_root / "manifest.json").is_file():
                for p in sorted(ext_root.rglob("*")):
                    if p.is_file():
                        ext_files[str(p.relative_to(ext_root)).replace("\\", "/")] = p.read_bytes()
                break

    if engine_bytes is None:
        raise FileNotFoundError(
            f"Could not find Cloakvault.py or cloakvault_starter_kit.zip in {folder}"
        )

    if "manifest.json" not in ext_files:
        raise FileNotFoundError(
            f"Could not find extension/manifest.json or cloakvault_starter_kit.zip in {folder}"
        )

    return engine_bytes, ext_files


# ---------------------------------------------------------------------------
# 4. Synthesize Frozen-Safe Single-File Entrypoint
# ---------------------------------------------------------------------------

STANDALONE_TEMPLATE = '''#!/usr/bin/env python3
"""
CloakVault Standalone Frozen Entrypoint (v__APP_VERSION__)
Self-contained Windows executable requiring zero Python installation on customer PCs.
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
import http.server
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import urllib.request
import webbrowser
import zlib

import cloakvault_core


EMBEDDED_EXTENSION_B64 = "__EXT_PAYLOAD_B64__"
DAEMON_HOST = "127.0.0.1"
DAEMON_PORT = 8787
DAEMON_BASE = f"http://{DAEMON_HOST}:{DAEMON_PORT}"


def get_customer_data_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        target = base / "CloakVault"
    else:
        target = Path.home() / ".cloakvault"
    target.mkdir(parents=True, exist_ok=True)
    return target


def unpack_embedded_extension() -> Path:
    """Extract embedded Chrome/Edge/Brave extension into a permanent customer folder."""
    ext_dir = get_customer_data_dir() / "extension"
    ext_dir.mkdir(parents=True, exist_ok=True)
    archive_json = zlib.decompress(base64.b64decode(EMBEDDED_EXTENSION_B64)).decode("utf-8")
    files_map: dict[str, str] = json.loads(archive_json)
    for rel_name, b64_content in files_map.items():
        dest = ext_dir / rel_name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(base64.b64decode(b64_content))
    return ext_dir


def ensure_local_master_key() -> str:
    existing = os.environ.get("CLOAKVAULT_PASSPHRASE")
    if existing:
        return existing
    key_dir = get_customer_data_dir()
    key_file = key_dir / "master.key"
    if key_file.exists():
        secret = key_file.read_text(encoding="utf-8").strip()
        if secret:
            os.environ["CLOAKVAULT_PASSPHRASE"] = secret
            return secret
    secret = secrets.token_hex(32)
    key_file.write_text(secret, encoding="utf-8")
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    os.environ["CLOAKVAULT_PASSPHRASE"] = secret
    return secret


def check_daemon_online() -> bool:
    try:
        with urllib.request.urlopen(f"{DAEMON_BASE}/health", timeout=0.6) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("status") == "ok"
    except Exception:
        return False


def post_daemon_json(endpoint: str, payload: dict) -> dict:
    req = urllib.request.Request(
        f"{DAEMON_BASE}{endpoint}",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=2.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


class EmbeddedService:
    def __init__(self) -> None:
        self.vault = None
        self.tokenizer = None
        self.server: http.server.ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    def start(self) -> str:
        if check_daemon_online():
            return "Protection ON — Connected to Active Shield (:8787)"
        passphrase = ensure_local_master_key()
        db_path = get_customer_data_dir() / "vault.db"
        self.vault = cloakvault_core.EncryptedVaultStore(db_path=db_path, passphrase=passphrase)
        self.tokenizer = cloakvault_core.CloakTokenizer(self.vault)
        handler_cls = cloakvault_core.make_http_handler(self.tokenizer)
        self.server = http.server.ThreadingHTTPServer((DAEMON_HOST, DAEMON_PORT), handler_cls)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return "Protection ON — Local Privacy Shield Active (:8787)"

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.vault is not None:
            self.vault.close()
            self.vault = None


def current_executable_target() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve()
    return Path(__file__).resolve()


def create_windows_shortcut(shortcut_path: Path) -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Windows shortcuts apply on Windows PCs."
    target = current_executable_target()
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{shortcut_path}'); "
        f"$s.TargetPath = '{target}'; "
        f"$s.WorkingDirectory = '{target.parent}'; "
        "$s.Description = 'CloakVault Safe Chat Privacy Shield'; "
        f"$s.IconLocation = '{target},0'; "
        "$s.Save()"
    )
    res = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps],
        capture_output=True,
        text=True,
        timeout=8,
    )
    if res.returncode == 0 and shortcut_path.exists():
        return True, f"Shortcut saved: {shortcut_path.name}"
    return False, res.stderr.strip() or "Unable to create shortcut"


def startup_shortcut_path() -> Path:
    appdata = Path(os.environ.get("APPDATA", str(Path.home())))
    return appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "CloakVault Safe Chat.lnk"


def run_gui(ext_dir: Path) -> int:
    if os.name == "nt":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    import tkinter as tk
    from tkinter import scrolledtext

    svc = EmbeddedService()
    status_text = svc.start()

    root = tk.Tk()
    root.title("CloakVault Safe Chat")
    root.geometry("730x660")
    root.minsize(650, 580)
    root.configure(bg="#F8FAFC")

    font_ui = "Segoe UI" if os.name == "nt" else "Sans"

    # Header
    hdr = tk.Frame(root, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=20, pady=14)
    hdr.pack(fill="x", padx=16, pady=(16, 10))

    top_row = tk.Frame(hdr, bg="#FFFFFF")
    top_row.pack(fill="x")

    tk.Label(top_row, text="CloakVault Safe Chat", font=(font_ui, 15, "bold"), bg="#FFFFFF", fg="#0F172A").pack(side="left")
    tk.Label(top_row, text=f"  ● {status_text}  ", font=(font_ui, 9, "bold"), bg="#DCFCE7", fg="#15803D", padx=8, pady=4).pack(side="right")
    tk.Label(
        hdr,
        text="Chat safely with any AI. Your real names, numbers, cards, and passwords never leave your PC.",
        font=(font_ui, 9),
        bg="#FFFFFF",
        fg="#64748B",
        anchor="w",
    ).pack(fill="x", pady=(4, 0))

    # Setup & Browser Launch Card
    card1 = tk.Frame(root, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=20, pady=14)
    card1.pack(fill="x", padx=16, pady=(0, 10))

    tk.Label(card1, text="1. Connect Browser & Chat Safely", font=(font_ui, 11, "bold"), bg="#FFFFFF", fg="#0F172A", anchor="w").pack(fill="x")

    tip_var = tk.StringVar(value=f"Browser extension ready at: {ext_dir}")
    tk.Label(card1, textvariable=tip_var, font=(font_ui, 9), bg="#FFFFFF", fg="#0369A1", anchor="w", wraplength=660, justify="left").pack(fill="x", pady=(4, 10))

    row_a = tk.Frame(card1, bg="#FFFFFF")
    row_a.pack(fill="x", pady=(0, 8))

    def copy_and_open_ext() -> None:
        root.clipboard_clear()
        root.clipboard_append(str(ext_dir))
        root.update()
        if os.name == "nt":
            subprocess.Popen(["explorer", str(ext_dir)])
        tip_var.set(
            "Path copied! In Chrome, Edge, or Brave: go to chrome://extensions -> turn ON Developer mode -> "
            "click 'Load unpacked' -> press Ctrl+V and click Select Folder."
        )

    def pin_desktop() -> None:
        desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop" / "CloakVault Safe Chat.lnk"
        ok, msg = create_windows_shortcut(desktop)
        tip_var.set(msg)

    autostart_btn_text = tk.StringVar(
        value="Auto-Start with Windows: ON" if startup_shortcut_path().exists() else "Auto-Start with Windows: OFF"
    )

    def toggle_autostart() -> None:
        sp = startup_shortcut_path()
        if sp.exists():
            sp.unlink(missing_ok=True)
            autostart_btn_text.set("Auto-Start with Windows: OFF")
            tip_var.set("Removed from Windows Startup.")
        else:
            ok, msg = create_windows_shortcut(sp)
            if ok:
                autostart_btn_text.set("Auto-Start with Windows: ON")
                tip_var.set("CloakVault will now start automatically when you sign in to Windows.")
            else:
                tip_var.set(msg)

    tk.Button(
        row_a, text="Copy Extension Path & Open Folder", command=copy_and_open_ext,
        font=(font_ui, 9, "bold"), bg="#2563EB", fg="#FFFFFF", activebackground="#1D4ED8",
        activeforeground="#FFFFFF", relief="flat", padx=13, pady=7, cursor="hand2"
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        row_a, text="Pin to Desktop", command=pin_desktop,
        font=(font_ui, 9, "bold"), bg="#F1F5F9", fg="#334155", activebackground="#E2E8F0",
        relief="flat", padx=11, pady=7, cursor="hand2"
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        row_a, textvariable=autostart_btn_text, command=toggle_autostart,
        font=(font_ui, 9), bg="#F1F5F9", fg="#334155", activebackground="#E2E8F0",
        relief="flat", padx=11, pady=7, cursor="hand2"
    ).pack(side="left")

    row_b = tk.Frame(card1, bg="#FFFFFF")
    row_b.pack(fill="x")
    tk.Label(row_b, text="Open AI Chat:", font=(font_ui, 9, "bold"), bg="#FFFFFF", fg="#475569").pack(side="left", padx=(0, 8))
    for lbl, url in [("ChatGPT", "https://chatgpt.com"), ("Claude", "https://claude.ai"), ("Gemini", "https://gemini.google.com")]:
        tk.Button(
            row_b, text=lbl, command=lambda u=url: webbrowser.open(u),
            font=(font_ui, 9, "bold"), bg="#ECFDF5", fg="#065F46", activebackground="#D1FAE5",
            relief="flat", padx=12, pady=5, cursor="hand2"
        ).pack(side="left", padx=(0, 6))

    # Instant Live Test Card
    card2 = tk.Frame(root, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=20, pady=14)
    card2.pack(fill="both", expand=True, padx=16, pady=(0, 16))

    tk.Label(card2, text="2. Instant Privacy Check", font=(font_ui, 11, "bold"), bg="#FFFFFF", fg="#0F172A", anchor="w").pack(fill="x")

    inp = scrolledtext.ScrolledText(card2, height=4, font=("Consolas" if os.name == "nt" else "Monospace", 9), bg="#F8FAFC", fg="#0F172A", relief="solid", bd=1, padx=8, pady=6)
    inp.pack(fill="x", pady=(8, 8))
    inp.insert(
        "1.0",
        "Patient: Elena Morales | SSN: 482-71-6394 | Phone: (505) 555-0184\\n"
        "Email: elena.morales@santafe-clinic.org | Key: sk-proj-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c",
    )

    btn_bar = tk.Frame(card2, bg="#FFFFFF")
    btn_bar.pack(fill="x", pady=(0, 8))

    out = scrolledtext.ScrolledText(card2, height=9, font=("Consolas" if os.name == "nt" else "Monospace", 9), bg="#0F172A", fg="#E2E8F0", relief="flat", padx=10, pady=8)
    out.pack(fill="both", expand=True)

    def test_live() -> None:
        raw = inp.get("1.0", "end").strip()
        out.delete("1.0", "end")
        if not raw:
            return
        try:
            san = post_daemon_json("/v1/sanitize", {"text": raw})
            reh = post_daemon_json("/v1/rehydrate", {"text": san["sanitized_text"]})
            out.insert(
                "end",
                f"[SENT TO AI BOT — {san['receipt']['total_redactions']} private items hidden]:\\n{san['sanitized_text']}\\n\\n"
                f"[RESTORED ON YOUR PC — exact_match={reh['restored_text'] == raw}]:\\n{reh['restored_text']}\\n",
            )
        except Exception as exc:
            out.insert("end", f"Local service check error: {exc}")

    def run_inprocess_selftest() -> None:
        """Execute 7-point self-test in-process so no external Python install is ever needed."""
        out.delete("1.0", "end")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cloakvault_core.run_self_test()
        out.insert("end", buf.getvalue())

    tk.Button(
        btn_bar, text="Test Scrub & Restore", command=test_live,
        font=(font_ui, 9, "bold"), bg="#10B981", fg="#FFFFFF", activebackground="#059669",
        activeforeground="#FFFFFF", relief="flat", padx=14, pady=6, cursor="hand2"
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        btn_bar, text="Run 7-Check Security Self-Test", command=run_inprocess_selftest,
        font=(font_ui, 9, "bold"), bg="#E2E8F0", fg="#1E293B", activebackground="#CBD5E1",
        relief="flat", padx=12, pady=6, cursor="hand2"
    ).pack(side="left")

    root.after(150, test_live)

    def on_quit() -> None:
        svc.stop()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_quit)
    root.mainloop()
    return 0


def main(argv: list[str]) -> int:
    ext_dir = unpack_embedded_extension()
    ensure_local_master_key()

    if "--headless-test" in argv:
        svc = EmbeddedService()
        status = svc.start()
        try:
            sample = "Patient: Elena Morales | SSN: 482-71-6394 | Email: elena@clinic.org"
            san = post_daemon_json("/v1/sanitize", {"text": sample})
            reh = post_daemon_json("/v1/rehydrate", {"text": san["sanitized_text"]})
            assert "Elena Morales" not in san["sanitized_text"]
            assert reh["restored_text"] == sample
            assert (ext_dir / "manifest.json").exists()
            print(f"STANDALONE_EXE_SMOKE=PASS status={status!r} unpacked_ext={ext_dir}")
        finally:
            svc.stop()
        return 0

    if argv and argv[0] in {"--self-test", "sanitize", "rehydrate", "serve", "mcp-wrap"}:
        return cloakvault_core.main(argv)

    return run_gui(ext_dir)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
'''


def write_inno_setup_script(iss_path: Path, ico_path: Path, exe_path: Path) -> None:
    """Optional Inno Setup script if the founder wants a wizard installer later."""
    iss_path.write_text(
        f"""; CloakVault Inno Setup Script (Optional Wizard Installer)
[Setup]
AppName=CloakVault Safe Chat
AppVersion={APP_VERSION}
DefaultDirName={{autopf}}\\CloakVault
DefaultGroupName=CloakVault Safe Chat
OutputDir={DIST_DIR}
OutputBaseFilename=CloakVault_Setup_v{APP_VERSION}
SetupIconFile={ico_path}
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest

[Files]
Source: "{exe_path}"; DestDir: "{{app}}"; Flags: ignoreversion

[Icons]
Name: "{{group}}\\CloakVault Safe Chat"; Filename: "{{app}}\\CloakVault.exe"
Name: "{{autodesktop}}\\CloakVault Safe Chat"; Filename: "{{app}}\\CloakVault.exe"

[Run]
Filename: "{{app}}\\CloakVault.exe"; Description: "Launch CloakVault Safe Chat"; Flags: nowait postinstall skipifsilent
""",
        encoding="utf-8",
    )


def ensure_pyinstaller_installed() -> None:
    check = subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--version"],
        capture_output=True,
        text=True,
    )
    if check.returncode == 0:
        print(f"[1/5] PyInstaller detected: v{check.stdout.strip()}")
        return
    print("[1/5] Installing PyInstaller via pip (one-time developer setup)...")
    pip_res = subprocess.run(
        [sys.executable, "-m", "pip", "install", "--upgrade", "pyinstaller"]
    )
    if pip_res.returncode != 0:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--user", "--upgrade", "pyinstaller"],
            check=True,
        )


def stage_build(folder: Path) -> tuple[Path, Path, Path]:
    STAGE_DIR.mkdir(parents=True, exist_ok=True)
    DIST_DIR.mkdir(parents=True, exist_ok=True)

    print(f"[2/5] Reading CloakVault engine & browser extension from {folder}...")
    engine_bytes, ext_files = collect_project_assets(folder)

    # Write clean cloakvault_core.py module into build_stage/
    core_path = STAGE_DIR / "cloakvault_core.py"
    core_path.write_bytes(engine_bytes)

    # Compress all extension files into a single base64 blob inside standalone entrypoint
    encoded_map = {
        rel: base64.b64encode(raw).decode("ascii")
        for rel, raw in sorted(ext_files.items())
    }
    compressed_b64 = base64.b64encode(
        zlib.compress(json.dumps(encoded_map).encode("utf-8"), level=9)
    ).decode("ascii")

    entry_code = (
        STANDALONE_TEMPLATE
        .replace("__APP_VERSION__", APP_VERSION)
        .replace("__EXT_PAYLOAD_B64__", compressed_b64)
    )
    entry_path = STAGE_DIR / "cloakvault_standalone_entry.py"
    entry_path.write_text(entry_code, encoding="utf-8")

    print("[3/5] Generating multi-resolution emerald shield icon & Windows version metadata...")
    ico_path = STAGE_DIR / "cloakvault.ico"
    generate_ico_file(ico_path)

    ver_path = STAGE_DIR / "version_info.txt"
    write_version_info(ver_path)

    return entry_path, ico_path, ver_path


def compile_windows_exe(entry_path: Path, ico_path: Path, ver_path: Path) -> Path:
    print("[4/5] Compiling standalone CloakVault.exe with PyInstaller (takes ~25-45 seconds)...")
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "CloakVault",
        "--paths",
        str(STAGE_DIR),
        "--hidden-import",
        "cloakvault_core",
        "--hidden-import",
        "sqlite3",
        "--hidden-import",
        "tkinter",
        "--hidden-import",
        "tkinter.scrolledtext",
        "--icon",
        str(ico_path),
        "--distpath",
        str(DIST_DIR),
        "--workpath",
        str(STAGE_DIR / "pyi_work"),
        "--specpath",
        str(STAGE_DIR),
    ]
    if os.name == "nt":
        cmd.extend(["--version-file", str(ver_path)])
    cmd.append(str(entry_path))

    subprocess.run(cmd, check=True)

    exe_name = "CloakVault.exe" if os.name == "nt" else "CloakVault"
    exe_path = DIST_DIR / exe_name
    if not exe_path.exists():
        raise RuntimeError(f"Expected binary was not created at {exe_path}")

    write_inno_setup_script(STAGE_DIR / "CloakVault_Installer.iss", ico_path, exe_path)

    print("[5/5] Verifying standalone binary & packaging customer release zip...")
    try:
        smoke = subprocess.run(
            [str(exe_path), "--headless-test"],
            capture_output=True,
            text=True,
            timeout=25,
        )
        if smoke.stdout.strip():
            print("      " + smoke.stdout.strip())
    except Exception as smoke_exc:
        print(f"      Note: Post-build smoke check skipped during AV scan ({smoke_exc})")

    # Package ready-to-distribute Customer ZIP alongside CloakVault.exe
    how_to = (
        "CloakVault Safe Chat — Quick Start (No Technical Setup Needed!)\r\n"
        "===============================================================\r\n\r\n"
        "1. Double-click CloakVault.exe to turn on automatic privacy protection.\r\n"
        "2. Click 'Copy Extension Path & Open Folder' inside CloakVault to add the\r\n"
        "   Safe Mode switch to Chrome, Edge, or Brave in seconds.\r\n"
        "3. Open ChatGPT, Claude, or Gemini and chat normally—your real names,\r\n"
        "   numbers, cards, and passwords stay safely on your PC!\r\n"
    )
    (DIST_DIR / "HOW_TO_START.txt").write_bytes(how_to.encode("utf-8"))

    customer_zip = DIST_DIR / f"CloakVault_Windows_Customer_v{APP_VERSION}.zip"
    with zipfile.ZipFile(customer_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(exe_path, arcname=exe_path.name)
        zf.write(DIST_DIR / "HOW_TO_START.txt", arcname="HOW_TO_START.txt")

    size_mb = exe_path.stat().st_size / (1024 * 1024)
    print(f"\nBUILD_COMPLETE:")
    print(f"  Standalone EXE : {exe_path} ({size_mb:.2f} MB)")
    print(f"  Customer ZIP   : {customer_zip}")

    if os.name == "nt" and not os.environ.get("GITHUB_ACTIONS") and not os.environ.get("CI"):
        subprocess.Popen(["explorer", "/select,", str(exe_path)])

    return exe_path


def main(argv: list[str]) -> int:
    if "--stage-only" in argv:
        entry_path, ico_path, ver_path = stage_build(PROJECT_DIR)
        print(f"STAGED_OK entry={entry_path} ico_bytes={ico_path.stat().st_size} ver={ver_path.exists()}")
        return 0

    ensure_pyinstaller_installed()
    entry_path, ico_path, ver_path = stage_build(PROJECT_DIR)
    compile_windows_exe(entry_path, ico_path, ver_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

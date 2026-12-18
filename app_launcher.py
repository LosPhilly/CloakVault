#!/usr/bin/env python3
"""CloakVault Desktop GUI Launcher (works from any extracted folder or parent folder)."""

from __future__ import annotations

import contextlib
import ctypes
import http.server
import importlib.util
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
import zipfile


APP_DIR = Path(__file__).resolve().parent
DAEMON_HOST = "127.0.0.1"
DAEMON_PORT = 8787
DAEMON_BASE = f"http://{DAEMON_HOST}:{DAEMON_PORT}"


def locate_assets() -> tuple[Path, Path]:
    """Locate cloakvault engine and extension/ in current folder or parent folders."""
    search_dirs = [APP_DIR, APP_DIR.parent, APP_DIR.parent.parent]

    engine_path: Path | None = None
    for d in search_dirs:
        for name in ("cloakvault_core.py", "cloakvault.py", "Cloakvault.py"):
            cand = d / name
            if cand.is_file():
                engine_path = cand
                break
        if engine_path is not None:
            break

    ext_dir: Path | None = None
    for d in search_dirs:
        cand_ext = d / "extension"
        if (cand_ext / "manifest.json").is_file():
            ext_dir = cand_ext
            break

    # If extension/ wasn't unpacked yet, check starter kit zips in current or parent folders
    if ext_dir is None or engine_path is None:
        for d in search_dirs:
            zips = sorted(d.glob("cloakvault_starter_kit*.zip"), reverse=True)
            for zpath in zips:
                try:
                    with zipfile.ZipFile(zpath, "r") as zf:
                        target_ext = APP_DIR / "extension"
                        for member in zf.namelist():
                            if member.startswith("extension/") and not member.endswith("/"):
                                out_f = APP_DIR / member
                                out_f.parent.mkdir(parents=True, exist_ok=True)
                                out_f.write_bytes(zf.read(member))
                            elif member == "cloakvault.py" and engine_path is None:
                                engine_path = APP_DIR / "cloakvault_core.py"
                                engine_path.write_bytes(zf.read(member))
                        if (target_ext / "manifest.json").is_file():
                            ext_dir = target_ext
                            break
                except Exception:
                    continue
            if ext_dir is not None and engine_path is not None:
                break

    if engine_path is None:
        raise FileNotFoundError(f"Could not find cloakvault_core.py or Cloakvault.py near {APP_DIR}")
    if ext_dir is None:
        ext_dir = APP_DIR / "extension"
        ext_dir.mkdir(parents=True, exist_ok=True)

    return engine_path, ext_dir


def ensure_local_master_key() -> str:
    existing = os.environ.get("CLOAKVAULT_PASSPHRASE")
    if existing:
        return existing
    vault_home = Path.home() / ".cloakvault"
    vault_home.mkdir(parents=True, exist_ok=True)
    key_file = vault_home / "master.key"
    if key_file.exists():
        secret = key_file.read_text(encoding="utf-8").strip()
        if secret:
            os.environ["CLOAKVAULT_PASSPHRASE"] = secret
            return secret
    secret = secrets.token_hex(32)
    key_file.write_text(secret, encoding="utf-8")
    os.environ["CLOAKVAULT_PASSPHRASE"] = secret
    return secret


def load_core(engine_path: Path):
    spec = importlib.util.spec_from_file_location("cloakvault_core", str(engine_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {engine_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["cloakvault_core"] = mod
    spec.loader.exec_module(mod)
    return mod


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


class LocalDaemonController:
    def __init__(self, core_mod) -> None:
        self.core = core_mod
        self.vault = None
        self.server: http.server.ThreadingHTTPServer | None = None

    def start(self) -> str:
        if check_daemon_online():
            return "Protection ON — Connected to Active Shield (:8787)"
        passphrase = ensure_local_master_key()
        db_path = Path.home() / ".cloakvault" / "vault.db"
        self.vault = self.core.EncryptedVaultStore(db_path=db_path, passphrase=passphrase)
        tokenizer = self.core.CloakTokenizer(self.vault)
        handler_cls = self.core.make_http_handler(tokenizer)
        self.server = http.server.ThreadingHTTPServer((DAEMON_HOST, DAEMON_PORT), handler_cls)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return "Protection ON — Local Privacy Shield Active (:8787)"

    def stop(self) -> None:
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.vault is not None:
            self.vault.close()
            self.vault = None


def create_desktop_shortcut() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Desktop shortcuts apply on Windows."
    bat_target = APP_DIR / "1_Start_CloakVault.bat"
    target = bat_target if bat_target.exists() else Path(__file__).resolve()
    desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop"
    shortcut_path = desktop / "CloakVault Safe Chat.lnk"
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{shortcut_path}'); "
        f"$s.TargetPath = '{target}'; "
        f"$s.WorkingDirectory = '{APP_DIR}'; "
        "$s.Description = 'Start CloakVault Safe Chat'; "
        "$s.IconLocation = 'shell32.dll,47'; "
        "$s.Save()"
    )
    res = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=8)
    if res.returncode == 0 and shortcut_path.exists():
        return True, f"Created Desktop shortcut: {shortcut_path.name}"
    return False, res.stderr.strip() or "Could not create shortcut"


def launch_gui(ext_dir: Path, core_mod) -> int:
    if os.name == "nt":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    import tkinter as tk
    from tkinter import scrolledtext

    ctrl = LocalDaemonController(core_mod)
    init_status = ctrl.start()

    root = tk.Tk()
    root.title("CloakVault Safe Chat")
    root.geometry("720x650")
    root.minsize(640, 580)
    root.configure(bg="#F8FAFC")
    font_ui = "Segoe UI" if os.name == "nt" else "Sans"

    hdr = tk.Frame(root, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=20, pady=14)
    hdr.pack(fill="x", padx=16, pady=(16, 10))
    row0 = tk.Frame(hdr, bg="#FFFFFF")
    row0.pack(fill="x")
    tk.Label(row0, text="CloakVault Safe Chat", font=(font_ui, 15, "bold"), bg="#FFFFFF", fg="#0F172A").pack(side="left")
    tk.Label(row0, text=f"  ● {init_status}  ", font=(font_ui, 9, "bold"), bg="#DCFCE7", fg="#15803D", padx=8, pady=4).pack(side="right")
    tk.Label(
        hdr,
        text="Your real names, phone numbers, Social Security numbers, cards, and keys never leave your PC.",
        font=(font_ui, 9), bg="#FFFFFF", fg="#64748B", anchor="w"
    ).pack(fill="x", pady=(4, 0))

    c1 = tk.Frame(root, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=20, pady=14)
    c1.pack(fill="x", padx=16, pady=(0, 10))
    tk.Label(c1, text="Step 1 — Connect Browser & Chat Safely", font=(font_ui, 11, "bold"), bg="#FFFFFF", fg="#0F172A", anchor="w").pack(fill="x")

    helper_var = tk.StringVar(value=f"Browser extension folder ready: {ext_dir}")
    tk.Label(c1, textvariable=helper_var, font=(font_ui, 9), bg="#FFFFFF", fg="#0369A1", anchor="w", wraplength=650, justify="left").pack(fill="x", pady=(4, 10))

    b1 = tk.Frame(c1, bg="#FFFFFF")
    b1.pack(fill="x", pady=(0, 8))

    def copy_ext() -> None:
        root.clipboard_clear()
        root.clipboard_append(str(ext_dir))
        root.update()
        if os.name == "nt":
            subprocess.Popen(["explorer", str(ext_dir)])
        helper_var.set(
            "Copied folder path! Open Chrome/Edge -> go to chrome://extensions -> turn ON Developer mode -> "
            "click 'Load unpacked' -> press Ctrl+V and click Select Folder."
        )

    def pin_sc() -> None:
        _ok, msg = create_desktop_shortcut()
        helper_var.set(msg)

    tk.Button(
        b1, text="1. Copy Extension Folder & Open Explorer", command=copy_ext,
        font=(font_ui, 9, "bold"), bg="#2563EB", fg="#FFFFFF", activebackground="#1D4ED8",
        activeforeground="#FFFFFF", relief="flat", padx=14, pady=7, cursor="hand2"
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        b1, text="Pin Shortcut to Desktop", command=pin_sc,
        font=(font_ui, 9, "bold"), bg="#F1F5F9", fg="#334155", activebackground="#E2E8F0",
        relief="flat", padx=12, pady=7, cursor="hand2"
    ).pack(side="left")

    b2 = tk.Frame(c1, bg="#FFFFFF")
    b2.pack(fill="x")
    tk.Label(b2, text="Open AI Chat:", font=(font_ui, 9, "bold"), bg="#FFFFFF", fg="#475569").pack(side="left", padx=(0, 8))
    for lbl, url in [("Open ChatGPT", "https://chatgpt.com"), ("Open Claude", "https://claude.ai"), ("Open Gemini", "https://gemini.google.com")]:
        tk.Button(
            b2, text=lbl, command=lambda u=url: webbrowser.open(u),
            font=(font_ui, 9, "bold"), bg="#ECFDF5", fg="#065F46", activebackground="#D1FAE5",
            relief="flat", padx=11, pady=5, cursor="hand2"
        ).pack(side="left", padx=(0, 6))

    c2 = tk.Frame(root, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=20, pady=14)
    c2.pack(fill="both", expand=True, padx=16, pady=(0, 16))
    tk.Label(c2, text="Step 2 — Instant Live Privacy Test", font=(font_ui, 11, "bold"), bg="#FFFFFF", fg="#0F172A", anchor="w").pack(fill="x")

    inp = scrolledtext.ScrolledText(c2, height=4, font=("Consolas" if os.name == "nt" else "Monospace", 9), bg="#F8FAFC", fg="#0F172A", relief="solid", bd=1, padx=8, pady=6)
    inp.pack(fill="x", pady=(8, 8))
    inp.insert(
        "1.0",
        "Patient: Elena Morales | SSN: 482-71-6394 | Phone: (505) 555-0184\n"
        "Email: elena.morales@santafe-clinic.org | Key: sk-proj-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c",
    )

    abar = tk.Frame(c2, bg="#FFFFFF")
    abar.pack(fill="x", pady=(0, 8))

    out = scrolledtext.ScrolledText(c2, height=9, font=("Consolas" if os.name == "nt" else "Monospace", 9), bg="#0F172A", fg="#E2E8F0", relief="flat", padx=10, pady=8)
    out.pack(fill="both", expand=True)

    def run_live() -> None:
        raw = inp.get("1.0", "end").strip()
        out.delete("1.0", "end")
        if not raw:
            return
        try:
            san = post_daemon_json("/v1/sanitize", {"text": raw})
            reh = post_daemon_json("/v1/rehydrate", {"text": san["sanitized_text"]})
            out.insert(
                "end",
                f"[1] WHAT EXTERNAL AI BOTS SEE ({san['receipt']['total_redactions']} private details hidden):\n{san['sanitized_text']}\n\n"
                f"[2] RESTORED BACK ON YOUR SCREEN (exact_match={reh['restored_text'] == raw}):\n{reh['restored_text']}\n",
            )
        except Exception as exc:
            out.insert("end", f"Error: {exc}")

    def run_selftest() -> None:
        out.delete("1.0", "end")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            core_mod.run_self_test()
        out.insert("end", buf.getvalue())

    tk.Button(
        abar, text="Test Scrub & Restore Live", command=run_live,
        font=(font_ui, 9, "bold"), bg="#10B981", fg="#FFFFFF", activebackground="#059669",
        activeforeground="#FFFFFF", relief="flat", padx=14, pady=6, cursor="hand2"
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        abar, text="Run 7-Check Security Self-Test", command=run_selftest,
        font=(font_ui, 9, "bold"), bg="#E2E8F0", fg="#1E293B", activebackground="#CBD5E1",
        relief="flat", padx=12, pady=6, cursor="hand2"
    ).pack(side="left")

    root.after(150, run_live)

    def on_close() -> None:
        ctrl.stop()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.mainloop()
    return 0


def main(argv: list[str]) -> int:
    engine_path, ext_dir = locate_assets()
    ensure_local_master_key()
    core_mod = load_core(engine_path)

    if "--boot-check" in argv:
        import tkinter  # noqa: F401
        print(f"[CloakVault] Ready: engine={engine_path.name} extension={ext_dir}")
        return 0

    if "--headless-test" in argv:
        ctrl = LocalDaemonController(core_mod)
        status = ctrl.start()
        try:
            sample = "Patient: Elena Morales | SSN: 482-71-6394 | Email: elena@clinic.org"
            san = post_daemon_json("/v1/sanitize", {"text": sample})
            reh = post_daemon_json("/v1/rehydrate", {"text": san["sanitized_text"]})
            assert reh["restored_text"] == sample
            print(f"APP_LAUNCHER_TEST=PASS status={status!r}")
        finally:
            ctrl.stop()
        return 0

    return launch_gui(ext_dir, core_mod)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

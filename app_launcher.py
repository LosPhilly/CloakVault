#!/usr/bin/env python3
"""
CloakVault Safe Chat v1.3.5 — Unified Desktop & Standalone .EXE Application
Includes:
- Everyday Browser Privacy Shield (localhost :8787 + Chrome/Edge extension connector)
- Pro Document Shield (Offline secp256k1 ECDSA license activation + local PDF, Word .docx, and CSV scrub & restore)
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
import cloakvault_pro


APP_VERSION = "1.3.5"
APP_DIR = Path(__file__).resolve().parent
DAEMON_HOST = "127.0.0.1"
DAEMON_PORT = 8787
DAEMON_BASE = f"http://{DAEMON_HOST}:{DAEMON_PORT}"
CHROME_STORE_URL = "https://chromewebstore.google.com/detail/cloakvault-safe-chat/dnebepbfmpccnpooephniljchjmgpcjc"
EDGE_STORE_URL = "https://microsoftedge.microsoft.com/addons/detail/ohhppkngmiaakjcnddcfacpdcgaickco"
STOREFRONT_PRICING_URL = "https://cloakvaultshield.com/#pricing"


def get_customer_data_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
        target = base / "CloakVault"
    else:
        target = Path.home() / ".cloakvault"
    target.mkdir(parents=True, exist_ok=True)
    return target


def resolve_runtime_assets() -> tuple[Path, Path | None]:
    """Unpack embedded assets when running inside compiled CloakVault.exe, else use project folder."""
    try:
        import cloakvault_embedded_assets as emb  # type: ignore[import-not-found]

        data_dir = get_customer_data_dir()
        ext_dir = data_dir / "extension"
        ext_dir.mkdir(parents=True, exist_ok=True)
        archive_json = zlib.decompress(base64.b64decode(emb.EMBEDDED_EXTENSION_B64)).decode("utf-8")
        files_map: dict[str, str] = json.loads(archive_json)
        for rel_name, b64_content in files_map.items():
            dest = ext_dir / rel_name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(base64.b64decode(b64_content))

        ico_file = data_dir / "cloakvault.ico"
        ico_file.write_bytes(zlib.decompress(base64.b64decode(emb.EMBEDDED_ICO_B64)))
        return ext_dir, ico_file
    except ImportError:
        pass

    ext_dir_local: Path | None = None
    for d in (APP_DIR, APP_DIR.parent):
        cand = d / "extension"
        if (cand / "manifest.json").is_file():
            ext_dir_local = cand
            break
    if ext_dir_local is None:
        ext_dir_local = get_customer_data_dir() / "extension"
        ext_dir_local.mkdir(parents=True, exist_ok=True)

    ico_local: Path | None = None
    for cand_ico in (APP_DIR / "store_assets" / "cloakvault.ico", APP_DIR / "cloakvault.ico"):
        if cand_ico.is_file():
            ico_local = cand_ico
            break
    return ext_dir_local, ico_local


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
            return json.loads(resp.read().decode("utf-8")).get("status") == "ok"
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
    def __init__(self) -> None:
        self.vault: cloakvault_core.EncryptedVaultStore | None = None
        self.tokenizer: cloakvault_core.CloakTokenizer | None = None
        self.server: http.server.ThreadingHTTPServer | None = None

    def start(self) -> str:
        passphrase = ensure_local_master_key()
        db_path = get_customer_data_dir() / "vault.db"
        self.vault = cloakvault_core.EncryptedVaultStore(db_path=db_path, passphrase=passphrase)
        self.tokenizer = cloakvault_core.CloakTokenizer(self.vault)
        if check_daemon_online():
            return "Protection ON — Connected to Active Shield (:8787)"
        handler_cls = cloakvault_core.make_http_handler(self.tokenizer)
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


def current_shortcut_target() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve()
    exe_cand = APP_DIR / "dist" / "CloakVault.exe"
    bat_cand = APP_DIR / "1_Start_CloakVault.bat"
    if exe_cand.exists():
        return exe_cand.resolve()
    if bat_cand.exists():
        return bat_cand.resolve()
    return Path(__file__).resolve()


def create_windows_shortcut(shortcut_path: Path) -> tuple[bool, str]:
    if os.name != "nt":
        return False, "Windows shortcuts apply on Windows PCs."
    target = current_shortcut_target()
    icon_spec = f"{target},0" if target.suffix.lower() == ".exe" else "shell32.dll,47"
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{shortcut_path}'); "
        f"$s.TargetPath = '{target}'; "
        f"$s.WorkingDirectory = '{target.parent}'; "
        "$s.Description = 'CloakVault Safe Chat & Pro Document Shield'; "
        f"$s.IconLocation = '{icon_spec}'; "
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


def launch_gui(ext_dir: Path, icon_path: Path | None = None) -> int:
    if os.name == "nt":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass

    import tkinter as tk
    from tkinter import filedialog, scrolledtext

    ctrl = LocalDaemonController()
    status_text = ctrl.start()
    assert ctrl.tokenizer is not None

    root = tk.Tk()
    root.title(f"CloakVault Safe Chat v{APP_VERSION}")
    root.geometry("770x760")
    root.minsize(680, 650)
    root.configure(bg="#F8FAFC")
    if icon_path is not None and icon_path.exists():
        try:
            root.iconbitmap(str(icon_path))
        except Exception:
            pass

    font_ui = "Segoe UI" if os.name == "nt" else "Sans"
    lic_state = {"status": cloakvault_pro.load_saved_license(), "editing_key": False}

    # Header Card
    hdr = tk.Frame(root, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=18, pady=11)
    hdr.pack(fill="x", padx=16, pady=(12, 8))

    top_row = tk.Frame(hdr, bg="#FFFFFF")
    top_row.pack(fill="x")

    tk.Label(top_row, text="CloakVault Safe Chat", font=(font_ui, 15, "bold"), bg="#FFFFFF", fg="#0F172A").pack(side="left")
    pro_badge = tk.Label(top_row, text="", font=(font_ui, 9, "bold"), padx=10, pady=4)
    pro_badge.pack(side="right", padx=(6, 0))
    tk.Label(top_row, text=f"  ● {status_text}  ", font=(font_ui, 9, "bold"), bg="#DCFCE7", fg="#15803D", padx=8, pady=4).pack(side="right")
    tk.Label(
        hdr,
        text="Chat safely with any AI. Your real names, numbers, cards, keys, and documents never leave your PC.",
        font=(font_ui, 9),
        bg="#FFFFFF",
        fg="#64748B",
        anchor="w",
    ).pack(fill="x", pady=(3, 0))

    # Pro Document Shield Card (PDF, Word .docx, CSV)
    pro_card = tk.Frame(root, bg="#FFFFFF", highlightbackground="#10B981", highlightthickness=2, padx=18, pady=11)
    pro_card.pack(fill="x", padx=16, pady=(0, 8))

    pro_top = tk.Frame(pro_card, bg="#FFFFFF")
    pro_top.pack(fill="x")
    tk.Label(
        pro_top,
        text="Pro Universal Document Shield — PDF, Word, Excel, PowerPoint, CSV, Email & Logs",
        font=(font_ui, 11, "bold"),
        bg="#FFFFFF",
        fg="#065F46",
    ).pack(side="left")

    pro_msg_var = tk.StringVar(value="")
    tk.Label(
        pro_card,
        textvariable=pro_msg_var,
        font=(font_ui, 9),
        bg="#FFFFFF",
        fg="#334155",
        anchor="w",
        wraplength=700,
        justify="left",
    ).pack(fill="x", pady=(3, 7))

    key_row = tk.Frame(pro_card, bg="#FFFFFF")
    key_entry = tk.Entry(
        key_row,
        font=("Consolas" if os.name == "nt" else "Monospace", 9),
        bg="#F8FAFC",
        fg="#0F172A",
        relief="solid",
        bd=1,
    )
    key_entry.pack(side="left", fill="x", expand=True, padx=(0, 6), ipady=4)

    file_btn_row = tk.Frame(pro_card, bg="#FFFFFF")
    output_box_ref: dict[str, scrolledtext.ScrolledText] = {}

    watch_row = tk.Frame(pro_card, bg="#FFFFFF")
    tk.Label(watch_row, text="Always hide custom words (optional):", font=(font_ui, 8, "bold"), bg="#FFFFFF", fg="#475569").pack(side="left", padx=(0, 6))
    watch_var = tk.StringVar(value=", ".join(cloakvault_pro.load_custom_watchlist()))
    watch_entry = tk.Entry(watch_row, textvariable=watch_var, font=(font_ui, 8), bg="#F8FAFC", fg="#0F172A", relief="solid", bd=1)
    watch_entry.pack(side="left", fill="x", expand=True, padx=(0, 6), ipady=2)

    def on_save_watchlist() -> None:
        saved = cloakvault_pro.save_custom_watchlist(watch_var.get())
        assert ctrl.tokenizer is not None
        ctrl.tokenizer.custom_terms.clear()
        for t in saved:
            ctrl.tokenizer.register_custom_entity(t, category="CUSTOM")
        pro_msg_var.set(f"Saved {len(saved)} custom watchlist term(s). They will always be hidden in every document and chat.")

    tk.Button(
        watch_row, text="Save Words", command=on_save_watchlist,
        font=(font_ui, 8, "bold"), bg="#F1F5F9", fg="#0F172A", activebackground="#E2E8F0",
        relief="flat", padx=8, pady=2, cursor="hand2",
    ).pack(side="right")

    def refresh_license_ui() -> None:
        st = lic_state["status"]
        if st.valid and not lic_state["editing_key"]:
            pro_badge.configure(text=f"★ PRO ACTIVE ({st.tier})", bg="#FEF3C7", fg="#92400E")
            pro_msg_var.set(
                f"Licensed to {st.email} (valid through {st.expires}). Scrub any PDF, Word, Excel, PowerPoint, CSV, Email, RTF, or config/log file locally:"
            )
            key_row.pack_forget()
            file_btn_row.pack(fill="x", pady=(0, 6))
            watch_row.pack(fill="x")
        else:
            if st.reason.startswith("LICENSE_EXPIRED"):
                pro_badge.configure(text="KEY EXPIRED", bg="#FEF2F2", fg="#B91C1C")
                pro_msg_var.set(
                    f"Monthly Pro key expired ({st.expires}). Paste your renewed CVPRO-... key from your email (or click Get Pro Key) and click Activate:"
                )
            else:
                pro_badge.configure(text="FREE EDITION", bg="#F1F5F9", fg="#475569")
                pro_msg_var.set(
                    "Paste your offline CVPRO-... license key below to unlock universal PDF, Office (.docx/.xlsx/.pptx), CSV, Email, and log file scrubbing:"
                )
            file_btn_row.pack_forget()
            watch_row.pack_forget()
            key_row.pack(fill="x")

    def on_paste_key() -> None:
        try:
            clip = root.clipboard_get().strip()
            if clip:
                key_entry.delete(0, "end")
                key_entry.insert(0, clip)
        except Exception:
            pass

    def on_activate_key() -> None:
        entered = key_entry.get().strip()
        st = cloakvault_pro.activate_and_save_license(entered)
        lic_state["status"] = st
        if st.valid:
            lic_state["editing_key"] = False
            refresh_license_ui()
        else:
            pro_msg_var.set(f"Key check failed ({st.reason}). Copy your full CVPRO-... license key and click Paste -> Activate.")

    def on_change_key() -> None:
        lic_state["editing_key"] = True
        refresh_license_ui()

    tk.Button(
        key_row,
        text="Activate Pro Key",
        command=on_activate_key,
        font=(font_ui, 9, "bold"),
        bg="#059669",
        fg="#FFFFFF",
        activebackground="#047857",
        activeforeground="#FFFFFF",
        relief="flat",
        padx=13,
        pady=5,
        cursor="hand2",
    ).pack(side="right")

    tk.Button(
        key_row,
        text="Paste",
        command=on_paste_key,
        font=(font_ui, 9, "bold"),
        bg="#E2E8F0",
        fg="#1E293B",
        activebackground="#CBD5E1",
        relief="flat",
        padx=10,
        pady=5,
        cursor="hand2",
    ).pack(side="right", padx=(0, 6))

    tk.Button(
        key_row,
        text="Get Pro Key",
        command=lambda: webbrowser.open(STOREFRONT_PRICING_URL),
        font=(font_ui, 9, "bold"),
        bg="#EFF6FF",
        fg="#1D4ED8",
        activebackground="#DBEAFE",
        relief="flat",
        padx=10,
        pady=5,
        cursor="hand2",
    ).pack(side="right", padx=(0, 6))

    def run_file_dialog(mode: str) -> None:
        lic_state["status"] = cloakvault_pro.load_saved_license()
        if not lic_state["status"].valid:
            refresh_license_ui()
            return
        title = "Select PDF, Word, or CSV File to Make Safe for AI" if mode == "sanitize" else "Select AI File to Restore Real Info"
        chosen = filedialog.askopenfilename(
            title=title,
            filetypes=[
                ("All Supported Documents", cloakvault_pro.SUPPORTED_EXTENSIONS_DIALOG),
                ("PDF Documents & Forms", "*.pdf"),
                ("Office (Word, Excel, PowerPoint)", "*.docx *.docm *.xlsx *.xlsm *.pptx *.pptm *.odt *.ods *.odp *.rtf"),
                ("Spreadsheets & Data (CSV, JSON, YAML)", "*.csv *.tsv *.xlsx *.ods *.json *.jsonl *.yaml *.yml"),
                ("Emails, Contacts & Web", "*.eml *.ics *.vcf *.html *.htm *.xml"),
                ("Configs, Code & Logs", "*.env *.ini *.toml *.log *.md *.txt"),
                ("All Files", "*.*"),
            ],
        )
        if not chosen:
            return
        assert ctrl.tokenizer is not None
        try:
            res = cloakvault_pro.scrub_or_restore_document(chosen, ctrl.tokenizer, mode=mode)
            verb = "Hid" if mode == "sanitize" else "Restored"
            pro_msg_var.set(f"{verb} {res.total_changes} private items -> Saved: {res.output_path}")
            if "box" in output_box_ref:
                box = output_box_ref["box"]
                box.delete("1.0", "end")
                lines = [
                    f"[PRO DOCUMENT {mode.upper()} COMPLETE]",
                    f"  Input File   : {res.input_path}",
                    f"  Output File  : {res.output_path}",
                ]
                if res.companion_text_path:
                    lines.append(f"  AI Text Copy : {res.companion_text_path}")
                lines.append(f"  Sections     : {res.pages_or_sections}")
                lines.append(f"  Items Swapped: {res.total_changes} {json.dumps(res.entity_counts)}")
                box.insert("end", "\n".join(lines) + "\n")
            if os.name == "nt":
                subprocess.Popen(["explorer", "/select,", res.output_path])
        except Exception as exc:
            pro_msg_var.set(f"Document processing error: {exc}")

    tk.Button(
        file_btn_row,
        text="Scrub Any File (PDF, Office, CSV, Email)...",
        command=lambda: run_file_dialog("sanitize"),
        font=(font_ui, 9, "bold"),
        bg="#059669",
        fg="#FFFFFF",
        activebackground="#047857",
        activeforeground="#FFFFFF",
        relief="flat",
        padx=14,
        pady=6,
        cursor="hand2",
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        file_btn_row,
        text="Restore Real Info into AI File...",
        command=lambda: run_file_dialog("rehydrate"),
        font=(font_ui, 9, "bold"),
        bg="#EFF6FF",
        fg="#1D4ED8",
        activebackground="#DBEAFE",
        relief="flat",
        padx=14,
        pady=6,
        cursor="hand2",
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        file_btn_row,
        text="Change Key",
        command=on_change_key,
        font=(font_ui, 8),
        bg="#F1F5F9",
        fg="#475569",
        activebackground="#E2E8F0",
        relief="flat",
        padx=9,
        pady=6,
        cursor="hand2",
    ).pack(side="right")

    refresh_license_ui()

    # Card 1: Setup & Browser Launch Card
    card1 = tk.Frame(root, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=18, pady=10)
    card1.pack(fill="x", padx=16, pady=(0, 8))

    tk.Label(card1, text="1. Connect Browser & Chat Safely", font=(font_ui, 10, "bold"), bg="#FFFFFF", fg="#0F172A", anchor="w").pack(fill="x")

    tip_var = tk.StringVar(value=f"Browser extension ready at: {ext_dir}")
    tk.Label(card1, textvariable=tip_var, font=(font_ui, 8), bg="#FFFFFF", fg="#0369A1", anchor="w", wraplength=700, justify="left").pack(fill="x", pady=(2, 7))

    row_a = tk.Frame(card1, bg="#FFFFFF")
    row_a.pack(fill="x", pady=(0, 6))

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
        _ok, msg = create_windows_shortcut(desktop)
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
        activeforeground="#FFFFFF", relief="flat", padx=12, pady=5, cursor="hand2",
    ).pack(side="left", padx=(0, 6))

    tk.Button(
        row_a, text="Chrome Web Store", command=lambda: webbrowser.open(CHROME_STORE_URL),
        font=(font_ui, 9, "bold"), bg="#EFF6FF", fg="#1D4ED8", activebackground="#DBEAFE",
        relief="flat", padx=10, pady=5, cursor="hand2",
    ).pack(side="left", padx=(0, 6))

    tk.Button(
        row_a, text="Edge Add-ons", command=lambda: webbrowser.open(EDGE_STORE_URL),
        font=(font_ui, 9, "bold"), bg="#ECFDF5", fg="#065F46", activebackground="#D1FAE5",
        relief="flat", padx=10, pady=5, cursor="hand2",
    ).pack(side="left", padx=(0, 6))

    tk.Button(
        row_a, text="Pin to Desktop", command=pin_desktop,
        font=(font_ui, 9, "bold"), bg="#F1F5F9", fg="#334155", activebackground="#E2E8F0",
        relief="flat", padx=10, pady=5, cursor="hand2",
    ).pack(side="left", padx=(0, 6))

    tk.Button(
        row_a, textvariable=autostart_btn_text, command=toggle_autostart,
        font=(font_ui, 8), bg="#F1F5F9", fg="#334155", activebackground="#E2E8F0",
        relief="flat", padx=9, pady=5, cursor="hand2",
    ).pack(side="left")

    row_b = tk.Frame(card1, bg="#FFFFFF")
    row_b.pack(fill="x")
    tk.Label(row_b, text="Open AI Chat:", font=(font_ui, 9, "bold"), bg="#FFFFFF", fg="#475569").pack(side="left", padx=(0, 8))
    for lbl, url in [("ChatGPT", "https://chatgpt.com"), ("Claude", "https://claude.ai"), ("Gemini", "https://gemini.google.com"), ("Copilot", "https://copilot.microsoft.com"), ("Perplexity", "https://www.perplexity.ai"), ("DeepSeek", "https://chat.deepseek.com"), ("Grok", "https://grok.com")]:
        tk.Button(
            row_b, text=lbl, command=lambda u=url: webbrowser.open(u),
            font=(font_ui, 9, "bold"), bg="#ECFDF5", fg="#065F46", activebackground="#D1FAE5",
            relief="flat", padx=11, pady=4, cursor="hand2",
        ).pack(side="left", padx=(0, 6))

    # Card 2: Instant Live Test Card
    card2 = tk.Frame(root, bg="#FFFFFF", highlightbackground="#E2E8F0", highlightthickness=1, padx=18, pady=10)
    card2.pack(fill="both", expand=True, padx=16, pady=(0, 12))

    tk.Label(card2, text="2. Instant Privacy Check", font=(font_ui, 10, "bold"), bg="#FFFFFF", fg="#0F172A", anchor="w").pack(fill="x")

    inp = scrolledtext.ScrolledText(
        card2, height=3, font=("Consolas" if os.name == "nt" else "Monospace", 9),
        bg="#F8FAFC", fg="#0F172A", relief="solid", bd=1, padx=8, pady=5,
    )
    inp.pack(fill="x", pady=(5, 5))
    inp.insert(
        "1.0",
        "Patient: Elena Morales | SSN: 482-71-6394 | Phone: (505) 555-0184\n"
        "Email: elena.morales@santafe-clinic.org | Key: sk-proj-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c",
    )

    btn_bar = tk.Frame(card2, bg="#FFFFFF")
    btn_bar.pack(fill="x", pady=(0, 5))

    out = scrolledtext.ScrolledText(
        card2, height=7, font=("Consolas" if os.name == "nt" else "Monospace", 9),
        bg="#0F172A", fg="#E2E8F0", relief="flat", padx=10, pady=8,
    )
    out.pack(fill="both", expand=True)
    output_box_ref["box"] = out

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
                f"[SENT TO AI BOT — {san['receipt']['total_redactions']} private items hidden]:\n{san['sanitized_text']}\n\n"
                f"[RESTORED ON YOUR PC — exact_match={reh['restored_text'] == raw}]:\n{reh['restored_text']}\n",
            )
        except Exception as exc:
            out.insert("end", f"Local service check error: {exc}")

    def run_inprocess_selftest() -> None:
        out.delete("1.0", "end")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            cloakvault_core.run_self_test()
        out.insert("end", buf.getvalue())

    tk.Button(
        btn_bar, text="Test Scrub & Restore", command=test_live,
        font=(font_ui, 9, "bold"), bg="#10B981", fg="#FFFFFF", activebackground="#059669",
        activeforeground="#FFFFFF", relief="flat", padx=13, pady=5, cursor="hand2",
    ).pack(side="left", padx=(0, 8))

    tk.Button(
        btn_bar, text="Run 7-Check Security Self-Test", command=run_inprocess_selftest,
        font=(font_ui, 9, "bold"), bg="#E2E8F0", fg="#1E293B", activebackground="#CBD5E1",
        relief="flat", padx=12, pady=5, cursor="hand2",
    ).pack(side="left")

    root.after(150, test_live)

    def on_quit() -> None:
        ctrl.stop()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_quit)
    root.mainloop()
    return 0


def main(argv: list[str]) -> int:
    ext_dir, icon_path = resolve_runtime_assets()
    ensure_local_master_key()

    if "--boot-check" in argv:
        import tkinter  # noqa: F401
        print(f"[CloakVault Pro v{APP_VERSION}] Boot check OK")
        return 0

    if "--headless-test" in argv:
        ctrl = LocalDaemonController()
        status = ctrl.start()
        try:
            sample = "Patient: Elena Morales | SSN: 482-71-6394 | Email: elena@clinic.org"
            san = post_daemon_json("/v1/sanitize", {"text": sample})
            reh = post_daemon_json("/v1/rehydrate", {"text": san["sanitized_text"]})
            assert "Elena Morales" not in san["sanitized_text"]
            assert reh["restored_text"] == sample
            assert (ext_dir / "manifest.json").exists()
            demo_key = (
                "CVPRO-eyJlbWFpbCI6ImRlbW8tcHJvQGNsb2FrdmF1bHQubG9jYWwiLCJleHAiOiIyMDI3LTEyLTMxIiwia2lkIjoiY3Ytc2VjcDI1NmsxLXYxIiwic2VhdHMiOjEsInRpZXIiOiJQRVJTT05BTF9QUk8iLCJ2IjoxfQ."
                "BKCVvuZiNGD_6pS9dKf3eL8J-LI3377gI7IqNdfDLCNxykvtOdyOfmnX5ZWF8d0Hw1Hi6RMdsD2Gmvcw-H2Dmg"
            )
            lic = cloakvault_pro.verify_pro_license_key(demo_key, today_iso="2026-12-18")
            assert lic.valid and lic.tier == "PERSONAL_PRO"
            print(f"UNIFIED_PRO_SMOKE=PASS version={APP_VERSION} status={status!r} pro_ecdsa={lic.valid} ext={ext_dir}")
        finally:
            ctrl.stop()
        return 0

    if argv and argv[0] in {"--self-test", "sanitize", "rehydrate", "serve", "mcp-wrap"}:
        return cloakvault_core.main(argv)

    return launch_gui(ext_dir, icon_path=icon_path)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

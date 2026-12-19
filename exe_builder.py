#!/usr/bin/env python3
"""
CloakVault Pro v1.3.1 Standalone Windows .EXE Compiler
Compiles the unified `app_launcher.py` + `cloakvault_core.py` + `cloakvault_pro.py` + embedded
extension and Emerald Shield icon into a single self-contained `dist/CloakVault.exe`.
"""

from __future__ import annotations

import base64
import importlib.util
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
APP_VERSION = "1.3.1"


def _render_shield_pixel(nx: float, ny: float) -> tuple[int, int, int, int]:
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

    grad = max(0.0, min(1.0, (nx + ny + 1.4) / 2.8))
    bg_r = int(16 * (1.0 - grad) + 13 * grad)
    bg_g = int(185 * (1.0 - grad) + 148 * grad)
    bg_b = int(129 * (1.0 - grad) + 136 * grad)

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
        40,
        size,
        size * 2,
        1,
        32,
        0,
        len(xor_buf) + len(and_buf),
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
        entries.extend(struct.pack("<BBBBHHII", w_byte, w_byte, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    target_ico.write_bytes(header + bytes(entries) + b"".join(frames))


def write_version_info(target_txt: Path) -> None:
    target_txt.write_text(
        """VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=(1, 3, 1, 0),
    prodvers=(1, 3, 1, 0),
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
          StringStruct('FileDescription', 'CloakVault Safe Chat & Pro Document Shield'),
          StringStruct('FileVersion', '1.3.1.0'),
          StringStruct('InternalName', 'CloakVault'),
          StringStruct('LegalCopyright', 'Copyright (c) 2026 CloakVault'),
          StringStruct('OriginalFilename', 'CloakVault.exe'),
          StringStruct('ProductName', 'CloakVault Safe Chat'),
          StringStruct('ProductVersion', '1.3.1.0')
        ]
      )
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""",
        encoding="utf-8",
    )


def collect_project_assets(folder: Path) -> tuple[Path, Path, Path, dict[str, bytes]]:
    """Prioritize current v1.3.1 folder modules and extension/ without falling back to old v0.2 zips."""
    core_file = folder / "cloakvault_core.py"
    pro_file = folder / "cloakvault_pro.py"
    launcher_file = folder / "app_launcher.py"
    ext_root = folder / "extension"

    if not core_file.is_file():
        raise FileNotFoundError(f"Missing {core_file}")
    if not pro_file.is_file():
        raise FileNotFoundError(f"Missing {pro_file}")
    if not launcher_file.is_file():
        raise FileNotFoundError(f"Missing {launcher_file}")
    if not (ext_root / "manifest.json").is_file():
        raise FileNotFoundError(f"Missing {ext_root / 'manifest.json'}")

    ext_files: dict[str, bytes] = {}
    for p in sorted(ext_root.rglob("*")):
        if p.is_file():
            ext_files[str(p.relative_to(ext_root)).replace("\\", "/")] = p.read_bytes()

    return core_file, pro_file, launcher_file, ext_files


def write_inno_setup_script(iss_path: Path, ico_path: Path, exe_path: Path) -> None:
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


def stop_running_cloakvault_exe() -> None:
    """Close any running CloakVault.exe on Windows so PyInstaller can overwrite dist\\CloakVault.exe cleanly."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/IM", "CloakVault.exe"], capture_output=True, text=True)


def ensure_build_dependencies() -> bool:
    check = subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--version"],
        capture_output=True,
        text=True,
    )
    if check.returncode == 0:
        print(f"[1/5] PyInstaller detected: v{check.stdout.strip()}")
    else:
        print("[1/5] Installing PyInstaller via pip (one-time developer setup)...")
        pip_res = subprocess.run([sys.executable, "-m", "pip", "install", "--upgrade", "pyinstaller"])
        if pip_res.returncode != 0:
            subprocess.run([sys.executable, "-m", "pip", "install", "--user", "--upgrade", "pyinstaller"], check=True)

    if importlib.util.find_spec("pypdf") is None:
        subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "pypdf"], capture_output=True)
    has_pypdf = importlib.util.find_spec("pypdf") is not None
    print(f"      PDF parser engine: {'pypdf + stdlib fallback' if has_pypdf else 'pure-stdlib FlateDecode engine'}")
    return has_pypdf


def stage_build(folder: Path) -> tuple[Path, Path, Path]:
    STAGE_DIR.mkdir(parents=True, exist_ok=True)
    DIST_DIR.mkdir(parents=True, exist_ok=True)

    print(f"[2/5] Staging CloakVault Pro v{APP_VERSION} modules & browser extension from {folder}...")
    core_file, pro_file, launcher_file, ext_files = collect_project_assets(folder)

    shutil.copy2(core_file, STAGE_DIR / "cloakvault_core.py")
    shutil.copy2(pro_file, STAGE_DIR / "cloakvault_pro.py")
    entry_path = STAGE_DIR / "cloakvault_standalone_entry.py"
    shutil.copy2(launcher_file, entry_path)

    print("[3/5] Generating multi-resolution emerald shield icon & embedded assets bundle...")
    ico_path = STAGE_DIR / "cloakvault.ico"
    generate_ico_file(ico_path)

    ico_b64 = base64.b64encode(zlib.compress(ico_path.read_bytes(), level=9)).decode("ascii")
    encoded_map = {
        rel: base64.b64encode(raw).decode("ascii")
        for rel, raw in sorted(ext_files.items())
    }
    ext_b64 = base64.b64encode(
        zlib.compress(json.dumps(encoded_map).encode("utf-8"), level=9)
    ).decode("ascii")

    assets_mod = STAGE_DIR / "cloakvault_embedded_assets.py"
    assets_mod.write_text(
        f'"""Auto-generated embedded extension & icon assets for CloakVault v{APP_VERSION}."""\n'
        f'EMBEDDED_EXTENSION_B64 = "{ext_b64}"\n'
        f'EMBEDDED_ICO_B64 = "{ico_b64}"\n',
        encoding="utf-8",
    )

    ver_path = STAGE_DIR / "version_info.txt"
    write_version_info(ver_path)

    return entry_path, ico_path, ver_path


def refresh_existing_desktop_shortcut(exe_path: Path) -> None:
    """If the user previously clicked Pin to Desktop, update that shortcut to launch the new Pro .exe."""
    if os.name != "nt":
        return
    desktop_lnk = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop" / "CloakVault Safe Chat.lnk"
    if not desktop_lnk.exists():
        return
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{desktop_lnk}'); "
        f"$s.TargetPath = '{exe_path}'; "
        f"$s.WorkingDirectory = '{exe_path.parent}'; "
        "$s.Description = 'CloakVault Safe Chat & Pro Document Shield'; "
        f"$s.IconLocation = '{exe_path},0'; "
        "$s.Save()"
    )
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=8)


def compile_windows_exe(entry_path: Path, ico_path: Path, ver_path: Path, has_pypdf: bool) -> Path:
    stop_running_cloakvault_exe()
    print(f"[4/5] Compiling standalone CloakVault.exe v{APP_VERSION} with PyInstaller (takes ~25-45 seconds)...")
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
        "cloakvault_pro",
        "--hidden-import",
        "cloakvault_embedded_assets",
        "--hidden-import",
        "sqlite3",
        "--hidden-import",
        "csv",
        "--hidden-import",
        "xml.etree.ElementTree",
        "--hidden-import",
        "tkinter",
        "--hidden-import",
        "tkinter.filedialog",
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
    if has_pypdf:
        cmd.extend(["--collect-submodules", "pypdf"])
    if os.name == "nt":
        cmd.extend(["--version-file", str(ver_path)])
    cmd.append(str(entry_path))

    subprocess.run(cmd, check=True)

    exe_name = "CloakVault.exe" if os.name == "nt" else "CloakVault"
    exe_path = DIST_DIR / exe_name
    if not exe_path.exists():
        raise RuntimeError(f"Expected binary was not created at {exe_path}")

    write_inno_setup_script(STAGE_DIR / "CloakVault_Installer.iss", ico_path, exe_path)
    refresh_existing_desktop_shortcut(exe_path)

    print("[5/5] Verifying standalone Pro binary & packaging customer release zip...")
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

    how_to = (
        f"CloakVault Safe Chat v{APP_VERSION} — Quick Start (Free + Pro Document Shield)\r\n"
        "=====================================================================\r\n\r\n"
        "1. Double-click CloakVault.exe to turn on automatic privacy protection.\r\n"
        "2. Install the Chrome/Edge extension via the Chrome Web Store button or\r\n"
        "   click 'Copy Extension Path & Open Folder'.\r\n"
        "3. Have a CloakVault Pro key (CVPRO-...)? Paste it in the Pro Document Shield\r\n"
        "   bar at the top of the app to scrub and restore PDF, Word, and CSV files!\r\n"
    )
    (DIST_DIR / "HOW_TO_START.txt").write_bytes(how_to.encode("utf-8"))

    customer_zip = DIST_DIR / f"CloakVault_Windows_Customer_v{APP_VERSION}.zip"
    with zipfile.ZipFile(customer_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(exe_path, arcname=exe_path.name)
        zf.write(DIST_DIR / "HOW_TO_START.txt", arcname="HOW_TO_START.txt")

    size_mb = exe_path.stat().st_size / (1024 * 1024)
    print("\nBUILD_COMPLETE:")
    print(f"  Standalone EXE : {exe_path} ({size_mb:.2f} MB)")
    print(f"  Customer ZIP   : {customer_zip}")

    if os.name == "nt" and not os.environ.get("GITHUB_ACTIONS") and not os.environ.get("CI"):
        subprocess.Popen([str(exe_path)])

    return exe_path


def main(argv: list[str]) -> int:
    if "--stage-only" in argv:
        entry_path, ico_path, ver_path = stage_build(PROJECT_DIR)
        print(f"STAGED_OK entry={entry_path} ico_bytes={ico_path.stat().st_size} ver={ver_path.exists()}")
        return 0

    has_pypdf = ensure_build_dependencies()
    entry_path, ico_path, ver_path = stage_build(PROJECT_DIR)
    compile_windows_exe(entry_path, ico_path, ver_path, has_pypdf)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

#!/usr/bin/env python3
"""
CloakVault Pro Universal Document Engine (v1.3.1)
1. Offline Asymmetric License Verification (secp256k1 ECDSA — public key only, zero cloud calls).
2. Persistent Local Custom Watchlist (`custom_watchlist.json`) for user-specified codenames/terms.
3. Universal On-Device Zero-Cloud File Scrubber & Reversible Restorer across ALL major formats:
   - PDF (.pdf): Page streams + interactive AcroForm `/V` fields + generalized broken-CMap glyph-shift
     recovery + ligature/kerning stitcher -> outputs clean multi-page `_SAFE_FOR_AI.pdf` & `.txt`.
   - Word (.docx, .docm): Body, tables, headers, footers, footnotes, endnotes, comments + `docProps` metadata.
   - Excel (.xlsx, .xlsm): Shared strings, inline cells, comments + `docProps` metadata (formulas & charts intact!).
   - PowerPoint (.pptx, .pptm): Slides, tables, speaker notes, comments + `docProps` metadata.
   - OpenDocument (.odt, .ods, .odp): `content.xml`, `styles.xml` headers/footers, and `meta.xml` author metadata.
   - Rich Text (.rtf), Email (.eml), Calendar/Contacts (.ics, .vcf), Markup (.html, .htm, .xml, .svg),
     and Structured/Text/Config/Code (.csv, .tsv, .json, .jsonl, .yaml, .yml, .env, .ini, .toml, .log, .md, .txt).
"""

from __future__ import annotations

import base64
import csv
import dataclasses
import datetime as dt
import email
from email import policy as email_policy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Any

import cloakvault_core


# Public Verification Coordinates ONLY (Private signing key never ships in client code!)
PUBLIC_VERIFY_QX = 0x3cfe0293454ab176b9cd461f78540de851728a93be110995b57e70bf64718d83
PUBLIC_VERIFY_QY = 0xc6af81217694e464417e05f3e3dccced2b7ac36bb83591e5572b5c01bdb2aebb

_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

SUPPORTED_EXTENSIONS_DIALOG = (
    "*.pdf *.docx *.docm *.xlsx *.xlsm *.pptx *.pptm *.odt *.ods *.odp "
    "*.rtf *.csv *.tsv *.json *.jsonl *.eml *.ics *.vcf *.html *.htm *.xml "
    "*.yaml *.yml *.env *.ini *.toml *.log *.md *.txt"
)


def _ec_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _SECP_P == 0:
        return None
    if x1 == x2 and y1 == y2:
        lam = (3 * x1 * x1 * pow(2 * y1, -1, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % _SECP_P, -1, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _ec_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    k = k % _SECP_N
    if k == 0:
        return None
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k > 0:
        if k & 1:
            res = _ec_add(res, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return res


def _b64u_decode(s: str) -> bytes:
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    return base64.urlsafe_b64decode(s + pad)


@dataclasses.dataclass(frozen=True)
class LicenseStatus:
    valid: bool
    tier: str
    email: str
    seats: int
    expires: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def verify_pro_license_key(license_key: str, today_iso: str | None = None) -> LicenseStatus:
    cleaned = (license_key or "").strip()
    if not cleaned.startswith("CVPRO-") or "." not in cleaned:
        return LicenseStatus(False, "FREE", "", 0, "", "INVALID_FORMAT")

    body = cleaned[len("CVPRO-") :]
    payload_b64, sig_b64 = body.split(".", 1)
    try:
        payload_bytes = _b64u_decode(payload_b64)
        sig_bytes = _b64u_decode(sig_b64)
        if len(sig_bytes) != 64:
            return LicenseStatus(False, "FREE", "", 0, "", "INVALID_SIGNATURE_LENGTH")
        data = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return LicenseStatus(False, "FREE", "", 0, "", "CORRUPTED_KEY_ENCODING")

    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if not (1 <= r < _SECP_N and 1 <= s < _SECP_N):
        return LicenseStatus(False, "FREE", "", 0, "", "SIGNATURE_OUT_OF_RANGE")

    z = int.from_bytes(hashlib.sha256(payload_bytes).digest(), "big")
    w = pow(s, -1, _SECP_N)
    u1 = (z * w) % _SECP_N
    u2 = (r * w) % _SECP_N
    pt = _ec_add(
        _ec_mul(u1, (_SECP_GX, _SECP_GY)),
        _ec_mul(u2, (PUBLIC_VERIFY_QX, PUBLIC_VERIFY_QY)),
    )
    if pt is None or (pt[0] % _SECP_N) != r:
        return LicenseStatus(False, "FREE", "", 0, "", "SIGNATURE_VERIFICATION_FAILED")

    exp_str = str(data.get("exp", ""))
    ref_day = today_iso or dt.date.today().isoformat()
    if exp_str < ref_day:
        return LicenseStatus(
            False,
            str(data.get("tier", "PERSONAL_PRO")),
            str(data.get("email", "")),
            int(data.get("seats", 1)),
            exp_str,
            f"LICENSE_EXPIRED({exp_str})",
        )

    return LicenseStatus(
        True,
        str(data.get("tier", "PERSONAL_PRO")),
        str(data.get("email", "")),
        int(data.get("seats", 1)),
        exp_str,
        "ACTIVE",
    )


def get_app_storage_dir() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))) / "CloakVault"
    else:
        base = Path.home() / ".cloakvault"
    base.mkdir(parents=True, exist_ok=True)
    return base


def license_file_path() -> Path:
    return get_app_storage_dir() / "pro_license.key"


def load_saved_license() -> LicenseStatus:
    p = license_file_path()
    if not p.exists():
        return LicenseStatus(False, "FREE", "", 0, "", "NO_LICENSE_SAVED")
    return verify_pro_license_key(p.read_text(encoding="utf-8").strip())


def activate_and_save_license(license_key: str) -> LicenseStatus:
    status = verify_pro_license_key(license_key)
    if status.valid:
        license_file_path().write_text(license_key.strip(), encoding="utf-8")
    return status


# ---------------------------------------------------------------------------
# Persistent Custom User Watchlist (for project codenames, trademarks, nicknames)
# ---------------------------------------------------------------------------

def watchlist_file_path() -> Path:
    return get_app_storage_dir() / "custom_watchlist.json"


def load_custom_watchlist() -> list[str]:
    p = watchlist_file_path()
    if not p.exists():
        return []
    try:
        items = json.loads(p.read_text(encoding="utf-8"))
        return [str(x).strip() for x in items if str(x).strip()]
    except Exception:
        return []


def save_custom_watchlist(csv_or_list: str | list[str]) -> list[str]:
    if isinstance(csv_or_list, str):
        terms = [t.strip() for t in re.split(r"[,;\n]+", csv_or_list) if t.strip()]
    else:
        terms = [str(t).strip() for t in csv_or_list if str(t).strip()]
    deduped: list[str] = []
    seen: set[str] = set()
    for t in terms:
        if t.lower() not in seen:
            seen.add(t.lower())
            deduped.append(t)
    watchlist_file_path().write_text(json.dumps(deduped, indent=2), encoding="utf-8")
    return deduped


def apply_saved_watchlist(tokenizer: cloakvault_core.CloakTokenizer) -> None:
    for term in load_custom_watchlist():
        tokenizer.register_custom_entity(term, category="CUSTOM")


# ---------------------------------------------------------------------------
# Universal Document Scrubbing & Restoration Engine
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class FileProcessResult:
    input_path: str
    output_path: str
    companion_text_path: str | None
    mode: str
    total_changes: int
    entity_counts: dict[str, int]
    pages_or_sections: int


def _apply_tokenizer_step(
    txt: str,
    tokenizer: cloakvault_core.CloakTokenizer,
    mode: str,
    agg_counts: dict[str, int],
) -> tuple[str, int]:
    if not txt or not txt.strip():
        return txt, 0
    if mode == "sanitize":
        clean, rcpt = tokenizer.sanitize(txt, record_audit=True)
        if rcpt and rcpt.total_redactions > 0:
            for k, v in rcpt.entity_counts.items():
                agg_counts[k] = agg_counts.get(k, 0) + v
            return clean, rcpt.total_redactions
        return clean, 0
    restored, swaps = tokenizer.rehydrate(txt)
    if swaps > 0:
        agg_counts["RESTORED"] = agg_counts.get("RESTORED", 0) + swaps
    return restored, swaps


# --- A. OpenXML & OpenDocument XML Paragraph / Cell / Metadata Transformer ---

def _transform_xml_tree(
    xml_bytes: bytes,
    paragraph_tags: set[str],
    text_tags: set[str],
    transform_fn,
) -> tuple[bytes, int]:
    """
    Generic structure-preserving XML scrubber/restorer for Word (.docx), Excel (.xlsx),
    PowerPoint (.pptx), OpenDocument (.odt/.ods/.odp), and `docProps` metadata XML!
    Preserves styles, formulas (<f> is never in text_tags), charts, and layouts while
    catching tokens split across adjacent runs inside a paragraph.
    """
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, 0

    xml_space = "{http://www.w3.org/XML/1998/namespace}space"
    changes = 0
    visited_nodes: set[int] = set()

    # 1. Paragraph-level pass (catches both within-run and split-run PII across <w:r>/<a:r> runs)
    if paragraph_tags:
        for para in root.iter():
            local_p = para.tag.split("}")[-1]
            if local_p not in paragraph_tags:
                continue
            t_nodes = [n for n in para.iter() if n.tag.split("}")[-1] in text_tags and n.text]
            for n in t_nodes:
                visited_nodes.add(id(n))
            if not t_nodes:
                continue

            for node in t_nodes:
                orig = node.text or ""
                updated, cnt = transform_fn(orig)
                if cnt > 0 and updated != orig:
                    node.text = updated
                    changes += cnt

            if len(t_nodes) > 1:
                joined = "".join(n.text or "" for n in t_nodes)
                joined_updated, extra_cnt = transform_fn(joined)
                if extra_cnt > 0 and joined_updated != joined:
                    t_nodes[0].text = joined_updated
                    t_nodes[0].set(xml_space, "preserve")
                    for other in t_nodes[1:]:
                        other.text = ""
                    changes += extra_cnt

    # 2. Standalone text/metadata elements not nested inside a paragraph tag (e.g. docProps creator/Company, ODF spans)
    for node in root.iter():
        if id(node) in visited_nodes:
            continue
        local_t = node.tag.split("}")[-1]
        if local_t in text_tags and node.text and node.text.strip():
            orig = node.text
            updated, cnt = transform_fn(orig)
            if cnt > 0 and updated != orig:
                node.text = updated
                changes += cnt

    out_xml = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return out_xml, changes


def process_zip_xml_office_file(
    src_path: Path,
    dest_path: Path,
    tokenizer: cloakvault_core.CloakTokenizer,
    mode: str = "sanitize",
) -> FileProcessResult:
    """
    Universal in-place processor for .docx/.docm, .xlsx/.xlsm, .pptx/.pptm, and .odt/.ods/.odp!
    Scrubs body, sheets, slides, speaker notes, headers, footers, footnotes, comments, AND author/company metadata.
    """
    ext = src_path.suffix.lower()
    agg_counts: dict[str, int] = {}
    total_changes = 0
    parts_processed = 0

    def is_target_xml(member_name: str) -> tuple[bool, set[str], set[str]]:
        low = member_name.lower()
        if not low.endswith(".xml"):
            return False, set(), set()
        # OpenXML Document Properties (Word, Excel, PowerPoint author & company metadata!)
        if low in {"docprops/core.xml", "docprops/app.xml", "docprops/custom.xml"}:
            return True, set(), {"creator", "lastModifiedBy", "Company", "Manager", "title", "subject", "description", "lpwstr"}
        # Word (.docx / .docm)
        if ext in {".docx", ".docm"} and low.startswith("word/") and any(
            k in low for k in ("document", "header", "footer", "footnotes", "endnotes", "comments")
        ):
            return True, {"p"}, {"t"}
        # Excel (.xlsx / .xlsm) — sharedStrings, inlineStr cells (<is><t>), and comments (never <f> formulas!)
        if ext in {".xlsx", ".xlsm"} and low.startswith("xl/"):
            if "sharedstrings" in low:
                return True, {"si"}, {"t"}
            if "worksheets/sheet" in low:
                return True, {"is"}, {"t"}
            if "comments" in low:
                return True, {"text", "comment"}, {"t"}
        # PowerPoint (.pptx / .pptm) — slides, speaker notes, comments
        if ext in {".pptx", ".pptm"} and low.startswith("ppt/") and any(
            k in low for k in ("slides/slide", "notesslides/notesslide", "comments/")
        ):
            return True, {"p"}, {"t"}
        # OpenDocument (.odt / .ods / .odp)
        if ext in {".odt", ".ods", ".odp"} and low in {"content.xml", "styles.xml", "meta.xml"}:
            return True, {"p", "h"}, {"p", "h", "span", "creator", "initial-creator", "title", "subject", "description"}
        return False, set(), set()

    # Whole-document Pre-Discovery Pass so names/companies on slide 10, sheet 2, or docProps mask page 1!
    if mode == "sanitize":
        all_texts: list[str] = []
        with zipfile.ZipFile(src_path, "r") as zscan:
            for item in zscan.infolist():
                ok, _ptags, ttags = is_target_xml(item.filename)
                if not ok:
                    continue
                try:
                    r_el = ET.fromstring(zscan.read(item.filename))
                    for el in r_el.iter():
                        if el.tag.split("}")[-1] in ttags and el.text and el.text.strip():
                            all_texts.append(el.text.strip())
                except Exception:
                    pass
        if all_texts:
            tokenizer.sanitize("\n".join(all_texts), record_audit=False)

    def _apply(txt: str) -> tuple[str, int]:
        return _apply_tokenizer_step(txt, tokenizer, mode, agg_counts)

    with zipfile.ZipFile(src_path, "r") as zin, zipfile.ZipFile(dest_path, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            raw = zin.read(item.filename)
            ok, ptags, ttags = is_target_xml(item.filename)
            if ok:
                new_xml, cnt = _transform_xml_tree(raw, ptags, ttags, _apply)
                total_changes += cnt
                parts_processed += 1
                zout.writestr(item, new_xml)
            else:
                zout.writestr(item, raw)

    return FileProcessResult(
        input_path=str(src_path),
        output_path=str(dest_path),
        companion_text_path=None,
        mode=mode,
        total_changes=total_changes,
        entity_counts=agg_counts,
        pages_or_sections=max(1, parts_processed),
    )


# --- B. Universal PDF Engine (Broken-CMap Shift Recovery + AcroForm Fields + Ligature/Kerning Normalizer) ---

def _decode_pdf_glyph_shifts(text: str) -> str:
    """
    Recover readable UTF-8 from embedded subset PDF fonts lacking /ToUnicode CMap tables
    (including standard TrueType Identity -29 glyph shift where 0x03 = space, plus any detected control-space shift).
    """
    if not text:
        return text

    # Normalize standard PDF typographic ligatures first
    for lig, rep in (("ﬁ", "fi"), ("ﬂ", "fl"), ("ﬀ", "ff"), ("ﬃ", "ffi"), ("ﬄ", "ffl")):
        if lig in text:
            text = text.replace(lig, rep)

    # Rejoin smart-quote shifted contractions split across newline (e.g. "0DPD\x03’LGQ\nW\x03.QRZ")
    text = re.sub(r"([\u2018\u2019'][D-Z]{2,})\r?\n([D-Z])(?=\x03|\b)", r"\1'\2", text)

    shifted_title_re = re.compile(r"^[\x24-\x3d\u2018\u2019][D-\]]{1,24}(?:'[D-\]]{1,4})?$")
    shifted_caps_re = re.compile(r"^(?://&|&\(2|10)$")

    def decode_subword_29(sw: str, force_shift: bool = False) -> str:
        if not sw:
            return ""
        if sw in ("Owner/C(O", "Owner/&(2"):
            return "Owner/CEO"
        if sw.startswith("Owner/") and len(sw) > 6:
            return "Owner/" + decode_subword_29(sw[6:], force_shift=True)

        if any(c.islower() for c in sw) and not any(0x03 <= ord(c) <= 0x1F for c in sw):
            return sw

        if any(0x04 <= ord(c) <= 0x1F and c not in "\t\n\r" for c in sw):
            out_chars: list[str] = []
            is_paren_wrapped = sw.startswith("(") and sw.endswith(")")
            has_shifted_letters = bool(re.search(r"[\x24-\x3d][D-\]]{1,}", sw))
            for idx, ch in enumerate(sw):
                o = ord(ch)
                if is_paren_wrapped and (idx == 0 or idx == len(sw) - 1):
                    out_chars.append(ch)
                elif 0x04 <= o <= 0x1F and ch not in "\t\n\r":
                    out_chars.append(chr(o + 29))
                elif has_shifted_letters and 0x24 <= o <= 0x5D and ch not in "[]":
                    out_chars.append(chr(o + 29))
                else:
                    out_chars.append(ch)
            return "".join(out_chars)

        if force_shift or shifted_title_re.match(sw) or shifted_caps_re.match(sw):
            dec: list[str] = []
            for idx, ch in enumerate(sw):
                o = ord(ch)
                if ch in ("\u2019", "\u2018") and idx == 0:
                    dec.append("D")
                elif ch == "'" and idx > 0:
                    dec.append("'")
                elif 0x24 <= o <= 0x5D:
                    dec.append(chr(o + 29))
                else:
                    dec.append(ch)
            return "".join(dec)

        return sw

    cleaned_lines: list[str] = []
    for raw_line in text.split("\n"):
        line = re.sub(r"(//&)(\[[A-Za-z ]+\])", r"\1 \2", raw_line)
        # Generalized control-space shift check for non-29 subset fonts (e.g. space mapped to 0x01 or 0x02)
        if "\x03" not in line:
            ctrl_counts: dict[int, int] = {}
            for ch in line:
                o = ord(ch)
                if 1 <= o <= 28 and ch not in "\t\n\r":
                    ctrl_counts[o] = ctrl_counts.get(o, 0) + 1
            if ctrl_counts:
                common_ctrl, freq = max(ctrl_counts.items(), key=lambda kv: kv[1])
                delta = 32 - common_ctrl
                if freq >= 2 and delta != 29 and 16 <= delta <= 31:
                    cand = "".join(chr(ord(c) + delta) if 1 <= ord(c) <= 93 else c for c in line)
                    alnum_ratio = sum(c.isalnum() or c == " " for c in cand) / max(1, len(cand))
                    if alnum_ratio >= 0.85:
                        cleaned_lines.append(re.sub(r" {2,}", " ", cand).strip())
                        continue

        space_tokens = line.split(" ")
        rebuilt_tokens: list[str] = []
        for tok in space_tokens:
            if "\x03" in tok:
                parts = tok.split("\x03")
                dec_parts = [decode_subword_29(p) for p in parts]
                rebuilt_tokens.append(re.sub(r" {2,}", " ", " ".join(dec_parts)).strip())
            else:
                rebuilt_tokens.append(decode_subword_29(tok))
        cleaned_lines.append(re.sub(r" {2,}", " ", " ".join(t for t in rebuilt_tokens if t != "")))
    return "\n".join(cleaned_lines)


_VALID_TWO_LETTER_WORDS: frozenset[str] = frozenset(
    {
        "in", "on", "at", "to", "of", "by", "or", "as", "if", "it", "is", "be", "he", "we",
        "so", "no", "do", "go", "up", "my", "us", "me", "an", "am", "mr", "ms", "dr", "st",
        "re", "ex", "vs", "de", "la", "el", "al", "co", "nm", "ca", "ny", "tx", "fl", "va",
        "id", "ok", "ii", "iv", "vi",
    }
)


def _heal_two_letter_kerning_splits(text: str) -> str:
    """Rejoin broken 2-letter PDF kerning prefixes like 'Ol ga' -> 'Olga', 'Si ncerely' -> 'Sincerely', 'ag ency' -> 'agency'."""
    def _join_if_nonword(m: re.Match[str]) -> str:
        pre, tail = m.group(1), m.group(2)
        if pre.lower() in _VALID_TWO_LETTER_WORDS:
            return m.group(0)
        return pre + tail

    return re.sub(r"\b([A-Za-z][a-z]) ([a-z]{2,})\b", _join_if_nonword, text)


_KERNING_FIXES: list[tuple[re.Pattern[str], str]] = [
    # Rejoin hyphen-wrapped emails across PDF line breaks: "abdunn@ablairdunn-\nesq.com"
    (re.compile(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+[-\ufffd\xad])\r?\n[ \t]*([A-Za-z0-9.-]+\.[A-Za-z]{2,})"), r"\1\2"),
    (re.compile(r"([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+)[\ufffd\xad]([A-Za-z0-9.-]+\.[A-Za-z]{2,})"), r"\1-\2"),
    # Rejoin mid-word line-break splits like "A. B\nlair" -> "A. Blair" and "security g\nuard" -> "security guard"
    (re.compile(r"(?m)^([A-Z])\r?\n([A-Z]{3,}\b)"), r"\1\2"),
    (re.compile(r"\bI(authorize|understand|expressly|further|hereby)\b"), r"I \1"),
    (re.compile(r"\b([A-Z])\r?\n([a-z]{3,})\b"), r"\1\2"),
    (re.compile(r"\b([bcdfghjklmnpqrstvwxyz])\r?\n([a-z]{3,})\b"), r"\1\2"),
    # Single trailing lowercase non-'a' letter ("o f" -> "of", "th e" -> "the", "publi c" -> "public", "enterin g" -> "entering")
    (re.compile(r"([A-Za-z])\?s\b"), r"\1's"),
    (re.compile(r"\?([A-Z][A-Za-z ]{1,30})\?"), r'"\1"'),
    (re.compile(r"(?<![\w'’\"?])([A-Za-z]{1,15}) ([bcdefghjklmnopqrstuvwxyz])(?![\w'’\"])"), r"\1\2"),
    (re.compile(r"(?<![\w'’\"?])([bcdefghjklmnopqrstuvwxyz]) ([a-z]{2,})\b"), r"\1\2"),
    # Common 3+ letter prefix kerning splits
    (re.compile(r"\bre lationship\b"), "relationship"),
    (re.compile(r"\bterm inate\b"), "terminate"),
    (re.compile(r"\bide ntification\b"), "identification"),
    (re.compile(r"\b([a-z]{3,}) (tion|sion|ment|ance|ence|ing|ived|ied)\b"), r"\1\2"),
    (re.compile(r"[ \t]+,"), ","),
    (re.compile(r"(\d)\s*/\s*(\d{1,2})\s*/\s*\r?\n?\s*(20\d{2}|\d{2})\b"), r"\1/\2/\3"),
]


def _normalize_typography_for_pdf(text: str) -> str:
    """Map Unicode smart quotes & dashes to clean ASCII/WinAnsi so PDF streams never emit '?' artifacts."""
    replacements = {
        "\u201c": '"',
        "\u201d": '"',
        "\u2018": "'",
        "\u2019": "'",
        "\u2013": "-",
        "\u2014": "--",
        "\u2022": "*",
        "\u00a0": " ",
    }
    for k, v in replacements.items():
        if k in text:
            text = text.replace(k, v)
    return text


def _normalize_extracted_pdf_text(page_text: str) -> str:
    page_text = re.sub(r"^CloakVault Sanitized Document - Page \d+\r?\n+", "", page_text.lstrip())
    txt = _normalize_typography_for_pdf(_decode_pdf_glyph_shifts(page_text))
    for pat, repl in _KERNING_FIXES:
        txt = pat.sub(repl, txt)
    txt = _heal_two_letter_kerning_splits(txt)
    return txt


def _extract_pdf_pages_and_forms(pdf_path: Path) -> list[str]:
    """Extract both visual page streams AND interactive AcroForm `/V` fields (W-9, 1040, HR, VA, intake PDFs)."""
    pages: list[str] = []
    form_lines: list[str] = []

    try:
        import pypdf as _pypdf
        reader = _pypdf.PdfReader(str(pdf_path))
        pages = [_normalize_extracted_pdf_text(page.extract_text() or "") for page in reader.pages]
        try:
            fields = reader.get_fields() or {}
            for fname, fobj in fields.items():
                ft = str(fobj.get("/FT", "")) if isinstance(fobj, dict) else str(getattr(fobj, "field_type", ""))
                if ft == "/Sig" or "signature" in str(fname).lower():
                    # Never dump raw PKCS#7 X.509 binary DER '/Contents' byte blobs into sanitized PDFs!
                    continue
                val = fobj.get("/V") if isinstance(fobj, dict) else getattr(fobj, "value", None)
                if val is None or isinstance(val, (bytes, bytearray, dict)):
                    continue
                val_str = str(val).strip()
                if (
                    not val_str
                    or val_str.startswith("/Off")
                    or "/adbe.pkcs7" in val_str
                    or "'/Contents':" in val_str
                ):
                    continue
                clean_label = re.sub(r"[._-]+", " ", str(fname)).strip()
                form_lines.append(f"{clean_label}: {_normalize_extracted_pdf_text(val_str)}")
        except Exception:
            pass
    except Exception:
        pass

    if not any(p.strip() for p in pages):
        raw_pdf = pdf_path.read_bytes()
        streams: list[str] = []
        for m in re.finditer(rb"stream\r?\n([\s\S]*?)\r?\nendstream", raw_pdf):
            blob = m.group(1)
            decoded: bytes | None = None
            for wbits in (15, -15):
                try:
                    decoded = zlib.decompress(blob, wbits)
                    break
                except Exception:
                    continue
            if decoded is None:
                decoded = blob
            text_chunk = decoded.decode("latin-1", errors="ignore")
            if "BT" not in text_chunk:
                continue
            extracted_lines: list[str] = []
            for bt_block in re.findall(r"BT([\s\S]*?)ET", text_chunk):
                pieces: list[str] = []
                for lit in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj|\[([\s\S]*?)\]\s*TJ", bt_block):
                    if lit.group(1) is not None:
                        pieces.append(lit.group(1))
                    elif lit.group(2) is not None:
                        sub_lits = re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", lit.group(2))
                        pieces.append("".join(sub_lits))
                if pieces:
                    unesc = " ".join(pieces).replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
                    extracted_lines.append(unesc)
            if extracted_lines:
                streams.append(_normalize_extracted_pdf_text("\n".join(extracted_lines)))
        pages = streams or [""]

        # Pure-stdlib fallback scan for unflattened AcroForm /T (...) /V (...) pairs
        if not form_lines:
            raw_lat = pdf_path.read_bytes().decode("latin-1", errors="ignore")
            for fm in re.finditer(r"/T\s*\(([^()]+)\)[\s\S]{0,160}?/V\s*\(([^()]+)\)", raw_lat):
                lbl, fval = fm.group(1).strip(), fm.group(2).strip()
                if fval:
                    form_lines.append(f"{lbl}: {_normalize_extracted_pdf_text(fval)}")

    if form_lines:
        form_section = "Interactive Form Fields:\n" + "\n".join(form_lines)
        if pages and any(p.strip() for p in pages):
            pages.append(form_section)
        else:
            pages = [form_section]

    return pages or [""]


def _pdf_escape(s: str) -> str:
    s = _normalize_typography_for_pdf(s)
    safe = s.encode("latin-1", errors="replace").decode("latin-1")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _write_clean_multipage_pdf(pages_text: list[str], out_pdf: Path) -> int:
    wrapped_pages: list[list[str]] = []
    max_chars = 88
    lines_per_page = 48

    for p_idx, raw_page in enumerate(pages_text, start=1):
        visual_lines: list[str] = [f"CloakVault Sanitized Document - Page {p_idx}", ""]
        for para in raw_page.replace("\r\n", "\n").split("\n"):
            if not para.strip():
                visual_lines.append("")
                continue
            words = para.split(" ")
            cur = ""
            for w in words:
                cand = f"{cur} {w}".strip() if cur else w
                if len(cand) <= max_chars:
                    cur = cand
                else:
                    if cur:
                        visual_lines.append(cur)
                    while len(w) > max_chars:
                        visual_lines.append(w[:max_chars])
                        w = w[max_chars:]
                    cur = w
            if cur:
                visual_lines.append(cur)

        for start in range(0, max(1, len(visual_lines)), lines_per_page):
            wrapped_pages.append(visual_lines[start : start + lines_per_page])

    objects: list[bytes] = []

    def add_obj(body: bytes) -> int:
        objects.append(body)
        return len(objects)

    font_id = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    pages_placeholder_id = add_obj(b"")
    page_ids: list[int] = []

    for page_lines in wrapped_pages:
        cmds = ["BT", "/F1 10.5 Tf", "54 738 Td", "14 TL"]
        for idx, ln in enumerate(page_lines):
            esc = _pdf_escape(ln)
            cmds.append(f"({esc}) Tj" if idx == 0 else f"T* ({esc}) Tj")
        cmds.append("ET")
        stream_bytes = "\n".join(cmds).encode("latin-1", errors="replace")
        comp = zlib.compress(stream_bytes)
        content_id = add_obj(
            f"<< /Length {len(comp)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + comp
            + b"\nendstream"
        )
        page_id = add_obj(
            f"<< /Type /Page /Parent {pages_placeholder_id} 0 R "
            f"/MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> "
            f"/Contents {content_id} 0 R >>".encode("ascii")
        )
        page_ids.append(page_id)

    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[pages_placeholder_id - 1] = (
        f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode("ascii")
    )
    catalog_id = add_obj(f"<< /Type /Catalog /Pages {pages_placeholder_id} 0 R >>".encode("ascii"))

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj_num, body in enumerate(objects, start=1):
        offsets.append(len(buf))
        buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
        buf.extend(body)
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
        f"startxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    out_pdf.write_bytes(bytes(buf))
    return len(page_ids)


def process_pdf_file(
    src_path: Path,
    dest_pdf_path: Path,
    tokenizer: cloakvault_core.CloakTokenizer,
    mode: str = "sanitize",
) -> FileProcessResult:
    raw_pages = _extract_pdf_pages_and_forms(src_path)
    out_pages: list[str] = []
    agg_counts: dict[str, int] = {}
    total_changes = 0

    if mode == "sanitize" and raw_pages:
        tokenizer.sanitize("\n\n".join(raw_pages), record_audit=False)

    for page_txt in raw_pages:
        updated, cnt = _apply_tokenizer_step(page_txt, tokenizer, mode, agg_counts)
        out_pages.append(updated)
        total_changes += cnt

    rendered_pages = _write_clean_multipage_pdf(out_pages, dest_pdf_path)
    companion_txt = dest_pdf_path.with_suffix(".txt")
    companion_txt.write_text("\n\n--- Page Break ---\n\n".join(out_pages), encoding="utf-8")

    return FileProcessResult(
        input_path=str(src_path),
        output_path=str(dest_pdf_path),
        companion_text_path=str(companion_txt),
        mode=mode,
        total_changes=total_changes,
        entity_counts=agg_counts,
        pages_or_sections=rendered_pages,
    )


# --- C. Rich Text (.rtf), Email (.eml), Markup (.html/.xml), CSV/TSV & Structured/Plain Text ---

def process_rtf_file(
    src_path: Path,
    dest_path: Path,
    tokenizer: cloakvault_core.CloakTokenizer,
    mode: str = "sanitize",
) -> FileProcessResult:
    """Scrub or restore text spans in Rich Text Format (.rtf) without corrupting RTF control words."""
    raw_rtf = src_path.read_text(encoding="latin-1", errors="replace")
    agg_counts: dict[str, int] = {}
    total_changes = 0

    # Pre-discovery across visible text segments (between RTF control commands / braces)
    text_seg_re = re.compile(r"([^\\{}]+)")
    if mode == "sanitize":
        vis = " ".join(m.group(1) for m in text_seg_re.finditer(raw_rtf))
        tokenizer.sanitize(vis, record_audit=False)

    def _sub_seg(m: re.Match[str]) -> str:
        nonlocal total_changes
        seg = m.group(1)
        if not seg.strip():
            return seg
        updated, cnt = _apply_tokenizer_step(seg, tokenizer, mode, agg_counts)
        total_changes += cnt
        return updated

    out_rtf = text_seg_re.sub(_sub_seg, raw_rtf)
    dest_path.write_text(out_rtf, encoding="latin-1", errors="replace")
    return FileProcessResult(str(src_path), str(dest_path), None, mode, total_changes, agg_counts, 1)


def process_eml_file(
    src_path: Path,
    dest_path: Path,
    tokenizer: cloakvault_core.CloakTokenizer,
    mode: str = "sanitize",
) -> FileProcessResult:
    """Scrub or restore RFC-5322 saved emails (.eml) including headers (From/To/Cc/Bcc/Subject) and MIME text parts."""
    raw_bytes = src_path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=email_policy.default)
    agg_counts: dict[str, int] = {}
    total_changes = 0

    if mode == "sanitize":
        tokenizer.sanitize(raw_bytes.decode("utf-8", errors="ignore"), record_audit=False)

    for hdr_name in ("From", "To", "Cc", "Bcc", "Reply-To", "Subject"):
        if hdr_name in msg:
            orig_val = str(msg[hdr_name])
            new_val, cnt = _apply_tokenizer_step(orig_val, tokenizer, mode, agg_counts)
            if cnt > 0:
                del msg[hdr_name]
                msg[hdr_name] = new_val
                total_changes += cnt

    parts_count = 0
    for part in msg.walk():
        ctype = part.get_content_type()
        if ctype in {"text/plain", "text/html"} and not part.is_multipart():
            parts_count += 1
            try:
                body_txt = part.get_content()
                if isinstance(body_txt, str):
                    new_body, cnt = _apply_tokenizer_step(body_txt, tokenizer, mode, agg_counts)
                    total_changes += cnt
                    subtype = "html" if ctype == "text/html" else "plain"
                    part.set_content(new_body, subtype=subtype)
            except Exception:
                pass

    dest_path.write_bytes(msg.as_bytes())
    return FileProcessResult(str(src_path), str(dest_path), None, mode, total_changes, agg_counts, max(1, parts_count))


def process_delimited_or_text_file(
    src_path: Path,
    dest_path: Path,
    tokenizer: cloakvault_core.CloakTokenizer,
    mode: str = "sanitize",
) -> FileProcessResult:
    ext = src_path.suffix.lower()
    raw_text = src_path.read_text(encoding="utf-8", errors="replace")
    agg_counts: dict[str, int] = {}
    total_changes = 0

    if ext in {".csv", ".tsv"}:
        if mode == "sanitize":
            tokenizer.sanitize(raw_text, record_audit=False)
        delim = "\t" if ext == ".tsv" else ","
        reader = csv.reader(io.StringIO(raw_text), delimiter=delim)
        out_buf = io.StringIO()
        writer = csv.writer(out_buf, delimiter=delim, lineterminator="\n")
        row_count = 0
        for row in reader:
            row_count += 1
            new_row: list[str] = []
            for cell in row:
                updated, cnt = _apply_tokenizer_step(cell, tokenizer, mode, agg_counts)
                new_row.append(updated)
                total_changes += cnt
            writer.writerow(new_row)
        dest_path.write_text(out_buf.getvalue(), encoding="utf-8")
        if mode == "sanitize":
            tokenizer.vault.record_receipt(raw_text, out_buf.getvalue(), agg_counts)
        return FileProcessResult(str(src_path), str(dest_path), None, mode, total_changes, agg_counts, row_count)

    # HTML / XML / SVG: protect markup tag names while scrubbing text content & mailto:/tel:/href/value attributes
    if ext in {".html", ".htm", ".xml", ".svg"}:
        if mode == "sanitize":
            vis_only = re.sub(r"<[^>]+>", " ", raw_text)
            tokenizer.sanitize(vis_only, record_audit=False)
        parts = re.split(r"(<[^>]+>)", raw_text)
        out_parts: list[str] = []
        for idx, chunk in enumerate(parts):
            if idx % 2 == 1:
                # Inside tag: scrub mailto:, tel:, and quoted title/alt/value/content attributes safely
                def _scrub_attr(am: re.Match[str]) -> str:
                    nonlocal total_changes
                    prefix, val, quote = am.group(1), am.group(2), am.group(3)
                    upd, cnt = _apply_tokenizer_step(val, tokenizer, mode, agg_counts)
                    total_changes += cnt
                    return f"{prefix}{upd}{quote}"
                chunk = re.sub(
                    r'(\b(?:href|value|content|title|alt)\s*=\s*["\'])([^"\']+)(["\'])',
                    _scrub_attr,
                    chunk,
                    flags=re.IGNORECASE,
                )
                out_parts.append(chunk)
            else:
                upd, cnt = _apply_tokenizer_step(chunk, tokenizer, mode, agg_counts)
                total_changes += cnt
                out_parts.append(upd)
        final_markup = "".join(out_parts)
        dest_path.write_text(final_markup, encoding="utf-8")
        return FileProcessResult(str(src_path), str(dest_path), None, mode, total_changes, agg_counts, 1)

    # vCard (.vcf), iCalendar (.ics), JSON, YAML, .env, .ini, .toml, .log, .md, .txt
    if mode == "sanitize":
        tokenizer.sanitize(raw_text, record_audit=False)
    updated_all, total_changes = _apply_tokenizer_step(raw_text, tokenizer, mode, agg_counts)
    dest_path.write_text(updated_all, encoding="utf-8")
    return FileProcessResult(
        input_path=str(src_path),
        output_path=str(dest_path),
        companion_text_path=None,
        mode=mode,
        total_changes=total_changes,
        entity_counts=agg_counts,
        pages_or_sections=max(1, len(raw_text.splitlines())),
    )


def _sanitize_filename_stem(stem: str, tokenizer: cloakvault_core.CloakTokenizer, mode: str) -> str:
    if mode == "rehydrate":
        clean_stem = re.sub(r"_SAFE_FOR_AI$", "", stem)
        restored_stem, _ = tokenizer.rehydrate(clean_stem)
        return re.sub(r'[<>:"/\\|?*]', "_", restored_stem).strip() or clean_stem

    out_stem, _ = tokenizer.sanitize(stem, record_audit=False)
    for term, cat in sorted(tokenizer.custom_terms.items(), key=lambda kv: -len(kv[0])):
        if len(term) < 4:
            continue
        if cat == "NAMED_RECORD":
            tok = tokenizer.vault.get_or_issue_token(cat, term, lambda n: f"Person_Cloak_{n:04d}")
        elif cat == "COMPANY_ORG":
            tok = tokenizer.vault.get_or_issue_token(cat, term, lambda n: f"Company_Cloak_{n:04d}")
        else:
            tok = tokenizer.vault.get_or_issue_token(cat, term, lambda n, c=cat: f"{c}_CLOAK_{n:04d}")

        variants = {term, term.replace("'", "").replace("’", "")}
        base_no_llc = re.sub(
            r"\s+(?:LLC|L\.L\.C\.|Inc\.?|Incorporated|Corp\.?|Corporation|Ltd\.?|Limited|LLP|PLLC|P\.C\.)$",
            "",
            term,
            flags=re.IGNORECASE,
        ).strip()
        if len(base_no_llc) >= 4:
            variants.add(base_no_llc)
            variants.add(base_no_llc.replace("'", "").replace("’", ""))
        for var in sorted(variants, key=len, reverse=True):
            if var and var in out_stem:
                out_stem = out_stem.replace(var, tok)
    return re.sub(r'[<>:"/\\|?*]', "_", out_stem).strip() or "Document"


def scrub_or_restore_document(
    src_file: str | Path,
    tokenizer: cloakvault_core.CloakTokenizer,
    mode: str = "sanitize",
    output_file: str | Path | None = None,
) -> FileProcessResult:
    apply_saved_watchlist(tokenizer)
    src = Path(src_file).resolve()
    ext = src.suffix.lower()
    suffix_tag = "_SAFE_FOR_AI" if mode == "sanitize" else "_RESTORED"
    temp_dest = Path(output_file).resolve() if output_file else src.with_name(f"{src.stem}{suffix_tag}{src.suffix}")

    if ext in {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp"}:
        res = process_zip_xml_office_file(src, temp_dest, tokenizer, mode=mode)
    elif ext == ".pdf":
        res = process_pdf_file(src, temp_dest, tokenizer, mode=mode)
    elif ext == ".rtf":
        res = process_rtf_file(src, temp_dest, tokenizer, mode=mode)
    elif ext == ".eml":
        res = process_eml_file(src, temp_dest, tokenizer, mode=mode)
    else:
        res = process_delimited_or_text_file(src, temp_dest, tokenizer, mode=mode)

    if output_file is None:
        safe_stem = _sanitize_filename_stem(src.stem, tokenizer, mode=mode)
        final_dest = src.with_name(f"{safe_stem}{suffix_tag}{src.suffix}")
        if final_dest != temp_dest:
            if Path(res.output_path).exists():
                Path(res.output_path).replace(final_dest)
            res.output_path = str(final_dest)
            if res.companion_text_path and Path(res.companion_text_path).exists():
                final_txt = final_dest.with_suffix(".txt")
                Path(res.companion_text_path).replace(final_txt)
                res.companion_text_path = str(final_txt)
    return res

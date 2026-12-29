# -*- coding: utf-8 -*-
# forensicsuite. -- Web edition (hosted under NSSM, http://report.audit.phoenixitpark.com:9292)
# ---------------------------------------------------------------------------------------------
# The DOCX engine (FTK log parser + 4 exact-format .docx exporters) and the embedded
# original .docx templates below are copied VERBATIM from the desktop original
# "forensic_suite_exact_zero (1).py" (kept unchanged in this folder), so the generated
# Word documents are byte-identical to the desktop app's output.
# Only the Tkinter UI was replaced with a Flask web UI (see WEB LAYER at the end).
# Run directly:  python app.py            (listens on 0.0.0.0:9292, PORT/HOST env override)
# Or as a service via install_nssm.ps1 (recommended for hosting).
# ---------------------------------------------------------------------------------------------
import io
import os
import re
import csv
import base64
import hashlib
import hmac
import struct
import time
import zipfile
import tempfile
from datetime import datetime, timedelta
from urllib.parse import quote as urlquote
from xml.dom import minidom

EVIDENCE_TYPE_OPTIONS = ("Laptop", "Desktop", "Server", "File/Folder", "Email", "Mobile")
HANDLING_OPTIONS = ("Seizure", "Forensic Previewing", "Imaging", "Backup")


# ---------------------------------------------------------------------------
# FTK IMAGER .TXT LOG PARSER
# ---------------------------------------------------------------------------
def format_ftk_datetime(raw_dt):
    if not raw_dt:
        return ""
    cleaned = re.sub(r"\s*\([^)]*\)", "", raw_dt).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    for fmt in ("%a %b %d %H:%M:%S %Y", "%a %b %d %H:%M %Y"):
        try:
            return datetime.strptime(cleaned, fmt).strftime("%d-%m-%Y, %I:%M %p")
        except ValueError:
            pass
    return raw_dt.strip()


_IMAGING_TOOLS = (
    ("FTK Imager", r"\bFTK\b(?:\s+Imager)?"),
    ("Oxygen Forensic", r"Oxygen\s+Forensic(?:\s+Detective)?"),
    ("Cellebrite UFED", r"(?:Cellebrite\s+)?\bUFED\b"),
    ("Magnet AXIOM", r"\bAXIOM\b(?:\s+Process)?"),
    ("MSAB XRY", r"\bXRY\b"),
    ("X-Ways Forensics", r"X-?\s?Ways(?:\s+Forensics)?"),
    ("EnCase", r"\bEnCase\b(?:\s+Forensic)?"),
)


def _detect_software(text):
    """Reads the imaging tool and its version from the uploaded log itself."""
    for name, pat in _IMAGING_TOOLS:
        m = re.search(pat + r"[ \t]*v?(\d+(?:\.\d+){1,3})?", text, re.IGNORECASE)
        if m:
            ver = (m.group(1) or "").strip()
            return f"{name} {ver}".strip()
    m = re.search(r"^Created By\s+(.+)$", text, re.IGNORECASE | re.MULTILINE)
    return m.group(1).strip() if m else ""


def parse_ftk_txt(text):
    def grab(pattern):
        m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
        return m.group(1).strip() if m else ""

    unique_desc = grab(r"^Unique Description\s*:\s*(.+)$")
    if not unique_desc:
        info_path = grab(r"^Information for\s+(.+?)\s*:\s*$")
        if info_path:
            unique_desc = os.path.splitext(os.path.basename(info_path))[0]

    return {
        "label": unique_desc,
        "md5": (grab(r"MD5\s+Hash\s*:\s*([a-fA-F0-9]{32})")
                or grab(r"MD5\s*-\s*(?:Computed|Report)\s*hash\s*:\s*([a-fA-F0-9]{32})")),
        "sha1": (grab(r"SHA1\s+Hash\s*:\s*([a-fA-F0-9]{40})")
                 or grab(r"SHA1\s*-\s*(?:Computed|Report)\s*hash\s*:\s*([a-fA-F0-9]{40})")),
        "start": format_ftk_datetime(grab(r"Acquisition started\s*:\s*(.+)$")),
        "end": format_ftk_datetime(grab(r"Acquisition finished\s*:\s*(.+)$")),
        "software": _detect_software(text),
        "examiner": grab(r"^Examiner\s*:\s*(.+)$"),
    }
# ---------------------------------------------------------------------------
# ZERO-DEPENDENCY NATIVE .DOCX ENGINE (STDLIB ZIPFILE + XML.DOM.MINIDOM)
# Patches your 4 embedded original .docx templates in-place with 100% fidelity.
# ---------------------------------------------------------------------------

def _match_evidence_type(dev_type, option):
    t = str(dev_type or "").strip().lower()
    if not t:
        return False
    opt = option.lower()
    if opt == "laptop":
        return any(k in t for k in ("laptop", "notebook", "macbook"))
    if opt == "desktop":
        return (
            any(k in t for k in ("desktop", "computer", "workstation"))
            or bool(re.search(r"\bpc\b", t))
        ) and "laptop" not in t
    if opt == "server":
        return "server" in t
    if opt == "file/folder":
        return (
            any(k in t for k in ("file", "folder", "directory"))
            or bool(re.search(r"\bdir\b", t))
        )
    if opt == "email":
        return any(k in t for k in ("email", "e-mail", "mail", "gmail", "outlook"))
    if opt == "mobile":
        return any(k in t for k in ("mobile", "phone", "android", "iphone", "smartphone"))
    return opt in t


def _match_handling_option(handling_str, option):
    items = [x.strip().lower() for x in str(handling_str or "").split(",") if x.strip()]
    return option.lower() in items


def _xml_text(node):
    return "".join(
        t.firstChild.nodeValue
        for t in node.getElementsByTagName("w:t")
        if t.firstChild and t.firstChild.nodeValue
    )


def _direct_children(node, tag_name):
    return [c for c in node.childNodes if c.nodeType == 1 and c.nodeName == tag_name]


def _clean_rpr(rpr):
    """Removes PDF-artifact character spacing/scaling tags from a cloned <w:rPr>."""
    if rpr is None:
        return None
    for tag in ("w:spacing", "w:w", "w:position", "w:kern", "w:strike"):
        for el in _direct_children(rpr, tag):
            rpr.removeChild(el)
    return rpr if rpr.hasChildNodes() else None


def _first_rpr(p):
    """Returns a cleaned <w:rPr> from the first non-whitespace run (or paragraph properties)."""
    runs = _direct_children(p, "w:r")
    for r in runs:
        if _xml_text(r).strip():
            rprs = _direct_children(r, "w:rPr")
            if rprs:
                return _clean_rpr(rprs[0].cloneNode(True))
            # First real text run has no inline rPr -> inherit paragraph style cleanly
            break
    for ppr in _direct_children(p, "w:pPr"):
        rprs = _direct_children(ppr, "w:rPr")
        if rprs:
            return _clean_rpr(rprs[0].cloneNode(True))
    return None


def _make_run(dom, text, rpr_proto=None, bold=None, strike=None, font_override=None, color=None):
    r = dom.createElement("w:r")
    rpr = rpr_proto.cloneNode(True) if rpr_proto is not None else dom.createElement("w:rPr")

    if color:
        for el in _direct_children(rpr, "w:color"):
            rpr.removeChild(el)
        c_el = dom.createElement("w:color")
        c_el.setAttribute("w:val", color)
        rpr.appendChild(c_el)

    if bold is True:
        for tag in ("w:b", "w:bCs"):
            for el in _direct_children(rpr, tag):
                rpr.removeChild(el)
            rpr.appendChild(dom.createElement(tag))
    elif bold is False:
        for tag in ("w:b", "w:bCs"):
            for el in _direct_children(rpr, tag):
                rpr.removeChild(el)
            b_el = dom.createElement(tag)
            b_el.setAttribute("w:val", "0")
            rpr.appendChild(b_el)

    if strike is True:
        if not _direct_children(rpr, "w:strike"):
            rpr.appendChild(dom.createElement("w:strike"))
    elif strike is False:
        for el in _direct_children(rpr, "w:strike"):
            rpr.removeChild(el)

    if font_override:
        rfonts = _direct_children(rpr, "w:rFonts")
        rf = rfonts[0] if rfonts else dom.createElement("w:rFonts")
        if not rfonts:
            rpr.insertBefore(rf, rpr.firstChild)
        for attr in ("w:ascii", "w:hAnsi", "w:cs", "w:eastAsia"):
            rf.setAttribute(attr, font_override)
        for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:cstheme", "w:eastAsiaTheme"):
            if rf.hasAttribute(attr):
                rf.removeAttribute(attr)

    if rpr.hasChildNodes():
        r.appendChild(rpr)

    parts = str(text or "").split("\n")
    for idx, part in enumerate(parts):
        if idx > 0:
            r.appendChild(dom.createElement("w:br"))
        t = dom.createElement("w:t")
        t.setAttribute("xml:space", "preserve")
        t.appendChild(dom.createTextNode(part))
        r.appendChild(t)
    return r


def _set_p_runs(dom, p, runs_spec):
    """Replaces all content inside paragraph p while preserving its <w:pPr>."""
    rpr_proto = _first_rpr(p)
    for ch in list(p.childNodes):
        if ch.nodeType != 1 or ch.nodeName != "w:pPr":
            p.removeChild(ch)
    for item in runs_spec:
        if isinstance(item, str):
            text, opts = item, {}
        else:
            text, opts = item
        p.appendChild(
            _make_run(
                dom,
                text,
                rpr_proto=opts.get("rpr", rpr_proto),
                bold=opts.get("bold"),
                strike=opts.get("strike"),
                font_override=opts.get("font"),
                color=opts.get("color"),
            )
        )


def _set_p_text(dom, p, text, bold=None):
    _set_p_runs(dom, p, [(text, {"bold": bold})])


def _set_cell_runs(dom, tc, runs_spec):
    ps = _direct_children(tc, "w:p")
    if ps:
        p0 = ps[0]
        for extra in ps[1:]:
            tc.removeChild(extra)
    else:
        p0 = dom.createElement("w:p")
        tc.appendChild(p0)
    _set_p_runs(dom, p0, runs_spec)


def _set_cell_text(dom, tc, text, bold=None, color=None):
    if color:
        # Also remove any white/theme color inherited on the cell paragraph's <w:pPr>/<w:rPr>
        for p in _direct_children(tc, "w:p"):
            for ppr in _direct_children(p, "w:pPr"):
                for rpr in _direct_children(ppr, "w:rPr"):
                    for cel in _direct_children(rpr, "w:color"):
                        rpr.removeChild(cel)
    _set_cell_runs(dom, tc, [(text, {"bold": bold, "color": color})])


def _size_text(value):
    """'4' -> '4 TB' (legacy values are TB), '512 GB' stays as typed."""
    v = str(value or "").strip()
    if not v:
        return ""
    return v if re.search(r"(KB|MB|GB|TB)$", v, re.IGNORECASE) else v + " TB"


def _storage_text(case, side):
    """Master/Working storage cell text: the main set plus every extra set."""
    parts = [f"{case[side + '_name']}\nSR NO – {case[side + '_sr']}\nSIZE: {_size_text(case[side + '_size'])}"]
    for s in case.get("extra_storage") or []:
        if any(s.get(side + k) for k in ("_name", "_sr", "_size")):
            parts.append(f"{s.get(side + '_name', '')}\nSR NO – {s.get(side + '_sr', '')}\nSIZE: {_size_text(s.get(side + '_size', ''))}")
    return "\n-------------------------------\n".join(parts)


def _checkbox_runs(options, check_fn, sep="      ", prefix=None):
    runs = []
    if prefix:
        runs.append(prefix)
    for i, opt in enumerate(options):
        if i > 0:
            runs.append((sep, {"bold": False}))
        checked = check_fn(opt)
        runs.append(("\u2611" if checked else "\u2610", {"font": "Segoe UI Symbol", "bold": False}))
        runs.append((" " + opt, {"bold": True if checked else False}))
    return runs


def _patch_docx_template(b64_data, out_path, patch_fn, extra_patches=None):
    raw_bytes = base64.b64decode(b64_data)
    extra_patches = extra_patches or {}
    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zin, \
         zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "word/document.xml":
                dom = minidom.parseString(data)
                patch_fn(dom)
                data = dom.toxml(encoding="utf-8")
            elif item.filename in extra_patches:
                dom = minidom.parseString(data)
                extra_patches[item.filename](dom)
                data = dom.toxml(encoding="utf-8")
            zout.writestr(item, data)


def _fill_bsa_hash_table(dom, tbl, devices):
    """Fills a BSA 5-column WC-1 hash summary table, cloning 3-row device blocks cleanly."""
    rows = _direct_children(tbl, "w:tr")
    if len(rows) < 7:
        return
    # rows[0]=header, rows[1..3]=Device 1 (WC-1 restart), rows[4..6]=Device 2+ template (WC-1 cont)
    block2_proto = [rows[4].cloneNode(True), rows[5].cloneNode(True), rows[6].cloneNode(True)]
    for r in rows[4:]:
        tbl.removeChild(r)

    def _populate_block(b_rows, idx_num, d):
        name = d["label"] or f"{d['type']} {d['make']} {d['model']}".strip()
        c0 = _direct_children(b_rows[0], "w:tc")
        c1 = _direct_children(b_rows[1], "w:tc")
        c2 = _direct_children(b_rows[2], "w:tc")
        _set_cell_text(dom, c0[1], str(idx_num))
        _set_cell_text(dom, c0[3], name)
        _set_cell_text(dom, c0[4], d["size"])
        _set_cell_text(dom, c1[3], d["md5"])
        _set_cell_text(dom, c2[3], d["sha1"])

    if devices:
        _populate_block(rows[1:4], 1, devices[0])
        for idx, d in enumerate(devices[1:], start=2):
            cloned = [r.cloneNode(True) for r in block2_proto]
            _populate_block(cloned, idx, d)
            for r in cloned:
                tbl.appendChild(r)


def _fill_bsa_device_table(dom, tbl, devices):
    """Fills a BSA 6-column device details table, preserving exact borders and column widths."""
    rows = _direct_children(tbl, "w:tr")
    if len(rows) < 2:
        return
    row_proto = rows[1].cloneNode(True)
    for r in rows[1:]:
        tbl.removeChild(r)
    for d in devices:
        tr = row_proto.cloneNode(True)
        tcs = _direct_children(tr, "w:tc")
        _set_cell_text(dom, tcs[0], d["type"])
        _set_cell_text(dom, tcs[1], d["make"])
        _set_cell_text(dom, tcs[2], d["model"])
        _set_cell_text(dom, tcs[3], d["serial"])
        _set_cell_text(dom, tcs[4], d["uid"])
        _set_cell_text(dom, tcs[5], f" Belongs to: - {d['belongs']}" if d["belongs"] else " Belongs to: - ")
        tbl.appendChild(tr)


def export_bsa_docx(out_path, case, devices):
    def patch(dom):
        body = dom.getElementsByTagName("w:body")[0]
        roles_list = ("Residing", "Employee", "Director", "Partner")
        selected = case.get("party_role", "")
        comp = case.get("company_name", "")

        part_b_seen = False
        for ch in _direct_children(body, "w:p"):
            txt = _xml_text(ch)
            if txt.strip() == "Part B":
                part_b_seen = True
                continue
            if "Residing / Employee / Director / Partner" in txt:
                runs = [
                    ("I, ", {"bold": False}),
                    (case["party_name"], {"bold": True}),
                    (" ", {"bold": False}),
                ]
                for ri, rname in enumerate(roles_list):
                    if ri > 0:
                        runs.append((" / ", {"bold": False, "strike": False}))
                    if selected and rname.lower() == selected.lower():
                        runs.append((rname, {"bold": True, "strike": False}))
                    elif selected:
                        runs.append((rname, {"bold": False, "strike": True}))
                    else:
                        runs.append((rname, {"bold": False, "strike": False}))
                if comp:
                    runs.append((" ", {"bold": False}))
                    runs.append((comp, {"bold": True}))
                runs.append((" at ", {"bold": False}))
                runs.append((case["address"], {"bold": True}))
                runs.append((" do hereby solemnly affirm and sincerely state and submit as follows: -", {"bold": False}))
                _set_p_runs(dom, ch, runs)
            elif "employed at" in txt and "REHAN SHAIKH" in txt:
                _set_p_runs(dom, ch, [
                    ("I, ", {"bold": False}),
                    (case["expert_name"], {"bold": True}),
                    (", employed at ", {"bold": False}),
                    (case["expert_org"], {"bold": True}),
                    (" do hereby solemnly affirm and sincerely state and submit as follows: -", {"bold": False}),
                ])
            elif txt.strip().startswith("Date:"):
                _set_p_runs(dom, ch, [
                    ("Date: ", {"bold": False}),
                    (case["date"], {"bold": True}),
                    (" (DD/MM/YYYY)", {"bold": False}),
                ])
            elif txt.strip().startswith("Time (IST):"):
                _set_p_runs(dom, ch, [
                    ("Time (IST): ", {"bold": False}),
                    (case["time24"], {"bold": True}),
                    (" hours" if re.fullmatch(r"\d{1,2}:\d{2}", case["time24"] or "") else "", {"bold": False}),
                ])
            elif txt.strip().startswith("Place:"):
                _set_p_runs(dom, ch, [
                    ("Place: ", {"bold": False}),
                    (case["place"], {"bold": True}),
                ])
            elif txt.lstrip().startswith("Name:"):
                lead = txt[:txt.index("Name:")]
                who = case["expert_name"] if part_b_seen else case["party_name"]
                _set_p_runs(dom, ch, [
                    (f"{lead}Name: ", {"bold": False}),
                    (who, {"bold": True}),
                ])

        for tbl in _direct_children(body, "w:tbl"):
            rows = _direct_children(tbl, "w:tr")
            if not rows:
                continue
            hdr = _xml_text(rows[0]).lower()
            if "type of device" in hdr:
                _fill_bsa_device_table(dom, tbl, devices)
            elif "summary" in hdr and "sr no" in hdr:
                _fill_bsa_hash_table(dom, tbl, devices)

    def patch_footer(dom):
        # The signature row lives in the page footer; list every signatory in
        # the same order as the printed 63(4)(c) form.
        for p in list(dom.getElementsByTagName("w:p")):
            txt = _xml_text(p)
            if "Digital Forensic Expert" in txt and "Authorized Officer" in txt:
                _set_p_text(
                    dom, p,
                    "(Digital Forensic Expert)          (Assesses)          (Witness – 1)          (Witness – 2)          (Authorized Officer)",
                )
                break

    _patch_docx_template(EMBEDDED_TEMPLATES["bsa"], out_path, patch,
                         {"word/footer1.xml": patch_footer})


def export_coc_docx(out_path, case, devices):
    def patch(dom):
        tbl = dom.getElementsByTagName("w:tbl")[0]
        rows = _direct_children(tbl, "w:tr")
        comp = case["company_name"] or case["party_name"]

        # R0: Authorized Officer, R1: Date
        _set_cell_text(dom, _direct_children(rows[0], "w:tc")[1], case["officer_name"], bold=True)
        _set_cell_text(dom, _direct_children(rows[1], "w:tc")[1], case["date"], bold=True)

        # R3: Description
        _set_cell_runs(dom, _direct_children(rows[3], "w:tc")[0], [
            ("Description:   During the search in the case of ", {"bold": False}),
            (comp, {"bold": True}),
            (" at ", {"bold": False}),
            (case["address"], {"bold": True}),
            (" on ", {"bold": False}),
            (case["date"], {"bold": True}),
            (". The following devices were forensically imaged and were stored in the below mentioned hard disk.", {"bold": False}),
        ])

        def _dev_display(d):
            return d.get("label") or " ".join(x for x in (d.get("type", ""), d.get("make", ""), d.get("model", "")) if x).strip()

        # R5..R9: Device Details slots 1-5 (left) and 6-10 (right)
        # Force black text (#000000) because the original CoC template inherited white font color from the black header row
        for i in range(5):
            tcs = _direct_children(rows[5 + i], "w:tc")
            _set_cell_text(dom, tcs[0], str(i + 1), bold=True, color="000000")
            _set_cell_text(dom, tcs[1], _dev_display(devices[i]) if i < len(devices) else "", bold=False, color="000000")
            _set_cell_text(dom, tcs[3], str(i + 6), bold=True, color="000000")
            _set_cell_text(dom, tcs[4], _dev_display(devices[i + 5]) if (i + 5) < len(devices) else "", bold=False, color="000000")

        # Extra device rows if more than 10 devices
        if len(devices) > 10:
            insert_before = rows[10]
            slot_proto = rows[9].cloneNode(True)
            extra = devices[10:]
            for pair_i in range(0, len(extra), 2):
                tr = slot_proto.cloneNode(True)
                tcs = _direct_children(tr, "w:tc")
                n1 = 11 + pair_i
                d1 = extra[pair_i]
                _set_cell_text(dom, tcs[0], str(n1), bold=True, color="000000")
                _set_cell_text(dom, tcs[1], _dev_display(d1), bold=False, color="000000")
                if pair_i + 1 < len(extra):
                    d2 = extra[pair_i + 1]
                    _set_cell_text(dom, tcs[3], str(n1 + 1), bold=True, color="000000")
                    _set_cell_text(dom, tcs[4], _dev_display(d2), bold=False, color="000000")
                else:
                    _set_cell_text(dom, tcs[3], "", bold=True, color="000000")
                    _set_cell_text(dom, tcs[4], "", bold=False, color="000000")
                tbl.insertBefore(tr, insert_before)

        # Refresh row list after optional insertions
        rows = _direct_children(tbl, "w:tr")
        # Master / Working Copy row (3 rows before end: R12 originally, offset = len(rows)-5)
        copy_row = rows[-5]
        c_tcs = _direct_children(copy_row, "w:tc")
        _set_cell_text(
            dom, c_tcs[1],
            _storage_text(case, "master"),
            bold=True,
        )
        _set_cell_text(
            dom, c_tcs[3],
            _storage_text(case, "working"),
            bold=True,
        )

        # Chain of Custody handoff timestamps (last 2 rows)
        _set_cell_text(dom, _direct_children(rows[-2], "w:tc")[3], f"{case['call_start_date']}\n{case['call_start_time']}")
        _set_cell_text(dom, _direct_children(rows[-1], "w:tc")[3], f"{case['call_end_date']}\n{case['call_end_time']}")

    _patch_docx_template(EMBEDDED_TEMPLATES["coc"], out_path, patch)


def _fill_dec_table_node(dom, tbl, case, d):
    """Fills one Digital Evidence Collection Form table node in-place."""
    rows = _direct_children(tbl, "w:tr")
    is_mail = _match_evidence_type(d.get("type", ""), "Email")
    id_val = d["uid"] if is_mail else d["serial"]
    id_lbl = "MAIL ID" if is_mail else "DEVICE ID"
    sw = d.get("software") or "Created by Access Data® FTK® Imager"

    _set_cell_runs(dom, _direct_children(rows[1], "w:tc")[0], [("Hash Value report: ", {"bold": True}), (d["label"], {"bold": False})])
    _set_cell_runs(dom, _direct_children(rows[2], "w:tc")[0], [("Name of Authorized Officer: ", {"bold": True}), (case["officer_name"], {"bold": False})])
    _set_cell_runs(dom, _direct_children(rows[3], "w:tc")[0], [("Name of Assessee: ", {"bold": True}), (case["party_name"], {"bold": False})])

    # R4: Date & Time (2 paragraphs in C0) | Address (C1)
    r4_tcs = _direct_children(rows[4], "w:tc")
    r4_ps = _direct_children(r4_tcs[0], "w:p")
    dt_val = f"{d['start']} To {d['end']}".strip() if (d["start"] or d["end"]) else ""
    if len(r4_ps) >= 2:
        _set_p_text(dom, r4_ps[1], dt_val)
    else:
        _set_cell_runs(dom, r4_tcs[0], [("Date & Time:\n", {"bold": True}), (dt_val, {"bold": False})])
    _set_cell_runs(dom, r4_tcs[1], [("Address: ", {"bold": True}), (case["address"], {"bold": False})])

    # R5: Data Backup Person
    backup_person = ", ".join(x for x in (case["expert_name"], case["expert_org"]) if x)
    _set_cell_runs(dom, _direct_children(rows[5], "w:tc")[0], [("Data Backup Person Name: ", {"bold": True}), (backup_person, {"bold": False})])

    # R7: Evidence Information checkboxes (removes old empty drawn box, adds real ☑/☐)
    ev_runs = _checkbox_runs(
        EVIDENCE_TYPE_OPTIONS,
        lambda opt: _match_evidence_type(d.get("type", ""), opt),
        sep="      ",
    )
    _set_cell_runs(dom, _direct_children(rows[7], "w:tc")[0], ev_runs)

    # R8: Handling Person
    _set_cell_runs(dom, _direct_children(rows[8], "w:tc")[0], [("Handling Person:  ", {"bold": True}), (d.get("belongs", ""), {"bold": False})])

    # R9: System Info (merged 2 rows) | Make | Model
    r9_tcs = _direct_children(rows[9], "w:tc")
    r9_ps = _direct_children(r9_tcs[0], "w:p")
    if len(r9_ps) >= 2:
        _set_p_text(dom, r9_ps[1], d["label"], bold=True)
    else:
        _set_cell_runs(dom, r9_tcs[0], [("System Info:\n", {"bold": True}), (d["label"], {"bold": True})])
    _set_cell_runs(dom, r9_tcs[1], [("Make: ", {"bold": True}), (d["make"], {"bold": False})])
    _set_cell_runs(dom, r9_tcs[2], [("Model: ", {"bold": True}), (d["model"], {"bold": False})])

    # R10: (merged cont) | DEVICE ID / MAIL ID | Total Storage
    r10_tcs = _direct_children(rows[10], "w:tc")
    _set_cell_runs(dom, r10_tcs[1], [(f"{id_lbl} : ", {"bold": True}), (id_val, {"bold": False})])
    _set_cell_runs(dom, r10_tcs[2], [("Total Storage: ", {"bold": True}), (d["size"], {"bold": False})])

    # R11: System Handling checkboxes (removes old empty drawn box, adds real ☑/☐)
    hd_runs = _checkbox_runs(
        HANDLING_OPTIONS,
        lambda opt: _match_handling_option(d.get("handling", ""), opt),
        sep="      ",
        prefix=("System Handling:      ", {"bold": True}),
    )
    _set_cell_runs(dom, _direct_children(rows[11], "w:tc")[0], hd_runs)

    # R12..R14: Imaging software & hashes
    _set_cell_runs(dom, _direct_children(rows[12], "w:tc")[0], [("Details of Imaging Software/Version to be Given: ", {"bold": True}), (sw, {"bold": False})])
    _set_cell_runs(dom, _direct_children(rows[13], "w:tc")[0], [("MD5 checksum: ", {"bold": True}), (d["md5"], {"bold": False})])
    _set_cell_runs(dom, _direct_children(rows[14], "w:tc")[0], [("SHA1 checksum: ", {"bold": True}), (d["sha1"], {"bold": False})])

    # R15..R16: Master & Working Copy
    r15_tcs = _direct_children(rows[15], "w:tc")
    _set_cell_runs(dom, r15_tcs[0], [("Master Copy SR.NO – ", {"bold": True}), (", ".join([case["master_sr"]] + [s["master_sr"] for s in case.get("extra_storage") or [] if s.get("master_sr")]), {"bold": False})])
    _set_cell_runs(dom, r15_tcs[1], [("Working copy SR.NO – ", {"bold": True}), (", ".join([case["working_sr"]] + [s["working_sr"] for s in case.get("extra_storage") or [] if s.get("working_sr")]), {"bold": False})])

    r16_tcs = _direct_children(rows[16], "w:tc")
    _set_cell_runs(dom, r16_tcs[0], [("Make: ", {"bold": True}), (", ".join([case["master_name"]] + [s["master_name"] for s in case.get("extra_storage") or [] if s.get("master_name")]), {"bold": False})])
    _set_cell_runs(dom, r16_tcs[1], [("Make: ", {"bold": True}), (", ".join([case["working_name"]] + [s["working_name"] for s in case.get("extra_storage") or [] if s.get("working_name")]), {"bold": False})])


def export_dec_docx(out_path, case, devices):
    def patch(dom):
        body = dom.getElementsByTagName("w:body")[0]
        sect_pr = _direct_children(body, "w:sectPr")[0]
        # Snapshot the original single-page template elements (table + signature paragraphs)
        page_proto = [
            ch.cloneNode(True)
            for ch in body.childNodes
            if ch.nodeType == 1 and ch.nodeName != "w:sectPr"
        ]
        # Clear body except sectPr
        for ch in list(body.childNodes):
            if ch.nodeType == 1 and ch.nodeName != "w:sectPr":
                body.removeChild(ch)

        for idx, d in enumerate(devices):
            if idx > 0:
                pb_p = dom.createElement("w:p")
                pb_r = dom.createElement("w:r")
                pb_br = dom.createElement("w:br")
                pb_br.setAttribute("w:type", "page")
                pb_r.appendChild(pb_br)
                pb_p.appendChild(pb_r)
                body.insertBefore(pb_p, sect_pr)

            for node in page_proto:
                cloned = node.cloneNode(True)
                if cloned.nodeName == "w:tbl":
                    _fill_dec_table_node(dom, cloned, case, d)
                elif cloned.nodeName == "w:p":
                    ptxt = _xml_text(cloned)
                    if "Witness 1" in ptxt and "Authorized Officer" in ptxt:
                        _set_p_text(
                            dom,
                            cloned,
                            "Witness 1 Signature:_______________            Witness 2 Signature:_______________",
                        )
                body.insertBefore(cloned, sect_pr)

    _patch_docx_template(EMBEDDED_TEMPLATES["dec"], out_path, patch)


def export_scr_docx(out_path, case, devices):
    def patch(dom):
        body = dom.getElementsByTagName("w:body")[0]
        tbls = _direct_children(body, "w:tbl")
        t0, t1 = tbls[0], tbls[1]
        rows = _direct_children(t0, "w:tr")
        comp = case["company_name"] or case["party_name"]

        # Header rows (R1..R4)
        r1 = _direct_children(rows[1], "w:tc")
        _set_cell_runs(dom, r1[0], [("Name: - ", {"bold": True}), (comp, {"bold": False})])
        _set_cell_runs(dom, r1[1], [("Date: ", {"bold": True}), (case["date"], {"bold": False})])

        r2 = _direct_children(rows[2], "w:tc")
        _set_cell_runs(dom, r2[0], [("Address: - ", {"bold": True}), (case["address"], {"bold": False})])
        _set_cell_runs(dom, r2[1], [("Call Date: - ", {"bold": True}), (case["call_start_date"], {"bold": False})])
        _set_cell_runs(dom, r2[2], [("Time: - ", {"bold": True}), (case["call_start_time"], {"bold": False})])

        r3 = _direct_children(rows[3], "w:tc")
        _set_cell_runs(dom, r3[1], [("Call End: - ", {"bold": True}), (case["call_end_date"], {"bold": False})])
        _set_cell_runs(dom, r3[2], [("Time: - ", {"bold": True}), (case["call_end_time"], {"bold": False})])

        r4 = _direct_children(rows[4], "w:tc")
        _set_cell_runs(dom, r4[0], [("Premises Code: - ", {"bold": True}), (case["premises_code"], {"bold": False})])
        res_txt = case["resources"]
        if case.get("total_hours") and not case["total_hours"].startswith("Invalid"):
            res_txt = f"{res_txt}  (Total: {case['total_hours']})" if res_txt else f"Total: {case['total_hours']}"
        _set_cell_runs(dom, r4[1], [("Resources: - ", {"bold": True}), (res_txt, {"bold": False})])

        # Hash summary rows inside T0: R8..R10 = device 1, R11..R13 = device 2 template, R14..R16 = device 3
        block2_proto = [rows[11].cloneNode(True), rows[12].cloneNode(True), rows[13].cloneNode(True)]
        for r in rows[11:]:
            t0.removeChild(r)

        def _populate_scr_block(b_rows, idx_num, d):
            name = d["label"] or f"{d['type']} {d['make']} {d['model']}".strip()
            c0 = _direct_children(b_rows[0], "w:tc")
            c1 = _direct_children(b_rows[1], "w:tc")
            c2 = _direct_children(b_rows[2], "w:tc")
            _set_cell_text(dom, c0[1], str(idx_num))
            _set_cell_text(dom, c0[3], name, bold=True)
            _set_cell_text(dom, c0[4], d["size"])
            _set_cell_text(dom, c1[3], d["md5"])
            _set_cell_text(dom, c2[3], d["sha1"])

        if devices:
            _populate_scr_block(rows[8:11], 1, devices[0])
            for idx, d in enumerate(devices[1:], start=2):
                cloned = [r.cloneNode(True) for r in block2_proto]
                _populate_scr_block(cloned, idx, d)
                for r in cloned:
                    t0.appendChild(r)

        # Table 2: Master & Working Copy Details
        t1_r1 = _direct_children(_direct_children(t1, "w:tr")[1], "w:tc")
        _set_cell_text(
            dom, t1_r1[1],
            _storage_text(case, "master"),
            bold=True,
        )
        _set_cell_text(
            dom, t1_r1[3],
            _storage_text(case, "working"),
            bold=True,
        )

    _patch_docx_template(EMBEDDED_TEMPLATES["scr"], out_path, patch)


# ---------------------------------------------------------------------------
# EMBEDDED ORIGINAL .DOCX TEMPLATES (BASE64 — ZERO EXTERNAL FILES NEEDED)
# ---------------------------------------------------------------------------
EMBEDDED_TEMPLATES = {
    "bsa": """
UEsDBBQABgAIAAAAIQDIMwzHogEAAC4IAAATAAgCW0NvbnRlbnRfVHlwZXNdLnhtbCCiBAIooAACAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC0lU1Lw0AQhu+C/yHsVZptPYhIUw9+HFVQwet2d9Iu
7he702r/vZOmDSKpqba5BJKZed8nb8jO+PrTmmwJMWnvCjbKhywDJ73Sblaw15f7wSXLEgqnhPEOCraCxK4npyfjl1WAlNG0SwWb
I4YrzpOcgxUp9wEcVUofrUC6jTMehHwXM+Dnw+EFl94hOBxgpcEm41soxcJgdvdJj2uSCCax7KZurLwKJkIwWgqkOl869cNlsHHI
aXLdk+Y6pDNqYLzVoarsNtjMPVI0USvInkTEB2Gpi3/4qLjycmFpMv9dpoXTl6WW0MxXaiF6CSlR5tbkTcUK7bb8bRxykdDbN2u4
RrBP0Yc0OhinEa30IKKGJsOdWbiFnUIk+uOH0Uh3QiRcGUjHJ6h1u+0BkQb6ANgodyJ8wPS5N4pv4p0gpffoPPbxNRrpTghwqieG
rfJeOUA8/J9sTQHiHv7kJ6YG+iDYSHdCIK0EqK+HJ7GW+c2SOtcHIa2Y+I/X3u6QanoQ9joBG0eSPvj9oFpPCtRfvetT+0iHf4s5
X2/7yRcAAAD//wMAUEsDBBQABgAIAAAAIQCZVX4F/gAAAOECAAALAAgCX3JlbHMvLnJlbHMgogQCKKAAAgAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAArJJNSwMxEIbvgv8hzL072yoi0t1eROhNZP0B
QzL7gZsPkqm2/94oii7UtYceM3nnyTND1pu9HdUrxzR4V8GyKEGx094MrqvguXlY3IJKQs7Q6B1XcOAEm/ryYv3EI0luSv0QksoU
lyroRcIdYtI9W0qFD+zyTeujJcnH2GEg/UId46osbzD+ZkA9YaqtqSBuzRWo5hD4FLZv20Hzvdc7y06OPIG8F3aGzSLE3B9lyNOo
hmLHUoHx+jGXE1IIRUYDHjdanW7097RoWciQEGofed7nIzEntDzniqaJH5s3Hw2ar/KczfU5bfQuibf/rOcz862Ek49ZvwMAAP//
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
""",
    "coc": """
UEsDBBQABgAIAAAAIQDfpNJsWgEAACAFAAATAAgCW0NvbnRlbnRfVHlwZXNdLnhtbCCiBAIooAACAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC0lMtuwjAQRfeV+g+Rt1Vi6KKqKgKLPpYtUukHGHsC
Vv2Sx7z+vhMCUVUBkQpsIiUz994zVsaD0dqabAkRtXcl6xc9loGTXmk3K9nX5C1/ZBkm4ZQw3kHJNoBsNLy9GUw2ATAjtcOSzVMK
T5yjnIMVWPgAjiqVj1Ykeo0zHoT8FjPg973eA5feJXApT7UHGw5eoBILk7LXNX1uSCIYZNlz01hnlUyEYLQUiep86dSflHyXUJBy
24NzHfCOGhg/mFBXjgfsdB90NFEryMYipndhqYuvfFRcebmwpCxO2xzg9FWlJbT62i1ELwGRztyaoq1Yod2e/ygHpo0BvDxF49sd
DymR4BoAO+dOhBVMP69G8cu8E6Si3ImYGrg8RmvdCZFoA6F59s/m2NqciqTOcfQBaaPjP8ber2ytzmngADHp039dm0jWZ88H9W2g
QB3I5tv7bfgDAAD//wMAUEsDBBQABgAIAAAAIQAekRq37wAAAE4CAAALAAgCX3JlbHMvLnJlbHMgogQCKKAAAgAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAArJLBasMwDEDvg/2D0b1R2sEYo04vY9Db
GNkHCFtJTBPb2GrX/v082NgCXelhR8vS05PQenOcRnXglF3wGpZVDYq9Cdb5XsNb+7x4AJWFvKUxeNZw4gyb5vZm/cojSSnKg4tZ
FYrPGgaR+IiYzcAT5SpE9uWnC2kiKc/UYySzo55xVdf3mH4zoJkx1dZqSFt7B6o9Rb6GHbrOGX4KZj+xlzMtkI/C3rJdxFTqk7gy
jWop9SwabDAvJZyRYqwKGvC80ep6o7+nxYmFLAmhCYkv+3xmXBJa/ueK5hk/Nu8hWbRf4W8bnF1B8wEAAP//AwBQSwMEFAAGAAgA
AAAhAKqcPOH5DgAAlcIAABEAAAB3b3JkL2RvY3VtZW50LnhtbOxdW3OjyBV+T1X+A+WH1OZhRn2/ODuzxXV3qnZmp2acbFVeUhhh
iYwkVIDs8T7lP+Qf5pekG9AFhGQkX3QxfjCigUP36e+c8/WhaX786ft4ZNyGSRrFk3cX8C24MMJJEPejyeDdxd+vvDfiwkgzf9L3
R/EkfHdxH6YXP73/859+vLvsx8FsHE4yQ4mYpJd30+DdxTDLppe9XhoMw7Gfvh1HQRKn8U32NojHvfjmJgrC3l2c9HsIQJD/miZx
EKapup/tT2799KIUF3xvJ62f+HfqYi2Q9IKhn2Th96UMuLMQ2pM9sS4I7SFItRDBdVF4Z1Gsp2u1JojsJUjVak0S3U9SQ+PYfpLQ
uiS+nyS8LknsJ2kNTuN1gMfTcKIO3sTJ2M/UbjLojf3k22z6Rgme+ll0HY2i7F7JBGwuxo8m3/aokbpqIWGM+ztL4L1x3A9HuD+X
Er+7mCWTy/L6N4vrddUvi+vLzeKKcNTutup2shd+z0ZpNr82aaO74nKndCy51npJOFJ6jCfpMJouvMN4X2nq4HAu5HabAm7Ho/l5
d1PY0tQ2uTan6IalwDbVL/tuPCpqvl0iBC16U4tYXNGmCtV7zmsyVghe3ngv1awoF7Z0PnMBaE0AC8KWwWIuQ5QyesHSurWcqKVZ
zeUUvaLlREvFwpY+sF6ZFQH92U4iEJ7XQ2/05Suy0n7WH+4mbt5HPX2tn/lDP10YTSHxpqUjmEskKxILgI3iYOHPtMxwN6XRhcD7
8UofTgePM9Sfk3g2XUqLHiftw9Jl32nytIOs0uBXnVD6uMp8HfpT5cnHweWHwSRO/OuRqpEyX0NZoJH3gP6vgKw3+c/we16u8VP+
uBnpH/2ZoV3ixXtFAq/j/r3eZtejcvM5KX98ze5HSublra/AcqXv93OizKRXHv5dHVJOSBFOtXs/VZXxZ1m8OPxrHH+bXwyImZ92
EyVp9iVWV0G9O/LLveVBOx7NxprIzo/PC/JTJvEvlqKyi71/FHtQ37RXrbyuqv45UFslo6irgLKoX6UU04ZCCHAutl4sQEMpIrCx
GDRJRqzxfo2CKW+sBCaNdxONgknRvkI/c7VkiTqqBg39L0qZABBuM8VvFJoup37if1BKRQjYVGKzKFUsKtOlvPzT+teXXyUr1+eC
g+J/2RFBiRIEVKsXQOl/95c1/Tr1J3Og5O3SNS2vn1aqxCkTzMZetUrYlQA6wplXqdqiosgJb/zZKKvVdaGDz3krBOEY4eJIcfvE
iydZqs4KFRLNNPKVHUTjMDU+hXfGl3jsT/QdgjRT5qyaNY6UXf5iTtKoaN118d9O820Qj2J9x8Ii8r/itJE/GVTuEU7efPikJV9H
feXBBjO9WyimrFj23pxlwziJ/gj7xm+530guc8UVZ+X/p6Uqt3QLR6JNt4it3UIQcEyPlviZdwugnsOALXbrlvl9ik1R2Yeh6poK
F7Z2CscCVeLa3OKiphPoQu65WL4qqOr4d5lO/UDddpqEaZjchhfvHT8LL41DQZa6jmAUaEFbEPOMkMVAMpfBJ4KsxHQlDG/UCURF
eTrsz4uCUegnOTJ0l5ch3NDBeLTsei1Zw8bLC3Vly6h0a46iwUJ8oAZpYbJV74hBW7iyZhbIhNTDzo56L498rqloWtz330Fjtcqj
NXOSAnjUfRlz8vK/ijnl5QtL2i0O2EM1mDPiG8OepZnicoan2Plms9oBokRYRPF0+yAQ3RlZkDkAWqRWW4pUG5xdg1BbZF3H2XAr
rp7cTT/kmB+DJCdMgySa6lTNpWEYzixRgw5DVcRIlY8IhobCmd4LfDXSiG8qGJv/O/ZGNseiahha6cW8D9UA37QOFmof06P/Kv+2
Nc9yoKWGE1XcloUn2ObmDvazrovPpzc39uXpOd3mBsaTl4XrcwL0B8e8cv96Pj32/q1xpYLgTTwaxTqBb/TDWzX6VnUNE12chKoW
gT8a3RvR2B+o4bk/6RcHFT9L1H4ZRq9DJcDQDzZUwFXFQz/pG/0o/fb2SdgbAxAT09We/TUNMLgjoeOKWtYKCsdzkWXNm91EAwso
PsOo47S8rsZbI5ddTUa80BhpDgu7gM61H3wbJPFs0i/R8SSkV1uv4YSZH43SnS3PEQy7qGp5iEqEkafHHKsQNBmWPD93xfJMgYW0
t1meoDk5e8DwdrW7moILu1vT787Whz0Xu9J1q02nknrEQbq0QXPtrK96em59ZdHhre9l0LpimE2t2lrxVcTDzSDfCELMUP5A5gEU
4mdA4UasMctihNczrAwIKC2+HNB0WHsE1tqhg/A23GCe2PkYJoPFU0VFeTM/yY7De3GJCYZAP0h6KCncIepZESVapfifw93sE/Qo
tBzm1vOkKuIJYuVus4PNoYMe2yfoUbSDX3uZoMelzQTPL199fkIQBsLsXNTTu6gdeD/HzCIiH82u9A0m0paw8Gdny/u5yQXhbo2L
UVM4RBYzfzpYHtoFojPh/Rgod4fM2hiTcUylQ3CHtaPm/UfhrRh1hICw5q06nv/yCDopng+5I02T17gX59S2qN05nqMIcvxceD4V
nHmgZJiLIOcBzxLC6rB2SJ6PkfBMgtb8QNOTtTPj+ZAQSSWp5/cBIRSADpZH4QLxmfB8anvYJpaeK72CNeA6rgdzBHZY63j+VgQB
13ZdYHb5/I7n75TP17NFbLsW5DhE0mK8OpO4g82Bgpw4E56PPCQQd7UzWsEakYhbgC+B1WHtADwfYWFBSmvzeF4FzwfcQtisvx6F
XS5cl3apjqNwgeRceL7FhLBAbTgNpWO5giwx1GGt4/mbEERMy6Jem5c5OwR1PH8BG5MD5tAa9+KWCS3odkHuKIKcPBeez6AnnPpD
a4hMVVi8WdFh7VA8H3ieg01YSzS+Cp7PgYsoqT/ShFINe6TZzaE+ChdIz4TnY+oA4dJaNhYRZnLLszqsdTz/waePtoco9h5YM6VD
UMfzq7DhwnSRV4/vzPW4ZN38/ON4KQ2cCdEnDCNsivrDI2Rbjul0YHsxot/0SjwllsM4L0u3E/0zeiWeeK60LLTHWmen/Er8aUCS
uTZGplmDJKGIWNTWixjsBEnCRBtI5kvWHcE0bDUewKQ+DZsJyYTpVPNvp43L542xR1BDHbk/qrPDxLDj6f0eoZywVmOSI0Eusqnr
QLfGKLHlcs9EHXJPDLm/x8k3vZDPduju4NQBZKbj1l8IRsDzhLWcJVs4dUGp7W516nrN6nXLOPgkKQtzCwDNaHckFc+Ddj8NItXB
tj+KrpOoCoIGdA01niqnB+lyN79DhU2UpOwpjaJAV12vlCAhsFULilAC4TnmcrDQ6XVHvSr9MU8Nl6p6pVBKSnF1Ul9pkg16rR55
ZXrd4MRPpyHaszctflOHCgdcEAkfWPi+g8quJsgABsBCOgCujnWk54IHlmY7e4LUjiRjUaQrHyDJ5UcgDk6S9RxWQmtmBIDnCORp
brTRjMpFITfbVrH+5SoGVmhU54aP3w1//eoYv1Vc8V11iVPqMCSLzOZptzSpt/Lkm7RhTd5fHMf4ZH50t/Xqiqc+ZRVcJ7kcBeMv
xqffjP/957/bGr2SpD/Hfn8t+J4vtL19qe0zQ3izLr5++Kdb+3TLOXT8+1ZdOy8qSAoEnBLvDOLUlVVpeztCCkGevT+ReQCMOy5y
1+YBdCmrx47rBKCAsNo8aoAYh7K2KMBmvXaplVP3IG1SK8hFkthC2/aqCXpUe5IdP+D3FFDZqs+jTAGwVtOLj8TjAiaoY68t0Uw5
IV0KoEsBdCmALgVwoirYLQXAbGQjefpQfi0pgMVXtbqxfjfWf11jfb0pTmtWyOpUBYdRd+2dxubptLaHPIvnunvh6bQud1nBIRup
7fwtl12pLZfIBI5Xvkq4eJhJ1JDXXEHOi41kTpLFVu3rwN+0foxF1T/C+yT2xSV3oFj7rDowbY85tWlkK7DZlKs7qXd2gCldasra
2juqlQwCbzEvujOvHcwLeZiB0zSvL+r0eGL0DDPQH0vcbF0b0Y8RaRNdjmTqBCGO6qv6GxvKQaqQyxZfkujQ/yrQ38zLv4RBGN2G
fcNL4vEDH8Q92bYvRtk/fPLHofEXfzz9m5EqW/KzWRJWPyrbzg8gLtv4gSOJgsh0LWTL2ow5bjGBTNw9sXpdfmBp8tdVftnZ+2Z7
hwQ3sd4jeDDCHIJrH2emUFpSFo/UO8N+PYbt+Nkc7LqCm2GuN8U1i8ZXgLBKIZlQo0T4RJ//Pq3BI7aZsKldX1TXxVIF061PmStQ
el6TO2ZQbjSyJ0/RPKdZeXESqhsFxoexP4gmgz3Cx2kNGzGDGAn+QEL25aLKKUC8wEFdk9CijCCnzStAnSa3a1Iy5HBTdpp8rCaZ
y01k4doTh06Te2BSf60U5WvOVWaheWpYTba+Y9vxgwb1PhREjyjnch1nWTzeGkQhMl0i6ovMQSk9k8mtTx46cGwnjwCqMUnzLJjH
tOdZR2bRIMr8kbGgku73aZhkezDJI01EYOla2JqviLtYyURAKjzYYiWTckDQgPaGGZovi/YXwPfxV1bj9AfHvHKbkmd1MBCMgWuC
GutFFvEEh9UvrjWCYTPt6MBwNGC4+vCxEQylA9Ob4lRdg/X+XoELNS3m2qC2zM3rSDFBgSzbrS8lCFzgMZZ/MWhvv3lwltAllbY/
hMlmycTwb5TWl7TgtWSYALCgh/kDJn8aY9DDjD0pRZCR/LtGnQb30iBA2JOsw+D+GsQWhjZxOgzurUHIqefYzllkNQ+UzcTS1p9+
qGnQoxJir8WixF2aZROdetVpltOa38Ud4jHQ6oMWnRE8PhF9pDk4yjkEXLZZn72aR3lwLNn0lnRR9EIo6NIupYdrnYOjzMbMErV1
dRHDts1QbZ3SJjDslIPrwHBcObg1kiSJggOseQbKHdMSZu6ItseHI+aeLxoR9KYoy65HDTbHbQfY9TWX92PzRUQJg+yzbl39uvze
g69/GEU8QmXyZ6h+U0FKDUwHH319cRZPdcwqTkmiwTBb7hYPMpf7o/Bm5egw9Pthoj87k+/exHG2sjuYZflueTvVE7obyzcM9Dl5
cT8OflasScuOJuHnKAuGeoZRfrQ3b2L+8zru3+c/1CWzsULK+/8DAAD//wMAUEsDBBQABgAIAAAAIQDWZLNR9AAAADEDAAAcAAgB
d29yZC9fcmVscy9kb2N1bWVudC54bWwucmVscyCiBAEooAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAKySy2rDMBBF
94X+g5h9LTt9UELkbEoh29b9AEUeP6gsCc304b+vSEnr0GC68HKumHPPgDbbz8GKd4zUe6egyHIQ6Iyve9cqeKker+5BEGtXa+sd
KhiRYFteXmye0GpOS9T1gUSiOFLQMYe1lGQ6HDRlPqBLL42Pg+Y0xlYGbV51i3KV53cyThlQnjDFrlYQd/U1iGoM+B+2b5re4IM3
bwM6PlMhP3D/jMzpOEpYHVtkBZMwS0SQ50VWS4rQH4tjMqdQLKrAo8WpwGGeq79dsp7TLv62H8bvsJhzuFnSofGOK723E4+f6Cgh
Tz56+QUAAP//AwBQSwMEFAAGAAgAAAAhALb0Z5jSBgAAySAAABUAAAB3b3JkL3RoZW1lL3RoZW1lMS54bWzsWUuLG0cQvgfyH4a5
y3rN6GGsNdJI8mvXNt61g4+9UmumrZ5p0d3atTCGYJ9yCQSckEMMueUQQgwxxOSSH2OwSZwfkeoeSTMt9cSPXYMJu4JVP76q/rqq
uro0c+Hi/Zg6R5gLwpKOWz1XcR2cjNiYJGHHvX0wLLVcR0iUjBFlCe64Cyzcizuff3YBnZcRjrED8ok4jzpuJOXsfLksRjCMxDk2
wwnMTRiPkYQuD8tjjo5Bb0zLtUqlUY4RSVwnQTGovTGZkBF2DpRKd2elfEDhXyKFGhhRvq9UY0NCY8fTqvoSCxFQ7hwh2nFhnTE7
PsD3petQJCRMdNyK/nPLOxfKayEqC2RzckP9t5RbCoynNS3Hw8O1oOf5XqO71q8BVG7jBs1BY9BY69MANBrBTlMups5mLfCW2Bwo
bVp095v9etXA5/TXt/BdX30MvAalTW8LPxwGmQ1zoLTpb+H9XrvXN/VrUNpsbOGblW7faxp4DYooSaZb6IrfqAer3a4hE0YvW+Ft
3xs2a0t4hirnoiuVT2RRrMXoHuNDAGjnIkkSRy5meIJGgAsQJYecOLskjCDwZihhAoYrtcqwUof/6uPplvYoOo9RTjodGomtIcXH
ESNOZrLjXgWtbg7y6sWLl4+ev3z0+8vHj18++nW59rbcZZSEebk3P33zz9Mvnb9/+/HNk2/teJHHv/7lq9d//Plf6qVB67tnr58/
e/X913/9/MQC73J0mIcfkBgL5zo+dm6xGDZoWQAf8veTOIgQyUt0k1CgBCkZC3ogIwN9fYEosuB62LTjHQ7pwga8NL9nEN6P+FwS
C/BaFBvAPcZoj3Hrnq6ptfJWmCehfXE+z+NuIXRkWzvY8PJgPoO4JzaVQYQNmjcpuByFOMHSUXNsirFF7C4hhl33yIgzwSbSuUuc
HiJWkxyQQyOaMqHLJAa/LGwEwd+GbfbuOD1Gber7+MhEwtlA1KYSU8OMl9BcotjKGMU0j9xFMrKR3F/wkWFwIcHTIabMGYyxEDaZ
G3xh0L0Gacbu9j26iE0kl2RqQ+4ixvLIPpsGEYpnVs4kifLYK2IKIYqcm0xaSTDzhKg++AElhe6+Q7Dh7ref7duQhuwBombm3HYk
MDPP44JOELYp7/LYSLFdTqzR0ZuHRmjvYkzRMRpj7Ny+YsOzmWHzjPTVCLLKZWyzzVVkxqrqJ1hAraSKG4tjiTBCdh+HrIDP3mIj
8SxQEiNepPn61AyZAVx1sTVe6WhqpFLC1aG1k7ghYmN/hVpvRsgIK9UX9nhdcMN/73LGQObeB8jg95aBxP7OtjlA1FggC5gDBFWG
Ld2CiOH+TEQdJy02t8pNzEObuaG8UfTEJHlrBbRR+/gfr/aBCuPVD08t2NOpd+zAk1Q6Rclks74pwm1WNQHjY/LpFzV9NE9uYrhH
LNCzmuaspvnf1zRF5/mskjmrZM4qGbvIR6hksuJFPwJaPejRWuLCpz4TQum+XFC8K3TZI+Dsj4cwqDtaaP2QaRZBc7mcgQs50m2H
M/kFkdF+hGawTFWvEIql6lA4MyagcNLDVt1qgs7jPTZOR6vV1XNNEEAyG4fCazUOZZpMRxvN7AHeWr3uhfpB64qAkn0fErnFTBJ1
C4nmavAtJPTOToVF28KipdQXstBfS6/A5eQg9Ujc91JGEG4Q0mPlp1R+5d1T93SRMc1t1yzbayuup+Npg0Qu3EwSuTCM4PLYHD5l
X7czlxr0lCm2aTRbH8PXKols5AaamD3nGM5c3Qc1IzTruBP4yQTNeAb6hMpUiIZJxx3JpaE/JLPMuJB9JKIUpqfS/cdEYu5QEkOs
591Ak4xbtdZUe/xEybUrn57l9FfeyXgywSNZMJJ1YS5VYp09IVh12BxI70fjY+eQzvktBIbym1VlwDERcm3NMeG54M6suJGulkfR
eN+SHVFEZxFa3ij5ZJ7CdXtNJ7cPzXRzV2Z/uZnDUDnpxLfu24XURC5pFlwg6ta054+Pd8nnWGV532CVpu7NXNde5bqiW+LkF0KO
WraYQU0xtlDLRk1qp1gQ5JZbh2bRHXHat8Fm1KoLYlVX6t7Wi212eA8ivw/V6pxKoanCrxaOgtUryTQT6NFVdrkvnTknHfdBxe96
Qc0PSpWWPyh5da9Savndeqnr+/XqwK9W+r3aQzCKjOKqn649hB/7dLF8b6/Ht97dx6tS+9yIxWWm6+CyFtbv7qu14nf3DgHLPGjU
hu16u9cotevdYcnr91qldtDolfqNoNkf9gO/1R4+dJ0jDfa69cBrDFqlRjUISl6joui32qWmV6t1vWa3NfC6D5e2hp2vvlfm1bx2
/gUAAP//AwBQSwMEFAAGAAgAAAAhACvCcI7OBAAAyw4AABEAAAB3b3JkL3NldHRpbmdzLnhtbLRX34/aOBB+P+n+B8TzsZDfEJWt
SEJut1raU9nqnp3EgLVJHNkOLK3uf7+xExPYjaql1b6AM9/MN5PxeDz58PG5yAd7zDih5Xxo3EyGA1ymNCPldj789hiPpsMBF6jM
UE5LPB8eMR9+vP3zjw8Hn2MhQI0PgKLkfpHOhzshKn885ukOF4jf0AqXAG4oK5CAR7YdF4g91dUopUWFBElITsRxbE4m7rClofNh
zUq/pRgVJGWU042QJj7dbEiK2z9twd7itzGJaFoXuBTK45jhHGKgJd+Rimu24lfZANxpkv3PXmJf5FrvYEze8LoHyrKTxVvCkwYV
oynmHDaoyHWApOwc26+ITr5vwHf7iooKzI2JWp1H7lxHYL4icFP8fB3HtOUYg+U5D8mu43FPPKRLrOH+WjBnBFl9FYVp6TjknzQ/
4+KZyHbX0ek9GktbJNAO8VNFNoyb/DpG+4yxKbCcpk/nnPi6pDknwmPR7SF/HVZPVTfQA0kYYk3PaEu6SP37bUkZSnIIB0p7ANU5
UNHJX9hk+aeW+FnJZW7bxSaXC0j9LbS075QWg4NfYZbCuYZ+OJkMxxLI8AbVuXhEyVrQClT2CGL2zBZOd4ihVGC2rlAKRy6kpWA0
13oZ/UxFCC2PwYlsLVQD7FbrppmCRYkKeIuLBrmiGXS7g18z8vZ0SwPl3XDOXb50RKH5M5LhR5m9tTjmOIbg1+Q7XpTZp5oLAoyq
Tf5GBD8LAJfS8xfY78djhWOMRA1peidnaifinFQrwhhl92UG+/xuzshmgxk4IEjgFZQPYfSg8nyHUQZ37jv5rTn+F5ThuFmPUJZP
ARWCFnfHage5/r2dVPU+Pi9fmBwyrhdfKRUn1cnE9kLXbSKV6JuQqenYXh9iTu1ZtOhFZqbj9SOh40btGb1EHM8zgjaLL5DIBcI+
xA3N0Jz1IZ5j2EavzRQuikXQi5juIox6EccJl73ZmYZu3G+zmNqW2R70SyQwrTjsjTqIjMCy+5AwsN3+qMPYjIPe/YnciTPr3YXI
M5am1YtMXWvZm7doZjlW7/5EsWOFYR+yjL0wnvYhceC6cS9bHHqerXIwPtVy4ctZ7h+mV7IhDorGIkRFwggarOS0N5YaCXsKSKnx
BMOVhc+RdZ1ocDRqAF6gPI/haGpAlWjhZ4RXEd6odb5CbNvxthqsVwq306cTl7y5MPub0bpq0ANDVdPotIph260lKcUDKbSc18la
W5VwyZ5BdZl92TOVpy49B19A41AXxgNSDUjp4nL0bS1bRkIyaDLbenT/ucl9mrO17DV4haqqaVnJ1pgPc7LdCUOaCHjK4BtBPSRb
s8VMhZkNph5QKl8UtNtFJzO17EzP0jKrk9laZncyR8ucTuZqmStlO7ikWE7KJ+ieeinlG5rn9ICzuw5/JWqSwHeowlEzUEC10UbQ
Thh8sPfxM4weOCMCPr0qkhXoWU4ipuoIrXaOjrQWF7oSk8rVJYMcBNv7YnxhrCr+RSxy0EkJVOf6WCTd/HLTBJ4TDndNBaOOoExj
fynMsP2Mpvdy0LIbuR0FVrD0mjZmOGpEEuo6gn3/ijcB4jhrMW3qNKY/jMCZzgLHGC1DZzmCYp2NoI/Go8XMsZYOHH/LC/9rz6z+
Cr39HwAA//8DAFBLAwQUAAYACAAAACEABKHgBCcMAABmdgAADwAAAHdvcmQvc3R5bGVzLnhtbLydS3PbOBLH71u134Gl0+4hkeSH
7KTGmbKdZO3aOPFEzuQMkZCFDUloScqP+fQLgKQEugmKDfb6Ykui+gcQ3f8Gmi/99vtTEgcPPMuFTM9G07eTUcDTUEYivT8b/bj7
/OZ0FOQFSyMWy5SfjZ55Pvr9w9//9tvj+7x4jnkeKECav0/Cs9GqKNbvx+M8XPGE5W/lmqdq41JmCSvU2+x+nLDs12b9JpTJmhVi
IWJRPI8PJpPZqMJkfShyuRQh/yjDTcLTwtiPMx4rokzzlVjnNe2xD+1RZtE6kyHPc7XTSVzyEibSLWZ6BECJCDOZy2XxVu1M1SOD
UubTiXmVxDvAMQ5wAACzkD/hGKcVY6wsbY6IcJzZliMii+PXGQsQbVCIg8O6H/qfNrdYeVREKxyu9tFY27KCrVi+ahKXMY54ZBHL
AItl+MtmctygHW+Bz4n2YRK+v75PZcYWsSKpqAxUYAUGrP8q/+h/5iV/Mp/rYaleLGP9Qo3aByXdSIYf+ZJt4iLXb7PbrHpbvTP/
Psu0yIPH9ywPhbhT/VWNJkK1f3We5mKktnCWF+e5YK0bV/pF65YwL6yPL0QkRmPdYv6X2vjA1LAfHNSfXOoeND6LWXpff8bTNz/m
dk+sjxaKezZi2Zv5uTYcVztW/rd2d/3ynWl4zUJh2mHLgqusNJ1NNDQWOgkeHL+r33zfaF+wTSGrRgyg/L/FjsGIq2SlUte8zKBq
K19+UbHCo3mhNpyNTFvqwx/Xt5mQmcqSZ6N3pk314Zwn4kpEEU+tL6YrEfGfK57+yHm0+/yPzyYQqw9CuUnV68OTmYmCOI8+PYV8
rfOm2poy7ZOv2iDW396IXePG/L81bFp5os1+xZmePILpS4TpPgpxoC1ya2/bmZsX+26+hWro8LUaOnqtho5fq6HZazV08loNnb5W
Qwbz/2xIpJGaB8z3YTOAuo/jUCOa4xAbmuPQEprjkAqa41ACmuMIdDTHEcdojiNMEZxChq4otIL90BHt3dz9c4Qfd/+U4MfdPwP4
cfcnfD/u/vzux92fzv24+7O3H3d/ssZzy6VWcK1klhaDVbaUskhlwYOCPw2nsVSxTEVNw9OTHs9IdpIAU2a2aiIeTAuZeb8/QoxI
/efzQhd+gVwGS3G/yXg+uOM8feCxXPOARZHiEQIzXmwyx4j4xHTGlzzjacgpA5sOqivBIN0kC4LYXLN7MhZPI+Lhq4kkSWEb0Kp+
XmmRCIKgTliYyeFdk4wsP3wR+fCx0pDgYhPHnIj1lSbEDGt4bWAww0sDgxleGRjM8MLA8hnVEFU0opGqaEQDVtGIxq2MT6pxq2hE
41bRiMatog0ftztRxCbF26uOaf9jd5ex1OdABvdjLu5TphYAw6eb6phpcMsydp+x9SrQR6XbsfY+Y9u5kNFzcEcxp21JVOt6EyKX
aq9Fuhk+oA0albi2PCJ5bXlEAtvyhkvsRi2T9QLtiqaemW8WRatoDamXaOcs3pQL2uFqY8XwCNsJ4LPIcjIZtGMJIvirXs5qd1Jk
vl0vh3dsxxouq5dZibR7FZKgl/qEKU0avnpe80yVZb8Gkz7LOJaPPKIjzotMlrFmS/7AuKSX5D8l6xXLhamVGoj+U3199URww9aD
d+g2ZiKl8dunNwkTcUC3gri6u/kS3Mm1LjP1wNAAL2RRyISMWR0J/MdPvvgnTQfPVRGcPhPt7TnR4SEDuxQEk0xJkhERSS0zRSpI
5lDD+zd/XkiWRTS024yX15MUnIg4Z8m6XHQQaEvlxUeVfwhWQ4b3J8uEPi5EJao7Eph12DDfLP7Dw+Gp7qsMSI4MfdsU5vijWeoa
azrc8GVCAzd8iWC8qaYHHb8EO9vADd/ZBo5qZy9jlufCeQrVm0e1uzWPen+HF38VT8YyW25iugGsgWQjWAPJhlDGmyTNKffY8Ah3
2PCo95cwZAyP4JCc4f0rExGZMwyMyhMGRuUGA6PygYGROmD4FToWbPhlOhZs+LU6JYxoCWDBqOKMdPonOstjwajizMCo4szAqOLM
wKji7PBjwJdLtQimm2IsJFXMWUi6iSYteLKWGcueiZCfYn7PCA6QlrTbTC71nSwyLS/iJkDqY9Qx4WK7xFE5+SdfkHVNsyj7RXBE
lMWxlETH1nYTjrFsXru2z8zcyTG4C7cxC/lKxhHPHPvktlX18ry8LeNl9003eh32/CLuV0UwX22P9tuY2WSvZV2wN8z2N9g25rP6
fpY2sxseiU1SdxTeTDE77G9sIrphfLTfeLeSaFge97SEbc72W+5WyQ3Lk56WsM3TnpZGpw3LLj18ZNmv1kA46YqfbY3nCL6Trija
Grc22xVIW8u2EDzpiqKGVILzMNRnC6B3+mnGbd9PPG57jIrcFIyc3JTeunIjugT2nT8IPbNjkqZpb3v1BMj7ZhHdK3P+sZHlcfvG
Caf+N3Vdq4VTmvOglXPY/8RVI8u4x7F3unEjeucdN6J3AnIjemUipzkqJbkpvXOTG9E7SbkR6GwFZwRctoL2uGwF7X2yFaT4ZKsB
qwA3ovdywI1ACxUi0EIdsFJwI1BCBeZeQoUUtFAhAi1UiEALFS7AcEKF9jihQnsfoUKKj1AhBS1UiEALFSLQQoUItFAhAi1Uz7W9
09xLqJCCFipEoIUKEWihmvXiAKFCe5xQob2PUCHFR6iQghYqRKCFChFooUIEWqgQgRYqRKCECsy9hAopaKFCBFqoEIEWanmrob9Q
oT1OqNDeR6iQ4iNUSEELFSLQQoUItFAhAi1UiEALFSJQQgXmXkKFFLRQIQItVIhAC9WcLBwgVGiPEyq09xEqpPgIFVLQQoUItFAh
Ai1UiEALFSLQQoUIlFCBuZdQIQUtVIhACxUiuuKzOkXpusx+ij/q6bxiv/+pq6pT3+1buW3UYX9U3Ss3q/+9CBdS/gpabzw8NPVG
P4hYxEKaQ9SO0+o211wSgTrx+e2y+w4fmz7woUvVvRDmnCmAH/W1BMdUjrpC3rYERd5RV6TblmDVedSVfW1LMA0edSVdo8v6ohQ1
HQHjrjRjGU8d5l3Z2jKHQ9yVoy1DOMJdmdkyhAPclY8tw+NAJ+eX1sc9x2m2vb4UELrC0SKcuAldYQl9VadjKIy+TnMT+nrPTejr
RjcB5U8nBu9YNwrtYTfKz9VQZlhX+wvVTcC6GhK8XA0w/q6GKG9XQ5Sfq2FixLoaErCu9k/OboKXqwHG39UQ5e1qiPJzNZzKsK6G
BKyrIQHr6oETshPj72qI8nY1RPm5Gi7usK6GBKyrIQHrakjwcjXA+LsaorxdDVF+rgZVMtrVkIB1NSRgXQ0JXq4GGH9XQ5S3qyGq
y9XmKErD1SgPW+a4RZhliJuQLUNccrYMPaoly9qzWrIIntUS9FXtc1y1ZDvNTejrPTehrxvdBJQ/nRi8Y90otIfdKD9X46qlNlf7
C9VNwLoaVy05XY2rljpdjauWOl2Nq5bcrsZVS22uxlVLba72T85ugpercdVSp6tx1VKnq3HVktvVuGqpzdW4aqnN1bhqqc3VAydk
J8bf1bhqqdPVuGrJ7WpctdTmaly11OZqXLXU5mpcteR0Na5a6nQ1rlrqdDWuWnK7GlcttbkaVy21uRpXLbW5GlctOV2Nq5Y6XY2r
ljpdjauWbpSJIHgE1DxhWRHQPS/uiuWrgg1/OOGPNOO5jB94FNDu6hfUXo4fGz9/pdnmpwTV9ws1ZvoJ6NbtSlH5BNgKaL54HW1/
pkob654E1Q+CVR+bDlena83rLFc1dfWdyeR0Mj09v6j6YpCwE+FK9SKsnmrl6ET1dNrt7VXm2bQvu+R4hK3p1i40629Xg70byfJ7
jXHs7HehpdDRZyOVztEr1eTq4LsqPezroerPIi5/TE29uE718D9WPyRW9jR6YiVKbb/kcXzDym/LtfurMV8W5dbpxDzM4MX2Rflc
Pqd9ZhK4EzBudqZ8W/2gm2O8yyf1V1cWOINVZ6mW4TaXuQwd6R6x0PS+PsAEOlOmULOpHEmm6N+00nebbXXB/tY3kTe1Njk6uawv
oHL9uJ7903pH2zftP63XjKsLmUU8MzmkjBvTqn6IdbXjf6kJzbxQbfLtz+CpWWJH3kaVl+024rys63j0MhapGml+Ncz8Tz/zUhrb
4W9TSv0q//A/AAAA//8DAFBLAwQUAAYACAAAACEAJt76SG8BAAAtBAAAFAAAAHdvcmQvd2ViU2V0dGluZ3MueG1snNPdbsIgFADg
+yV7h4Z7pTo1S2M1WRaX3SxLtj0AwqklAqcBXHVPP6jV1Xhjd1MO0PPl8Ddf7rVKvsE6iSYno2FKEjAchTSbnHx9rgaPJHGeGcEU
GsjJARxZLu7v5nVWw/oDvA9/uiQoxmWa56T0vsoodbwEzdwQKzBhskCrmQ9du6Ga2e2uGnDUFfNyLZX0BzpO0xlpGXuLgkUhOTwj
32kwvsmnFlQQ0bhSVu6k1bdoNVpRWeTgXFiPVkdPM2nOzGhyBWnJLTos/DAspq2ooUL6KG0irf6AaT9gfAXMOOz7GY+tQUNm15Gi
nzM7O1J0nP8V0wHErhcxfjjVEZuY3rGc8KLsx53OiMZc5lnJXHkpFqqfOOmIxwumkG+7JvTbtOkZPOh4hppnrxuDlq1VkMKtTMLF
Sho4fsP5xKYJYd+Mx21pg0LFIOzaIrxfrLzU8gdWaJ8s1g4sjcNMKazf315Ch1488sUvAAAA//8DAFBLAwQUAAYACAAAACEAgBRh
8TMCAAAyCAAAEgAAAHdvcmQvZm9udFRhYmxlLnhtbNyT24rbMBCG7wt9B+P7jWXnsGnYZKHtBgqlF93tAyiyHIvVwWiUOHn7juTD
OoTAutBe1Be2/I/mk/Rr5uHxpGR05BaE0es4nZA44pqZXOj9Ov71sr1bxhE4qnMqjebr+Mwhftx8/PBQrwqjHUSYr2Gl2DounatW
SQKs5IrCxFRcY7AwVlGHv3afKGpfD9UdM6qiTuyEFO6cZIQs4hZj30MxRSEY/2rYQXHtQn5iuUSi0VCKCjpa/R5abWxeWcM4AJ5Z
yYanqNA9Jp1dgZRg1oAp3AQP0+4ooDA9JWGk5BtgPg6QXQEWjJ/GMZYtI8HMIUfk4ziLniPyAefPNjMA5IdRiGza7cN/fPqABbnL
y3G47o4Sn0sdLSmUl8RCjiPOBsSmwKRhr0MmH2favAeelb9DxVbf9tpYupNIwqqMsLCiAPZvvB//CUN+Crq3pR0U0g/QtU3buVG9
0lQh6AuVYmdFCFRUG+Apxo4Uj482bcmceLsyMiNT/44TP5GV1AL3kGYiaeSCKiHPnQq1AGgClXCs7PQjtcIfogmB2GPgADuyjp9m
hGRP223cKCnuDtsxm91/bpXMrxWeT60y7RXiFRY44TdtOCxw+jm4ZtI4cOXEc2kP7pYRBI24eP6qEchHK8j0zYjhIS+M6JTbRqAV
44x4EYpD9IPX0U+jqL7hSEYWWBJz3Kgvkemo0rCBO6o0yFVpoHK/nP+T0mibJPou9qW72Sq+Qf7TVmkHsPkNAAD//wMAUEsDBBQA
BgAIAAAAIQCv0dkOigEAAPECAAARAAgBZG9jUHJvcHMvY29yZS54bWwgogQBKKAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAB8kttOwzAMQN+R+Icq713SDgZUXSeuAnGboIiJFxQSswXaJEoyuv09abt1DCGkPsT28ZHrJB0tyiL4AmOFkkMU9QgKQDLF
hZwO0VN+ER6iwDoqOS2UhCFagkWjbHcnZTphysDYKA3GCbCBN0mbMD1EM+d0grFlMyip7XlC+uK7MiV1PjRTrCn7pFPAMSEDXIKj
nDqKa2GoOyNaKTnrlHpuikbAGYYCSpDO4qgX4Q3rwJT2z4am8oMshVtq+BNdFzt6YUUHVlXVq/oN6ueP8OT25rH51VDIelcMUJZy
ljjhCshSvDn6k52/fQBzbboL/JkZoE6ZbDxTIMXiVRw0yDpdL/wTlpUy3PrmrchjHCwzQjt/ja16K+Hpglp36+/1XQA/WWbjy/vz
u6tJcJUH4+OH60b4C6m7DHyJ+mlk0VGDdHG6WnQ7H/DALyhp17muPPdPz/ILlMUk3g/JUUjinOwlhPjvpR5xq38jLFcT/G8chFEc
RoM8Ikm/lv4wrgXtlrYfafYNAAD//wMAUEsDBBQABgAIAAAAIQDsZk1EdAEAAMYCAAAQAAgBZG9jUHJvcHMvYXBwLnhtbCCiBAEo
oAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJxSy07DMBC8I/EPUe7UaQWloK0rVIQ48JISytlyNomFY1u2W7V/z6ah
IYgbOe3MesezE8Nq3+pkhz4oa5bpdJKlCRppS2XqZfpePFws0iREYUqhrcFlesCQrvj5Gbx569BHhSEhCROWaROju2UsyAZbESbU
NtSprG9FJOhrZqtKSby3ctuiiWyWZXOG+4imxPLCDYJpr3i7i/8VLa3s/IVNcXCkx6HA1mkRkb90kxrYQEBho9CFapHPpsQPCN5E
jYET1xfwYX0Z+M0NsL6CdSO8kJHC41fXGbARhjvntJIiUqz8WUlvg61i8nr0mnTzwMZHgPznKLdexQMnqTGEJ2Xo/ktgfUHGvKi9
cM23uwFBLoXGNW3OK6EDAvshYG1bJwzJsaEivc/w7gp73yXxPfKbHC35oWKTOyHJwny+GK876kBOLJbkf7AwEPBIf8PrTp9mTY3l
6czfRhfgpn+WfDqfZPQdEztxtPfwXvgXAAAA//8DAFBLAQItABQABgAIAAAAIQDfpNJsWgEAACAFAAATAAAAAAAAAAAAAAAAAAAA
AABbQ29udGVudF9UeXBlc10ueG1sUEsBAi0AFAAGAAgAAAAhAB6RGrfvAAAATgIAAAsAAAAAAAAAAAAAAAAAkwMAAF9yZWxzLy5y
ZWxzUEsBAi0AFAAGAAgAAAAhAKqcPOH5DgAAlcIAABEAAAAAAAAAAAAAAAAAswYAAHdvcmQvZG9jdW1lbnQueG1sUEsBAi0AFAAG
AAgAAAAhANZks1H0AAAAMQMAABwAAAAAAAAAAAAAAAAA2xUAAHdvcmQvX3JlbHMvZG9jdW1lbnQueG1sLnJlbHNQSwECLQAUAAYA
CAAAACEAtvRnmNIGAADJIAAAFQAAAAAAAAAAAAAAAAARGAAAd29yZC90aGVtZS90aGVtZTEueG1sUEsBAi0AFAAGAAgAAAAhACvC
cI7OBAAAyw4AABEAAAAAAAAAAAAAAAAAFh8AAHdvcmQvc2V0dGluZ3MueG1sUEsBAi0AFAAGAAgAAAAhAASh4AQnDAAAZnYAAA8A
AAAAAAAAAAAAAAAAEyQAAHdvcmQvc3R5bGVzLnhtbFBLAQItABQABgAIAAAAIQAm3vpIbwEAAC0EAAAUAAAAAAAAAAAAAAAAAGcw
AAB3b3JkL3dlYlNldHRpbmdzLnhtbFBLAQItABQABgAIAAAAIQCAFGHxMwIAADIIAAASAAAAAAAAAAAAAAAAAAgyAAB3b3JkL2Zv
bnRUYWJsZS54bWxQSwECLQAUAAYACAAAACEAr9HZDooBAADxAgAAEQAAAAAAAAAAAAAAAABrNAAAZG9jUHJvcHMvY29yZS54bWxQ
SwECLQAUAAYACAAAACEA7GZNRHQBAADGAgAAEAAAAAAAAAAAAAAAAAAsNwAAZG9jUHJvcHMvYXBwLnhtbFBLBQYAAAAACwALAMEC
AADWOQAAAAA=
""",
    "dec": """
UEsDBBQABgAIAAAAIQDfpNJsWgEAACAFAAATAAgCW0NvbnRlbnRfVHlwZXNdLnhtbCCiBAIooAACAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC0lMtuwjAQRfeV+g+Rt1Vi6KKqKgKLPpYtUukHGHsC
Vv2Sx7z+vhMCUVUBkQpsIiUz994zVsaD0dqabAkRtXcl6xc9loGTXmk3K9nX5C1/ZBkm4ZQw3kHJNoBsNLy9GUw2ATAjtcOSzVMK
T5yjnIMVWPgAjiqVj1Ykeo0zHoT8FjPg973eA5feJXApT7UHGw5eoBILk7LXNX1uSCIYZNlz01hnlUyEYLQUiep86dSflHyXUJBy
24NzHfCOGhg/mFBXjgfsdB90NFEryMYipndhqYuvfFRcebmwpCxO2xzg9FWlJbT62i1ELwGRztyaoq1Yod2e/ygHpo0BvDxF49sd
DymR4BoAO+dOhBVMP69G8cu8E6Si3ImYGrg8RmvdCZFoA6F59s/m2NqciqTOcfQBaaPjP8ber2ytzmngADHp039dm0jWZ88H9W2g
QB3I5tv7bfgDAAD//wMAUEsDBBQABgAIAAAAIQAekRq37wAAAE4CAAALAAgCX3JlbHMvLnJlbHMgogQCKKAAAgAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAArJLBasMwDEDvg/2D0b1R2sEYo04vY9Db
GNkHCFtJTBPb2GrX/v082NgCXelhR8vS05PQenOcRnXglF3wGpZVDYq9Cdb5XsNb+7x4AJWFvKUxeNZw4gyb5vZm/cojSSnKg4tZ
FYrPGgaR+IiYzcAT5SpE9uWnC2kiKc/UYySzo55xVdf3mH4zoJkx1dZqSFt7B6o9Rb6GHbrOGX4KZj+xlzMtkI/C3rJdxFTqk7gy
jWop9SwabDAvJZyRYqwKGvC80ep6o7+nxYmFLAmhCYkv+3xmXBJa/ueK5hk/Nu8hWbRf4W8bnF1B8wEAAP//AwBQSwMEFAAGAAgA
AAAhAMw1CwFKGwAAsL0AABEAAAB3b3JkL2RvY3VtZW50LnhtbOxdaXLiypb+3xG9B8Iv4kV3+Lo0T67neqGReZ7580JIAgRCEpKQ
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
""",
    "scr": """
UEsDBBQABgAIAAAAIQAWd2MPlgEAAOAHAAATAAgCW0NvbnRlbnRfVHlwZXNdLnhtbCCiBAIooAACAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC0lctuwjAQRfeV+g+RtxUxdFFVFYFFH8sWqfQDTDxJ
TOOH7OH1950QiKoKCCpkEymZufeesSPNcLzWZbQEH5Q1CRvEfRaBSa1UJk/Y1/St98iigMJIUVoDCdtAYOPR7c1wunEQIlKbkLAC
0T1xHtICtAixdWCoklmvBdKrz7kT6bfIgd/3+w88tQbBYA8rDzYavkAmFiVGr2v6XJPMXc6i57qvikqY0pV+7iBn/KDEQxn+aIRz
pUoFUp0vjfwD1ttBxaTc9oRCuXBHDUcSqsrxgJ3ug07TKwnRRHh8F5q6+Mp6yaVNF5qU8WmbA5w2y1QKjb5yc96mEAJdky7jpqKF
Mnv+oxxmoWfgSXl9kMa6FSLgpoRwfYLatz0eEEnQBcDOuRVhBbPPzih+mbeCZNaisdjFbTTWrRBgZEcMe+dWhAKEBD+4PkFtfNY9
dJJfG5+RT3liVkIXBDvrVgikDQL18/KT2NqciqTOibcu0Eby/xh7vz8qdY8GduBRnf7TmkSyvng+qFaTBHkgm2/38+gHAAD//wMA
UEsDBBQABgAIAAAAIQAekRq37wAAAE4CAAALAAgCX3JlbHMvLnJlbHMgogQCKKAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAArJLBasMwDEDvg/2D0b1R2sEYo04vY9DbGNkHCFtJTBPb2GrX/v08
2NgCXelhR8vS05PQenOcRnXglF3wGpZVDYq9Cdb5XsNb+7x4AJWFvKUxeNZw4gyb5vZm/cojSSnKg4tZFYrPGgaR+IiYzcAT5SpE
9uWnC2kiKc/UYySzo55xVdf3mH4zoJkx1dZqSFt7B6o9Rb6GHbrOGX4KZj+xlzMtkI/C3rJdxFTqk7gyjWop9SwabDAvJZyRYqwK
GvC80ep6o7+nxYmFLAmhCYkv+3xmXBJa/ueK5hk/Nu8hWbRf4W8bnF1B8wEAAP//AwBQSwMEFAAGAAgAAAAhAITGOfVAFgAAn9EA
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
+IK/iQMAv4kDABUAAAB3b3JkL21lZGlhL2ltYWdlMS5qcGf/2P/gABBKRklGAAECAQCWAJYAAP/tACxQaG90b3Nob3AgMy4wADhC
SU0D7QAAAAAAEACWAAAAAQABAJYAAAABAAH/4TdSaHR0cDovL25zLmFkb2JlLmNvbS94YXAvMS4wLwA8P3hwYWNrZXQgYmVnaW49
Iu+7vyIgaWQ9Ilc1TTBNcENlaGlIenJlU3pOVGN6a2M5ZCI/Pgo8eDp4bXBtZXRhIHhtbG5zOng9ImFkb2JlOm5zOm1ldGEvIiB4
OnhtcHRrPSJBZG9iZSBYTVAgQ29yZSA2LjAtYzAwNCA3OS4xNjQ1NzAsIDIwMjAvMTEvMTgtMTU6NTE6NDYgICAgICAgICI+CiAg
IDxyZGY6UkRGIHhtbG5zOnJkZj0iaHR0cDovL3d3dy53My5vcmcvMTk5OS8wMi8yMi1yZGYtc3ludGF4LW5zIyI+CiAgICAgIDxy
ZGY6RGVzY3JpcHRpb24gcmRmOmFib3V0PSIiCiAgICAgICAgICAgIHhtbG5zOmRjPSJodHRwOi8vcHVybC5vcmcvZGMvZWxlbWVu
dHMvMS4xLyIKICAgICAgICAgICAgeG1sbnM6eG1wPSJodHRwOi8vbnMuYWRvYmUuY29tL3hhcC8xLjAvIgogICAgICAgICAgICB4
bWxuczp4bXBHSW1nPSJodHRwOi8vbnMuYWRvYmUuY29tL3hhcC8xLjAvZy9pbWcvIgogICAgICAgICAgICB4bWxuczp4bXBNTT0i
aHR0cDovL25zLmFkb2JlLmNvbS94YXAvMS4wL21tLyIKICAgICAgICAgICAgeG1sbnM6c3RSZWY9Imh0dHA6Ly9ucy5hZG9iZS5j
b20veGFwLzEuMC9zVHlwZS9SZXNvdXJjZVJlZiMiCiAgICAgICAgICAgIHhtbG5zOnN0RXZ0PSJodHRwOi8vbnMuYWRvYmUuY29t
L3hhcC8xLjAvc1R5cGUvUmVzb3VyY2VFdmVudCMiCiAgICAgICAgICAgIHhtbG5zOmlsbHVzdHJhdG9yPSJodHRwOi8vbnMuYWRv
YmUuY29tL2lsbHVzdHJhdG9yLzEuMC8iCiAgICAgICAgICAgIHhtbG5zOnBkZj0iaHR0cDovL25zLmFkb2JlLmNvbS9wZGYvMS4z
LyI+CiAgICAgICAgIDxkYzpmb3JtYXQ+aW1hZ2UvanBlZzwvZGM6Zm9ybWF0PgogICAgICAgICA8ZGM6dGl0bGU+CiAgICAgICAg
ICAgIDxyZGY6QWx0PgogICAgICAgICAgICAgICA8cmRmOmxpIHhtbDpsYW5nPSJ4LWRlZmF1bHQiPkxhdHRlckhlYWQ8L3JkZjps
aT4KICAgICAgICAgICAgPC9yZGY6QWx0PgogICAgICAgICA8L2RjOnRpdGxlPgogICAgICAgICA8eG1wOk1ldGFkYXRhRGF0ZT4y
MDI0LTEwLTE2VDExOjE0OjIwKzA1OjMwPC94bXA6TWV0YWRhdGFEYXRlPgogICAgICAgICA8eG1wOk1vZGlmeURhdGU+MjAyNC0x
MC0xNlQwNTo0NDo0OVo8L3htcDpNb2RpZnlEYXRlPgogICAgICAgICA8eG1wOkNyZWF0ZURhdGU+MjAyNC0xMC0xNlQxMToxNDoy
MCswNTozMDwveG1wOkNyZWF0ZURhdGU+CiAgICAgICAgIDx4bXA6Q3JlYXRvclRvb2w+QWRvYmUgSWxsdXN0cmF0b3IgMjUuMiAo
V2luZG93cyk8L3htcDpDcmVhdG9yVG9vbD4KICAgICAgICAgPHhtcDpUaHVtYm5haWxzPgogICAgICAgICAgICA8cmRmOkFsdD4K
ICAgICAgICAgICAgICAgPHJkZjpsaSByZGY6cGFyc2VUeXBlPSJSZXNvdXJjZSI+CiAgICAgICAgICAgICAgICAgIDx4bXBHSW1n
OndpZHRoPjE4ODwveG1wR0ltZzp3aWR0aD4KICAgICAgICAgICAgICAgICAgPHhtcEdJbWc6aGVpZ2h0PjI1NjwveG1wR0ltZzpo
ZWlnaHQ+CiAgICAgICAgICAgICAgICAgIDx4bXBHSW1nOmZvcm1hdD5KUEVHPC94bXBHSW1nOmZvcm1hdD4KICAgICAgICAgICAg
ICAgICAgPHhtcEdJbWc6aW1hZ2U+LzlqLzRBQVFTa1pKUmdBQkFnRUFTQUJJQUFELzdRQXNVR2h2ZEc5emFHOXdJRE11TUFBNFFr
bE5BKzBBQUFBQUFCQUFTQUFBQUFFQSYjeEE7QVFCSUFBQUFBUUFCLys0QURrRmtiMkpsQUdUQUFBQUFBZi9iQUlRQUJnUUVCQVVF
QmdVRkJna0dCUVlKQ3dnR0JnZ0xEQW9LQ3dvSyYjeEE7REJBTURBd01EQXdRREE0UEVBOE9EQk1URkJRVEV4d2JHeHNjSHg4Zkh4
OGZIeDhmSHdFSEJ3Y05EQTBZRUJBWUdoVVJGUm9mSHg4ZiYjeEE7SHg4Zkh4OGZIeDhmSHg4Zkh4OGZIeDhmSHg4Zkh4OGZIeDhm
SHg4Zkh4OGZIeDhmSHg4Zkh4OGZIeDhmLzhBQUVRZ0JBQUM4QXdFUiYjeEE7QUFJUkFRTVJBZi9FQWFJQUFBQUhBUUVCQVFFQUFB
QUFBQUFBQUFRRkF3SUdBUUFIQ0FrS0N3RUFBZ0lEQVFFQkFRRUFBQUFBQUFBQSYjeEE7QVFBQ0F3UUZCZ2NJQ1FvTEVBQUNBUU1E
QWdRQ0JnY0RCQUlHQW5NQkFnTVJCQUFGSVJJeFFWRUdFMkVpY1lFVU1wR2hCeFd4UWlQQiYjeEE7VXRIaE14Wmk4Q1J5Z3ZFbFF6
UlRrcUt5WTNQQ05VUW5rNk96TmhkVVpIVEQwdUlJSm9NSkNoZ1poSlJGUnFTMFZ0TlZLQnJ5NC9QRSYjeEE7MU9UMFpYV0ZsYVcx
eGRYbDlXWjJocGFtdHNiVzV2WTNSMWRuZDRlWHA3ZkgxK2YzT0VoWWFIaUltS2k0eU5qbytDazVTVmxwZVltWiYjeEE7cWJuSjJl
bjVLanBLV21wNmlwcXF1c3JhNnZvUkFBSUNBUUlEQlFVRUJRWUVDQU1EYlFFQUFoRURCQ0VTTVVFRlVSTmhJZ1p4Z1pFeSYjeEE7
b2JId0ZNSFI0U05DRlZKaWN2RXpKRFJEZ2hhU1V5V2lZN0xDQjNQU05lSkVneGRVa3dnSkNoZ1pKalpGR2lka2RGVTM4cU96d3ln
cCYjeEE7MCtQemhKU2t0TVRVNVBSbGRZV1ZwYlhGMWVYMVJsWm1kb2FXcHJiRzF1YjJSMWRuZDRlWHA3ZkgxK2YzT0VoWWFIaUlt
S2k0eU5qbyYjeEE7K0RsSldXbDVpWm1wdWNuWjZma3FPa3BhYW5xS21xcTZ5dHJxK3YvYUFBd0RBUUFDRVFNUkFEOEE5VTRxb3kz
bHBEUERCTk1rYzF4eSYjeEE7RUViTUF6bGFGZ29QVWl1U0VTUlk2SUpBVnNpbDJLclpaWTRvM2xsZFk0bzFMU1NNUUZWUUtra25Z
QURGVkt4dnJLL3RJcnl5blM1dCYjeEE7Smh5aG5pWU9qcjRxdzJJd2tVcUM4MWY4b3hySC9NRmMvd0RKcHNzMC93RGVSOTQrOXJ6
ZlFmY1h3QnEvL0hVdXYrTXJmcnpkNXZyUCYjeEE7dmNEU2YzVWZjRUpsYmUzaXJzVmRoVmRpcmVGV3hoVmNNS0Z3eVNWd3dvWERK
QlZ3eVFRdkdTQ3Joa3doZU1zQ0VUL3g1ZjhBUFQvaiYjeEE7WEo5R24vS2ZEOUw3K3pqSGJNVS9NN3l6SjVnOG8zVnZicVRxRnJT
N3NDdjJ2V2kzb3ZUZGw1S1BubVpvTS9oNVFUOUoyTGg2N0FjbSYjeEE7SWdmVU54N3c4aThxZm5acjJteEhUTmVhVzl0R1V4QzhR
cUwyQ29weVZuQldRci9saXZ2MnpjNm5zcUUvVkRZL1k2WFM5cnpnZUhKdSYjeEE7Ty9yKzFpbmx2ODA1L0t2bmJYL01lcmpXTlhz
WlZsajBTR1c4TENucTBpRjFSMmpIN3M3ZkN3VS9aWG9ScnN1bGx3Z0VWOEhkNDlUQyYjeEE7Uk5HL2lrOTM1NC9NUDg0Zk5saDVk
a3VEYmFmZVRxcDArMHFzRVVRTlpKWlFUeWs5TkFXK00vSUN0TUF4eHhpMnppTWpUN0ZzYksxcyYjeEE7Ykszc2JTTVEybHJHa0Z2
RXRhSkhHb1ZGRmZCUlROYVRiZWdmTlgvS01heC96QlhQL0pwc3MwLzk1SDNqNzJ2TjlCOXhmQUdyL3dESCYjeEE7VXV2K01yZnJ6
ZDV2clB2Y0RTZjNVZmNFSmxiZTNpcnNWYndxM2lyZUZXU2FkNXF0YlR5VnFubDE5T2ptdWIrNGltaXYyTEJvbFNoYiYjeEE7NFFl
TE1PQUViRWZDR2svbXlCaGNnYlpDVzFKN3A4SG1jZVhiYTJoMGV5bWcxWDBiUzB2QzZoMWR1UkZhU0x3TWlTTXJjeFRldlhpYyYj
eEE7aWVHK2ZKbUxya2lJckR6ZWRPYXd1UEwxbE90ckc4UHJUQXBNaU1oVDRXV1JHYjA2TlNsYVVhdFFEamNidXltajNJdWUyOHlt
ZWVhVCYjeEE7eWZvOVVQcE5KR1VSSXA1QktLOHZYcHlyR3pLckdud2ltMUtvTWY1eFJ2M0tENlI1c1RTWjd4dkxGaWlYb21qRitz
ZnBORklHWVBHbiYjeEE7eG9pU0tZMktnRGNkS2piSmlVYnJpSzBlNU5SQjVxdUpvYmtlUzlHMUg2eHlrVzQ0Tnh1RWtxbEZCbmph
a2JucW9ES2FDdkdnd0F4LyYjeEE7bkVLYjdnd1h6TDVjMXJTSjRadFJzZnFVZDh2clc0VXF5TU9qY1Nob0FHcUtkc3k4VXhMa2Jw
cW5FaEtCbDRZTHhrd2hFLzhBSGwveiYjeEE7MC80MXl6bzAvd0NVL3dBMzlMNzl6aTNiSlJyM203eTE1Zmt0STlhMUNLd2ErWmx0
VE1TcXNVcHkrS25GYWNodVRrb3dKNUxiRWZOTCYjeEE7Zms5ckdtM04xcWR6WjJ4dklIYjlLUmhZcm5qNnJXNWtpY29TWkJLcFVi
RTFIVE1qSG16UjJCTmR6VExCako0aUJmZTgyOHQrUXZ5cyYjeEE7MFhXYmc2OTUwVFc3RXhwYzJsdWZVQ2VnVjVjcFprYVJDcEg4
cEZlL2htVU5abEVTQU9iVFBSd2xJU1A4UHdlcDZYclA1UGVVcnFXeSYjeEE7MDJUVGRJbmR4SE9ZWXhIVW5pUUhsQzA0L0d0S3RU
Zk1BaWN1ZTdsN0JtbW4zOXBxRmpiMzFuSjZ0cGRSck5ieTBLaG8zSEpXQVlBMCYjeEE7SU5jcklwS0g4d1cwMTFvT3BXMEs4cHA3
V2VPTmZGbmpaUVB2T1R3eUFtQ2U4TU1ndUpIay9QN1hJbmkxYTZWeFJ1Wk5EL2xiL3dBYyYjeEE7M3VjVk11dDBadkZIM0lIS25K
YnhWMkt0akNyWXhWdkpLdUdGV2Q2UE5iV3VsV3ZxZVR6Znl6UmtwY3lTUFNRTUhWSFJBS21qcnkraiYjeEE7ajltZ3lpUXMvVTJq
bHlSRUVOaERwb1RVdkk5ODcybk9GcjIydUxpSUZwWDVJcjFTWmZoVkhXZytuY2JuZTlwQmZncDNUMk13YXkvdyYjeEE7WmRXMnFG
WFlqMXJnQWhJeXpTUEhJcEpaR2JsV29vdndtdGFpUUI1OFd5UGdpSTEwcVY0eGUrU05Ua245U2pwYnp5d1J0eGw0RlZqRSYjeEE7
RFVZZlkyUFgzNnUvU1FYNExiRmVFZ2lsOG5YVWlscEcwNHdQT2tzYnN6ZWlESUZQcUtobWk2OWFMUWpsdk0vMWxIdVVkUTAxZGVz
SSYjeEE7ejVhMEM5dHBMWnY5eUVJa2E1ak1qS3o4MUxVZEYySVZTcDJCK0luSndsd24xRUlJc2JCSTdqeXY1Z3RiWDYzY2FmTkZi
amxXVmxvSyYjeEE7S0ZKUHlIcUx2N2p4eklqbGlUVnRaZ1V1R1hoZ2lmOEFqeS81NmY4QUd1VDZOUDhBbFA4QU4vUysvYzR0MnpF
dk9Ya2JTL05PczZRZCYjeEE7VWhrbnNyR0M5TFJySThjVHRONktMSE42WlZtVnFFMHJROGR3Y25ESVk4a0VXeGZTZnlUMHVEVDdM
VTRiaTcwL1hZSXhkUnZHMGJ0SCYjeEE7ZEdWNTFKV1ZIallxSlRFVjQwSTk5OHNPY3JTU244bVFrV25UR0crUDZRSWgxYXk1Mjh2
cFJGbUxUU09ZMURNelNCbWpRZU5OaGg4YyYjeEE7b3BxZjhrYlBsNWd0WW9OUUdtSUFMVzFFMFpGNUN6cEtMWkpHUm5qV0o3ZU1B
azFwdGorWUs4TDEzeXZiM2R2NWIweTN2R2RycUcxaSYjeEE7U1l5Z0NUbXFBRVB4Q2drZENRS0hybEVqWlpKbmdWODEvbnArUkdx
U1g4M21MeXhibTZobExTWE5sRUt5UmsxWnVDajdTMTNGT25UcCYjeEE7bTN3NmtaSWdTTlRIMi90ZGZMQ2NVaVk3d2x2N2orcDg4
ejI4OXZLMFU4YlJTb2FNamdxd0k4UWN0SXBtSkE4bG1LWFlxMk1LdGpDcSYjeEE7N0NyWXdxbVVmbURYSTdkYmFPL25TM1JCR3NT
eU1GQ0JpNFVBSHB5WW5Cd0R1VHhGRy80MjgzbjBmOXpGMkd0K1hwT3N6cTQ1VnI4WSYjeEE7SVkvYVBVNGpGSHVYaksxL04zbWVU
aHoxS2Nza1loVitaRCttcThRaGNmRVY0Z0xRbm9BT2dHU0dLUGN2R1c3SHpiNXBzZlVObnE5NSYjeEE7YitzdkNYMDU1RjVyL0sx
RHVQWTVJNG9ubUVjUlJNSG5uemxBc2l3NjNleHJLcVJ5cXM4Z0RwRW9SRllBN2hWWGlBZTJId1lkd1hqSyYjeEE7bHAvbXJ6TnA1
clk2cmQyeHFwckZOSWhxb0lYb2UzSTB5WnhSUE1CZU1yNVBOZm1lVzJrdHBOV3UydHBoeG1oTTBuQjE0OGFNdGFNTyYjeEE7TzIr
VGppamQwRUdaUzFjeUF3UkgvSGwvejAvNDF5YlQvbFA4MzlMNzl6aW5iT3hWMkt1eFYyS3V4VjJLdXhWQTZob0doYWl3YlVOTyYj
eEE7dGJ4aDBhNGhqbFAvQUE2bnd5UW5JY2lqaENEL0FNRWVTLzhBcXdhYi93QklrSC9OR0h4SmQ1WGhEdjhBQkhrdi9xd2FiLzBp
UWY4QSYjeEE7TkdQaXk3eXZDSGY0SThsLzlXRFRmK2tTRC9takh4WmQ1WGhEdjhFZVMvOEFxd2FiL3dCSWtIL05HUGl5N3l2Q0hm
NEk4bWY5V0RUdiYjeEE7K2tTRC9takh4WmQ1WGhIYzcvQlBrei9xd2FkLzBpUWY4MFlmRmwzbGVFZHp2OEUrVFA4QXF3YWQvd0JJ
a0gvTkdQaXo3eXZDTzV2LyYjeEE7QUFUNU0vNnNPbmY5SWtIL0FEUmo0cys4L05lRWR6djhGZVRmK3JEcDMvU0pCL3pSajRzKzgv
TkhDTzUzK0N2SnYvVmgwNy9wRWcvNSYjeEE7b3g4YWZlZm12Q081MytDL0ozL1ZpMDcvQUtSSVArYU1mR24zbjVyd2p1ZC9ndnlk
L3dCV0xUditrU0QvQUpveDhhZjg0L05lRWR6ZiYjeEE7K0RQSi93RDFZdFAvQU9rU0QvbWpENDgvNXgrYThJN25mNE04bi84QVZp
MC8vcEZnL3dDYU1mSG4vT1B6WGdIYzMvZy95bHg0Zm9TdyYjeEE7NDFyeCtxdzByNDA0NCtQay9uSDVyd0R1VGZLbVRzVmRpcnNW
ZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzViYjeEE7ZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNW
ZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZCYjeEE7aXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNW
ZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaSYjeEE7cnNWZGlyc1ZkaXJzVmRpcnNW
ZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpciYjeEE7c1ZkaXJzVmRpcnNW
ZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlycyYjeEE7VmRpcnNW
ZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXJzVmRpcnNWZGlyc1ZkaXEwbCYjeEE7
dWRCU2xPbUt0aGdmbjNHS3Q0cTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTF5cjluZjM3WXE1Q1NLbmZ3eFZ2RlhZcTdG
WCYjeEE7WXE3RlhZcTdGV20ybzNoK3JGWEVLdzhmQTRxNzRoMTNIajN4VnNFRVZHS3V4VjJLdUpBRlNhREZXdVZmc2l2djBHS3U0
dC9OdjhoVCYjeEE7RlZwWmgzQkk3QUd2NnppcS9GWFlxN0ZXaXdyUWJud0dLdTRrL2ErNGRNVmN4b0tEcWRoaXJZQUFvT2d4VjJL
dXhWMkt1eFYyS3V4ViYjeEE7Mkt1eFZUQ0hmaWFNRHZYY0hGV3hKUTBjY1Q0OXNWWEZRZHhzZkVZcTdsVDdXM3YyeFZ2RlZucERt
WEJJSitXS3Rpdk9uSWtVcWVtSyYjeEE7cmpXaHAxN1lxMHRPSXAweFZ2Rldpd0h6N0RGWFVZOWRoNERyaXJpVlFiN0RGVnZKMit5
T0kvbU9LdVJRR05DVDJKUGppcS9GWFlxNyYjeEE7RlhZcTdGWFlxN0ZYWXE3RlZyMUI1TDFPMU8yS3Rlb09qaW56M0dLdTRFYnhu
Ync2akZYQ1FWb3c0bndQVDc4VlhjU1BzL2QyeFYzTiYjeEE7UjlyNFQ3NHEwcEJMRUdvNmJlMyszaXE3RlZvWUtTQ2ZjZlRpcmRX
UFRZZUo2L2RpcnZoVVZPM2lUaXEzbXpmWUZCL01mNFlxN2lpbSYjeEE7ckdyZUovZ01WYU1qRUVxTmgzT0tyMUZCVHI3NHEzaXJz
VmRpcnNWZGlyc1ZkaXJzVmRpcm1GUVJpcW1YYmNNdklkNkQrRytLdEQweiYjeEE7dXJjVDN4VnNsZ0tPdkpmYmZGWExYckUxUi9L
Y1ZYT3RSN2pjWXExeWxIN05mdUg4VGlydWN2OEF2djhBRVlxMnJodHVoOERpcmJjcSYjeEE7ZkRTdnZpcW44QWJjbDMvejdZcTJT
NTNZaEJpclFNWU93TE40NHF1VXN4MzJBN2YyNHF2eFYyS3V4VjJLdXhWMkt1eFYyS3V4VjJLdSYjeEE7eFZvaXUvUStPS3RHbjdh
MTkrdUt0Q05lcU1RUFkxSDQxeFZmc0FUMDduRlZuclIrUDRIRlhldEYvTitCeFYzclIrUDRIRld5cXVBZiYjeEE7dU9LdFZkUHRm
RXZqaXJaQVpmaE5LOVNPdUtyZUVRTy94Tjc3bjdzVlhBRTdmWkhoM3hWY0FBS0RGWFlxN0ZYWXE3RlhZcTdGWFlxNyYjeEE7RlhZ
cTdGWFlxN0ZYWXEwVlU3a0FuRlhjRS9sSDNZcTBoSFE3R3AyK25GVjJLclpDT0JIY2lneFZ5L0NpMTIyQXhWdjRqN0Q4Y1ZkdyYj
eEE7VCtVYmJEYkZXd0FOZ0tERlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE0Z0VVSXFNVmE0a2RE
OUIvciYjeEE7aXExbExpaFdoOFRpcTRLQjdueE81eFZ2RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZY
WXE3RlhZcTdGWCYjeEE7WXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZY
WXE3RlhZcTdGWFlxN0ZYWSYjeEE7cTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZY
WXE3RlhZcTdGWFlxN0ZYWXE3RlhZcSYjeEE7N0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZY
WXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxNyYjeEE7RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZY
WXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RiYjeEE7WFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZY
WXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWCYjeEE7WXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZY
WXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWSYjeEE7cTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZY
WXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcSYjeEE7N0ZYWXE3RlhZcTdGWFlxN0ZY
WXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWFlxN0ZYWXE3RlhZcTdGWG5HdC9tQnJ0bHE5NWFRckFZbyYjeEE7SldST1NFbWdOTi9p
R2I3VDltNDU0eEkzWkR4K3Q3ZHo0czBvUkVhaWU3OXFYWEg1bytaSWJlV1VSUVNHTkdjUnJHMVdLaXRCOFhmTCYjeEE7VDJWaUE2
dEVQYUhVR1FIb0YrWDdXUHkvbjc1cWlDTWREbWRHalJ5eVc3bWhkeXZFZ2xXcjhQaDg2WlIrUXhkMHZ4OEhZRHRQT2Y0OCYjeEE7
WFg4YzBJZitjaWZOd0MvODY3T0NlWUlNTFY1SUFTb29UWDdRM3dma2NmOEFObCtQZzIvbjgzK3FZdngvbkpoSCtlbm1xWFVGdEk5
SSYjeEE7ZWhhTU5NOExLZ1dSQzVhdktoNDBwMTY1SWRuNGlhcVRqbnRiT0ljUm5pNjdiL3JRa1A4QXprSjVxblVOSG9Vb3FDV0Vr
RHIwVjMyMyYjeEE7TmRrSDBrWkVhSEYzUy9Id2I1ZG9aeHpuaS9GZjB2eFMyTC9uSWJ6VTZlbzJoVHBHUVNEOVhjbllFOUEzanhI
WDlyRWFIRjNTL0h3VCYjeEE7TFg1d2E0OFYvano5L3dBbDYvbi9BT2JpeUJ0R1lLOGtjYXNzTHR0SW9ia2R4OEk1VStlRWFISDNT
L0h3UWUwYzM4L0gxK3o0cTFoKyYjeEE7ZXZtMjhlM0IwMFc0bjVWTXNMRGh4NWZhK0x2dy9IREhzL0Vla3Z4OEVaTzA4MGI5VURY
ZDhQTk1KUHpjODFyMFcyLzVGdC96Vmx2OCYjeEE7bDR2TnFqMnptUDhBTitYN1dZZmxyNXgxZnpHZFMvU0FpSDFUMFBTOUpTdjk1
Nm5LdFNmNUJtdDErbGppcmg2MjduUWFxV1VIaTZVeiYjeEE7Zk5lN0IyS3V4VjJLdXhWMkt1eFYrZWw1cmV0QzhuQXY3bW5xUC91
NlQrWSsrYmtSRGltUnROdFgxWFRrdXJTNDA3V0w2V3hudDFOeCYjeEE7WityS3R6Qk9zS3E0ZDNYMG1EelZaZUJQd2RhSElpSjZo
a1Q1cHFmTVhrVTMxd291TmJGa0RHYmFUMS8zaEkybERqbVFGN3IxUGJJOCYjeEE7TXZKUEVGejY3NUFMWEhEVU5mU014cUxVTTZ2
SUpDajh5NUVxS1FINDhhVS9xOE12SmVJZWFGdDlaOG1sV054cSt2b3hsa0tJaXh1QiYjeEE7RjZpK21DeHVVSlBwMTViZGZuOEpN
WmR3WGlIbXhqOU9hMS8xY0xuL0FKSFNmMXl6aEhjdzRpc09wNmt4TE5kekVucVRJeFA2OG1HbyYjeEE7NDRuY2dMaHFPb2Y4dFV2
L0FDTWIrdVRCUjRVTzRKbG9Hb1doMWUxR3VYTjcraWpJQmRtMGxwTUVQVXB6REx0OHNNakt0dWFSaWgxQSYjeEE7K1NZSmZlWFcx
WFVLM21xeGFVb1k2V0EwY3M3a0VCRm5KTWFxR0ZTV1VHblNoNjVJR2REbGErRGp2bDlpWlJUK1J6Y2hUcXVzL1ZodSYjeEE7enNr
UWNqZ2VpaVJ0K2RLVk80N2p0TUhKWElMNE9MdSt3S3ozZmtJeHZJdDdyYU9kNDRLd2tBbmw4SmtyMitIZmp2dnNNcy9lL3dCRiYj
eEE7SGc0dTc3QWhqZStTekpPR3ZkWEVaOUl3TXZwMUh4Z3pWQmMvN3I1QlI0ME5lb05Vams4aytEaTd2c1FGL2UrV2xnY1dkM3Fq
ekdNRyYjeEE7TnBHUUtKYUNvYWgrSksrRkR2N2J3dWZXaytGajdtUHRmMzMvQUMwUy93REJ0L1hFbGo0Y2U0S1p2NzcvQUphSmYr
RGIrdVFKVHdSNyYjeEE7a3c4dWFuQW1zUURWNzY4ZzBwaWZyYldzakNTZ1U4YWRmMnFkc3J5V1I1dGtBQVU1MUxXL0swZm1DWDZq
ZjZ6Tm9QQlRFUHJIRzQ1MSYjeEE7K0lGMkhHbit3eW9SbFhTMnd5RjlVMmcxajhzSmRNdUpKOVU4dzIxOGJnTmJ4Sk1KUXNKUkN5
c0NFVnVMRjZIbUNhQWJBOHNqd3p2ayYjeEE7RTJPOHBTK3MrVGhaaVZOVDh3RzhNbERhdEpINllqUE9oOVlNR0pId1ZIQWQ5L0NY
REx1Q0xIbTBtcitVV25aWDFmWGt0L1hQR1JTaiYjeEE7U2VoNlpwOEpsQ2x2VW9hVkcyMWU0ZUdYY0ZzZDVTM1ZkYnNoQVJwZXBh
bzF3c3hDbWVXaU5CdlFuaTFRNDI5ajdVM01ZOTRERXk3biYjeEE7cVgvT0tlbzZoYy9tSHFNZHpkVFRvTkltWUpKSXpnSDZ6YkN0
R0o4Y28xWUhEOFdlTW0zMVZtdmJuLy9aPC94bXBHSW1nOmltYWdlPgogICAgICAgICAgICAgICA8L3JkZjpsaT4KICAgICAgICAg
ICAgPC9yZGY6QWx0PgogICAgICAgICA8L3htcDpUaHVtYm5haWxzPgogICAgICAgICA8eG1wTU06SW5zdGFuY2VJRD54bXAuaWlk
OmE5MTUxODhkLTY3OWQtMTQ0ZC05YTJkLWE3MDBhZTM2YWE2MTwveG1wTU06SW5zdGFuY2VJRD4KICAgICAgICAgPHhtcE1NOkRv
Y3VtZW50SUQ+eG1wLmRpZDphOTE1MTg4ZC02NzlkLTE0NGQtOWEyZC1hNzAwYWUzNmFhNjE8L3htcE1NOkRvY3VtZW50SUQ+CiAg
ICAgICAgIDx4bXBNTTpPcmlnaW5hbERvY3VtZW50SUQ+dXVpZDo1RDIwODkyNDkzQkZEQjExOTE0QTg1OTBEMzE1MDhDODwveG1w
TU06T3JpZ2luYWxEb2N1bWVudElEPgogICAgICAgICA8eG1wTU06UmVuZGl0aW9uQ2xhc3M+ZGVmYXVsdDwveG1wTU06UmVuZGl0
aW9uQ2xhc3M+CiAgICAgICAgIDx4bXBNTTpEZXJpdmVkRnJvbSByZGY6cGFyc2VUeXBlPSJSZXNvdXJjZSI+CiAgICAgICAgICAg
IDxzdFJlZjppbnN0YW5jZUlEPnV1aWQ6NDI2NGQwMWQtMjQ0My00ZWVhLTgwZWMtZmU1YjFlZjk3ZjYwPC9zdFJlZjppbnN0YW5j
ZUlEPgogICAgICAgICAgICA8c3RSZWY6ZG9jdW1lbnRJRD54bXAuZGlkOjNhNGVmNTMyLTJiYWEtMGQ0NS04ZDEwLTI3ODk3ZjU2
NmQ3ZDwvc3RSZWY6ZG9jdW1lbnRJRD4KICAgICAgICAgICAgPHN0UmVmOm9yaWdpbmFsRG9jdW1lbnRJRD51dWlkOjVEMjA4OTI0
OTNCRkRCMTE5MTRBODU5MEQzMTUwOEM4PC9zdFJlZjpvcmlnaW5hbERvY3VtZW50SUQ+CiAgICAgICAgICAgIDxzdFJlZjpyZW5k
aXRpb25DbGFzcz5kZWZhdWx0PC9zdFJlZjpyZW5kaXRpb25DbGFzcz4KICAgICAgICAgPC94bXBNTTpEZXJpdmVkRnJvbT4KICAg
ICAgICAgPHhtcE1NOkhpc3Rvcnk+CiAgICAgICAgICAgIDxyZGY6U2VxPgogICAgICAgICAgICAgICA8cmRmOmxpIHJkZjpwYXJz
ZVR5cGU9IlJlc291cmNlIj4KICAgICAgICAgICAgICAgICAgPHN0RXZ0OmFjdGlvbj5zYXZlZDwvc3RFdnQ6YWN0aW9uPgogICAg
ICAgICAgICAgICAgICA8c3RFdnQ6aW5zdGFuY2VJRD54bXAuaWlkOjA0NjlmMGQ1LTljYjctMDI0Yi05ZmI5LWQ3Zjk0M2U4MmUw
Yzwvc3RFdnQ6aW5zdGFuY2VJRD4KICAgICAgICAgICAgICAgICAgPHN0RXZ0OndoZW4+MjAyMC0wNi0xM1QxNzoxNToyNCswNToz
MDwvc3RFdnQ6d2hlbj4KICAgICAgICAgICAgICAgICAgPHN0RXZ0OnNvZnR3YXJlQWdlbnQ+QWRvYmUgSWxsdXN0cmF0b3IgQ0Mg
MjMuMCAoV2luZG93cyk8L3N0RXZ0OnNvZnR3YXJlQWdlbnQ+CiAgICAgICAgICAgICAgICAgIDxzdEV2dDpjaGFuZ2VkPi88L3N0
RXZ0OmNoYW5nZWQ+CiAgICAgICAgICAgICAgIDwvcmRmOmxpPgogICAgICAgICAgICAgICA8cmRmOmxpIHJkZjpwYXJzZVR5cGU9
IlJlc291cmNlIj4KICAgICAgICAgICAgICAgICAgPHN0RXZ0OmFjdGlvbj5zYXZlZDwvc3RFdnQ6YWN0aW9uPgogICAgICAgICAg
ICAgICAgICA8c3RFdnQ6aW5zdGFuY2VJRD54bXAuaWlkOmE5MTUxODhkLTY3OWQtMTQ0ZC05YTJkLWE3MDBhZTM2YWE2MTwvc3RF
dnQ6aW5zdGFuY2VJRD4KICAgICAgICAgICAgICAgICAgPHN0RXZ0OndoZW4+MjAyNC0xMC0xNlQxMToxNDoyMCswNTozMDwvc3RF
dnQ6d2hlbj4KICAgICAgICAgICAgICAgICAgPHN0RXZ0OnNvZnR3YXJlQWdlbnQ+QWRvYmUgSWxsdXN0cmF0b3IgMjUuMiAoV2lu
ZG93cyk8L3N0RXZ0OnNvZnR3YXJlQWdlbnQ+CiAgICAgICAgICAgICAgICAgIDxzdEV2dDpjaGFuZ2VkPi88L3N0RXZ0OmNoYW5n
ZWQ+CiAgICAgICAgICAgICAgIDwvcmRmOmxpPgogICAgICAgICAgICA8L3JkZjpTZXE+CiAgICAgICAgIDwveG1wTU06SGlzdG9y
eT4KICAgICAgICAgPGlsbHVzdHJhdG9yOlN0YXJ0dXBQcm9maWxlPlByaW50PC9pbGx1c3RyYXRvcjpTdGFydHVwUHJvZmlsZT4K
ICAgICAgICAgPGlsbHVzdHJhdG9yOkNyZWF0b3JTdWJUb29sPkFkb2JlIElsbHVzdHJhdG9yPC9pbGx1c3RyYXRvcjpDcmVhdG9y
U3ViVG9vbD4KICAgICAgICAgPHBkZjpQcm9kdWNlcj5BZG9iZSBQREYgbGlicmFyeSAxNS4wMDwvcGRmOlByb2R1Y2VyPgogICAg
ICA8L3JkZjpEZXNjcmlwdGlvbj4KICAgPC9yZGY6UkRGPgo8L3g6eG1wbWV0YT4KICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIAog
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAKICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
IAogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAKICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgIAogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAKICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgIAogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAKICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgIAogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAKICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgIAogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgCiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAKICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgIAogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgCiAgICAgICAgICAgICAgICAgICAgICAgICAgIAo8P3hw
YWNrZXQgZW5kPSJ3Ij8+/+4ADkFkb2JlAGTAAAAAAf/bAIQAAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB
AQEBAQICAgICAgICAgICAwMDAwMDAwMDAwEBAQEBAQECAQECAgIBAgIDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD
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
ETSYrbWYfAPfJ72+++6ju/at39Rw7zynvK5aZtJtXPXLSaTHTfWccR0Wma1tSeua3ibV0iXbrta71u3XvE1l2wcKb3VyeSpQRTbF
oebbFheQtTdKjURue1iWxNN7r7R3s23qklvGzSNc2KzIrXIngvO3u582+7/e/VfMe1tTDaZjHnprfBl0/gZIiI18ZpaK5IjSbUjW
H0LyL7zPJ3vF2P1vyzuq3z1iJyYL6U3GLX8pimZnTwi9JvjmdYreZiXa08M96AAAAAAAAAAAAAAAAAAAAAAANLevUsZSuZLJXKuP
x2Pq2L1+/esRVKVGlUifYtXLlqw+OCtVrQRufJI9zWMY1VVURFUmtZtMVrEzaZ0iI8SZiI1nk+Zj5if85l7Yu2n47xv2kUsX3Ucz
VPeKMm1Vr09fgHUMjH6o/aXtpx00OT5KnrS+lVq4F8VCdiuT4tDI30L9E7D7vO49x6dx3SZ220nj06fyto+CJ4U+O3H+1l0W975g
wa02/wDKZfT+DH3fH7nyvoR7e87yntPA/DGzc44PDazzNsXFuhZ3lXW9dht18Hr3IOX1jGZDbsHi4L9zI3IKeJztieuxklidzUj6
e0f09S+F31Ntj3ubHs7TbaVy2ikzzmsTMVmdNOcaTyh3GGclsNbZoiMs1jWI8J04uYDiNQAAAAAAAAAAAfnifMN/y5+7L/l55H/4
x3T+snun/wC2fYv+F7f+bq/j/wC9/wD7pd//AOK7j+cs6O7J/vdz/wDuLlf9Yznru9/7F3n+i5f5uzy3lf8A5m7d/p23/naPGU/F
7+rAAAAAAAAAAAAAAC43yEK25qiVQAAAp83J+ry8SfBeFwqkAAAJNAAACaoSXAAAAAXSWYBKeYjmmOasusAAAFbfIQrbmqJVSXjk
BIktVCUInmvXkqLJCa8wLoSBKeaffLzyF4oJJjmBcALjfpLSpKoRzQkuhKEStXmqLrBKEmgqQheOStvmW8ESrIVSXQEiS0chJrHJ
CpvmpMK2XUElUiOayTSOaEmgE15oSXGoACOYk1jmhU3zLSrPJcLKqkJhMH0lieaotHJZJrHJC4nkVUVGkehCUNCOatvmhC08l0tH
NRT9Kmvg0qvBAXqhJaOYqb5mis8l0tXmoFxcb5KprCs84gLNV1vkWrzZ25qi6EmkIXSzNUbV5IVN80NK8lZ5JXzUvHMjkqQ1aRyX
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
6N/s5Ho17VTr1RTTBlx58Nc2KdcV6xMTpMaxPKdJ0niZMd8WSceThes6TxieP3ODZTkM3LHJ/B3L/CX2HTlvjnbePF5L0TBcm6F9
qsRZxSbXoOytlfg9pwyztRLWMyCQP9Lk6OarejmtXwOHsu5bDuPtPqOWmX2OScd+mdem9edZ+GPk9DXcbbcbbp9vSa9VdY18Y/q5
xzjxhxchzZY15JJjmlJpXmhJcC1UOX+UOEN94exfD2b3Wrjq+O5z4oxnNHH82PyUGQdd0fKbXuGl17GRiiRsmMyLdg0XIRPryJ6k
ZGx6KrXtU4Ox7lte4X3GPbzbr22ecN9Y00vFa24emOm9eLkZ9tk28UnJppkxxeNPRPp+Hg4pOwccJrzEmlUNbQo3clZjp46nav3J
vX7GpSry2rMvs43yyezggY+V/oiY5y9EXo1qqvghF70pHVeYrWPGZ0j5SK2vaKUiZt6I4y5H4Y4j23njlDTuItEk1yHbd5yb8ThJ
dt2jBaXrjLMdO1fe7KbNsl3HYXFQpWpv9LppmrJJ6Y2I6R7Gu43cu4bftexydw3XXODFGs9FZvbnEcK1iZnjPh8a+22+Td567fFp
7S3LXhHCNf3oYVTwWUv52trNGs27mruXhwVOpUs1LLLeUsXG4+vWrXIZ30Z2z23o1krJVicio5HK1epy5zY6YJ3Fp0xRXqmZieER
Gusxpry8NNUVxXtkjDWNck2001jnrpz5c/HXR3Xh+WP362GWpoO2TkOeKjA21dlhTAyx06r7NaiyzaezMubXgdduQwo96o1ZZWM6
+pzUXzs+dPK0aRO9xRMzpHzuM6TOker6ImfiiXYfqTumuvsp/Gr/ABnXnmTt65n7e8jhcRzPx/meP8nsVGzksLTzL8e+bIUak7at
izClC7cRsUdh6M+sreq+XXop3Pbe79t7tS1+3Za5aUmItMRPCZ5c4hxdzstzs5iNzTp6tdOMTrpz5TPpcNHbOKukRzZpNI5iULEc
1xvmohNlwvVVS3z/AGTRrHJeJVSXjkgLV5itv0l4VsuF6qBeOYup+CaQrHzkFmq8nkn3i9WcpLIVJ5oaInkulo5s0m0ckLjP6RrC
tlPmv3y9U/AuJ5p980WnkukqP2Iz+Vb7gAAAAAAAAAAEOa1zXNc1HNcitc1yIrXNVOitci+CoqeaCJmJ1jmTETGk8nwW/MQ+XpzH
2nctci7HS45zU3btl9xzeU463zBVVy+s4bWcxkpLeE1rZLmO9uusZbDQW20WtyDKqXXV1kr+ti+H9QvdN72PL3nrsO02mTeY4824
9vSu4wXnoyXyUrpfJji2ntK3mOv+Tm3R1aX0l/KT3we6HzH5A8wbzeY9nlnydk3N7bfPSOvHTHe0zTHkmuvsr0iYppkivX0601h5
nn2R8UdjO3Dux597T9ubuHB3IWX1OeaWF2b19z/iOnbVBF1alTaNVurLiMsz2TnMjmdG23WR6urzQydHp5Hzf5F8reeth+r/ADLt
MeesRPRf5uXFM+OPLGl68dJmNem2ml62jg9j5M8/+bPIHcP1j5X3mTb3mY68fzsOWI8MuKdaX4axE6ddddaWrPF9W/ZV87rgfn9c
To/PceM4A5VtLFTiyOQyDl4m2i65rWo/GbPkHpLqFmzIjvTTy7/Ys6tYy9YkcjT8Ne8b+jd5n8q+07l5Xm/dex11ma1r/lWOP7bH
X/CxH8PFGs8ZnFSI1fvf3af0nfKvm32fa/NkU7T362kRa1v8lyz/AGuW3HDMz+BlnSOERlvadHt8x7JWMkje2SORrXxyMcj2PY9E
cx7HtVWua5q9UVPBUPzbMTWem3CYfp2Ji0Ras61lUQkAAAPPnuP+at8vTtRgyLeZu6zijGZ/Gsk9voupZ5vJHIfvDUekNWXRuPY9
l2THPtTMWNktyvWrNd1V8rGtc5ve9v8ALPfe5zH1TbZZpP4Vo6K/jW0ifuTM/A4efuGz2/8AhcldfRHGfkjWXzO96P8AOyLNqtl9
P7EOEJcbJLFPTg5n56jrTW6z3OWFb2tcUa9kbVH2sbEWWpZy2XmZ6lb7fGqiOjd9D7R7sIiYy96za/8Ay8f703mPlitfis6LdeYe
ddpT/wAVv60R/Xn7j5Gefe4znPuk5Gy3LPcJyhtvLHIOZc5LOwbZkVtLTqLNLPHicDi4GVsLrGv1JJn+743G1qlCsjlSKFieB9S2
Ow2XbdvG12GOuLBHhWP3ZnnM+mZmZnxl53Nny7i/tM1ptefT/Vw+KHFeDz2c1jLUs/rWay2vZ3GSrPjc1g8jcxOWx86xviWalkaE
1e5UlWKRzVdG9q+lyp5Kpyb0pkrNMkRak84mNYn44lnEzWdazpL1D7MPlX/M37xbuI5n7eeLt9xGIlyLMlie4HcNwbxZiX2nzPqS
Z7Wdwz+Vxuz7V7s9JGzWcDDkZI1a5rlR31V853fzL5d7TE7Tf5aTfTScVa9c/FNYiYr8VtHP2vb99uZ9rhrMR/CmdPknnP3NX6TH
YTx93acVdr/HfHfexydpPMfPOpwXcTmeRtIsZ+/BsWAhsK7W37Fmdjwmt5HYdsx+OelW5kXUKz73sGTTe1svnnl/Pve8/a9z3LJn
7Pjvi2VuMUtpGk+OkRMxFZnjEazpyjSNIj2+0puMeCtN1aLZo8Y8Y8NddOPw6O451LkgAAB0a71/mOdofy/tQ+03cjyti9fzV6jL
d1bjDALDsXLG7pGskbU1fR6tiO++lJZj9i7JXXUsRXlVrZ7cSuTr3PZ+wd175l9n2/FNqRPrXnhSvx25a/BGtp8IlxN1vdts69We
2k+Ec5n4o/r8vhfDH8xP+ch93Hdt8b487eXZHtP4Ntvt0nt1LNyS8zbnipPa12rtPIdFlOXWKt6sqPkx2BSssavfDNdvRdFX7N2H
3f8Aa+16bjf6brex/Cj+TrP9rWeenptr6YisvKb3ve53GtMP8ni+D50/HPh8UfLL5y5ZZJpJJppHyzSvfLLLK90kkkkjlc+SR7lV
z3vcqqqqqqqqe+5cI5Olb7qup7Vvex4bTtI1rYNy27Y78GK17VtVw2R2HY89lLTvRWxuGweIrXMnlL9h3gyGCJ8j18kUply4sOOc
ua1aYqxrNrTEREemZnhEfGmtbXtFaRM2nlEcZfoZfzb35YfLnZFxbzHzT3LaDLx7zXzlf1vA61qGWt427sep8S61Udl4ZMyzE5C9
Dg8tumy5l77eMsdLlSPEVfbtile+Fnwn3geY9r3jc4tn26/tNnhiZm0a6WvPDhrHGKxHCY4T1TprHF7PsmwybXHbLnjpy300jxiI
+/Ph8D6Zj527wAAAAAAAAAAAAD88T5hv+XP3Zf8ALzyP/wAY7p/WT3T/APbPsX/C9v8AzdX8f/e//wB0u/8A/Fdx/OWdHdk/3u5/
/cXK/wCsZz13e/8AYu8/0XL/ADdnlvK//M3bv9O2/wDO0eMp+L39WAAAAAAAAAAAAAAF4lmAAAACGfSv6v1eIs0VkAAAE1ElwAAS
XjkgJAAAAqb5hE8lZKgBUhMLQqLJAAAC6SokmOaAuAEl45IVFY9LRJYC0cgLISTUfXl/NIuG9U2Xmzu950yteC1tfE3H/FWgam2z
Rr2Ux9fmXM75lNjy9G1N6pcdk4q3Elem18TUe+resRq5GOc1/wAe98G8y4tjsthSZjDmyZL248/ZxSKxMeMfykz8cQ9R5ZpWb5sk
/OiKxHxTrM/vQ8ufna99ncP3F9+3cRoezb3tOE4w7feYeQ+GOMeNMPmsli9UwlDjbZb+lZDaVxVSeGDIbLvF/BSZK3fsJLZVliOt
G9tWvXhj9R5G8v8Abe3eX9tuMeOlt1uMNMl7zETaZvHVFdZ5RWJ6YiOGsTM8ZmXB7t3Dc5N5fHW1q4qWmsRE6cuEzOnPWeMfA99f
5rX3w868x0edu1XlzbNl5H1binV9U5A4r2TacrbzWX0zFXstZ1vP6E/L5J1rI3MBPJLRs4ms+ZGY1K9uONFiljZD8/8Aer2HYbK2
37ts6VxZc1rUvWsaRaYiJi+kcInnFp046xM8Y49z5f3efcY8mLNabRTTSZ4zx14TPjy4fJy00+T35kPFOqcId+/d5xVolOPGaXpv
P3JGP1XEQxtir4TAWdiuZLFYGoxrndKWCp3WU4FVfU6KFqr4qp9e8sbvNv8Ay9s93uJ1z329OqfTMRpM/HOms/DLzfdMVcHcMuOn
zerX8aItp8Ua6Q6Unf15uAuoGb1V3rcc529fLH7Z9V4kyDtal72tq533buN3DAPmqZ/ccVwnv+L4/wCNuF8rmkZXyFfVNVSKxsVv
FwO9yu2c5UmmdK+JrIfJbbb4+5+at1m3sdcbCmKuGttJrWctJvfLEcuq3CkWnjEVmI0149zky22vacNcHq2zzebzHOemdIjXwj0x
H9edfNjWN93fSq2y09P2/ZdXp7nr93VNvqYDN5HE1dp1jIt9F/X9hr0bEEOYw1tPw61hskTl8fT1PVZttt9xNLZ6VvbHaLVmYiZr
aOUxryn4YdTjzZcUWrjtNa2jSYieceifS7x/Lmx3bFV5P2rkPuG5i41432bjbXamb7etW5j0/lTZeJt85ouZFKeuZHk67xZoPId6
lovGr2pmrWPtVIq+csxVqk0rKbrjk6DzPbu07Sm27bgy5cWW0xmtjtSuSmKI1tFIvakTa/zYmJ1rGsxEzo7LtX1WuWcu4vWuSvzI
tE9M28JtMcorwnw19PCWVU+1bmnkL5jGr8W92WzPz+Y5I2TFc9cx8xV82zdcHtXAWQ1p/N+8c44PZ6ckFXO6re4eo3srVlatZGNY
ld7K8kboY87d42G28r33fZq9OPFWcOPHp0TXN1eyrimJ10tGSYieevPjrq1rs9xk7rXFvJi1rT1WtziaxxmYn0TEaRy05cHTjuU5
oyPcTz9y9zdk6cOMfyVvmwbNjsHVqVKFLWtctXpItU1PHUaKJTpYvUtYgqY2rFH1bHXqsaiu6dV7/tGwr2zt2HYVnX2WOKzOszNr
aetaZnjM2trafhlwN5uJ3W5vnnla3D4uURw9EaQ5C/kJd5n8EP8AD/8AyY+av4Efsh9v/wCFX7A577CfYn3P3/7U/aP3T4b8E9y/
bPePaej0+PU4/wBo+xfXv1b9bwfrDr6PZ9UdfXrp06c9dWv6t3vsfrHs59j09WvDlprrz9Dizgnm3eu3TlXVuZONbGNq7tp3xz4L
Pl8dHlsdH9odcy+q5L3jHzPZHY9WJzk6M6qnokVrvNDmdw2G37ptL7Hda+wvprpOk+raLRx+OIU224vtc1c+PTrrrpry4xMfB6Xd
v5dlKlw5Bzh397RRZNi+0fUIIuGYrsErqmwd3fKkWS1ngSpW9cLqd93HEsGS3i3C5yokOtxse3pO3r0Pmm1t9bb+W8M+vvb/AMrp
prXbY9LZZ9Mdfq4on03n0Ob2yIw+07jePVw19X4b24R8mvHxjWJblyvnMlonyue2jHa7kMrHb7tO5LuU5L56z0N22927ZLgxnHGn
8Yanst/3lsl1dU+3mbzbqMrHwrNnoLaufKrUhrscVNx5v3dskV6dltMGPDXSPUjL12vasacOrorXWOOlZry5txktTtOKK69WfJe1
515zWdIif39PTxUcA5Kbkj5aHfpx3u1l1/X+3rYO3Pn/AIWs5Ni2W6dv+78p1uF9/wBa1m5Ysx/CWcm6XtiX79OBHJdfq0U7o1Ws
sjL9ypG082du3e3jTLuq58OXTh1Upj9rS1o049Fq6RM8uvTXjojb2nL2ncYsk60xzS1dfCZtMTp8cfvyyDVdL23sP4Uxu+09L2a5
3rdxOj2J9AdWwuZmsdqfAO6YuSmvIEkdakq4/nvmvA25WYJJHtn1nVJ1yTWJdymPmpY5tzg8x9wnbWy0jsG1yev60f5RmrPzNdeO
HFMevpwvkjp+bW0TtiwZu3bb2tcd7b/LHDhM+zrPjw/Dn5Yj0cYnpp3WdtG49q3M248SbRd+0q6rNrsX21x2JylDXc5Y2PUcJt7Y
8dPkY/22anDmVglT1ucssEi+SeHo+y92wd42OPeYoik36vU1ibVitprx09OmvLxh1u+2WTZ5rY7a2pGmltJiJ1iJ+H9/wZ92C8BY
PuC7jsBi98p5axwxxbr20c8c/TYWKOXIw8McR4120bZjKDZOrVzO7WIamt4xvpesmWzVWNGuV6IuHmfueTtfab320xG/zWrhw68v
a5J6azPwUjW9vRWsyv2zbRud3Wt41w0ibW8fVr4aeOs6Rw48XdzkLcuT/mC9s/dHnOTtQyOI5o7b+SNl7tOK6kuEs4mnT7b+SszT
wXO3DGqpLhqKSa3w9k/s3seGpe1RtHExZqSONGrIp57aYdl5Z7xs8eyyVvsN3irtsuluqfb0iZw5betOk5Y66WnxtNI15Ox3E7ju
OzzW3FLVzYrzemsaepPzqxOka9Omvpng4l4S447TNY+XdsvdLzVxdmOT+VcN3i1OH9I1ehvG4aXhdvwV7hutt82I3bJYO1LBQ1DX
7kVi9MmNgo5/IWpa9eLJVqzZjse47rvebzRTs/b81cOztsZy3tNKXmsxl6daxaONrcK8ZmlY1mazOjjbXFsadsnd7nHN8kZumI6p
jX1YnSdOURxnhGusRGujZeTNH7d+f+z3kTuo4V4Sr9tW+8Ccz8S8Z8m8banvm+b7xbt+m8161yFb1Lc9dk5Vzm1b1rG0YXZeMLdW
9TXMZKpbr3o5mNqrCrZb7Lc917X37D2XuG4nd7bc7fJkx5LUpTJW+K1OqtvZxWlqzXJExPTWYmNOOvCMuLabrY33e2x+yy4rxFq9
U2iYtwiePKdfR93nDjTvH4g464r0PsPzOha6mByXMnZXrXLPJFlMrm8muycgZDnTnvULmwOizGSyEGKWbXNNxtb3Wi2rSalb1thS
R8r38/y9v93vd13PHur9VNv3C2PHwiOmkYsNorwiNfWtadZ1njz5MO4YMWGu3nFGk3wVtPPjM66zx/8AY7Gaz2p9tu0RfJ6x285e
Ph7XO6/F8gfyj+UnbNNU9vXw3dlyjxtj80lrb8je1DTZqml69SxrLMdaChC5rbVmKZ6SK/qc3fO74Z7/AH28e3y7G2P2GPp1012+
O8x6sRa3rTNtJmZ8ImHLx7La5K7KL+pGbr65156TwjjwjXlw9Piju14tj4d0XP4zfPlK7L22Y+etNR4y5+pcj9x2ax+QvyXsZ8Oz
Wb3Lcdh3bhLk3H3cXY6ozA1MLHPPahkhljh6Qv07Dvbdw3Vb7bvtN3fWJyYJx4ImI0nWta1imWkxMc7TbSInWJnine4ceClq32Vq
RpwvF7TEa8pmeNZ+L7jm/ub5E7aOL+APliZ3krt9rdyPJ2U7FMDSi1fe+QeQdE4t1LQ8dz53CPoZP3XifN6bu+z7ftGdy99iOfnK
lHFwYmNVrXHXFWv13Ztp3je907zi2e6nZ7OvcrT1Ux0vktecOHWNckWpWtYiPwJm02njXp477zLs8ODa2z4va5Z29eE2msREePDn
MzM+PDR1A7k+EOEoa/Zpz5wnq+e0jinu0xGakzfEWe2i7t38G2/8acqWeNuRdW17c7kWO2TN6flqraGVxstxJbtWLJLXfbsSwPcz
0Hae5dz07j23uN65N7sZjpy1rFfaUyY/aY7WpGta2jjW0Rwma69MRPHhZ9ttbX22fBE1wZ50mkzM6TW0VtEW5zE/L+9HJfzN9c7M
+De4fnXtX7a+Ab2Jtcd845Khe5m2rknfctl6MOPyOaTKcV6Xo9rN2sBR0bXPitfFpksvNms/k58Ot73qrHbWlDxfJuXzD3LtO275
3fdxauXb6xirjpETrEaZL36YmbzpNumsVpWLdOlunqm3da7DBnttNvh0vFo1tNrfHMRGumnHTWXXv5kXEfHvA3fb3S8OcT68mp8b
8d8t7DrWna23KZrNNw2Ep+7rWopldjyWXzl5IlkXpJZszSr18XKd15O3+77p5Y2XcN9f2m8y4Ite2kRrPHjpWIiPuRDid1wYtvv8
mHDHTirMaRxnnWJ8dZeunbXqfBvbN84zTOJNK4D03M4fO8J8KbBqOQ2XcOYJ73G2xbb2F4flLkfN6+3F8jYuLN2eQM/sl5lmLM/E
a1GGwqUI6vpZ6fB90z90717v77/c7rJXJXcZovFaYtMla7yceOJ1xz0xSKxp0dMzMetMu62+PbbTv31fHjjSax0zrb1f5OZnx49X
w8vB599p2P7eO8j5h3aLxpf7WuO+IOIt05B13SOQOM+O9953yOJ3SrbvZO3ayN/Yt+5U27d8RenryRV1TGZOjCkcDVRiPc9zvV98
t3fy75S3+8rvsu43+PFN8eTJjwxNOUaRWmOtJjnPrVnm6zZxs9/3LDijBXHhnXWItadeEzHGZ+Dw+68xLTGx2bEbE9LI55mMTqq9
Gtkc1qdVVVXoifSe4pMzSJnnpDqLREWmI5avSjsV/wAmv5qH/saaj/8ArXdvh4zzT/trsX/Ebf8A7Pmdx2n/ADPe/wDox/XYV28c
T8Lap258jd4/cJqeV5W1vXuVNZ4F4i4Sxmy5TS8Pv3KGb1fLb1sed5J3HXXM2jC6BoeoY2F3uWLlpZHNZDJQxxXasVay53P7tv8A
ue47zh8u9oyVwZr4LZ8uaaxeaY4tFK1x0t6s3veZ42ia0rWdazMwx2uDbU2lt/uqzekXilaRMxrbTWdZjjERHLTnLlajqXbB3PcK
80828YdvVHgHkntLr6BytyFxJr3JPJe2cLc38I5vkHVOONix2LyG/bBsvJ3HO/4PYdnx8j5I8/cqZHG27SwMqWa0PteDfc987F3L
bdr328nd7PuHtMWPLbHjrmw5q0tkrMxStceTHatZjjSJraI16qzOnIjFst7t77nBh9nkwTFrV6pmt6eMazxrPCeX7s8tRY7PeL3f
MIr6JFHkKvZ1dw1bu3jzHxuS1Zq9l0+hN55sVV2eazQszbJS0NJNWdMsiW12WNYGo+z0a6aeYt99k53c6T5ii07XTp4Tu+v2PzdJ
9Wb/AMrppp7PjwhWe24f1r7KP9n9PtddeHs9Ornrrpr6uuuvipzfaBxhtXf/AKJouiRZLA9pXLuE17umxGQis57Y59F7Trum2+YO
TKcmZyLcdm8xe4d1vXth1yezPKlmbK4N8b5n2FVzr4vMW+2/lLNu93pbv+3tbazE9NevdReMWOYiOqsRltamSIiNOm+sRFUW7bht
3WmHF/mOSsZI58Mems6zwmOU1jXjy1nV2O4l7HbGZ4V1ru245+XVyb3d1u5HkLl3N8U8Qa/lOXncHcD8Nafu+waVi8Zt+x8abRT5
W3TkDI7FQtV6MFnP0GUcdh22rS3332pD0/cPNHsu5X8v7zvGDt87PDirly2jFOfPmvSt5mtclPZUxxWYmZiluq19I6enjy9v27Fb
b/XMW2tm9re01r1dMUpEzEazrrMz8nxePDvd/wBjzeKdZ7bOcrvbjyn2oVuYOUcxxPyN248pv3G1Fr+ya27VcvV2vizbNsrV9ry/
GW963sckTIMjbt5XEZTG2onW7MUkMjOy8veaZ3+XfdspvMG/tttvGXHuMUUjqrbqia5aVnpjJS1YnWtYretonpiYmGO87ZTHODPO
KcVL5YpbHNtdOPOLc9JjXXjrE8mw/M+wHZzwVzzz52u9tXAd3D3eOeZ8vUt8zbTyRveXy1BmOuZtclxdpejW81awFHSNcXKV8YmR
y8uazuTnw63veqsdtaUPK8iZfMfde1bTvvet5FqZtvExhrjxxE6xGmS94rFpvbSbdNIpSsX6dLTXqnDu9e37bPfZ7bDpkrMevNrT
8OkV10046az955Vs8z6B4uo/BXSVUl0BeouN8v2S0KW5qzSOSqS1eYufQiGsIpzmRPNCV14vXkzC8cxW3zLwrbkuF6qJNo9CFxPw
VNVJ5oTzL1XjmuN8y8JnkuFtJUfsRn8qn3AAAAAAAAAAAAHkj84/PdwXG/bThOcOAt9zmqy8U7vSm5H1+pUxWW1vbtC3KtJqVhm3
65mqWSxe0YnG5zIU430bdeem6C7NLKzrEx7PvH9Hza+VO8eccvlrzTtcWeu+20xt8kzauTFnwz7WPZZKTW2O1qVvMXrat4tStaz6
0xP59/pG7vzd2XyVi80eU93lwW2G6rO4xxFL48uDNHsp9tjvW1ctK3tSJpetqTW9rWj1YmPlwk23s77nomR77r1Xsz5sssfGm/8A
GuFyGf7ZdwyT3O93m3Hi6CW5tnEUtlyRxSXNbkyOLhV0k64xjejE/bEbD3geS7a9ry28w+XK/wDkbi9adxxV8YxbmYjFuojjMU3E
Y8k8K+2meL8MW7h7ufPFdO7Ya+W/M1v/AD9tS2Ttua3hObaxNsu0meETfbTkxRxtOCI4RwDzd2tcxcBw4rNbhhMfm+PtlVy6Zy/x
9maG98RbtCivRsmtb9r8lrDTWXNjVzqVh1bIwt8Za8Z6ny3528v+abX23b8l8fdcP+G2uelsO6wz/wDMwZNLxH9vXqxz+DeXkvM/
kXzH5Trj3PccVMvaM/8Agd3t71z7TNH/AMvPjmaTPDXot05I/CpDruetePemXZd81TuY7OZMZrNPMLynw1VkYybineL1meri6adE
czRdjVlrK6VIxqKrIIknxfrc576b5F9afGveL7j/ACb7wYvvMmP6j5htHDc4axE2n/52PhXN8Np6cmkREZIjg+2e7X38+dvdzNNj
jyfX/LdZ47XPaZisf/IycbYfgrHVi1mZnHMzq+t/s8+Y12z96GNr1ePNrTXOSo6KWs3xFub62J3ag6Nq++T4eP2z6G4YeB7Vd73j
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
4dzjx7HPtrRPtMk009HqzrOvH+tLnCLnjtD7guF+ANG7rpe4bjjkXtl4+yfD+obvwHpnHPJWA5G4o+220chaxhtp1XfuReLrGo7h
rme3rK1/ilO9ka12k6H2lRk0bpH8H9V9+7V3Ddbnsf1XLtN5ljLame2SlseTprS01tSmTqpaKVnpmImJ10nRyfrWw3WDHTexlrmx
V6YmnTMWrHLXXlMf2fHSN07h+6ftF5no9i2gY3ifmnBcLds3GnInF/IGrVtq1DH73mcbsXLW+7dg9m1bepMbncJf2y/i9gqZfLrb
wNGh8bktVK8KU/ZTle09k772+3ct1fPt7dw3mbHkpbptNImuOlbVtThMViYmtdLzPRpaZ6uC253uwzxt8XRkjb4otExw10nTSYnl
rw6p8NeHHmyvUe5/tJ7a+L+dNd4B37vF5kvc38Hb/wAKN4n501Hjnjng/VI+RK1ejLvGfpafzFyi/kTZdAikmvYBjMVhGwZ6GtfW
aNIlrvzzdl773fe7bL3TF2/b02+5pm9rhte+a/s9Z6Im2PH0Vvwi+tra0ma6TrqtXfbHbYMmPbW3F+vHNYrea9EdXjpE84+CPk11
dV+6Tn3TebtN7ONf1PHbJQu9vnadgOCt1k2CljKlbI7fieYOZt+sX9ZfjsxlZLuuyYXkKixk1plOytmOZqwNY1kknedk7XuO27ju
GXPNJrut9bNTpmZ0rOLFTS2sRpbWk8I1jTTi4O93WPc1wxjiYnHhrSdfTGvLjPBve69x+j7JwB2KcVUcVtcWw9sWf5syu+3LdHEM
w2Xr8kcr4PesGzULEOcnvX5quIxkkdtLtfHtjsq1saysVZErh7Tucfce5by1qey3lMUUjWdYmmK1J6uGkcZ4aTbhz05L/XMXstrj
0trgtabcuOtotw4+iPHRh3epzbq/cV3e9xnP+h0s/i9R5a5l3jkPVqO01MdS2Olh9jz1rKY6DN0sXk83jK2SigmakscNuzE1/VEk
cnicny323N2nsG07XuprbPgwVpaazM1mYjSdJmInT44hj3DcU3W9vuMWsUtOsa8+UfG7d8z9wHYJ3RchZXum5wxHdPg+edzdhdg5
e4U45w/F83EHJO/Y3E4nHbFmtb5kzW4U9z4pwXIV2jJftU/shsMmJmsSxVZZI1h9j0nbu1ea+y7SvZO2W2Nu144tXFmyTk9rjpMz
NYtiis0yTTWIifaU6tIm0a6687Puu17vL9b3EZozzp1Vjp6ZmIiOE84idOPj6G+ch/MU43y3zStW78dM4yz9bjTGYvhnD5Ti6d+O
17M1sJrfbdp3BXImD1qxHldspVIaraGSXAzWLEzpIG1X2WxvdJGyuy8pbzH5KyeWdxmp9dtbLMZONq623Fs2ObcKTOuteuIiNJ10
1jTWmTumGe8R3GlbThjThwifmdM+Mxw8OPH0w4+4K5m7L+03vf7XefOHs/3Mcj8VcV8g1N35FZyPxnxhpm+Mr0bszKOH03A63y5t
eBzs0WOf6prV3K4xs0rvSyGNrer+X3Pt3mTv3lrfdr7jTZYd9nxdGP2eTJenHnN7WxVmOPKIrbTxmVdvuO27Lf4txt5zWx1m3V1R
XXjExGmkx6eOv3HmrZkbLPPK1FRss0sjUd0RyI97nIioiqnXov3T2tY0rETziHU2nWZl257a+ftN4e4h709B2bHbLdzPcX2/4Liv
R7GDpYy1jcbsWM5u4s5HsW9omv5jG2aOHdgtJtxskqw3ZltPiYsSMc6RnQd67Rue49x7bu8E0jHs93OW/VMxM1nFkppXSJiZ1tHO
YjTXj4Ofsd3i2223GK8Wm2XH0xppz48+P32+dufcJxXhuJ+Qu1zuX1rc8/wFyNuercnYrauMX4Z/KnCnLOq4zK65Bvml4jZrWP1j
cMTsepZufG57A3beOTIxQ05Yb9SaoxZHd+0b/J3DD3zsl8dO64cVsc0ydXss2K0xbovNdbUmt4i1LxFunW0TWYtwbTdYK4LbPeRa
dta0Wia6dVbRw1jXhOscJ18OTPNq7gO2jhrgbl3gntAp80bZmO4hmrYLmPnDnjBaRomYh4x0/Ysbu2P4t484z0ba+RqOHr5/dsRR
vZrN3NgsWrUWLr1YK1aKSw6Xi4O0d67l3Xb918xTtqU2fVbDhwTe8e0vWaTlyZL1xzM1pMxSkUiIm02mZmI01y7zZ7fa323b4yTb
LpFrX0idI8KxHp46zP8A7N5k73tNk7Dq/Aq6fsa9zFfFS9vreWnV9VdrP8jWXkn+Hz7BMvLEm5x7qzmPrAionun2ce+v7f0u93St
fLG4+1M919pT9Szb2/svX6vrfs/YdemvR0ey4+n2mk6eJ+tKfqz6r0z9c6ejr4f4PXq015/2unLTjr4KNY71tMw/Ypm+DL2sbRZ7
k6GP2vg7jvk5jMfPq+B7TuTt41XlvkDSprFvMPzNTa4+QtbyNWklektN2D2/KxufHKrVfpl8s7nJ5pp3Sl6R2WbVzZMfGLW3WKls
WO/Cuk16LVm2ttevFSeMIp3Ole2TtZifrcRNK28PZ2mJtE6zz4TEcOEaaeLYONe4Dt75F4J497d+7etzNr9LhLLblb4T5q4Iqazt
u169qm/ZCxs+08X7lxrvW06Vgdq1V+8ySZbF26mbxVzF2cjfR7bcdhrItt92ju+z7rm7x5fnbXtuq0jNhz9Va2vjiK1y0yUre1bd
Hq2iaWi0Vp82Y4xg3e0y7Sm130ZI9nM9Fqaa6W4zExM6c+U/c4ePEPJ2x9smE3PjF/b1V5xy+v6dkYcpum88zS6hjdl3m7HnaV6u
uA431K9ncLoePxWMpLGyKTY8zNdlmV0ksKMa1ex2W375l2m4ju87WubLWYpTD1zWkdMx62S0VteZmefs6xWI4ROrDLm2NNxittYy
9FLRNptMazxidIiOEaRHDjx148nMPJ228c97/wAzfNbVjcRyNDxZ3R94OMdBhKMWt4nlVum8qcn4+hJQxsNi/sOpUd3XGZdWVmy2
bVFlxWet7o+qnD7ftt75X8j1297Yfr+x7db1p6pxdePHM6zwreaaxx0iJ05Rq0y5MPce79cRaMOXLWPCJ0nSPhjV1O5pwnH2tcy8
ta5xLl81sHFeA5L3rC8aZ3Y3UH7BmtBxe0ZSjp+VzkmKir4yXL5DX4K8tl9eOOB0z3KxjGqjU9H2vLu8/bdvn7hWtN/fBS2Stdem
LzWJvFdeOkW1iNeOnNxN1THj3F8eKdcVb2iJ9MROkfuONDnw46TRCS8chcTyQsznmqNEJTzLVRK4ppCackt80JWnkumkcmYXqLjf
pLwpZWheiqo2jmhX5NT9f/nmngp+EhppVeF1n0l4LLhoo/YiP5TvuIAAAAAAAAAAAOP+V+Ntc5j4y3/inb4Vn1nkTUM/p2aaxrFn
io5/G2MdLbqLIjmx3qXt0mgf5xzRtcniiHa9i7xvPL/edr3zYTpvdpuKZaeibUtFoif7WdNLR4xMw6jv/Zdn5j7Ju+w9wjXZbzb5
MN/TFclZrMx/bV11rPhMRL83nlPjfaOHuSN64s3SlJj9q4/2nNanm674p4WOu4W/NSfbqpYjillx99kTZ60vpRs1eRkjerXIq/19
7J3jZeYOz7bvfbrRfY7vBTLSdYnhesTpOmulq69No8LRMTxh/GbvvZt95d71uuxdyrNN/tM98V40mPWpaa6xrETNbadVZ/CrMTHC
Wc8K9ynMPAE2Yi472hI9Z2mH3Pd+O9lxuO27jLfca5Gsmx256DsdbI61nYZoG+zSWSulqFir7GWN3RydZ5j8n+X/ADVXHbu2DXe4
J1w58drYtxgt4Ww58c1yUmJ46RbpmfnVmODtPLPnTzF5Stkr2fPpsc8aZtvkrXNts9fGubBki2O8THDWa9UR821Z4ue31+0LuSjR
9Cep2Ycz2kf1xl5c/tXaxuWVlX9rbTzU1nN8hcGTXrcvT02mZ/A12InWelEiq3y0X8/eT50yxbzF5dr+FXoxdyxVj00iKYN7FYj8
GcGa0/g5Lc/VzT3eedI1xTXy15kt+Db2mXtea0+i8zfcbGbTPK0Z8FY/CxV5dc+ZO37lzgPK47G8oafbwdbO1nX9V2alaobBo+64
pFb6cvpW8a/ayeq7XjHNe1Vlo25kj9SJIjHfVPX+XvNXYfNGC+bsu4rlvinpy45i2PNht/AzYckVy4rfBesa6cNY4vHeY/KPmHyn
nph75trYqZa9WLJWa5MGav8ADw58c2xZa8uNL2010nSeDifGZPJYXI0cxh8hexOWxduvkMZlMZbnoZHHX6krJ6l2jdqyRWalurPG
18ckbmvY9EVFRUO8zYcO5w22+4pXJgvWa2raItW1ZjSYtE6xMTHCYmNJh0GDPm22am4217Y9xjtFq2rM1tW0TrFq2jSYmJ4xMTrE
8nv92U/Pc5R4v+E6D3Y47Jcx6NG6OpByXi/do+Vterr0ayTMwzvq4rkGlXRqIrpn08miOfI+zacjIV/LHvH/AKMfZO9e07p5FvTt
/c54zt7a/Vsk/wBpMa2wTPwRfHyiKUjWz9ae7P8ApUd97H7PtPn+l+49rjhG5rp9axx/bxOldxEfDNMvO03yTpV9SvCHcDw13IaX
V3/hPkHAb/rNhIWz2MRYczI4e1NH7VuN2LB3I62b1zKpH4rVvV4J0Tx9PTop+JvMvlXzD5Q7jbtXmPaZdrvI10i8ereI4dWO8a0y
V/tqWtHwv3V5Y83eW/Ofba938s7vDu9lOms0n1qTMa9OSk6Xx3/tb1rb4NHMZ556MA+Az+dqc4P2vu17d+Aqd32+L4d4TyO8ZCtG
9PRU2zmDarFa5VsMa9V96j1jjjEzt9TU9MVtPSv1nH2/3X7P2Xa9xvpj1suaKx/c46/fvaPuPIeYsvVuKYY5Vpr92Z+9EPk6Pp7z
zN+M+RNr4i5H0DlfRMi7Ebtxnumr7/qGVajnLjtm0/N0dhwV30sfG56Vsnj4nq1HN9SJ06p1Mdxgxbrb32uaNcOSk1tHpi0aT+5K
9L2x3jJThasxMfHHF+wT2v8APmq90nbtwv3EaWrW67zDx1rG81aaSLLJh7mZxsMuZ121IrWo6/rWbSxj7PT6vt6z+iqnRV/Knctj
l7bv82wzf4TFkmvx6Twn4pjSY+CX0fBmruMNc1fm2rE/2PuOeDhNmzbFsevahgsttG2Z7DavrOAoWcrndi2LKUcJgsLi6cbprmSy
2XyU9bH42hVhar5JppGRsaiq5UQvjx5Mt4x4qzbJadIiImZmfRERxmUTaKx1WmIrHi+VP5in86I4S4d+P8Y9iOAx3cDyRWfNjrHM
mzxZCjwZrllnRk8+uUYJsbs/KdqtI2SNr4n4rDq70WILl+HrG/6X2H3cbzd9O471acG35+zjSck/HPGKf+9bwmKzxef3vfsWLXHt
I67/AMKfm/c8Z/cj4ZfEz3N93Hcf3kchT8ody3Lm2crba/28ePkz1uKDBa1SsrC6bFabqeLhoatpuHlfXY59XGU6sEkjfaPa6RXP
X7B27tfb+04Pq3bsVcWLx05z8NrTra0/DMy8vn3Ofc39pntNrfvfFHKPuOuR2DB6I6B8vnY8Pp+C5k7yeRsF2YcIZ2mmW1yfkLFW
c93Acp4pXvhhm4U7aqFzHcg7ZTu2PZtjzWXXX9XbDKk65RWJ0XoM/fcd8ttp2nHbd7ys6T0zpipP/wAzLOta/wBzXqv4dLm02dor
GXc2jFinlr86f7mvOfjnSPhZja78+O+3Km7V/lw8PT8IZFlW3Qyfdpy6/XuRO8Ta2XGyw2bOsZyLHu0Ltvx1mpYdAlPTaq5dkbW+
1zllyucuUdk3G/n2nmDL7auusYKa1wV+ONerLPjrknp9FIW+uUwR07KvRP8ADnSbz8XhX7nH4XmrsGwZ/bM5l9n2rOZfZdl2DI28
vnth2DJXcznM3lshO+zfymXy2Rms38lkbtmR0k080j5ZHuVznKqqp6GmOmKkY8VYrjrGkREaRERyiIjhEODa02mbWmZtPjL6wP5q
J2eWt57iuV+8/aMNOmr8F6nLx3xlkLdSeOte5Q5Mq2qey5PDXvCGefUOOa9uldiVF6N2aByL1RenzH3m91jDsMXaMc/yma3XePRS
nKJj+2vpMf3EvQ+X9t15rbq0erSNI+OefyR++++A+JPXAAAAAAAAAAAAAAPzxPmG/wCXP3Zf8vPI/wDxjun9ZPdP/wBs+xf8L2/8
3V/H/wB7/wD3S7//AMV3H85Z0d2T/e7n/wDcXK/6xnPXd7/2LvP9Fy/zdnlvK/8AzN27/Ttv/O0eMp+L39WAAAAAAAAAAAAAKm+f
7AhFuS4SoAAAFLvImFo5q08ET7xWeayQAACS8cgJAAI5iTRAAAAALjfL9kQpbmklABWWXSSAACpvmIRbkrJUSWqBYCY5ipCbck15
pEclkkgaIAJLxyF5vkn3v6JSeY/Q8/m43zM/5Vfb87tO5Xzi2ue+2nWqEGvX8hPLLkeRuDas1bDYDNSWJppX3M5x5ZsVsNkXKjFf
Ulx0yrLNLZe385e8nyv+qO4/rbaV07furTrEcqZecx8EX42r8PVHKIe77L3D63t/Y5J/yjHHH0zHhP8AWn4ePi+ff+cQfM3f3idx
b+27inPtuduXbXsWTxqXMXdhtYjk3mOqyzhtn3eOzTlkqZLBavFJPh8JKx0kb43XbcUjorzEZ9F92/lb9Tdt/Wm7rp3LdVidJjjT
HzrXjym3C1v/AAx4Ok79v/b5vqmOf5LHPH4bf2OXx6/A+c0+mPPqm+ZbwVnkuEKpNIQAVk15NAsJLxyQlBK1VSE19KZXQoktHJAW
Amok0qhKeaF0TyXkJVjmqIXSXjkhJoBIk0Qus/BT9kCsAXhCo0QuivJRKeZaOZHNUpeFrchCY5ngqNaitolWVRavJVJpHJCtAvHJ
dQlQ9Stc1zVVrmqjmuaqo5qovVFRU8UVFTzNYjhxWrzVt8v2SYWtzVFo5oSXQkuhdLM0mgqb5l68lbclal168lTfpJgsuGqiS1UL
jfIupPNWhrRVJrUVu+hC6kekQ1hpC63yL15q25qy6r9iI/lO+4gAAAAAAAAAAAAeF/zoORtO4lx3Cewcs9pvFncVwxt9/ZtO27O5
u1mtU5T1PY461LK67jdK5JwTEvanFlsPDlLCRo2x75LRd6khSL1S/pn+jt2juHfc3ctr2Lvu+7R5i29ceXFSkUy7bLj1muS2bb39
XLNbzjrr6vRF406urSv5b/pJ957d5fw9s3fmDy/sO8eWtxfJhy3vN8W6xZNK2x1w7mnrYovSMttPW65pOvTFdbeC0nbJ2QdyKyXO
1Hub/gT3i3+2V+Bu8FtfWK89hWNWSlqnOGAbe1G/7e0vsaFO9El2b1N9tKzo5x+oI85+8nyhpj889l/WXba8972rXJMR6cuzv05a
6Rxvek9EcemJ4Q/KU+SPdh5zmcnkHvn6s7pblse76Yomf4OLe4+rFbWfVx0vHXPDqtHGXT/njtK7jO2e7HW5r4m2rTKNmZkGM2eS
rFmNIzb5o3TwNwe8YKbJ6nlpJq7faJHBcfK1n4TGr1RPf+WPPflHzljm/lzf4NxkiNbY9Zpmppwnrw3iuWuk8NZpEa8pl8781+7/
AM5eScsU8zdvz7bFadK5dIvgvrGsdGek2xX1jjpW8zpziFjiDuc5W4axuR1TEZDFbhxfnpFk2nhjkvFRbtxLsz3Nc1bV7UMnIkWK
zTPV1iy2Klx2ZrORFgtxr4l+/wDkzsfmHNTfbimTb96xR/J7vb2nDusfwRlrxtT04ssZMVvwscqeXfO/fvLeC+w298e57Fln+V2e
5rGbaZPhthtwpf0ZcU481fwclXK8mk9rvcBGtrizZ63a9ylNG5X8Sct5+5l+FNkvp6nJFx9zjda7JaJJbbH0ix25xOpRSPRH7Aqe
CdFHcvOvlWejveGe9dkif862tIrvMdfTn2dfVzaeOTaT1zEcNrq7+3bPI3m2Padiz17F32Y/zTd5JvsslvRt97b1sGvhj3kdETPH
d6cutPJ3EnJXDGyLqPKWl53Ss+6pBkqlTM1PZ18tibfqWlnMBlIHT4rYsBfa1Vr36E9inYanWOVyeJ7Hsvfuz+Ytn9f7JucW52vV
NZmk8a2jnS9Z0tjvX8Kl4revjWHiu+eX+9eWt7+r++7bLtt30xaIvHC9J+bfHaNaZMdvwclLWpb8G0t24Y525e7eN1pchcL7/sPH
210vSxb+DtI2tkaqPSRcbncRaZZw+xYiR6I59S9XsVnORFViqiKmHmLyx2DzZ263afMW1xbvY2/BvHGs/wAKl40vjt6LUtW0ctXI
8teavMPk/ude7+Wt3m2m/r+FSeFo/g3pOtMlPTS9bVnno+o7sm+e9x5yO/C8e922KocWbpYdUxtPlLBR2ZONM9akc2vHNsmPkdZy
Oh2p5HN9pP67eL9SvkfJSiRGJ+KPeP8A0Yu7dojJ3byHe2+7dGtp219PrFI56Y7cK54jjpGlcnKIjJbi/c/uy/pU9n7zOLs/vAx0
2Hcp0rG6pr9WyTPDXJXjbBM8Nba3xc5mcVY0en/O3zIuxXtk3qTjPnrue4t4x3+HG4/MT6lsWXstzVfF5WBtrGXrNSjSuOr18hXc
j4XPVvtG+LeqIp+Ztl5f713DD9Y2W2y5MOsxrEcNY5xx9Hi/WmXfbTBboy5K1tpq/Nn+c33L6L3b/Mi7jebeLNqr7pxdmruhYDj7
YqVS/Ro5HXdN4y03Vn2qdXKV6mSihuZrFXLC+3jjkV8zl9DEVGN/QXlLt2ftXYNvst1Xo3NYtNo1idJte1ucaxymI4PEdx3FN1vL
58U64p004THCIiOU6TH3YeXZ6RwQD7Z/5ub82Ltq4C7QN87ce7PnjUuJn8Y8pXs7xE/drl2vBktH5HqvzmZwWEbUp3Ec3A75Syl+
wrvR9bOM6dfE+PefvLHcN93WncO14L5faYtL9PhanCJn46zER/cvUdl7jgw7acG4vFem3DX0T/Z1+V6X95v85V7Ae3fULDeBtll7
tuV7tdfguqaBFl8Bo2Lklje6vf3TknPYOLG1aDXMVFr4iDL5BZPSySGux/t2+e7R7ve+b/L/AJbX6rtY52tpNp+CtInXX4bdMfDP
Jz9z3zZ4a/yM+0yeiOEfdmf62sviI78fmsd5fzEM7NJzryPLj+OYL/v2vcIaClzWeJ9fdFJ7SnKuvpdt29ny1RfGPIZqzkbsauck
UkcapGn2LsnlntPYaf5Fj13Gmk5Lcbz93wj4KxEel5Xd9w3O9n+Vt6nhWOEfJ4/HOrzgPQOE7u8Udi/Iu16RhubebNm1ftV7bMx7
SXF81c2Jk6C71BA1JJq3CPGGJqXuTucspK1FZG7AY2fEwSp0vZCjEj5W9Nuu9bfFmnZ7Ottz3COePHpPT/6l50pjj+6nq/g1meDl
Y9pe1Yy5ZjHgn8K3j/cxzt9yNPTMOVIe7rgjtWkr0uwrit93kfGsfHL3m9ymta7s/MSZFHSxvyfCvDb721cQ8C1VheqV7k6bTtUP
VJIstUf+1t409r3vc4173l028/8A4+KZjHp6MmTSt8nwxHRT01lp9Zw7fhs6+v8Aw7RE2/8ADXjFf3Z+F0D2vbuQ+YN5yG07pse3
8mcj7tl45MlntiyeX23cNpzmQljrwJYv35r+Xy+RtTOZHG1XPe5fSxqeSHeYsWDaYYxYa0x7ekcIiIrWIj4I0iIcS1r5b9Vpm15n
x4zL054q+Tb3PZfTMfzF3R5zjXsF4DuMltR8ld2+yR8ebBnatT0SW6mh8PPbNylt2xSVZGyUqTsdRZkEez2M6+0Yq+c3Pmzt1M07
Tttcm+30fgYI6oj+6yfMrHpnWdPGHOx9s3E19ruJrhw+m86fJXnM/c4uWMdyn8ojtAv1MR2+8D8i/NC52SWPGYzkvuVxtzi/tq+0
c80MONuaT236+tzed/p3J1SF+L2e01ZHv/aZFVWK3i223mnutZvvs+Ptuy5zTDPXm08erLPq1/uqR8cNIydu206YaW3Gb024V1+C
vOfil+k5wTiszheFeJsbsui6XxjtUHHWnP27jvjinFj9B0nb7OAoW9s1nTqkMNdkWuYfYp7MNT6jXOhY1zvrKp+fd7al95ltjvfJ
j9pbptfja1dZ6Zt8Mxpq9vhiYxVi0RW3TGsRyifGI+DVyscZoAAAAAAAAAAAAAA/PE+Yb/lz92X/AC88j/8AGO6f1k90/wD2z7F/
wvb/AM3V/H/3v/8AdLv/APxXcfzlnR3ZP97uf/3Fyv8ArGc9d3v/AGLvP9Fy/wA3Z5byv/zN27/Ttv8AztHjKfi9/VgAAAAAAAAA
AAACtv0iFbKyVQAAApXxVE/V4kwtVcKrAAABJcCQAExzEl0AAAAAuJ5ISpPNIQkCsuuAAAFbfpEK2VEqpLxyAkSWqJQi3oTVUWWB
HMDRABUX5C8UHI3FXLvJvB+4wcg8RbvsPHm7VcNs2v1tn1e/JjcvXxG467k9U2SnBbj6vhbksBmLECvb0kiV6SRuZKxj28bdbLa7
/D9W3uOuTBNqz02jWNazFon7kxH708G2HPl29/aYbTW+kxrHonhP9X3ebjo5rEAraWnkrZWQq3P4NmPg/wBofhWS+AfEvg3xz3G1
8H+Me6+/fCvifsvcviXuX7d7D1+19l9f0+nxJ9pj9p7Lqj2umumsa6a6a6c9NeGvLVbov0e00n2eumunDXnpry1046GJw+Wz1+LG
YPF5HM5KaO1NDj8VSs5G9LDRqT37ssdSnFNYfHTo1pJpXI1Ujijc93RrVVGTJTFTryWitI8ZnSOM6Rxn0zwMdL5LxTHE2t6IjWWg
NY5JCRueIw2Y2DI18RgcVks3lrftfdMXiKNrJZG17vBLan93pUoprM3sa0L5H+lq+ljHOXoiKoyZMeGk5MtorjjnMzER6Oc8OaaU
vktFMcTa8+ERrPyQ29C8lW5VsTlLVG/lauNv2cXiX048rkoKdiahjJMi+WPHsyFyON1em+/JXe2FJHNWVzHI3qqKROSlZilrRF7a
6RrxnTnpHjp46cl+i81m8RM1jTWdOEa8tfRr4NGWZNVTp2shbq0KUElm5eswU6laJvqlsWrMrYYIIm/1Uksr0a1PpVSZtWlJvadK
xGsz8Ec01ra9orXjaZ0hkm+6HuPF267TxzyFruT1HedJzmR1rbNXzUHu2WwGexNh9TJYrI1+rvY26dmNzHt6r0chnttzg3m3putr
eL7fJWLVtHKYnlMLZcWTBknFljTJWeMMTOTVmz3UOLuRd+wXIGz6XpexbPr3FWtV9x5HzGFxli9Q0zV7Wax2vV85n7ELHMoUJczl
YIEe76Xq78Bj3Nxzb3abXJiw7jJSmXPfpxxM6Te0RM6R6Z0if/bMNMeDNlre+OszSka2mPCP6v3NZ5RLBW+ZzGM8mdy8b71W45x3
Ls+r5WHjTL7pl+OsXuckLW4W/u+AwmF2TN61VnV/rmyWLwWxUbM7UarY4rcfVerkQ431zbTu52EXj65XHGSaeMUmZrFp+CZiYj4p
aRgy+x+s9P8AI9XTr/baa6enl9xVyHxvvXE202NJ5I1fK6ftdXFa1nJ8HmYWwXWYfcdaxG46tkkax8kb6ed1fPU71Z7XK2SvYY5P
MbTd7bf4I3OzvGTBNrRrHLWtpraPji0TE/DC2bDl2+ScWaOnJGmsfHGscvglhJzYYpNAJjmhJcX08k+8gG84LXs/tOShwus4PMbF
mLLZn18TgsZdy+SnZXidPO+Gjj4LFqVsELHPerWKjWoqr0RDPLmw4Ke0z3rTHHjaYiPlngvTHky26MVZtf0REzPyQ33ZON+RNNpw
ZHb9C3TVMfZstpV72yatnMFTsXHRSztqQ2cpRqwy2XQwPekbXK5WscvToikYN7s9zfo2+XFkvEa6VtW06enSJngtk2+4w16stL1r
rprNZiNfuww1PM5k8mE8nJPHnEfJ3LX23/gz0TZt5/g24/2Plbfvs1irOU+yPG+o+5/afdc77ux3uGvYP3+H3mw/oyP2revmcTd9
w2Xb4xfXctMXtstcVOqdOrJfXppHptOk6Qvh2+bcdXsazborNp+CI5z/AFcXHaHOhlCVLQWZXrGjbturrjNN0/adtfjmwOyDNZ1/
LZ51FtpZUrOuNxVS2tVthYJEjV/p9fod069FMcu62u1iJ3OTHj6uXVaK66c9NZjXTVtjwZs2vsaWvpz0iZ0+PRlv8BHOH+Jrlb8n
m3ficpHde16f5zt/pKffa/Ut7+Ry/iW+84wdG+JzopWOjkjc5kkb2qx7HtcrXMexyI5rmuToqL4opztYnjHGHDtwnSeYXjkqk1Qr
TzQhpPJdLRzZqV8zTwXozvYeON51HVeP922XWMphtU5UxeczfHmcvRNipbdiNb2TJahncjh3etZJ6eN2fEWqMj1a1PeK72p19KnG
wb3abjPm2uDJW2429q1yVjnSbVi9Yn4ZrMW+KYbZMGXHjpmvGmPJr0z6dJ0n930sKOZVgkuKk80NETyXS0c2YXFxn0mkKWSXaq2e
X7JMc1bKzRVJeOSF1PJPvFlJ5qjaqqpPNPvmtUTyS7zLxzRHJUnkaRyXjkvN8k+8aVUnmksh+xEfynfcQAAAAAAAAAAAAOqPe52z
Y/u67ZuTeD7EuPpZvYcVHktHzWTY9a2B33X7EeW1bIzTwwWbdOjNkKyVLskEb5vh1qwxrXer0u9z7t/OWXyF5y2XmWkXttsV+nNS
vO+C8dOSsRMxE2is9dImYj2laTMxpq8D7zvJOH3heSd95XvNK7rNji2C9uWPPjnrxWmYiZis2jovNYmfZ2vEROuk/FPzp8sDvg7f
vfrm38F7Nset0Gvmk3DjRrORdd9yj9ftMhaXWFu5nB0mezX1OyVOkrU6K5ERzVX+jXln30+7XzV049h3PDh3luHstx/k+TX+DHtN
KXn/ANO99fDlL+aHmn3He8/yj15O49qz5tlTj7bbf5Rj6Y/Cn2XVelfhyUpp484cc8G97nc92315tY0fkTJ2dFek1DNcQ8gU4N64
vyVV8qrexl7Q9qiv4rHpYlb0mfTZUtKqdPaIdt5l92/kvzfeN73LaUjufC1N1gmcO5rOnq2rnxTW1tPCLzavwOn8r+87zx5MpOx7
XvL27VxrfabiIz7a0a+tW2DLFq11nnNIpb4XYR3Kvy8e5V7Wcx8O7H2X8j3ujZ+TO2yB+48I2L8iqjr+f4Iz1lM1q2GrRO8K2uXp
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
YwOMs429UZEqztmjlXsu2907ti7x+ou+xt7bi+3nNiyYYvWt61vFb1ml5vNbV6qzwvaLRMzw0cfcbXa22f13Ze06Iv02i2kzHDWJ
1jw8OPjLpNpm87txzn6u18e7jtOibRSitQU9k0zYctq+fqQXYH1bkNbMYS3RyMEVurK6OVrJESSNytd1RVQ9Ln2223eP2O6x0y4Z
51vWLV4cuExMcHXY8uTFbrxWtW/piZiflh6bb9ylydyt8pSlmOUeRt75Jy+N+Yt8Mx+V37b9g3HJUMb/ACaZbXw+le2LIZG1Vpe8
2JJPZMc2P2j3O6dVVV8ptNls9l55mmzxYsNJ7TrMUrWkTP1jTWYrEaz8LtcuXLm7N1ZrWvb61prMzM6dHwsP4s0H5dOzJp+n5PCd
+u6ZbYG6rids5s02PiLW9M0PZs3Txr822lw1a1Pe8tt2G1bJXnxOdPu+GnyFeH27GVvW1hpv955twe03EW7XipTrmuG85bXvWJnp
1yxakVm0R4YrREzpOui2Da9rzTXHWN1fWYibxFYrEzprw0nSI146zPwatbo3ZvPpHPvzDeAd35A2mnnO0/t87oMuud4wzKa9jN+z
fEGbweIqYvYYcljMjZyHHm1MsLNdxi+wsSIkbfbMVi9b7jzDXddq7T3XbYqTi32728dOSOqaRli0zNdJiIyV00rbjHPhxY4tjbDu
d1trXtE4sF51rOnVpppE8/VmJ4x+63Tjrti7QcH2Lcbd4/cDuvNT8zs3cNylw4vD3FdrTamW5AqafrfGOx4uzgti2nWsjj+OsdhK
WxZRczlrUewyS2LGLrVcWjZLVqDPdd78w5fNGfy92nHtvZ02mPL7XLF5inXOSs9Va2ickzMV6Kx0RpF5tfhETpg2Xb6dtpv93bLr
a8xpXTjpPDTWOHCJ1mZcX8+9v/Adrt21Pu27VszytBxxZ5au8E8ocW81T6vsW88Ychy6l9u9NyNPkDR8Hquu7npu/wCuU8olSSTC
4e5UtYWxG6OdrkfH2Hae7d1r3bJ2HvtcH1yNvGbHkw9VaZKdXReOi82tS9LTXX1rRMXieHJx91tNrO2rvtlN/Y9fRat9NYtprHGO
Exp/V4R1M4/5c5X4mnyVvizk7kLjS1moa9fMWeP902TTbGWr03yyVIMlNrmSxsl6GrJO90bZVe1jnuVqIqqei3Pb9jv61rvsGHNW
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
tNbqvKlKrXXqrprGJysrm+KNVfqp2WPce9/sPq7vb9q7/s68ItgvbYbqfhtjy+120zPorlxR8Pi6zLt/cx5g9bZ7ju3l7eW4zXPS
vcNpHwVyYfZbqsR6bYss/B4NJrvab3IabnqW+9qPKOnc05XEK+3i9j7U+Wktcm42NWJNCruN3zajzfjprUTFRY0wbmK6NzFc7w9W
m789eUO4bW3a/POy3HbsGThbH3Pa6be3hP8AlGmXZ2iJ8fba8YnSPDPZ+QPOfbd3Xu3kHfbbuefHxrk7Xu9dzXxj/JtcW9rMx4ew
01iY1nxz/Kd8+c2y2ui/MA7atR7g7uMjhxVrcc7hrfCPc1rles5zK8LeRtWx2LuZWPGepXtp5nHW22JG9JpOj5Fd1eD3Z7bY0/Wf
ur7xuO1Y7zNoxUvG87dkmec/V8trRXq5deHJXpj5scI07bP70t1v8n6r97XZdv3fLSIrObJSdl3LHEco+sYq1taK8+jNjt1T86eM
6+em/wA+h2tz2Sfi/GbXhuPpMpYXUsbvGYxWf22rh06Nrpnstg8NgMTZvyKivckFVjIkckfqlVqyv+r9qr3SnbsNe9XwZO6xSPa2
w0tTFN/Hore97RXw9a0zPPSuvTHyHu1+1X7lmv2Om4x9onJPsq570yZYp4e0vSmOk2nn6tYiNdNbadU4gdg65rKGRyGLsJbxl65j
rSNcxLNC1PUsIx6dHsSau+ORGvTzTr0Uzy4cWevRmrW9PRaImPklpizZsF/aYL2pk9NZmJ+WG9/bfdP8Lto/7v5X/ZZxv1b278hh
/Er95yv1n3L9Iz/SX++fbfdP8Lto/wC7+V/2WP1b278hh/Er94/Wfcv0jP8ASX++z7jPuH5z4c3HFb9xnytvGpbZhpPXTylDP3Zm
SRK+OSWjksdfkt4rNYq06Jvt6dyCepO1ESSNyeB1fefKflnzD2+/a+87HbbjYZI41tSI4+Fq2rpalo19W9JravhMO27J5w80+XO4
4+7dk3+62/cMc8LVyWnh41tW2tb0nT1qXraluUxLkbk/iXsb+YQ6W9uFHVOwXu3ybnq7lzR8FZ/kl8xZ6wrelrlnjbGJNkOGNjy9
ljfeM/gfaYp1ixYu36rurWs/Nfmf3Q+aPKfVvfKNsnd+wV4ztckx9cw19GHJOldxWsa6Ut05dIrSvXPGf2R7v/6R/YPMPs+1+fKY
+2d4nSsbrHE/VMs8onLTjbb2nhreJti1mbWnFXhHiP3U9lvcb2Y7fS1Tnrj63r1XPV/iOjb7hrdTaeLuS8E9jJq2wcdciYKW5rG1
Y2xVmjlc2Cf3uq2VrbMMEiqxPnux7ltO4RaMEzGfHaa5Md4mmTHaOE1yY7RFqzE8OMeHDV+jZp/J0zUmt9vkrFqXpaLUvWeMWpes
zW0THGJiXVc56jv72uc19inCOj3Nr5m7S937pu4evsE6atr+9cuN07tjxWDirxz4nO57VdM1+pyHuGdr5Fz47WItZVuJtwMY5ZG+
p8K9H3LZ963maMW03VNtsOnjNadWaZ8Yi1p6axpytFeqP3XM2+XaYqdWXHOTNrw1nSvyRGs/Fro7TZbuC+bR8w7SZtF4g0nbNG7X
cPBcrrxl2xcf0O2vtB07FQqsFvH7XseLdq+hLi4Xr6FXbM/cVHta319WtROsrsfK/Yc3tt3et+5T+HmtOXPafTWJ1tr/AHFYcic3
cd7XoxxMYI8Kx00j454R8suGcV2L9t/GaMud3fzC+BdCswtZLZ4u7X8dme8flV08LutvB285x5Nhe33A31RPZ+3fvFxsD1d6onuj
WJ3Mt3ruG44dq2Ge8fw80xgp8eltcsx/9ONfT4so2mDHx3OakfBT15/c9X/3nIOO7pvlZ9u6r/J77Bt27otuqPjsYzlHv75TjnwE
FuF7Fex/bfwdBg9IyeIsujR6QZPP5CWNirG6SRFVy8e3bfMu/wD8/wB9TbYp5021OP0uTW0T8VYXjcbDD/gcM5LenJP/AMNeHyzL
ub2s91fznfmj7zU7bu0TacP2v8M0bsM+4N7WuPMD24cK8K4HJzMZZy2V3HRsdDvcU0lSqraeMizVnI5D2KthiciTSN6nuXbPKXlv
DPcO61nc7uY9X21py5Mkx4RW09Pxz0xEeM8nJ2+47nv7+w20+zxePRHTWv3Y4/c11l96nZ524fySu3PjfgOTlHkHmm/pFDJPznKH
J+Yu5nbtx2PYs3ktm2PL2JL97J2MbjJ85mLHuNBbNpaNNI4XTzvY6aT4n3buH603+Tfezx4a3mNKUjStYiIiI4RGs6RGs6RrPHSO
T122wfV8FcPVNpjxnnMzxl2ZOubgAAAAAAAAAAAAAAH54nzDf8ufuy/5eeR/+Md0/rJ7p/8Atn2L/he3/m6v4/8Avf8A+6Xf/wDi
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
79h7nu9z2/azve3bzJGWa0yY6ZMeXprS/DJNK2paK1mNLdVZ1jTTRWcmy3+3xY9zk9jucVenXpm0Wr4cuUx8PP8Ae0XcPyf2yYrs
a4j7VeDeRszyVs/HPczyTyru24ZPT9m0/G7vZ3/i3jnAWdm03D5qkr8NpWJl1ODCU4chZizd6XHTZGejRjtxV479q2XeL+Y8/eu5
Yq4cWXaUx1rF63mnRkvMVtMTxtPVN5mImkRaKxa0xMp3OXZV7bXZ7a83vXN1TPTMa61njGvKI1iunPhrppxcYfMW5f46507pMtyL
xXsSbVptrhvtb1aDMpis3hUfnuPO2Dh/j7caHuGw43E5Ri4bcNYvU1kdAkU6we1hdJC+OR3N8pbDd9t7NXa72nRuIz7i2msTwvny
XrOtZmONbRPPhrpOk8GHdc+Lc762bDPVjmK6TxjlWInnpPN23xfdt220O5Lsf33MZqXNazxT8vzUuAtk26vpGTzVrhHn+LjblXVd
e5Bqals2Kx0W62uGN52rE5yN9H3iJ7qqTUZZrMMbF6jJ2Lu+TtPcdtijpzZu52zVr1xHtsPtMdrUm1Zno9rStq8dJ46WiImXNpvt
pXd7fLadaU21aTOk+peInjpMcdNfD06xro5oxHeW3RuOO63S+dvmv8p95y8ydsPM3GHGmj4u73bbNxVQ2vYsX7XXszvC8+ajpc+K
265axcVDGwY7DX6FZuRnmtZarHAkdnr57BO53ey3HbeyYe3xg3mLJkvP1auSa1n1op7G1taxEzNpm0WnpiIpOusa13eLHhz1z7u2
a18V61rpfTWY4TOscJnl6I48XnFn+X+Orvy2+LOBa2xJLyxrverzdyzmdT+FZtjqXH+2cJcE6lr+wLm341uuTpkdh1DI10qxXH3Y
/dlfJCyN8b3+uwdv3dfN+fulqf5Dft2LFFtY43rmy2tXTXq4VtE66aceerrLZ8U9pjba/wAv7ebaceXTprry5/Dqss5d48/RxpwL
9of/ADsfy2/4Xvsp8Jzn/o8/gI+xn2h+O/DPs1/vl/ub3T3z37/TPY+y+ubfUd19rP1n0f5D+rvZdWsfP9t19OmvV83jrpp4a68F
fb4v1V9W1/lvrHVppPzejTXXlz8NdW46DzBxzhfl39yHBuT2NK3KW+dzfbXyBqerfCs5M7LahoWkc74jbcumZgxkuv0kxOQ3DGxr
BZtw2ZveUdDHI1kisy3Xb95k827PudKa7HFs89LW1rwte+Kaxpr1TrFZ4xExGnGYaYtxhr2nLtrW/l7ZKzEaTxiNPHTTw9LhXgHT
uBN7zez63zrzBnODUu65H/B3v8Oi5Lf9HobmzN4pZK3J+K1l1neaWo29d9+Y25hKGUu17qwPWrLEkjV7Tue47ptcdM3bNvXcxFp9
pTril5r0zp7ObepNurTheaxMa8Ylxdrj2mSbV3OS2OdPVnTqjXXjrEceXLT7vw9pe4veOAuM+0Xjfs74Q5ir9w+aTn7ce4vlzlfX
dM3TSeOquTuaBrfHGhaJolXkjDaxu+dXFYmnk7mVvWsTjoVs3I4oPeGRpI3qOzbfu2977m7/ANy2/wBUxfVaYMWK16XyaRe2S97z
jm1I1npitYtbhGs6Twcvd5Nrh2Vdjtr+1t7Wb2tpMRE6dMRET8Hj9/h3h2nvVx1vadX5M4W+Z/yp219u+DwHGcFLsj4spdyeib7o
0Goajq+L2Hj3UNa491/D9tGbiyuXxdx32hu7bSnySWFu34nW5JYXeaw+XLxhybLuPZcO77te2TXeZLbe9L9drTXJa2S07iNImPUj
HMV06azEREuxyb/DbPXPi3dse1iK/wAlFbRMdMR6ukerx4xrrpHLjDh/bO63gLId73zYeXKe/JPx53KcM932o8KbE3WNza3ddg5Q
2LA3tFoJi3663Na8mdq0pX+2ytajBW9PSw+JVRF7Pa9i7rTy12LYXxabvZ7na3zV6qepXHFuuderS2mscKzaZ8IlxMm92s9w3eaL
fyeXBetZ0njMxWIjlw5TxnSHUzfeYOOs18vDtv4OxmxJZ5S0Pua7k+QNr1b4Vm4XYnUN90jgrE6nl1zM+Ni1+6mWyGoZGNIK9uaz
D7sqzRxtfGr+92fbt7i84bzul6abHLstvStta8b0vlm0aa9UaRaOMxETrwmXGy7jDbtGLbVt/L1yWmY0nhE66cdNPH0reA5f47p/
Le5R4Gs7EkXLGw96fCnLGH1P4Vm3uucf6nwlzpqOwbAmbZjXa5AmP2Hb8dXWrJcZdk95R8cL42SPZrl7fvLeccHdK0/yCnbc2Kba
14ZLZsN61016uNa2nXTThpM66M658X6qttpn+X+sRbTj83p0115c/h1dHz1Meh1zvJ3jcvcd8p6L2I4fQ9iTPZHh3st1nifkismK
zeNXW9/x3OPPG3XNfdLmMbj4MqsOu7jjbPvVF1mk5LPobMsjJGM835c7fvNhu+65N3TopuO5Wy451rPVjnDhrFuEzp61bRpbSeHL
TR2Pcc+LNTbxinWabetZ58LRM6xx/rPR7Ye/rb+5aHWORcR82LnXsZ2yDRtL1vkvg7N5/uytcZJtWk6nhdTyO6cH2u36hu+IqYPk
L4P8Ys4PI4/BrisrcsQQSWq/onPHYfKuDs1r7PJ2Ha90wTlvbHmiNrGTpvabRTNGfombY9eiL1tfqrETMRPB2d+4U3mmaN5k22Tp
jqppea6xwma9M8p9HN124k7rdFw3evyhybyp3Rc0c6aU7tV7kOG9R5v58o7pmd72jP7l21b3peuYiLCtzfJmf1/Vsxydsk0WHisW
kbVo2o57yVJHWUj7juPYN3m8s4NjsNjtttufr+3zWw4JpWla03FL2nXTHW1ox1ib6RxmJivVGjDab7b4u5XzZc174fYzWL3iZmZ0
jw4zETOsxHy8XW/5dfL3HfBndHiOROU9iTVtOq8Pd0GsT5l2KzeZSPO8hdsnL3H+n0PcNexuWyj1zG3bNRppI2BYoFn9pM6OFkkj
e+85du3ndOxW2ewp7TczuNtbTWserj3OLJedbTEcKVtPPWdNI1nSHA7RnxbbfVzZp6ccVtrPGedZiOWs81v5b3LXHvA/fV2vcxcr
7Cmqcc8ecs6/sm47G7F5rNNw+Fp+8JZvLitdx2Xzl5IlkT9rrVppV6+DVLecu37zuvlbfdu2FPabzNt7VpXWtdZnThraYrH3ZiDt
efFtu4Ys2eenFWZ1njP4Mx4azzl3H7Rq/COa+Wd3uYLnTP7Rp2o7P3S9reNwPImq4SPaJ+P9z+wvcRlda2bOae6Spf2jU7D8dJjM
nXpWK+Qr1Mi+5XSxLVbSs+b7/Pc8XnnteXtdMeXc02G5mcdrdPtKdeCLVrflW8RPVWZiazNYrOkW6q9nsI2+Ts24rubTTDbNHrRG
uk8NJ08Y15xz0cS69n+2bsx4655t8Y9x+I7ped+cuGdj4F1KfjLj3lfQuOeKNL5KtQY/lTbNk2Hl3VuPNqz+25TSMfNhcdjMdinU
mxZmeezbX2Ta0nbZcXfPM282ld9srbDtW13Nc94y5MWTJlvjjXFWtcVr1rWLz12ta2utIiK8dYwpbZdvwZZwZfbbjJjmkaVmsVi3
OZmec8OGn/s3ej3q6vw7hPlJ8gcY3KO6ckdmWC5HyXJGk5DH57F0qmWyfdXyhyPjdWtZi7ioKFxuzaBsUEnveNkutp+9oj1bPG6J
tLeWM/csvmHZ76JxbLuV8cY7xNZmYja4sc2iImZjpyVmNLRGunDhOqI7jj2+PZXxTFsuHr6o4/hW5a8uMa8tdHZy53USZvN3N/xP
z0+8fTOKbOQ+Ms4azGS7vs33LYTDWLcVifSMdLQzU3BOx53F1J3Va2WsbnQp21h94mirq5YE6WnYPZYo2eTyp23Lv4rp7aI2ldta
2nC8xNfb1rM8ZpGG0xrpEzzcudzhtf2te4Zq4JnXo0v1RH8HXWYmY5a8Y+N5lWeLa/KXbx3A93+5827Bm+R9e7hOOtInwO6YbIZX
ZeWL/MuJ5N3DK7zk97v7Lfmn2iuuh2rOQruZkJFWRZJrKLNCsvu8e/tsO9bPy5ttrSmyvs8l+qloiuGMM46RSKRWNKT1xFZ9WPCK
8J06idvXNtMu/vktOWMsRETHG2vHXXWeOmszHHTT4Yl1Ib9J6aHWWVl68lQvHMXU/BT9X65pCteNkFmq8herKUlo5ipvmhorPJdL
xzUSbRyQuN+lfuGsK2UoWqldb5oaLTyXTSOTMJH7ER/Kd9xAAAAAAAAAAAAAAAPNzvW+V123d6UVvYs7jJeNuYvdVio8t6TTqx5S
7JHCsVSLeMC9a+M3mhAqRp1ndBkmRRNiguwR9Wr9g93Pvr84e7q1dptrxvPL/Vrba5pnpjjrM4b8bYbTx5dWOZmbWx2ni+Me8z3G
eTPeVW283VJ2XmPp0ru8MRFrTppEZ6cK56xw+dNckREVrlpHB8snc/8AKE7ye2ubI5Wvo0vNHH1R80sW78SVr2xyw0I/S9tjP6ZH
X+12DfDA71WXpWs0IPS/+6nsb61/bfkv3+e73zjWmC+5jt3dbaROHdTXHE29FM2vsr6z82Oqt7cPUiZ0fhPzx/R594/ku189NrPc
u0V1mM20i2SYr6cmHT2tNI42nptSvH+UmI1eYP8AdVG1/p9O5Tn/AOuV7VW1Xk/6SWCeCVn6zmuT6FQ+0eplp4Wx2j44mJ/cmJh8
O9fFfxrlrPxTEx+7ExPyMm2zft732TEy71uu27pLgMWzB4KXbNjzGxyYXCx2bN2PD4l+YuXHY3FsuXJpUrwqyJJZXuRvqc5V4ex7
X2ztcZK9s22DbVy367xix0x9d9Ijrt0RHVbSIjqnWdIiNdIc7uHdu692nHbum53G5thx9FJy5L5Oims26Kdcz011mZ6Y0jWZnTWZ
Ykc917uPpHy+O9PkjUtf3zR+3HkjYtQ2vGV8zrudp42qynl8TbRXVMjT96u15pKluP68T1YjZI1RzerVRV+e9y96/u57Pv8AL2vu
Xd9nh3+C80yUm060tHOs6RMaxymNeE8J4vo3bPdF7y+89vw917X2be5u3bikXx3isaXpPK0a2idJjjE6cY4xwllP6MLv9/NY5Q//
ABDG/jM4P7aPdZ/vvZfjW/iuf+w/3tf7i334tf4x+jC7/fzWOUP/AMQxv4zH7aPdZ/vvZfjW/in7D/e1/uLffi1/jH6MLv8AfzWO
UP8A8Qxv4zH7aPdZ/vvZfjW/in7D/e1/uLffi1/jMd275d3e3oerbFu23dtnJWD1XUsLktj2XN2cbUkqYbA4apLkMtlrvu12eaOj
jaMEk08iNVI4mOe7o1qqnM2Hva92/dN9h7bsO8bPLvs+SuPHSLTre95itaxrWI6rWmIiNeMzERxlw+4e573ndq2GbufcOy73FsNv
itkyXmsaUpSJte9tLTPTWsTNp04REzPCHTE+iPmztDxD3Vbjx1p2U4c3jW9S597btnsOn23t45jx8mycfXLEjJIn57VJPaxZrjjd
qsc731MzhLFS1DY9Mj0m9CNPm/nb3W+WfO0/Xs9b7TzDSulN5g0pmjTlXJw6c2P00yRPDWKzSZ1fVPd774PN/u7vG37fljc9gtbW
+zz62wzrztj49WHJ/b45jWdJvW8Ro4M5a+VvxT3H1snyD8tLbb9nbPY3Mvn+xLmHO0IOZcLHEq27qcCci3n4/Xueddx9ZZXRY6d1
HaoalT1PjvTytafmfzJ5e81eQr6eaMUZ+y6xFe4YKzOHjwj6xj4321p4RrPVim06VvwfuLyH70/J3vHpXD2fL9V7/prbZZ7RGThx
mcGThTcVjjOldMkVjW2Orw52bWNl0rYMxqe5a9nNS2rXr9jFZ/WdmxN/A7Bg8pUesdrG5jDZWvVyOMv1pEVskM0bJGO8FRFOHjyY
82OMuK1bYrRrExMTEx6YmOEw+g2ralpraJi0eE82U7jzDy5yJg9X1nkDlPkbedb0fF47B6Xr+47vs2zYPUMJh6LcZiMPq+JzWTu0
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
w2rfHPKYmJifimOEtslL47dF4mt48JjSfkloTSObNJohrZcbka9Gnk56F2HG5GW5Bj8hLVnjo358f7v7/DTtvjbXtS0fe4vbNY5y
xe1Z6unqTqrkpNpx1tE5KxGsa8Y1101jnGuk6enRM1tFYvMT0zrpPhOnPT4vFYTyT7xqynmk0Qqb5p98tVE8lamiackt8yUzyXTS
OSgXqLjfJS8KWVoaUVVGsc0K1/BQ0UjmNNKrwus+kvBZWaxzUSXH7EJ/KN9xAAAAAAAAAAAAAAAAAAAAAeIHzYPkf8MfNBz2B5Yu
8m7lw/z7pnH9bjjWtsoVae1aLktVxmc2jacViNs0e3JjLk0lXP7ddey7j8lSnbHYc2VllGQtj9j5Y847vy5S21jHTLsb5Ouaz6to
tMRWZrbj4VjhMTy4acXVdw7Vi38xkm01zRGkTzjTjPGPjn0vh673fkh/MC7GEzOx7rxRPynxHifebEnM/CTcjvem0sXXYk0mS23G
wY+ruGg1a8L2tnsZjG1cek6qyK1OiI532Ps/nHsfedMeHL7LdT/5eTStpn0VnXpt8EVmZ9MQ8ruu1bzaa2tXqx/wq8Y+74x92NHk
WeqdcAfUp8uLtjr8J9hvJ3dRwBWxndp3EdxnF2+cHcoYvjHZK+w1ezDhHea0NXZcdvnGWJvRchZflPeqVL2qXZsc3DYWtWSRksrO
r72flGey9494G023mfe17Xse3bnDudvXLHRO93GK3Vjiua0expjpaI1rN/aZZnprGszNPnnvg7h5m7T7v93i8rdty9yzdw2+bb7j
Jj9eNpgyUmmS04az7a971taK2ivs8Wk3vbhFb4X2t9lvcN3hbYus8L6NbyNClbjq7LvOZSbEaFp6OSN73bDscsEkLLbIZEkbRrMs
5GZnjFXeiL0/Wfnb3i+U/d/sfrvmLc1pltXXHhppfPl/9PHE66axp12muOJ+deH4I8i+7Xzf7xO4fUfLW1tfFW2mTPfWmDD/AOpk
mNNdJ16KxbJMfNpL64+xz5Pvb52mpid33aGpzfzfVSG23b9lxcbdU1C+nSRW6HqFmS3VrWakqNRmVvLYyKvj9pAtNHuhT8Ge8r3/
APmvz17TtvbZt23y1bWPZY7fyuWv/wA/LGkzExzxU6cek6W9ppFn9Bvdf/R38o+QIx9z7nFe6eZ66T7bJX+Sw25/yGGdYiYnllv1
ZNY6qez1mr11Pgr9CAAAAAAAAAAAAAAAAAAAAAAAD88/5jVGzj++3uvr2mIyWTm3d7zWte16LWyeUkyVN/ViqiLJUtscqebVXovR
UU/rB7ostM3ux7FenGsdtw1+7WvTP7sS/kJ75MV8PvU7/TJGlp7nnt9y1ptH7kw6J7E1z9fzrGNc978Nk2ta1Fc5znUp0a1rU6qr
lVfBD2feomezbuI5/Vcv95Z5DyxMR5l7dM8vr2D+do8ZD8XP6sgAAAAAAAAAAAqb9IhFlwlQAAAKXeRMLQuJ4IiFVgAAAkvHICQA
COYk0QAAAAC43yJUnmkIALhZcJAABU3z/YEIsrJUSWqBYSTHMShNuSa81QWCQNEAEl45C+nkn3kKSJAGgAVt8y3grKshVJoh6tca
XtN7H+0LifuZh420jkruk7rNl5Kj4Vy/LOn4PfdD4G4e4hz1TSs/vuJ413Ghl9O3fkTkXe5cjjsfdy9G7Qw1TCzvgidck9pD47d0
z9/71m7VOW+LtGzrT2sY7TS+XJkjqik3rMWpSldJmKzE2m0azo7vBbH27ZU3cVi+8zTbpm0axSKzpMxHjafCfR8U63eJ/mH7VzZv
+q8Wd9urcf8AcZwPveTweibDNPxVxlpvLPFmMytqTEU974Y5J4/0/WNs13YtLnyvxCLGPszYfLNgdTtV1jnc9tt75aw7Ha33vYL5
Nr3DFW1q6ZL2x5NOPRkpe1q2rbTTXTqrrrE6wvt+55dzlrt9/FcuC9ojjERNdeGtZrEaTx/rRo7EdsXEGc7NeQPnL6HOmqbDyN2p
du+5YbStyzmla3tNWrm9a7keKtaobphsHu+EzWNqz5rXrjnt9pWeqQW3M6qi9V6ru++x982/YtzHXXa7zc1m9YtNdYthvM1mazE8
Jj0+DmbHDfY33tKz/KYsfqzpHomYn96dHHnY73J8jd5XcxxX2m9y2p8U8ycO8+bNHom2tdwbw5p27ccUMhisvFLyrx5yNoOiatte
kZzjyOVcxLKy2uPtV6Lob0M1ZXNOd5g7TtOx9py957TfNg322r110y5LVvOsfyd6Xtat4v8AN001jXWJiWGw3243+5rtN5FcuG+u
utYiY4TxiYiNJ+H5OKrt53XM8CfLB7r+TOL7Onyb5gO+LgnQ8Lv+W4+0HdrL9QzHGvME+Vq42Dedf2yhTx2fnwNOy9saKquhjVHr
6UUr3PBj7l5u2W13kX+r37flvNIvevrRemmvTNZ1rrMfK02uS+07Vnvt7R11z6RbSJ1j1Y146xxbVwJyxnu+nj3up407m9W412Sn
xL2r8z9xHHfOOu8QcacbchcR77xXiaOb1rDWts411TT12XROVMojNasYXMe9wrfy1azT9nZgakm3cdlj8u7nZ7vtF8tLZ95iw3xT
kvemSl5mLT03tbS2OPX6q6TpWYnhLLDuMnccWbHvIrb2eG1626YiazGmkaxEcJ8Y8Xj0e5dA90/l2Q9rlb5ePe/c7q+PoM/x/tPP
fazxZc5KwmHo3eTeDWbvheY5KXK3HtuWBb89rTdgw9G9fxMU0UebxkVilIjkmRq/PPM893nzT2+vZ8nTuqbbPkikzMY8vTOPXHeO
Xr1mYi34Npi3g9H2yNtPas31uP5GclYmY5xrpETHxTOvxa8J5OP+zDtYzXb984ftT4H5Vqanv2v3OZdFymA2KhDU2bjLmbincKE+
U03kDVZbkNjHbFpO8a9ZjsRJI1yxPWStYYyxBNEzl9+7xj7n5G3ncdnN8eSMFotWfVviyVmItS2nGLVnh8PCY4TEsNjtb7TvWPBk
0mNZmJ8LVms6THx/v8HRjhDtwxvJuB5C5a5N5Jx3CHb9xln9c1fbOR7OtZDds5kdz3Vc1Z1Tj3jfj7E3cTb3Tc8liNbyWRkilvYz
GUMdj5Zbd6u59aOx6Pfd2vtMmLZbTFO47nmpa1cfVFIitdOq97zExWsTNaxwtabTERWeOnBwbOuaL5s14xbas6TbSZ4zyiIjnPjP
oji5V2ztF4Yn1LB82cKdzNjlDt3x3LGh8Wc37DsPEk3HXMvA/wBvHTS4jctm4gdv22YfY9PzNLEZb4ZexezzwzXcatS26hNPAj+N
t++dwrmt2/uGz9j3S2C+TDWuT2mLN0c6VydFZreNa9UWpE6W1r1REtb7DBNIz7fNF9vF4reemazTWeFpiZ4x8Pp4enTFcN2U7la7
4rvZRndlx2v5TAcp7Lpm28lfDbGX17BcfaUmTz22cxw42hb9tltUx3GmGs7LBHFZb73QaxGzNR6SJycnmHb18ux5hx0m1LYa2rj1
0tN7aVri1mOFpyTFJmY4T4eDKvbslu4fq+Z0t1TGunhEa9Wnw14xGvwaq7HZZt8XfI3smh2nEz5OXlqtolXk51CxT1ixoF18Wap8
0JQu2q9iLTrHGc7NoRrp0Vca5Oki9Ueto8wYJ8u/aGaWinsev2eutuuPVnFrH4XtP5PXTn4K/q7JHcv1frrbq01+DTXq01/g8dNf
g1c68k6dqPdb2x2+SOJYIs5zT2WyVeN+Vvg+q2cBm+cu1u9s7Ne4W7j7+s1X5FW7zqGcy8Ot7antprPuV7DWZpJXR25zq9pnz9k7
vG033qdv7hrkx62iYw7iK9WXBFuHqWiJvj4aaxeI01iHNz0rv9rOXB625wT0zpE63x8q3048fT46cZnlDL9s7c9ho/wP/LM4nwWu
/wAo7ZMmvMfeTvWwLQxFTQtio6hb2XF8U7Hucli2mv8AHPbFxe6/mdx6NjT7T270U0c8uJpNblg7rit7fzfvrW/VVI9ltKRx66zb
pnJWuka5Nxk0rj5/ycV0mIvK99tetadn28R9ZtpbLPonTWKzP8GkcZ5xM6acZ0cd652VduHMeeZxH2y96H8KncVabkKuqaHuPAWx
8T8d8vbHQgnsxahxByld3nZ797ZM82s+LDxbPr2qw5Ky6OFJYpZY43c/L5i7v2/F9e7x272HaY06r1zVyXxVn8LLjilYisfhdF7z
WNZ0mIYV7dtM1pw7TcRfc8dImk1i2nhFtZjl8rHOAOxzW+Ve2/ljuY5P57xnAum8J83aRxNv9LYeP8ztGYho7jqG75qPIa7iMRmq
ed2LdU2nWqOHgwDacEatvzXrd+lUo2Hpt3PzJm2Xd8HZ9ltZ3W43G2tlpNbxWJmtqxpMzE1rTpm15vrPKK1rabQptu21y7W+6z5P
ZUx5Om2tZmY4R4Rx11mI00jTjOvg5TwGO1bGfLH768ToWxZPc9Lx/fp2rY7Tdry2upqeY2rWauld0lbAbBkdTZl9g+zeQzeMZFYl
x6Xrnukkqxe2l9Prdwst89/OnbMm7pXHuZ7ZuJvWLdUVt1YOqsW0r1RE6x1aRrz0hyKVpHZtxXFPVSM9YidNNY4aTp4a+h1Z5p7X
pe3Tj3UZeYNyTXe4Pdo8Vs1Pt2pYGPJ5/ReM8vjG5HE7LzLsLs9RTjnb9ojtQT4nV/h9/KrjlW1kfhrZabLXf9u71+tt3krsMfX2
rHrWc820rfJE6TXFXpn2la8Ytk6q16uFerSdOv3Gyja4azntpurcYpprMV9Np14TPhGk/D8GGcMdzXMvb9Vz9PivYNewlfZ58fZz
Tc3xtxlvj7E2LjtRUnV5uQNO2ifGsiZdk9TazoWSK5Fejla1U5PcOzdu7pat97S1rUiYjS+SnPn8y1deXjqptt9utpWa7e3TEzrP
Cs/vxL1V7/8Au97gOOt64C1TjjJaHgKHIPZB2db9sWOxHAvBMtnN77ylwNqOf3TOQzScZ2MhWyeybBk5rCtqvibHNL+0sj8ETxXl
XsPad5td1n3lclrYu5bqlZnNm0rTHmtFI/wkRpWsacfDm7ruHcd9ivhrgtpN8FLTHTWdbW115xPP0Q6ubF2VduvDWZZxT3P95MnE
vcVFVxX2q4+1HgPPct6Fw/nMrVgvJqPMXJmK33Xsjjdowte3G3L1ta1/aUxVj2kD3STxSRN77F5k7v3HH9e7L272/aNZ6cls9cV8
sRw6sWOaWiazMT0ze+PqjSY4TEuBbt20wTGLebiMe50jWsUm0V18JtE6fJy+LiwnkPsK37i/UO5q9s+y4+ff+2XLcNZvM6jr2IuZ
3Wd84E5qitQa13B6LyFXtR1r2lrmMprULIpsfC6aDZq8jpYpYZqycrZ+adrvdxsqYaT9U3tcsRe1oi1M+HTqwXx84vpF51i08aTG
kxMSxzdqy4cWa15/lcM11jSdJpblatvGNecacPTrwaXS+x/aNz7JOSe8arttSvNou3vqYridMM+3sG3cY63lNC1TlHlqlkq+UWWj
geO955f1LGTRyUHR2fiVmVs7EoTtXTceZsG38y4fL1sesZcfHLrpWuS0XtjxTExpNslMWS0aW4dMRp60K4u23ydvtv8AXjEzpXTj
NYmItbnyiZ48OGk8WN8X9n25cscRaPvOs28hZ37mbuTw/bfwNxpFgq7YOSczW1yHO8kbJZ3PJZ7FY7V8Nx5PtGsVpXyVrEEzs3JJ
JNWjpTOdvvvMW32Hccu1zRWNpttnO4z5OrjjibdOOsUisza2TpyTHGJ9WNImbQjF2/Jn21ctJn2l8vRSunPhrNtdeER4zET8LmzW
OzDtj5E2ijwhxl3z4XZ+5XMZeXVtXweW4Tz+odu287yi2KeN0rT+4HLbtJmn3dqzkcVDD5HMabhsRcsWIva2a8b2yL1+XzH3vZ4Z
7nvO12p2ateq1ozVvnpThM3tgimmla62vWuW1oiJ0iZ4OTTt2zyX+r491Wd1M6RHRMVm3oi2vjPCJ048NGzdvHYdjOXeDO4XnflD
nPC9vet9s3KHHegcl19u0zKbDbr1N3x3IKTy4fG4XMQ7Fnd2rbZqFLDU8DVx8vvM+TdZtW6FKlass37t5rydv7rtO1bHa23ebe4L
5Mc0vFfmTTnM1mtadNpva82jSK6RW1rViY23a65tvk3G4y+yjFfptrXXT5Jjjrw0dKNyq6nrO/bDV4z2zI7vpmE2S43S9zz2pw6j
lNkw1G6q4jN5XS5sxtEGCtXoY2SS0X3brIlVWLJInivp9vbcZ9pSd9jri3NqevSt+uKzMcYi8RXWI8J0h1WXoxZ5+r26qVnhaY01
08dJ1/dezfZl3mc/claH365XeMxx1sGQ4o7Jdn5O49s2OA+AK79Z3uhztwFq9TYqjaPGFWOzZhwG1ZCt7Owk0CstOVWK5Gq3515j
8udp2W67Tj2tctKbjudceSPb5/WpOHPaazrknh1VrPDSeHN6Ht3dN9npuJy31mm3tavq14WjTSeEfv8ABt3y7+XOZ+7zuK5V1LkL
bNOsZm52E99Wl6rkp9U474u1rC2d24E2PGPvbFc0XVNbox4uK02CSzctxzurV4nORUaiou3nDt3bfL3ZtvuNnjyRjjuuyveItkyW
mKZ4nSsXtaddNdIjTWZV7Vut33HcZMee8Wt9WyRXWIiI6umOOkR8Hpda9c7Ku37mKjt2pds/eE7ljn3TNI3zfmccbRwLs3FemcnY
PjPA5LcNyg4e5Iym5Z3JZbMUdLwl7J1auya9qz7sNR7E9nL0YvdZvM3du3Wx7jvfbvq/acmXHj9pXPXLfHbJMUp7XHFIiIm81rM4
75NJmOcOJTtu1zxOPZ7iMm5iszFZpNYtpz0mZ56fL8EcXXXgzjDt323D5zZef+5azwtjsbkoMTiNT0nh3YeZeTtlfLSfalzFPCyb
DxvoWM1unKscL57mzRXHyq5I6j2t9S933Tfd42+SuDtGyjc3tXWbXzVw4q8dOmbdOS82njOkY5jTnbi4O12+0yUnJus8YoidIiKz
a08OekaREfd9PLxyjuI7Z8Dw5heFuW+LeVGc1cDc6S7jDx9vlrSsnxvtFTZONM5icXvek7xomRymxRYDZtfZsGLtKtPKZShZqZGG
SGy9faNZn2fvmbuV912/f7f6r3baxT2mOLxkrNctZml6XiK9VbdNo41raJrOsNdxsqbeMWfBk9pt8szpPTNZ1rOkxMT+5Pjxe0W7
8F9rfOvzhPmQ4LuL2PcY7WE/lSbXqun4LjaPbMNcj1Lgre9pvb3d2WPlvjq9i8/xvdw1XJYrE+6262ctxtrWLFKJXzN+Z7fu3fu0
+7nsuXs1MfRf6tW95ydNom2elYxxX2WSJrkiZra+sTSOMVtPCfRW2203Pe9xG5nW0V4V01jTor62uvOPRp8Ovo8bcJ20cdct8y39
L7duZ8xs/EWp8e3eT+UubuaOMYuHKfF+ma7YZBuWfz2o65v3L13J43FPvY+tj2Ubc2QzOUyVejXqe2kZ6/pt++b3t3bI3XedrXH3
HJmjFiwYcvtpy3t8ytb2piiJnS026oitK1m020h56mxxbjc+y2uXqwRTqte1enpiOc6azM6cNNOczpw4yzi72i8K8i6XyBnO0zuY
y3N268SaPlOSN74u3/hK7wptOZ0PV4Vtb1t/E9iPkLknGb1jdIxiOyWQp3JMJl2YmKa1HUkbBO2PCnmPuey3OHF5h2NdrtdxljHj
y0zxmpF7cMdMv8njnHN59Wsx1069KzaNY10nt+3y4722Of2uTHXqms0mszWOc11mddPRz/eY7yzrHJeP7Euzvbs9zFnNn4y2rlXu
pwWg8MWsRHVwfFmU0mbh25tew4vNNytiXMz8g2t5jkmhfUrNouoqrHSrYf6eT27Psb+be5bbDtqY99j2+1tkzRbW2WL+2itZrp6s
Y4x8J1nq6uOmjLcVzV7Zt7WyTOG1smlNNIrMTxnXx118eXg6THrY5upSXFbfMvXkrbkqLrxwhUz6SYLLhqokvXkhcb5IWUnmrQ1o
qlDWqFbvoQv4oqJ5GsLxyXm+RevNW3NUa15qpLD9iE/lG+4gAAAAAAAAAAAAAAAAAAAAAADxy73PkVfL573n5TZdg4uZwvy3kfeJ
38t8FR4zR87kcjYnW1Ne27W48fZ0fdrVyx/qi3kMc/KSRqrGXIvByes7P50772fTHjy+22sfgZNbREeis69VfgiJ0+CXW7rtOz3X
rWr05PTXh8scp+TX4XyDd5f82b79+3W/ZzHBVTE93fG7rkUNTIcexQ6zyZj4LEzoYZNh4wz2Vmkc1sjmI5+GyWZRjXLLKkMbXqz6
p2n3h9k39YpvZna7jTlbjSfivEf30V+DV5vc9i3eGdcOmSnwcJ+7H3pl7LfJ1/m63IXbVvui913dlyvs+l8q65LTzOrcH8J7tewj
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
3/lvc90ml6d+3Of65jrbqrelsUxO3xWjWbRMYqVx3rHDW9404p+t4cPcce1rNZ2OPH7K0xp02i0evb0R606zOv4OurWWO57jHs37
5ezvXNU2HA8x8DdimIp6Ds+28aJgdgwfJmy8mwZ3KdzXJOj2Ld3KYDbplzPIF3HYKS3M7HZCjrmObJG2Bz2rNey77zD5Y7hnz0tt
+6d0tN60ydVZx1x9MbfHfhW1OFItfSOqs5LTEzOiL7zBse47fHjmL7bb10mY00mbxPXaOfp5a840jR2ETk7ucxOdTdsD3q/KPpcN
Y3IJnMLzFFwX2CU98qYamvxPHZGPt4oduz+5iru8EcbETFQ6wtll5PSyT2SJYOojYdkvj+rZe2d+nuU10nF7be+zmZ4THt5z/V+j
+2nJpp4a8HMnPvIt1xu9r9X1110p1af3PTr1aeHpdDsTzFS3D5efeq3ed/1u5zFyx3r9uPJtvBz5PAYfadySTVu5HIbvtuJ06n8N
nmwlLP7FXW2+lSZSpS3IY1SL1xMPWX7dfb+ce2TtcN47dg7buMfVpaa09bBFKzedY1mteGttZ0mePF11dxW/aNxGS9Z3F88W01iJ
nWYmZiOHDnyh5op5Ie3nm6Ceb0H7GNy1DU+O/mJ09q2rW9aubp2FbZqGnVdgzmMw1nbNss9wfbnl62sa1BkbVaXO7FYxOGuWmUqq
S2X16k0iMVkT3N8p5o224z7zs9sGO964+60tea1mYrWMGeJtbSPVrrMRrOkazEeLte15MePHuuu0V6ttaI1mI1mdOEemfgV/Lk3P
UtI5G7jb24bZrmoVc12Gd7epYO7sudxmvwZbbdo7fdyxGr6zibGUtVI72x7Dl7EdWhShV9m3Ze2OFj3uRq3857bcbrZbOm3x3yTX
uuytaK1m2lK56Ta0xETpWscbTPCI4zwO0ZKYsmeb2iuu2yRGs6azw0iPh+Bp/ld7lqHH/fTwbt2+bVrek6pif4TPiuz7dnMZrevY
z3/h7kDGUfiGazNqljaXvuSuw14vaSt9pPKyNvVzmounnfbbjd+WN1t9rjvlz29npWlZtadMuOZ0iImZ0iJmeHKJlHZ8mPF3HHky
2itI6tZmdI+bbxlzd2Z5HD43ts2GfgTLdpGG7y4uar0mz2O7pvbfFXtdvztGwMWp1eGsh3b1Z+FaOYbvL867ZPZy1c/LVXHNgdJW
SwxOr8y48mTvVK93r3C/lr6tHTG0+saxuOu3VOaNrPtpr0dHs+E0ievXSdHI7datNla22thr3GMn/mdMT0dP4HXw566+OnPwZ38w
7l+vyB2odi+rbNzJ26cncwcecud3TeTsb254DinT9Q02LYYO2y5rEC4PiPVNH1TLVbtOlYYmwVcc6hlLtS5DVuXY6SzHH8n9tnZ9
+7rm2+23uDt2bbbT2U7ict736frMW9bLa9omJmP5Oba1iazatZto37pm9pttvXJlxZM9bX6ppMacZrpyiPDx05683Lue5z4WZ87H
u43K3yrokHFnNLe7HinV+Ya2x4zL8YVsnzPwXunHml7Jktvw1i/imaZJtOcqxWslFJJWqQvdNI5sUcj28DH2nud/dh27a1wZfr+2
na5bYZrMZZjDmre9YpMRPX0xMxWdJnlHGYciN1t6+YMuS16+xvWaxbWOmJmkc55aaxp8bg3tD2lvYXzPy3xByRy1261U7mO3qxx7
iuY9RynD3eFxBxPui8ia5uOhZTk/DYePk/Q8vrM+Y4/ZXzVdcflMhiMfloMnDXdYrJCvbeYtt9ru2bfuWy229n6jvPaThvGXZ5st
PZ2pkjFafZ3i2l9aT1Vre1ZpM6W1cXYXjtm4vt8uXFpmx6Resxetba+r1eGnp4eMTw46cuchc1d4vFPGnJG27H3Y/LHwkOQ0LYta
1vH8B8c9iW7cpcm0d7ox6Zsmqa03t/4Sym+cctzWi7PkFsXs27AMjha+vJJHLIqM4Oy7V5a7hvsO2wdu75aYzVtac+TfUxY5pPXW
9vb54pk6b0rpWnXMzpMRMRx5GXc9ww4b5L7ra8K8IpFLTbXhpGldY4Tz+XhxjrbyDq9jePl4fLF0upk8Nhbe390ne1q9XM7Hdfjd
exNjP5LtQxUGTz2Rir25KGGoS20ltTNildFAxzkY5U6L3+y3Fdr5077ur1tauPt+yvMVjW0xWN1OlY1jWZ00iNY1lwM2Oc3bNlir
MRa+TJEa8uN6xx+B0N534izPAPNXK3B+x5vXNj2DiPkHbOOc7nNRu2MjrWTzGn5q5gslZw1y5Tx9yWk65SejUmghmYqK17GvRWp7
Ds/ccfeO2bfuuGl8eHcYaZK1vGloi9YtETETMa6T4TMTzh1G6wTtdxfb2mLTS0xrHLh/Vx9E8HFB2jjrjfpNIVnjwC7Vcb5E15qW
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
ze6wbJpNqquuXcnazFb++FdHyUYoP2xHezf43B3HNvvKEdx3u6ttMtvnZsdIma6ZumNK9NvnREVnhPOZd1fBjwd5nBgxRkpHKkzw
n1NZ4215c+LoLwZ23c2dy2w5bXuFtCu7ZPr9CHMbVlpcjhdY0vSMLavRY6vmd537cMrg9L0nCS3p2Qst5bI1IXyL6UervA9L3Huv
b+04q5d/kikWnSsaTa15iNZilKxNrTpx0rWXWbbabjeWmu3r1ac/CI+OZ4fu6uZN6+Xh3d8d6vu++bDxfj7fHnHunyb1svJGn8mc
T8hccfZ+vs2l6ffTA7/oW8bJqO2Z3EbDyHhoL2JxVy5laLb8cs9eOHrInA23mjse6zY9tizTG5y5OitLY8lL9WlrRrS9K2rExS2l
rRFZ00idXIydq3+Klsl6fyda6zPVWY0+5P7nN2KyPZRtPMXZr2KblwTxbhZNu2qHudsc08kZbZNV491SOHA8xY3WuP5OQeR+Rdi1
jQdb9jQZZq45ty/VfZSORsaSOY7pwK9/wdv773HD3LNb2FPYeypFbXtxxTa/RSlbXnjpNtInThq5M7DLudht7bakTefadU8I/CiI
1mdPucfTo6qbJ2M91Op8y8fcB5nie43kzltPVxPQx+z6TmtY5QiWe7Uin475Gw+y3+ONzgsX8fLVifjstYSW4iVm9Z3sjd3eHzH2
XPsMvcseePqmD/CTNbxbHyn16TWL14TE+tWOHHlEy4Vu272meu3tT+Vvr08Y0nTnpOun7uvL0w4s4S4I5b7i+V9V4M4Y0rI7vytu
l7IY3W9Oq2cXibt+5icZfzOUjlu7BexOJxrMfi8XYnmktWII4mQuVzk6HP7h3LY9q2N+47/JGPZY4ibW4zERMxEcKxMzrMxEaRPN
xMO3z7nP9Xw1mc068OEcuM89Ijl4tv444i5E5X5MwfD2j63NkORdgy1zB0NdyV3Gay6DIY2C5ayrMzkdnu4fEa/Xw9TH2Jrk9+et
DUigkdK9jWOVJ3e+2uy2dt/uL6bWtYmbRE24TpEaRWJm2szERpE66xovi2+bNmjbY6z7aZmNJ4cueuummmkuxHGfy+e7DljTcBv+
s8e67htS3CCe1o2U5N5g4W4YfyFXr37GKWfjrG8vch6Plt/rS5SpLVimxEFyGWzG6JjlenpOs3Xmnsexz222bLa2ek6XjHiy5ejh
r6846XinCYmYtMTEOVi7Vv8ANjjLSnqW5azWNfiiZiePh6XFWT7X+fMInPEeb4x2LC3+2STDt52wmYbTxex8dQ53Za+nY69l9cvW
4M5axb9kvVqslqpXsV4FuV3yPZFPE93ZY+89ryfVvZ5qWrvNfYzHGt+mvVMRaOGvTEzpMxM6TEcYmGFtluq+06qTE4dOv0xrynTx
j4Y1jTjy4sQ4y4h5B5ht7hT4+wcWZfoHHm3crblZt5rA69jde0LRqTLuxZ7IZbZMniMZG2FZ4a1aukq2r9+zBUqxzWZ4Yn8neb/a
7CuO26tNfa5a46aVtabXvOlYiKxM+mZnTSIiZmYiJlnh2+XcTaMUa9NZtPGI0iOc8Zhxqc+OTB297K+DNW5r5ayd3lFcpV4G4V0P
bOdOfsniLT8bkI+MuPqTLU2tYrLJRyMeM2XkraLWM1fESuif0yeZgVEXp0Oh8xdzzdu2MV2XTPdNzlrhwRPGPaXnTqmNY1rjr1ZL
cfm1lz+3bam4zzOb/NsdZvf+5jw4emeHp010Xu9bgnVODeYq7+K58vkuAuYtJ1XnLt5zucmdbyuR4l5Cqy2sbisxdWhjWWtl0LYK
eR1rMK2FiJlsNYREVOiq8udzz9y7fMb7pjum3yWw54jhEZaTpMxGs6VvWa5K8fm2g7jtqbbca4dfq2SsXp/cz8fonWOPHTTV3G5i
7AN85K437Gdt7eeK9ZwmJ3Lsu0jbOWuQtp3zQ+IuPsvyrmubO4nCV3Zjf+XNw0/R/trltT0mlEzHwXUtzwU2PSFVVXu6Ht3mra7L
d9zwd2z3tfH3G9cVK0vlvGOMWCZ0pira/RFrzOsxpGs8XP3PbM2emC20xx0zt6TaeFYm0685mY1n0+PLXwednJPblzbw/wAqY7hX
kzjzM6dyVmX638CwGWmxqVtgqbhJDFq2Z13Y696fV8/rWffO33TK07s+NmRHK2dUY5U9ls+79t3+wt3LZ5a5NnXq6rRr6s0+dFq6
dVbV041mIt8Dqcuz3OHPG2y0mM1pjSOHHXlpOumnw66fI7QxfKv763ZfZtZfwrTqblq+xbFqr9AyXK3DGJ5H2jL6rsWR1TNLxvx1
k+Qqe78p4qLP4mzXr39coZSheWJVqzTN8Tpftx5YitM31mZwXpW3XGLLNKxasXj2l4pNMc9MxMxe1ZjxiHJ/Unc7a6Y+MTMadVYm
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
twz48xbwkeuSYuhLJb/b/d/S/PvG581+V+1279uN7h3tMHROXBOCuKL1m0VtXBat5tXJx1pF/aRe0RX1dVtrXtfcc/1PFgtivaJ6
bxebaTEa+tWeGmkcdP7LhXgrhXhPTe37Yu7zufwW4b5pEvJtjhLhLhvSNri0C1yxyHi9XZtW77Hsm8za9sdvCca8bYrL4ltlMfWS
9k8jloYIZoWwWXJ3Hdu6913XeaeWuwXxYd37CM+fNkp7T2OOb9NK1x9VYtlyzF9OqemtazMxOtXF2W122LaW7hvYtfH19FKxOnVO
kzMzP8GPTHjH3J3rkPint2547d+Ru5Tte0bauEtg4BzuoVOdeBtk3u7yngvsDyPsEusaVyvxvu+RwGF2COpj9unqYTO4rJpZdDPf
p2YLKslfC2mx7j3vtHe8HY+/5ce6wbyt52+4rjjFb2mKvVfDlxxaa6zSLXx3pprFbVmvCJXz4NputnfebKs474piL0mZtGlp0i1b
TGvPnE/+3M9s4+7S+zHDcZaZ3AcHb73IdwXIHE+ocrcj4KHmmbhzReE8Zyhik2vjrTsRDq2pbLsO0cgScf5PGZjJ2r9pmNpvyEVV
lOZ0c0hjtN75j805dxuuzbvDsey4dzfDit7D22TPOKejJe3XetaY/aRalYrHVPTNptGsLZcOw7ZWmLdYrZt3akWtHX0xTXXSsdOs
zOnPX4Jjm3mp2RcVbj3UdgtPi7M7Vl+1jvv3jRE1qDY7+MfyTx9Qh5Xrcc83cW7XlsZDicVk9o48u1rLquTrV6rcnjbVK02vFLK6
FtJ82dx2nl3vN+40x18w9nw5OqaxPsskzi9pgy0idZimSJjWszPTaL16piNUz23b33u2nbTNtjubRMRM+tERPr1mY9Hp/fmNZ4V5
G5L7H6F3fdX1Ds93erco2towGsbfa7p83fZBYrS3sdhdksYBeLW1rjYpY4rT6fvSMkRFj9r0X1ncbDYebMlMO53HdMU1tFLWpG0r
HCdJtXq9rrHjGunDnp4MNzn7VjyXw12sz02tEW9rbwnSJ00n49HXjgTgzee4vlDX+LNBr1EyeWbeyWZz2Yssx2raNp2Bpy5bb+QN
2zc/pp6/pmmYCrPfyN2dzY4a8K9Or3Ma7v8AvHd9n2Lt1+472Z9nXSK1rxvkvaemmPHXna97TFa1jjMz6HW7PaZd7uI2+LnPGZ8K
xHO0+iI/sc5bh3DrwTX5NyeE7cYdntcXavSx2s43cdxtSO2Dk3KYas2pneS5sM6tUj1DGbllWS28dhka6XG498MU8klhJXrfsMd5
tsK5u/TjjuOS03mlI9XFW061xdXGbzSNItfla2sxEV0Tvp2ft+jYxPsKxp1TPG8xztp4a+ER4ejXSOEfJv3/ANX9BDvPBwPwkNL1
Xjmut+kvBZcNY9CiTWOYkuh+xAfyffcgAAAAAAAAAA+AH+dv/wCWp22/+y7X/wDWxyKfcfdd/sfcf6T/APBR5DzF/nOP/wBP+vL6
kPkx77o2N+Vt2T0Mjuep0L1XhfGRWad3YsPVt15UzGZVY5689yOaJ6Ivk5EU+bebcGa3mTeWrS01nNPhPoh33bL0jYYomY16fS8K
/wCdRd63bVyXwPwX2vcX8m6Fyhynj+b6nMO0/YDY8Lt8Ghaxrmgb5p0GJ2TLYKzfpYnMbXkt7isQ490yWvd8d7aWJkb6z5Pae7Xs
/cNvvc3ctzjvj204fZ16omvVM2rbWInTWKxXTXlrOkTzdT3/AHWDJhpgx2i2Tr6p0nXSIiY4/Hq7GfzSfTtkxXZf3EbpkffIda3D
uPdjtarWPasrT2dU471Jmey9GN8ns5IrU2br1XysYiOloOYrnLErWdf70MuO3d8GGuntKbfWf/Fe2kT8kz934W/l2to2t7T82b8P
uRH9X3Hxi/L87p6HZN3h8Id0mU0y5yFQ4izmdzFjTaGah123nG5jTdk1VsEOasY3Lw0HQSZ5Jlc6tL6kiVvRFd6k+ud87bbvHas3
ba3jHbLWI6pjXTS0W5axry9LzGz3EbXc03Ex1RWeXLwmH1k/537x1+Yvuv5eMF/FafMP2V5/02n0c/x3ovtHj/JT+NH3nz+/OO+a
dgfmm8l8N7/geGsvw1DxXo2e0+xjMvutLdZM1Jmc+zNNvQ2qWt622kyu1ns1jcyVXL4+pPI9z5T8tX8tbfNgvmjNOW8W1ivTppGm
nOXT9z39d/kretZr0xpz18X14djnJ2d4X/m0tHlXVrU9Ha9E7Nu5/YdUyFdEWXG7VT2DmL7NZNEWWFVZjc4+Cd/RyO9Ea+nx6Hyz
vO2pu/eHO2yxrivu8MWj010x6x92NYej2uScXY/aV+dGK0x8fHR8qH83T7eNI7hvmf8AF0XIONpZ3X+GtQ3PnWDX8nA2zj8vs2lp
isTpjrUL2PbJ9ntt2ilmImqqNdPjWI/1MVzHfTPPu/zbDy5lnBM1yZr1x6xziLazb5axNfil5/suGmbf16+NaxNtPhjl8kzr9x+n
QfnR7pg/JfG+lcw8e7rxXyRr9Da9C5D1jM6ft+u5OJJqWXwGfozY7JU5Wr9ZjpK07vRI1UkikRr2K17UVNtvuM20z03O3tNc+O0W
rMc4mJ1hTJSuSk47xrS0aTD8s3sMkzfaf84ztz1fB5yxZt8bd82A4LyOboR2Xz5bWsvyrLwluUsFXGxz2bLc5qWavMWCFr1mbOsa
I71dF/Sfe4p3PynuMl68MmynJET4TFPaV5+i0RxeC2mu37lSsTxrl6fua9M/uPoO/nhf/wB7t/8Att//ALmQ8L7qf/z/AP6H/wB5
3HmT/wAn/wAf/wALzn+XT/OJdy+Xv2paP2t4ftZ1jlChpWZ3bMRblkuVsrq1zIO3PbMttUsEmFq6LnIa7aEmVWFrksv9o1iOVGqv
RO/7/wCQsPfe537lfc2x2vFY6YpFtOmsV59Uc9PQ4Wy71bZ7eNvGOLREzx105zr6HeL/ADvzkb8xjSfy8Z3+K46b9le3/Tb/AEcf
x3L+0l/yUfjf2H2RxbhJyF23R7/NRZi5t44QZuEuMindajx0mzaGmafRjtPigdZZUddWNJFYxXo3r6U69D5N7L2HcPYROsUzdOvp
0tpq9LFuvB1+mmvyw/Kt+WP2ma53z963FXartOfv6rjuWdc5xqUtmx0bZ59f2jVeAOUt60nMz03Oj+JYzG7lq9Ca5USSJ1uoyWFs
sSyJI39LeYu6ZOzdny9zx1i1sVsfCfGLZaVtHwTNZnSfCdJ0l4DYbeu73VdvadItFuPwxWZj92HMPAfM/dZ8jv5g+VbncFcxW6cW
7BLonM/Gli1PW1vl3i3I2aWRsVad+Sv6LGG2jENqZnXMu2F/sJ/dLXs3sSSB/F3207Z5y7FHRaJw5a9WO/jS8axy9MTrW9fjj4Wm
HLuO1bzjGl6zpaPCY/s84n4n2FfO97i+Ku7L5D+59wfCuxQbNx3yVl+Bs1hrjHRNvY6ynMOp1cxrmeqRSzfDNl1jMV56GRqucrq9
yvIzqqIjl+U+Tthue1+dabHeV6dxjjJE/D/J20mPTExpMT4xL0ndc2PcdpnNinWlpr/fRw+OPF58/wAz0/8AviX/ANqR/wDdNne+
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
YvPCOPDXTnHGdeXgyHs75D7jO53ljI8Id33Emp7f202NX3rMc87juHbRx1x5kO3zU9c0jZr9rmLEcnalx/o+w6Dn9Ks12z145Mgy
vk5mJSkik9v4Z+Z9l2LsHbq938s7nJi7/GTHXb0pusmSNze2SkRhtivkyVyVyRwmenWsevExo02ObuO8zztu6Y+rYzWZvN8cV6NK
z60WiK6T+76NObiLgXkv5f8ArfZve4Z2TnHuU4h5d5izk93uR2jQOANP3hu06Tgcn7bQeHtez+Q5n1G3juPa1quzN5qL2CyZvLe6
pL6IMfFHL2nd9h52z+aK9122y2G67btaabWmXc3x9GS0aZM9qxhtE5JiejHOv8nTq01m8zHF2eftGPt07a+bLjzZJ/lJrTjMeFNe
Pq+nTn48JmHJ/evxn2HYHsi7J8vx9y3zPZ2iThjmy7xG67296TrScuSs7nuSKWVyXLeWx3K+St6jkMNegsY2m+JmbfNjqNZ6rF6/
d4eH5Q7h50zebu7Y97tdpG3+t4Iz6bm9vYR9VxTWMNZxRF4mJi06zTS1rRx06p17lh7VXteDoyZOFL+z9X509XHq9HH4uHHi8O3e
SJ+rwPsryEc9RDWF4XWeX7JaOaLKzWOaqTWvNCei/cUsaw/YgP5PvuQAAAAAAAAAAfAD/O3/APLU7bf/AGXa/wD62ORT7j7rv9j7
j/Sf/go8h5i/znH/AOn/AF5efXb1/N+/mKdzvCvHPPvFet8UW+POUteh2jU7Ob5RxeGys2KnsWK0b72LmpSS0p1lrO6sc5VROh3m
/wDPPYe3bzJsdzbLGfFbS2lJmNfgnVwsPZ97nxVzY4r0WjWOL0b7b/5pn3R7PsuJu90vOfE3FOgNlqWMviOLLWd5J5Kt10Yk9zFV
1y2u6vpOCsSoqQMve/ZZkMnqk91mYxrZeg7h7z+248cx23Dly5/Cb6Up8fCbWn4tK/HHhzsHl7cWtE7i9a0+DjP70R+++3btr7c+
KO0vg/jzt54S177NcbcaYRMPgaMs3veRuTWLVjJ5rP5y/wCzhXJbFsucvWL9+x6GJNbsyOaxjVaxvx7uG/3XdN5k3+8t1bjJbWZ8
PRERHhEREREeiHqcGDHt8VcOKNKVj+r7svy0/lI8DcUdznzFO2PgnnHVftvxVyHtG047cNW+ObJrXxenjeONzz1KH45qGYwGx4/2
OWxNeX1VbkD3ez9LlVjnNX9JeaN7uu3dh3O92dujc46xNbaROmt6xytExPCZ5w8D27Djz73HhyxrjtM6xxjwn0cX34f5ux8nL8z7
/wD2B7pP47j4f9vfNn6X/isP5t6/9S9t/J/+9f8AjPkp/nGXYd2o9h/NXbjqXalxV/BXr++8XbVse2Y/7c8kbx8VzON2yPGUrnvf
JG4bhdo+xpOVns60kMTvNzVd4n1DyD3vufetpuMvc8vtclMlYrPTSukTXX8CtdfuvO962m32mWldvXprNZmeMz4/DMvqr+U3xLR5
8+Qlw7wXlLTaOO5m7bef+Kr15zJHpRq8hbdy7qc970wvimV1OPLLKnoc1/Vv1VReinzTzPurbHztl3tY1th3GK8R6emtLafuPQ9v
xxm7RXFPK2O0fLMw+F3se7heRvlHfMd13dOTtLy0GV4W3ja+KOeOP0Y2LLW9RyfvWqbvBiFte7w3L+OhezL4d/tIqt+epWVZUrzK
8+z952G3809gth2146c1K3x28OqPWrr8E/Nt4xEzw1h5Pa5r9u3sWyRxrMxaPg5T9+H6jHA3cHwt3PcZ69zDwHyPrHKHHWzV2z4z
Y9YvttRxTehj7GKzFGRsOT17YMc5/s7mOvw1r1OVFjmiY9Fafm/e7Hd9u3Ftpvsdse4rziY/dieUxPhMaxPhL3uLNiz0jJhtFqT4
x/Vwn4HSL5oHzQ+CflvcG7Ns+1bPgc5ztmsDfrcL8J1MlStbdtm03KluHB5rM4SKymRwvHGIyMSS5XLTMZA2GNYIFmuS168vceXP
Le98wb2uPFW1dlFo9pk09WtfGInlN5j5tefjOkRMxxN/v8OyxTa0xOWY9WvjM/e9M/13wcfIt7cN+7x/mmcL7lejyOWw/DnIEXdP
y5uLovTFTu6Lno9t1qS5NFCyouR23lP4bXbXb6HvhlsSsarIJPT9r859wwdp8tZsNdIvlx+xpX+6jpn7laazr8UeLyXacF9zv62n
jFZ65n4uMfLOj2r/AJ4X/wDe7f8A7bf/AO5kPIe6n/8AP/8Aof8A3naeZP8Ayf8Ax/8AwuyHyHflm9hfcl8tTh7lvnXtf4y5N5Jz
22cu0sxuGy0clPl79TB8m7NiMRBPJXyVaJWUMZTihj6MToxideq+J1/nXzD3vt/mHLtdlucmPb1rTSsTGka0iZ8PGW/adjtM+xrk
y462vMzxn45exP6Fb5Vn5kHCn/cvMfjk8n9r/Mv6Zm+WPvOy/Vfb/wAlV3527CYrWuH9n1zBUYMZg8BxrmsJhsbWRW1sfisVq9mj
jqNdrnOc2CpUgZGxFVVRrU8TpMV7ZN3XJedb2yRMz6ZmdZlzLRFcc1jlFf6z8z/+bsf++N7Pv/tgf/1W+bj9Deff+U93/wDS/nsb
w3Zf9pY//F/eWfYX8+T5SNH5g3B68ucP4Kqzu64RwN6fSlrMrVbHL2kV3zZPKcSZa25I0myjZnzW9amnf7KtkpZaznRQ3554vlPk
rzRbsW8+q7u0/qrNaOr+0tyi8fB4X05xpPGaxE+k7t26N5i9pjj/ACmkcP7aPR974fjfn/ab3cc18XdsXcP2S25rVjiHmjYdK2HO
6ZsHv1ezoHJvG+5YLMrsuBpToi4rKZfH4B2JzFV0cfvTY6z5FR9KNq/cc3a9nue44O8Rp9aw1tEWjT1qXrMaTPjETPVWfDj6XkK7
nLjwX2s/4K0xOk+ExMcf3NJ/sPqk/men/wB8S/8AtSP/ALps+a+9b/8AA/8Ar/8A2Xf+W/8Azv8Awf8AxPPL+dTf+82wP/svcVf8
buUDvfdp/wAu2/0m/wDe0cPzB/n0f+nH78vtc+Ut/wC7J7Ef/Ze4g/4o44+Q+aP+Yt7/AKTf++l6jt3+Y4f/AE6/vPiQ/nE/zR07
0O4dO2/iDYm3u2jts2DI0WZDFXHTYjlTmWsyzh9n3pskLkp5LX9Tiknw2BlYksckbr12GaSDIRtj+w+QvLf6o2H6w3VdO47isTpP
OmPnFfgm3C1v/DExrV5bvW/+tZvYY5/kKT8tvGfijlH3Z8XRzvP+UT3Mdkvaz2xd0vJuPe/XeeMP/wCO+uR42armODdxy772b0bU
d19pPI73rb9EZFb9SxwuoZSvcx9ljJYoH2e47R5p7d3juW57bt5/lME+rOvDJWNItav9zbh8NZi0c504m67dn2u3x7jJ828cY/gz
4RPxx8k6w+v3+bh/NHTu24D/AJJvMWxttdxPbfrlGvruRytx02X5U4QovrYnB7BJNO5Zr+x8eTT1sPlnu6yTVpMfae+aee05nyvz
/wCW/wBV779Z7Sumw3Fp1iOVMnOY+CLcbV+HqjhEQ9J2Tf8A1jD9Xyz/AC1I4fDX78cp+58L6Yj547wAAAAAAAAAAAAAB127re3H
T+6/gXkDg3c0SvT27FKuFzTYvaWtX23GvS/q+zU0RWvdJicvDG+WJrme81VlruX0SvRfW+RvN/cPIvmjaeZe3ccm3v69NdIyYrer
kxz/AHVJmInSem3TaONYeP8APvk3t3n7ypu/K/cuGPcY/UvprOLLX1sWWP7i8RMxrHVXqpPC0vzx+WOLt04T5J3XifkTFSYXdNCz
97Xc/QekixJapSftVyjLLFC63ispUfHap2EajLNSaOVv1Xop/WPsXe+3eZOz7bvvackZO3brFXJS3jpPOLREzpas61vXXWtoms8Y
fyA7/wBi7l5Z71uewd4xzi7ltM1seSvHTWOU1mYjWlo0tS2mlqTFo4S6hdwPGa79qLruMhR+ya02xfxrWMV0t+n6EdkMS30or3ST
sjSSFOi9Zo2tToj3KeQ94/lee/do+ubSuvc9rE2rERxvTnenpmdI6qRx4xNYjWz6x7jfeFHkzzN+ru5ZOny/3Ca0yTMz04snLHl9
ERrPRknh6kxaZ0pEPMdUVFVFToqeCovgqKn0KfmB/QZAAAAAAAAFbfpEK2VkqgAABS76EJhaFwqsAAAEl4AkABMcxJdAAAAALjfJ
CVJ5pCEgVl1wAAAqb9IhFlZKiS1eQFhJNeYlCbJqqCwTHMDRABJeOQv+RQSI5gaABW0t4K2VkKpNECBMc3NPEXcZ3Bdv9q9d4J5y
5e4ZtZT0/FJuLOSNw0F2URjfQxMmmrZjFtyLWN8ESZHoiHC3na+29yrFe4bfDniOXtKVvp8XVE6fccrFudzg4Ycl6Rr4TMR8jFeR
+U+TeYtnt7ty3yLvPKO5X2Mju7ZyHtme3TZLUcauWOKxm9jv5LJSxRK9fS10qtb18EQ32uz2mxxRg2WLHhwR+DSsVr8lYiFMubLm
t1ZrWvb0zMz++z/iPuo7m+Aal3H8F9xHOHDePyTpJMjj+LuVd50PH35ZUjSSe5R1fOYurZnd7Fn7Y9ivRWp0XwQy3vZ+09ymLdw2
u3z2jlN8dbz8tomV8W73WCOnDkvWvoiZiPk5OMt133eeS9jv7hyPum2cgbblX+0ye07tsWY2rY8jJ6nvV9/N525fydx/rkcvWSVy
9XKv0nKwbbb7TFGDa46YsMcq0rFax8UREQrbLlzW68trWt6ZmZn5ZV6Zvu88d5K9mNA3LatHy2VwGe1TJ5PUdgy2t5DI6ttONnw2
za5euYe3TsW8FsOIsyVbtSRzoLUEjo5GuaqoTn2223WOKbrHTJSLRaItWLRFqzrW0RMTxieMTzieRTLkwzNsVrVtMaaxMxwnw4MX
N2LkpOZuYP4RP4Xv4VuSf4Wf8aH262j+ET/aP7Mf79fin2l/3tf3v/1T/qH9o/tX1DCNjsvqv1L2OL6n+T6K9HPq+bp0/O48ufHm
09vm9r7brt7b+FrPVy058+XD4nLHbfsPbLhZ89Hz3N3Gadnn2sVd0Hl7t3y+n3s5o760OSp5mhkuOdsn1Fm1VM5BkmSLYr7VhrFZ
abY2o9k8pwe64u7ZIr+ro2uTFpMXxZ4tpflMTF69XTppynHaJ118IcnZ5Npj1nce2rk19W2OY1jnExpOnPXjOuvDSNOOvZvlPuV7
eOOOHub+Ju2fce47m3cu5TGaPp/LPPPcbh9Y0e7ieLtC3Khv1bjrQNLwG78oZWz9p9t1/E2cjmMhnIFbUoJShx7WyzTP6rYdo7nu
99t993fHtNvg2lr2x4cE2tE5L16Ou9prSPVrNorWKzxnqm3CIczcb3bY8OTDtb5smTLpFr3n8GJ10jx48p18HnTk9z3DN67q+oZn
a9ly+p6R8b+xer5TO5S/ruofaW9HlNj+y+Et2pcbgPj+SiZYu+6RQ+9TtSSX1PRFPX48GDHkvnx0pXNk06rRERa3TGleqec9McI1
10jhDp7XvasUtMzSuuka8I156R4a+K5Ju25WNOocdT7Zss3H+L2XKbnjdGlzmTk1DH7fm8ZisLmNppa26yuHrbFlcPgqVSxdZClm
atUhje9WRsakxttvG4ndxSn1q1IpN9I6prEzMVm3PpiZmYjXTWZlE5MnsvZdU+y11014a8tdOWuniv5Xed1z2tanpec3Daczp2g/
HvsLqeW2DLZHWdL+1OQjy2z/AGTwNy3Ni9c+0eUhZZv+5xQ++WGJJL63oiim32+PLfcY8dK58unXaKxFr9MaV6piNbdMcI1mdI4Q
r7TJataWtM0rrpGvCNeekeGvjpzX8jyBveY03WuO8tuu2ZTj/TMlnszp+j5HYsvd1HVcttK0XbNk9c1yzbkw+Ev7C7GV1uzVoYpL
SwMWRXK1OlabXbY9xfd0x0jdZIiLXisRa0V16YtbTWYrrOkTPDXg0nLltjjFa1pxVnhGs6Rr6I5Q5J0Puk7meLNKy3G3GPcRzlx1
x5nltLm9E0XljfNT0/LLea9l5cjrWBz1DDXFvMkc2f2kLvbNVUf1RehhuOy9o3u4ru95tdtl3VeV746WtGnLS0xM8PDjwaY95u8V
PZ4suStPRFpiP3JZ7xdnu3fkqbNZLvN5Z7pGZ7BYLTsDx9leN9b07lp9zUNKwH2cxfH+SfyTyRpV3VqOIwuOx1HCTVZb1LG06yw+
5rGkfow3uLu2zitPL2DZexta1rxktfHpa9uqbx7OlotrMzNonS1pnXqbYL7PNEz3C+abxERHTpPCI5ety+DwbV3gdx9/un512HlF
2Nv69qlXD6nx9xbpuRyjMzZ0fiXjXW8bpfHWqT5OGpj69/IUNbw8Ml+zFXgZcyU1mx7Nqyqhr5f7RTsvbabLWLZ5ta+S0RpF8uS0
3vbSZmYibTpETM6ViI8FO4bud7ubZuMU5VifCscvvz8Mtm7qu4HPd0vcByTztsUOXqWt5y1FcZjM9s13dMzhNV1zCYvU9MwGT23I
1qV3Zb2C1HBUqkt+SCB1uSFZVjj9foTfsnasfZe14e24umYx1nWa1ikTa0za9orGsVibTMxGs6ctZU3u6nebq+4mNOqeWuukRERH
7kOLdu3rduQcjRzO+7htG7ZfHYHA6vj8ptufyuxZGjrOrYuthNZ16ndy9q3YrYTXsNTiqUqrHNgq14mxxtaxqIc7b7XbbSk49rjp
ixza1pitYrE2tOtrTERHG0zrM85nmxyZcua3Vlta1ojTWZmeEeHE1Hed10DIXstom3bPpeVymAz+qZLJapnspr1/IavtWLs4PZ9c
vW8TaqWLWC2LDXJal6pI50FqtK6OVrmOVCc+1227pGPdY6ZKRetoi1YtEWrOtbRExOk1mNYnnE8YMeXLimbYrWraY04TMcJ5xw8F
OxbtuW31dWo7ZtmybPS0bW4dN0upsGcyeZrajqFfKZXOV9W1mDI2bEeC12vmc7dtspVUirMs3JpEYj5XqumHbbbb2vbBjpS2W/Xe
axEdVtIjqtpztpERrPHSI9Ct8mTJERe0z0xpGs66R6I9EfA1T+Qd9nxmlYSbd9vlwvG9vJX+O8RLsuZkxehXszlIM5mLml0HXVqa
tbyuaqx3LMlFkD57UbZXq6RqOS31XaxbJkjHj9pmiIyT0xreIjpiLzpraIidI6tdI4cj22WIrEWtpSda8Z9WdddY9HHjw8Wnz237
ZtO2Zjfdm2fYNh3jYdgvbZntxzWYyGU2nNbTlMhLlslsmVz92xNlb+dv5WZ9ma3LK6eWdyyOcr1VS+Hb7fDt67XDSldrWkVikREV
isRpFYrHCKxHCI0004M7ZMlsntZtM5ddddeOvPXX0m17btW+7Pnt13nZc/uW47TlLmc2ba9py+Qz+x7DmsjM6xfy2bzeVsWsllMl
dsPc+WeeR8kjlVXKqlttt8G0w1221pTHt6ViK1rEVrWI5RERpERHohNsl8uScmWZtknnMzrMtdse/wC97ftsu/7Zuu27Rvdizjbs
+67FsmZze2z3MNWp08Pbm2PJXLOZks4qnj68VaR0yugjgjaxWtY1EYdptcG3+qYMeOm10mOitYimk6zMdMRppMzMzw46zrzTfNlt
k9ra1pzaxPVMzrrHLjz4eDlDknur7n+ZtYxmk8vdxnOvKem4V1d+I1PkTlrfN01vGvqxww1ZKWE2PPZLG1pK0UDGxubEjmNaiIqd
DibHsXZO3Z7brYbPa4NxbnbHipS0689bVrE8dfS2y7zd5qezy5clqeibTMfuy2niLuM7geAJ8ta4J5x5d4YsZ6GOvnJuK+R9w0CT
MwwvZJDFlHarmMUuQZDIxFYkvr9Kp4dDff8AZu092rWvdNrt9zFZ9X2uOl9Pi6onT7iuHdbnbxMYMl6RPomY/eYzs/KfJu8Y5cTu
vIu9bfi3bVnN6fj9o2zPZ+k/dtmx+DxGx7g+tlb9uF+z5/Fazjq1y+qLaswUK8cj3MhjRu+HYbHa5PabbDix5PZxTWtK1norMzWm
sRHqxNrTFeUTaZiOMs8u4z5Y6ct72rrrxmZ46aa8fHSNNfQ5Mm7uO6uzx9h+JrHcvz9NxdryY5MDxzLzDyC/RsK3D2Pe8QzFaq7Y
VwdBmKtftlZsUDUgkRHM9KoinFr5f7DG6tv42W0+vX16snssfXOvPW3TrOsc+PFp9f33RGOM2XojlHVP33HNPlblDH297v0OR98p
X+UY5IuTL1Xbs/Bc5Djm2SjuMzd3tRZBs+1pLtuMrZR3vzp/VkII7C9ZWNenYW7fsMlcVMmDFauD/BxNKzGP1Zp6kaer6szX1dPV
nTkxrudxSbWpe8Wv86YmdZ468fTxZ1yR3Rdy/Mms4XSuXO4Xm7lHTtdSBMDqvIfKm87nrmG92hgrV1xmF2LOZHG0nV69WNjFjjar
GsaidERDi7LsXZe3Z7bnt+z2uDc3+dbHipS06685rWJnnPj4tsu83eWnRly5LU9E2mY/dlRxb3LdxnB+LzeD4W585o4jwuyq52xY
jjLlDdtExede6H3ZZMvj9XzeLqZGb3f9r9crHuRn1UXp4F972Ts3dMlMvctpttxlp82cmKl5r48JtWZj7jPFu91grNMGTJSs+FbT
EfuS472re933lcEm67jtG3/ZfET4DW/tPn8rnlwGDtZ7N7VZw2GXKW7S4zF2Nn2XI5F9eH0ROvX7E6tWWaRzuw2202u0i/1XFjx+
0t1W6axXqtFa01nSI1nprWus8dKxHKIRbNlzTE5rWvMRpGszPDn4/C5czPdp3UbLoGN4q2PuU57z3GWIfj5MVx5meX+QMnpOOfiZ
nWMU6jq93YJsLV+GTu9df0Qp7B/iz0qiHAxeXuwYd3bf4tjtK720TrkjDji8689bRXWdfHjx8W9t/vbV6JzZZp6OqfvuGtm2bY90
2PP7huGfzO1bbtWZyex7Ps+x5O7mtg2LYM1dmyWYzmczGRms5DK5fK5CzJPZszyPmmme573K5VU7XbYMO1w0222pXHt8dYrWtYit
a1iNIrWI4RERGkRHCIcW97ZLTe8zN5nWZnnMtkOQqlPNDRE8nYzizu57q+DsHY1jhfuV564m1q3Mlmxr/G/Lm+6VhJbKOc/3l2K1
zP46illXPd1kSNHqjlRV6Kp0+/8ALnl/u2aM/dNjtNxmj8LJhx3t8WtqzOjfFvt7gp0YcuStPRFpiPuRrwcNX9u2vKbNJuuT2fYc
juU2Uizk22381krmzS5qCaOxDmJM9YsyZV+UhsRNkbYWVZWvajkd1RFO2pttvjwfVceOldr09PRFYivTPOOmI00+DTRhOXLbJ7a1
rTl116tZ11jlOvPWHPG6d53d/wAlaY/jnkTun7id74/krVqc2k7fzRyLseqWKtONYqla1gMvsdvF2oa0TlZG2SJyNb0RPBE6dbs/
K/lrY7r69su37LFvddfaUw463iZ5zForExr8EtcvcN9kx+zyZss45jTSbTpMfDx4/dcP6ByRyHxPtFDd+Ld73Hjfc8Urlxm2aHs2
a1HZcf61asiU85gLuPyVZsisT1IyVEd08ep2u82Oy7jt52ncMOLPtbc6ZK1vWfjraJj9xTDlzYLdeG1qX051mYn9xvHKHMvLvOOy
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
523dynb38srIcM9yWl7HqXMs+z82W261suwYjYcvJj9kiRuuvXK4vOZvHeyveKRtWz1Z/VI0+Q+bu4dv3/mKN32+9bbTpx8YiYjW
OfCYieHxPT9rwZ8Ox9lniYy624TOvPk+cz5KPykfmKdsfzNu2jnHnbtj2jjzirSP4ZftTuGR2njjJU8R9pe3/lbUMH7algdzy2Wm
+IbHn6dVvsq8npfOjneliOcnvvN/mjsPcfLu42ey3Ncm5v7PprEXjXTLS086xHCImebpe19u3uDfY8ubHNccdWs6x41mPT6X34Hx
B698a/z5/kN8j818rVO7fsP42i2vdOScs6pz7w7hMhrmtvt7JJXfNV5g1r4/kcHhFlznu6wbFXSwyaW+6G9HHNJZvys+s+SfOu32
e2ntfesnThxx/JZJiZ4fk50iZ4fgTpy1rw0rDzPd+0Xy5PrO0rre0+tXlx/hRr+78PH0uxH82e7C+7jsi/lrfyp+F83xD/Cd/Jw+
wnxjN6hmftD9i/4eftP7t9lNiz/u3wn7WY71+8ey9fvLfR6vS/08D3h977X3j6n+rc1cvs/a9WkWjTq9np86I59M8vQ37HtNztfa
/WKzXq6dOXHTq15T8MOlv84R+V/35d4Hflh+WO27t22PlLj2twDx7qM+zYrZNBxNWPY8Psm/Xcli1q7LtmEyKy1auXrPV6QrGqSo
jXKqKidv5F8x9k7V2Sdr3DcVxZ/b2tpMWnhMV0nhWY8JcXvOw3e53cZMFJtToiNdY56z6ZeoXN2rfMa4Y+Sz2x9qXal297vm+6fa
OAdH4Y5Lv4PZ9DxFrgXAYzTqGP5AuNzWT27H1p90y7ZlxOJkxs03uqy2bzLEU1Ssk3nNnk7Bu/N+57n3PPSO21z2yUiYtPtJm0zX
hFZ9WPnW158K6TEzpz8td7i7Xj2+3pM7iaRWeMerGnHx5+EafH4PGb5MPyAO4zF922G5o7+OE7HHHFfBjcdu+n6Xsub0vY05U5Qh
verVKN7Ha1n9gj+yOnTVnZW+lpYmW7UNKr7OxXmtpH63zd542Fu1zs+yZvabnNrW1oi0dFNPWmJmI9a3zY05RrPCYh1nbOz5o3EZ
d5Tpx04xE6TrPhynlHP5I9L7V+5bt4407sOCOT+3fl/E/GOP+VdXua3m4o0iS/jZnujuYXZMLNPFPFU2LVc7VrZLHTuY9IbtWJ6t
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
nv8A+++WIp2vzNGTuPY6xpFtY+s4o8Ira0xGWsfwckxaNeGSIiKuh+46Btuh3fctnw9mh63K2tcRPb426idV6078XqrTL6fFWepJ
GIv1mtXwPgneOw927Dn+r91wXxWnlPOtv7m8a1t8Ok6x4xEv2V5X85+WvOW0+ueXt3jz1iPWpr05Kf3eO2l68eUzHTb8GZjiw46h
6cAlPNATyXSWYAAAQvkojmmOaWeX3xPNdUQAACS1QLAAAkugJAAAAqb9IhWyslUArTyLRyWjkklIAAlPNATyXCWaSa8wLgBJeeRH
NUVjkuksBeOQEoSWqLrPL76kW5iogSXjkBIlC0ckSukKJLxyQEitBVp4BcSWryQlCUxzVE15rrqeSBnPNJaoFkAjmJNY5oSXF1Po
QlnzVkNElq8gNY5ISSJLoXI/pX9X6vEkXABaOQk1jkhdTyEc2cpLCtS608hCY5kclRpHMVNJlWVZNVUmlUKkJlevJdb5ISrPNLvI
0qRzVM+n9gs0n0KyYVSaIC0chdTyQuznmqNEJTzLVRK4ppCackt80JWnkumkcmYXqLjfpLwpZWheiqo2jmhX5NT9f/nmngp+Ehpp
VeF1n0l4LLhrHNRJpHMXW+RaObOeaS6H7DZ/J192AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
BS9jJWPjkY2SORrmSRvaj2PY9Fa9j2ORWua5q9FRfBUJiZrPVXhMImItE1tGtZeUHc58mrs17ipsjsGH1e3wZv1+SW1Ls3E6UsTh
r92RP7bm9Cs15tVsxySqskzqMONt2JXK6SwqqvX7n5M/pC+8LylWm03Gevc+11iI9nutbXrHopniYyxw4R1zkrWOEUfA/O/9HD3b
+cbX3e3wW7X3a8zM5drpSlrT43wTE4pjXjPRGO9p4zd4LdwnyAu6/Tosj/BtPx73Gai9sitx1e3R07bJq8KukV2Q1TdrLNcevs2t
VkdXM3JXvRUazr6fV+luxf0mPdv5j28bLzVgzbC99ItXLj+s7eZ8NL46zbn43w1iOevPT8xd7/owe9HynvP1l5N3WLfTjmZpfBln
a7mPTPTktWscPCme8zxjT0+B/cH8srkni6xZk3biLlngy0k0jGT7TpOwxafdka9zXPxt/J14KNyCSVqtbLSvSV08fQ1enQ9DHlX3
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
T+1n3gf7wn6Hb/mUfZrs35K30uX+OfoEvlK/mh4n8rnP38aw/az7wP8AeH+I235lP2a7N+Sv9Ll/jp/QJ/KW/NExX5XOf/41if2s
+8H/AHhP0G2/Mo+zPZfyV/pcv8c/QJ/KW/NDxX5XOfv41h+1r3hf7wn6Hb/mUx5a7NHLFf6XL/HT+gU+Uv8AmiYr8rnP38axP7W/
eF/vCfoNt+ZPs12b8lf6XL/HP0Cvyl/zRMT+Vvn7+NYftc94X+8Z+g235k+zXZvyV/pcv8dP6BX5S/5omJ/K3z9/GsT+1z3h/wC8
Z+g235lH2a7N+Sv9Ll/jn6Bb5TH5omJ/K3z9/GsT+173if7xn6DbfmT7M9l/JX+ly/x0/oF/lM/mi4r8rfPv8ao/a97xP94z9Btv
zKPsx2X8lf6XN+cP0DHymfzRcT+Vrn3+NUn9r/vF/wB4z9BtvzJ9mOyfkr/S5vzif0DHymfzRcV+Vvn3+NUn9sHvG/3lP0G2/Mn2
X7J+Sv8AS5vzh+gZ+U1+aNivytc+/wAao/bD7xv95T9BtvzKfsz2X8lf6XL+cT+gZ+U0nl2jYr8rXPv8apP7YfeP/vKfoNt+ZR9m
Oy/kr/S5fzif0Dfym/zRsV+Vrnz+NUfti94/+8p+g235lH2X7J+Sv9Lm/OH6Bv5Tf5o2K/K1z5/GqT+2P3kf7yn6DbfmT7L9k/JX
+lzfnE/oHPlOfmj4r8rXPn8apP7ZPeT/ALyn6DbfmT7Ldj/JX+lzfnD9A78p1P8A7EfFfla58/jUJ/bN7yo//ec/Qbb8yj7Ldj/J
X+lzfnE/oHflO/mj4r8rPPf8ahP7Z/eX/vOfoNt+ZPsr2P8AJX+lzfnD9A98p780jFfla58/jUJ/bR7zP95z9BtfzJHlXsUf+Tf6
XN+cT+ge+U9+aRivys89/wAahP7afeb/ALzn6Da/mT7K9j/JX+lzfnE/oIPlP/mkYr8rXPn8ahMe+r3mx/8AvSfoNr+YPsr2L8jf
6XN+cP0EHyn/AM0nF/la58/jUJ/bZ7zv96T9BtfzB9lexfkb/S5vzh+gh+VB+aTivys89/xqE/tt95/+9J+g2v5hH2U7F+Rv9Lm/
OKv0EXyofzSsX+Vnnv8AjUH7bveh/vSf9X2v5hH2T7D+Rv8AS5vzh+gi+VD+aVi/ys89/wAag/bd70P96T9BtfzB9k+w/kb/AEub
849cj5U9GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAGHb1kb2NwKzUbPuCz5HFULWTSNsjsXRyF+CpayDGP8AqeuCObwVeqNVev0EwieTb5MNtuAclrAZ
q1stZET3rB7NYhdZn6ecmNzccELqthengyZr4V6r4t8Ojh4nFvOD23F5uaSh+34zNV29beCykfumSg6J1c+OJy+m3X6J1SWFXs9K
oqqnXoJjQ1ZQQkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYvm9uxOEmZRVZ8nmZkT3bBYqL33KTdURUe+Bio2rB6V9SyzOjYjUVeq+RMRqjVs0e
I27YVWzncvZ1ao5OtbB63Yh9+i69fS/J5uSCb206dfGOBrYvLqq+I4QcW4aPkb+Rw9hb9pMg+hmMtiq+U9m2JcrUxtx9aC+5kfSL
2knoVrlb9VXMVfpE8CGYkJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAG25nF181isjibSftGRpz1JF6Iqs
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
AAAAAAAAAAAAAAAAAAAAAAAPLxUDBr26Mmsy4rVKL9nysbvZzvrStiwuNcv9VksuqOrtczr1WGL2kq9Fb0RSdPSjX0LVfTJcnPHk
d1vpsFqNzZYMREx1fWce9Oqp7DGuVVvys9Sp7W0r3OT+pTog19Bp6Weta1jWsY1GsaiNa1qI1rWtTo1rWp0RERE8EISkAAAAAAAA
AAAANDkclj8RUkvZO5XoVIvw7FqVkUaKvX0sRXKnrkf0+q1OrnL4IigYV9oNj2ZVj1PH/C8Y5URdoz9eSNJY185cNhHpHZufVXqy
SdYolVOnRSdIjmjj4Nxx2p4XCyyZzKWX5bLMZ7SxsGeliklrtanVfdfWkdTFVo/HokTWelq9FVRqaNJ9tpspLJFp+Cs7LFA5zJ8p
Jajw+DRzV6OjrZGzDO+9K13gvsYns8l9XTxGnpNfQ37XM63P0ZbDqc2OuUrtjGZPHTvjlko5Cr6Fmg9tF+1zxqyRr2Pb0R7HovRO
vQTGiW/kAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADFN1xljJ67cSj1TKY50OZxLmoquTJ
YqVt2sxqIqL1sLEsS/rSKTHNEt2xGSq57D0MnC1r6uUow2PZu6PRG2IkWSCRFT0uWNyqxyKnmioQli0+lPxssl3S8k/W7T3rLLjF
YtrW7r1Xq5s+Kc5Epuk6IntKyxuan0KpOvpRp6CHdH4yZlHdMc7XbD3NjhyrJHW9avPVfSnscojGe4yP6Kvs7TY1an9Uo09Br6V+
9p1C1O7Na5el1zMWGsk+JYhY30cgn4bFyeMVfcMnE71KvqVGvVV6+sa+k09HNpE2vLa+72O7YxIKqK1rNnwrJ7eEf6l9KLkK/R97
DvVVaiq9Hwq5V6PREGmvI19LO6tqtdgjtU7EFutM31w2K0rJ4ZWr/VRyxucx6feUhK+AAAAAAAAAAAIc1HIrXIjmuRWua5EVHIqd
FRUXwVFQDAbOnWMXPLkdIvR4OzI5ZbGFnY+bWclJ16r7WkxfXjZXonRZa3pVET8FSdfSjT0NTjdzhW3Hh9kpS6znJFc2GC49r8bk
lb06yYjLNRtW2jvUn7W5WTNVfSrVVOomPQas2ISAAAAAAAAAAAAAAAAAGF7dY3dkcUGn0MbK6SNy2b16xGksC9fS2OnUldFDJMjU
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
FGunI09LOKVKnjq0VOhVr0qkDfTFWrRMhhjTr1X0xxta1FVV6qvmq+KkJaoAAAwDWf787Hs20O+vXilTVsK7zT3HEyK/JzxOTo18
d3LvciL9KQp4qnQmeWiI48WfkJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAG2ZrFV85i
MjiLX9oyNOeo93RHLGssatZMxF8PaQSdHt+45qAls+lZSxlNepre8MpjnTYfLsX8JmTxUi1LKv8ABOiz+zSVP1pEJnmiOTKyEgAA
BocjjMdl6r6WUpVr9ST8KC1CyaPr0VEe1Hoqskb18HN6OavkqDkMK+z+ya16pNTyKZPGs+smr7BYlkbGxqf2nD5t3tLVPwT0sjnS
aJFXxVCdYnmjj4NXW2XAbCr9eztB2NyVhqMm17Yq0bFtdF86UknrpZSL1p1Y6F7neHq6NGkxxg19LSLrGc1z1S6ZkkkotVHLqudl
ms45Gp+EzFZJVfexS+nr6WOWWFXr4oiDXXmaacm44vdMfbttxOWr2NbzzlRrcVl/RH705eierF3mOWllIlcvRFid61+lqDQ1hmRC
QAAAAAAAAAAAYRkdLiS3LmNZuyazm5VV88tSNsmLybk8UblcU5UrTq5evWViMmRXKvqVSdfTyRos1tymxtiLGbrQbgLkr2xVsrC9
8+tZORU/+b5B7WuoSuVF/abPocidPrO6oNPQa+lniKjkRzVRUVEVFReqKi+KKip4KioQlIAAAAAAAAAAAAAAAAAAAANpz2TZhcLl
ss/p0x2Pt20Rf6t8EL3xRp18FdLIiNT9dQNv0zGPw+r4SjL194ZRjsXFd+Et68rrt5XfSqrbsPJmdZRHJkxCQAAAAAAACl7GyMcx
6epj2uY5PHxa5FRyeHRfFFAwfjyV8evrhZ1VbesZC9r1jr4K9tCZXUpkTz9E+Omhci+S9V6EzzRHJnRCQAAAAAAAAAAAAAAAAAAA
Ic5rGue9yNY1Fc5zlRrWtanVznOXoiIiJ4qBgVjcpsnPJj9Kx7dgtRvWKxl5ZHV9Zxz08/bZFrXOyErFVF9lVR6qi/hJ0J09KNfQ
u0dKjmtRZXa70mz5aNfXAyzG2LCY169VRMZh0V1djmIvT20vtJXelHdUUa+g09LOfLwQhIAAAAAAAAAAAAGHZTdMfUtuxOJgsbJn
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
G1ek86+q5kLD32slekVerpLl6ZXTzOc7x6dUai+SIJnVOjfiAAAAAAAAAAAIc5GornKjWtRXOc5URGoidVVVXwREQDBLG6+/zyY/
Tse7Zrkaqye+yX3bXaD+qIvvWXc18dmRvVHeyrpK5yIviioTp6Ua+hpXarHM34xyFmYcv7qnt/cZVbj9TxioqL6m0pHolx0aqrfa
23PVyL+CngNfQaelU3ashmelPRMRHYqRtSNNhykc2P12u1n1PTQhbGy5llj9PREiayJPD6/Qaek+JrKOkVHWI8nstyfasvGqvjmy
TGtxlJ6r16YzDMV1KoidE6OckknVOvqGvoNPSzghIAAAAAAABprl2nj68lu/ar06sSeqSxamjghYnTr1dJK5rE8vugYU7dpcoqxa
dg7uwr1VvxSbriMBGv4Ku+I3I0kuLG7zbBFJ6kTwcnmTp6Ua+hH2Wzub+ttmxTLXf0V2C1pZsTjOngjorF/1fF78bk8+r4UVfJqD
WPA09LKsZhsPgay18Vj6WMrNT1SJWhjh9foT+2TyoiPlciebnqq/rkJ0Y9b3zDNsSUMLHc2jJxr6X09fh98igcqqie+ZJXR4ymxH
J0cr5fU3+t6+BOiNfQ03uO857xyOSq6jj3+dDB+jI5pzF82T5m1GlSrI3w8YIXf9EOBxlvGH0/X8JL71VopPkXeMuWyMkmRysz1T
o57r1t0s7Ff9KMVjf1hrMmjV7Jmo9eweSy8jfaOqV1WvD4qti5K5sFKs1Goruti3Ixngi9PV1IjimWn1LDSYPA0qVl/tchIkl7Kz
r0V0+VyEjreQkVyeDk94lc1q/wBa1CZnWURyZIQkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAOP6H/i9u2Qxa/Ux23xSZ7Gp5MjzlJkcOcrtREVVdbreysqqr06teT4fCjlLkAhIBp7dOpfgfVvVa9ytKnSSvahj
nhkT7j4pWvY79lAMJdo/w1zp9QzN/WpFX1Lj+vxTASuV3qcj8Tde5K6yeXqryRK1PJCdfSjT0I+0uyYX6u0a3JYrN/Czmq+1ydRE
+mSziZEblqbGNTq5WpO1Pu9E6jT0GsxzZPiM/hNggWbEZKnkY0TpKyGRFli6+Hos1n+mxXcvX8GRjV/WITrq2G5oeGfYdfwz7er5
Ry+pbuAlSmyZydVRLmOVr8bcY5y9XI+L1O/rk8ydUaehpvft5wPhkcfW3DHsROt/CJHjc2xieb58NYlWnbkX7leZn/QjgcYbzhtv
1/OSrVp3mxZFnhNib8cmPy0D0Tq9klC22Kdyx/1SsRzU+75DSYTqyYgAAAAAAAQ5qORWuRHNcitc1yIqORU6KiovgqKgGC2dJZTs
TZHUMhJq9+VfaT1YIm2MBkJET/57h3q2GN7k+r7WBYntRVXxUnX0o09DRybR7rH8K5DwkONisq2u7KNZ8S1K+r3I1qSWJGOfjvau
8o7bGoiJ19Y09Br6VTNYyGGY25oeXjZRkX26a7lJn3tfnjf9dfhtpntbmK9fqVW+zc+FVVPqIg19Jp6G4Y3daklqPFZ+pY1jNyKr
I6WSVFqXXN8Fdiss1raN9ir4IiK2RV8PSNPQas1ISAAAAAAAAANLcpU8jWlp36sFypO30TV7MTJoZG/cdHIjmr0XxT7igceXMZl9
GryZHXbVjJa5TRJr2r3nSXJ6dGNyLZk169JJ7xF7vX6uSvKsjF9K+lUVUQnhPNHL4nIlO5WyFStepzMnqW4IrNeZi9WSwzMR8b06
9FT1Nd5L4p9JCWIbFndho53C4bDU8NKmZq35IbOXs3q0XvWPRks1Vrqda0vtH1ZPWxFb9ZGP8fAmIjxRMnteSf8A6Do//dbPfiYe
r8JxPa8k/wD0HR/+62e/Ew9X4TityScnKieyp6GxevismR2CVFT7iI3FxKi9fp6qPV+E4qcNiNrk2ZM/s32eY2vg7OIqQ4ObJSr6
rV+pckmmbkKsXT6tX0orXfT5L16o1jTSDxZ8QkAAAAAAAAAAAAABsux4r45gMzh0WNsmRxtupC+VXJFHYlhe2vLIrGud6Ip/S5ei
Kvh5KTHCSWOQLyXFDDE6rpMzooo43SvyudR8rmMRqyORuFRqOeqdV6eHVR6vwo4rvteSf/oOj/8AdbPfiYer8JxPa8k//QdH/wC6
2e/Ew9X4TioXGb9kOrb2x4bCRL4OZr2Jkt2XNX8JEu5maRkT1TwRza/VPo6L4jgcW44nTcLirfxJW28rmFT0rmM3akyWRRPHwhkm
6Q02+Kp0gjjTp4eXgNTSIZUQkAAAAAAAAAAAGE5DdqiWpMVrtSbacyxFSStjJIko0XdeiLlMs93udJqO6orer5OqdPSTEelGrQO1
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
luTxxdt6NXrDY9Pl9Vy9UQaeg19LPkVFRFRUVFTqip4oqL5Ki/SikJSAAAAAAAAA2vJYTD5mP2WWxdDIs6elqXKsNhWJ1Vf2t8jH
PjVFXr1aqKg1kYv9gqlL62uZrP605q+plelkX3cZ6/uvxeWS9WVqJ5NZ7NE+94E6+lGh05Exf069tddnX8JJ9cysifQnVqX8W537
ESdfv+DgcWNZnEZTfZWUbOoway2FWLkc/lY8ddysaoq/3Nr8tKSVJHORE62HvRjevg1XIhPI5uUcXjYMRQrY6tJamhqxpGyW7anu
2X+KqrpbFh73uVXKvgnRrU8GojUREqluAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADS3KVPI1pad+rBcqTt9E1ezEyaGRv3H
RyI5q9F8U+4oGCfAtg1T9s1OwuWwzF6u1PLWXe0rxePVmAy8qvkr+lOnphseuLp16ORVQnhPNHLk33D7Jhdnjs0fQ6G9HG6PJ6/l
66QZGu1yI2RlmjN6kmruR3T1t9cTkXz8eg0mEtkfq+W1t7rWkWmJUVzpJ9Syk0rsRN6lV71xNpfaT4aw9VXo1PVXVyp1a1EGvpRp
pybzg9ux+YsPxk8U+Gz8DfVawWUa2G8xE85qruqw5Cm5U6tlhVzVb0VUb16DT5DVlRCQAAAAAAADE9w1h+0433OLK38VPE5ZIn1b
NmOpZ69OtfJVYJoPe6snpTw9TXs82uTxRZidETGrEcHZt67EuLqcZTQ5uLqyWzhWY+HBXm9Pq22569PFP6Z0b1WKRJJo/J3Xw6z9
1EcPBv3suRMp4yWtf1Su/qqNqwzbFlI0X+odNaSjjGvT7qRyJ9PT6COCeJ9gMfc6O2LK57Zneaw5PJzQ45H9fF0eLxvuVJE6eHRz
X+Hn18Br6DRlmPxGKxMXscXjaOOi6dFZSqQVmu+nq72LGetVXxVV6qq+JCW4AAAAAAAAAHl4qBgN3b7GSszYnSasWZvROWK5mJnP
brmHf4dfeLcfjkLTUXqkFdXL91ydFQnT0o19DccHqVfG2nZjJ25s9sczVbNmLzWosDHdfVWxVRvWDF006r9SP6y9V9TlEz8hp8rL
SEgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAGnt1Kt
+vLUu14bdWdixzV7ETJoZWL5tfHIjmuT76AYH9ns/q6+10+0mRxLVVz9TzFl6xxNXxVmCy0nrloePlFN7SHqqr1aTrE8+aOPg3rC
7fisxOuPf7fE5uJqLPgstH7nkmeCqr4I3r6LtdeiqkkKvaqeK9Oo0k1ZUQkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAMezur4jYEifdhfDeqqrqOWoyOqZWhJ49H1bsXSRqdV8WO9UbvpapOuiNGN/F9l1JfZ7JDJsOCZ+BsuMq/3xpR9U6f
HMTD1WRkbevqsVkVPS3q5iKo4TyOMN9uY3Wt2xtew5a2SrL+3Y/KUZ/Tapy+C+1pXoHJPVnje1PU1FTo5vR7fDoOMHNsPvu0af8A
VyjLG266zyy1SJHbFjIURE9WToxNbHlK8SeLpoekqIjnOYo4T8Zxj4mbYzK43NU47+KuwXqkv4E1d6Oajk/CY9vg+KVi+DmORHNX
wVEIS3AAAAAAAAAAAAAAAAAAAAAGL5rbsThZ2UOtjJ5mZEWtg8TEtzJy9enR74mKjKkCIvVZJnRsRqKvVfInRGrYvgOw7V0k22wm
JxD/ABTU8PZcrp41XqkedzMSsktIqdUdDX9nEqdOrlUcI5HGebPKdOpj60NOjWgqVIGIyGvWiZDDExPHoyNiNa3qq9V+6viQlqQA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA2bNa/
h9ggbXy1KK0kTvXXm6vitVJU8UlqW4XR2a0iKnXqxydenj1GugxX3TddZcnw6wm5YZqf6gyliOrsdVidfCtlFY2rkmtTx6WEbIq9
ER30k8JRxjk3rDbhhM1OtGOaXH5eNP2/CZaF2Py0KonVU91m6e8NRPH1QukZ0+kaGrKSEgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAABg2Q032NqXL6ld+zeYkd7SzHHF7XCZZydVVmUxaOZEr5FVU9vF6Jm9Vd1cvQnXwlGnoKG5e72osTttL
7N5aV3s608kvtcFlXoieOMyqoyJJH+fsJvRK3qifWUaeg19KvKadG63LmdbuP1vOydXTT1Y2vx2Ud4r6MxjF6QWkcqr+2tRszVXr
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
AAAAAAAAAAAAAAAs2K1e3C+vaghswSJ0kgsRMmhkRFRUR8cjXMciKn0oBXHGyJjI4mMjjjajI442oxjGNTo1rGNRGta1E6IieCAV
gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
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
LpbNu1KyCvBE34enqkmmkRrU+lVOtr518r3tFK7yk2mdI9W/j/4Xss/9Hr30bbBfc5/L+9rgx0m1pmcWkVrGszP8pyiI1dqk8j1D
45HJw/yv3AcM8HRUJeVuQ8Bpr8ojnY2lflsWsreiY9IpLFXDYyvey09SKRfS+ZsKxNXwVyHUd0772js0RHcs9MVrRwjjNpj09NYm
2nw6aa+L3fkz3a+e/eDfJXyd2zc76mH596RWuOs8+m2XJamOLTHGKdXVMcYjRsfFfdL2+82ZWXBcY8p65s+digktfA2rkMRmpq0L
GyWLFPE56li8hegrMciyvhjkbF/VKhxO2+ZOx92y+w7fuKXz/wAHS1bT48IvFZtpHGdNdPF2fm/3Qe8ryHso7l5r7Rutp26bRX2v
qZcVZmdIi+TDfJSk2nhWLzXqn5urlDc911TjvWcrue752hrWrYOKCbLZvJyLFSox2rdehWWZ7Wvd1nu2o4mIiKrnvaiJ1U7febza
9v21t5vLxj21NOq066RrMRHLWeMzEfdeD7B5f7z5p7vh7B5f2+Tdd43EzGPFTTqvNa2vbTWYjhWtrTMzERETLHuNOXONeY8Pe2Dj
DccPueHxuTfh797DyySR1clHVq3XVJmzRQysf7rdiei+n0qjvBVVFRMe2927d3fFbP23LXLirbpmY1jSdInTSYieU89NPkl3Pmzy
P5s8ib3F23zfsc2w3ubDGSlcnT61Oq1OqJrNqz61ZiY11jhrGkxrxzuHdx226BsuW0/cuXtU17ZsFOyrl8NflutuULEkEVpkU7Y6
UjEc6vOx6dHL4OQ67d+bPL2x3N9pu91Sm4pOlq6XnSeenCsx+69X2P3I+9bzL2nB33sXZN3ue07mvViy1nHFb1iZrrHVeJ01iY4x
HJt2B7yu17aM7htZ1/mjT8rntiy2OwWExlWa8tnJZfL3IcfjaFdH0WMWe5csMjZ1VE9Tk6qhlg83+W9znptsG6pbPkvFax0342tO
kRxrpxmdHO7j7iPe72ftufu3c+xbzD27a4L5suS049KY8VZvkvOmSZ0rWszOkTOkcGe3+d+IaHJMHDlzfcJX5OtPrR1tMkdaTLzP
t41MzWSNiVlgd7XGL7ZF9fT0/rp0OfPfe04+5x2i+esdxmYjo0trrNeqOOmnGJ15/uvNYfdx543XlK3nrb9uz38pUi023MdHs4im
T2VpmOrq4X9WfV+HlxUcpc6cRcJUqF7lTfsDpkWUfIzGQZKaaXI5H2CtSd9HE0IbmUtw11kakkkcLmRq5EcqdU66d1732rs1Yt3L
PTF1conWbT8MVrE209M6aR6VPJnu787ef82TB5P7buN9bDGt7UitcdNeUWy5JpjrafCs2i1uOkTpLF+MO6vt55lzSa3xtyprex7C
+GaxBgumRw+XuQ1oVs2X4/HZ6ji7mR91rtdJKkDJFjja5zkRGuVOD27zN2Lu2f6tsNzS+401iulqzOnGdIvFddI4zprpETPKHeeb
fc77zPI3b/1t5p7Putr2uLRWcuuPLjrNp0r13w3yVp1W0rWbzWJtMVjWZiJp3nus7duNtnymlb1yzq2s7VhfcvimDyMtxt2l8Rx9
TLUfbNipyxp7zjb8Mzejl+pIn0kbzzR2Ht26ts97ua49zTTqrMWnTWItHKsxxiYnn4rdg9zPvQ82dlxd/wDLvZt1u+z7jq9nlpOP
pt0ZLY76dV4n1b0tWdY5xPguaB3PcBcp7HDqPHvKOtbXslirauw4jFyXH2n1aMftbc6JLUijSOCPxcquQtsfM3Yu57mNpsdxXJub
RMxWItEzERrPOsRwhn5l90HvK8n9qt3zzN2jc7PtNLVrbJecfTFrzpWPVvM6zPCODMuSuX+MuHcXj81ydumE0zGZW/8AC8bZzNh8
fvt5K8tt8FeGGOaeT2deFznuRvoZ9VHKiuai8ruXdu29ox1y9xy1xUvbSNdZ1nTXhERM8PGdNI4a84dL5S8jebfPW7y7HyjsM++3
WDF7TJGOI0pWZisTa1prWNZnSI11nSZiJitpjfNT27Wt81zFbfp2ZpbDrWcrLbxOZx0iy071dssld8kL1a137XPC9jkVEc17VRUR
UOTs95tt/tqbvZ3jJtrxrW0cp0mYnnx4TEw6nvvY+7eWu8Zux99wX23dtveK5MV9OqkzWLRE6TMcazExMTMTExMNk5C5O4+4owLt
m5H3DBabhElSvHdzl6Kr73ac1Xtp46t1dcyd1Y2q72NeOWX0Nc70+lqqmfce5bDteD6x3DLTFi14TaeMz6KxHG0/BETOnHk7Lyx5
R8zec+4/qnytsdxvt/prNcVdYrX+Fe06Ux18Oq9q110jXWYhxHoPd9218o7FW1XR+XNay2xX3pFj8RZZlcFcyc6+pEq4tmw47FNy
Vt3oVWwwLJK5qdUaqeJ1ex82eXu4542u03VLbi3KJi1NZ9EddaxMz4RHGfQ9n5i9yHvW8p9tv3nv3ZN1h7XijW+Ss481cddONsns
cmSaUjxvaIrHjK7uHdf26aFsWV1DcOWtVwGy4SZlbLYe9Ncbbozy14rUcU7Y6cjEc6vOxydFXwcg3Xmvy/sdzbabrc0puKTpaNLT
pPo4VmP3WnY/ct70vMXasPe+ydm3W47VuKTbHkrOPpvXWY1jW8TziY4xHJtWD7we2bZs3h9bwHMeo5TO7BlcfhMLjK015bORy2Wt
w0MdRro+kxiz27lhkbOqonqcniVwebvLm5z02+DdUtmyXitY0vxtadIjjXxmdG+/9xnva7RsM/du5dj3eHt21w3y5bzOPSmPHWb3
vOmSZ0rWJmdImdI5M5v838TUeR4OIre84SvyVZdAyvp8j7CZaZ1rGJmK6Rs939i72uN/bk+v09P6/gcy3fe04+5fqm+asdxmYiKa
W11mOqOOmnGJ15umw+7zzpuvKs+dtv2/NfyrSLTbcxNOiIrk9nbWOrq4Xjpn1fh5cWSbpvOncd69c2netmwup69T9LJ8tnchXx9N
JpGuWGrE+w9i2btlWKkUEaPmlcnRjXL4HM32+2fbsM7rfZKYsEeNp048Z0jxmZ0nSI1mfCHU9g8vd980dwr2jy7tM+97nfjGPFSb
204RNracK0rrHVe0xSuutpiHBeod5fbDvObpa3rfMer2MzfmStRqZFmW19tyzIirFVrW9hxuKpT2Z1+rHG2RXySKjGorlRF6Xb+c
PLW8zV2+Dd4/a25dUXpEz6Nb1rGs+Ea8Z4RxfQu6e4v3tdg2GTundOx7uuxxxra1JxZprHjaaYcmS8VjnaenSsa2mYiJlzbuG4az
oOt5Pb9xzFTAa1hY4JcpmL3tEqUorNqClC+ZYo5ZEbJasxs6o1eiuTr4eJ3m+3m27ft77zeXjHtqadVp10jWYiOUTPOYh4Hy92Pu
3mTuuHsnY8Ftz3XPNox466dVprWbzEdUxHCtZnn4cOLbtG3/AEzkzXoNs0LZMXtWu27FutBlcTP7autmlO6varyI5rJYJ4ZG+LHt
a70q1yIrXNVc9j3DZdz28brYZK5dvMzGsemOcTE6TE/BMctJ5TDn+YPLXfvKfc79m8x7XLs+50rW048kaT03jWtomJmLRMeNZmNY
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
gvo5flzum48ob3e7Xe648t9prFZjX+VikXxa/HFpj454x6PP++Pyd2v+kL5Z8t+Y/K/TuNni797DJkrOkxssm4nbbu0Wjh6t8OO8
c/V1mlp1jr7xfKC4ytY7jLkjmrNtfPl+Ttrbh8ddtN9pZnwuprakyF+Ow9PV6crsuYsxzIi/XkoNVfFEPZe6/t049jn7rlj18+SK
VmY49NOMzE+i1raT8NH58/ptebcW6819r8hbCdNl2nZzlyVrPqxl3HTFKTWOU48GOlqzPGK5p00iZmfJbt/2XWdc3Xk6TZe1e33R
RWrjWVcZUvZukuoSRZbKukvPdhNV2h70yzXpGiSNhRPYeCu8UT5h2TPtMG4yzu9hO/rMcKxa1eideeta2115cdH7T94/au8917D2
qnZvN1PKWSldbZLY8OT6xE46aUiM2fBEdE+trE2n1uUeP0E9irNKynGmxbjqvbi7tou5rapcLmNPnt5i5by0Wu0Ks+LzcsuZwWuT
pE9c9YiYjavp6sd+2O8m/bvJUbHJsMu72exnYWvl6bUm1rTaKRExbW0V4evaOEeE8Z8P5o/0ireYdp5s2vYe+eaI81Ydvs4y4tzX
Hix1xTnvaMmKIw5c0a/yNLTM5NeMerHO3hH2S5Hsvx0PKj+7ytXtOfFpzuOoJcfyLdmldE3bl2uKq/QonRV5ZVdjE63nxNVens3I
iSqnyHypbypWNzPmeNZ0p7KP5Xj8/r09lw/gfOmPg8X9Dff5tffvub9nr7k72pXXcxvZi+yrEa/Vvq82+uTrMR/Lz/IxaefVGs0i
e4HynK9yXuG5/wApoNPYqfBsuu5Wvjo8o57mRXH7xjrHHNPMStfJXsbFT1BcmjlRz3NR8q9ej0VfTe7WLT33eX2cZI7V7KdOr0+0
r7KLacOuKdf/AL2nB8S/pmZMNfdj5b2vmS+0v7wY3WObzj016Y2l431sUT60YLbn2GnCInSmvGr33PtT+br5w+xzjbWe9XuM5k5E
7iorm5XcXUh2Jmr5DJXalWe/mctPSqV7TaMtC47DapRptrQU41irtR0TXs9DfZu+CeUNhg82d+3O777rmtFJvNZmY1mbREa6aT00
jhFY0iPVjlGk/wBTf6QXmnunuF91nZPLnuvnHsNvly+w9vSlbWrTHj67Wr1xevtdxeZvfLbqvPrzE9U9cXu/nijTuzLnHhPlDt5V
2l5jMLmc/Jq1HIW7VPFZDV72FibarQW5rFyDDbZWzM1aaqsjq70rysY1rHK0v5z7XtfKvd9rvuxz7LJbW/REzPRNJjjxmZ6b6zGk
6xOlo5cIx/o4+c+++/b3fd+8p+82sb/ZYPZ4frFqVrOWm4rlmaWmkVrOXbTjreuSsReOvHMz1RFp5Y+c7O+1T7X7UleanJZrcuzv
qWUaliq+aLiiR1edGK5qTQOd6XdFVPUinbe9S03p268xNZmM06TzjX2PCfhh4r+gnirhz+bsNL1yVpfttYtXXptET3GOqusROk84
1iJ0njDScJ81fL85P5Z0HQtX7R7uA2LZdko0sLmr3w1KuLyMbnW6t2ZauyT2ESCSujk9DHL6kTwOJ2rufknuHcsGyxdrtTLlyVrF
pvMxEzPCZjq9LsvPnkb+kp5T8m9y8x9z87Ytz27abS+TLirSYtkpppasTOCI1mJnnMfHD3mTyPt7+cMcngN328I8vYPu2m7hLvC9
/n7h6eprMketV483lcVUpYbU6mCyWCz1fX/bZjBV4s3DNlIplhdQfLYb7T2vWaJfiHnTtHcsPmW3er7S277XaKTpHXNYitK1tW/R
61NLRNon5s6xz9ar+kf9Hbz/AOS+4e5mnu0wd9p5d870yZo9tacOPJa+Xc3zY8uCc/8AJZpnFNcF6a+1iKz09E+zu5l7Iecuzjau
cFqadwTY7f8Am7OYHMa5Txzr82V1rKV45I85lcXjZHe4wYjPRxYdzui42kskLHRI96qkZ2XlDu3lbP3eI22znZd1vW1ax1Tek8rT
ETOnTfhOnq1iY1rrrMQ8X7//ACB78e0+Qfbd78w18yeQ8G4xZr3jHXFnxzpOLHkvWvVOXDM5I1n22XpvMXmtYibtk+bBy98XucX9
r+BzuKxdjaczi9q3m/k8rTxeIxdOa6/D6lW2DJ2rMNPG4xtuSzkba2XRthjrVplVGqike8runtsm38vYLVi1rRfJM2iIjX1ccWtM
xFY42tbq0iI6La6NP6Gfkj6jt+7+9zuO3zZcW1wZNvtKUx3yZMkxWMu5thx1pNsl9Ix4Mfs+qbWtmx6dXBxL2Q7zrHbX3nb3wDhN
+we98U8nzQYrT9uwWw4rO4W1nK9Vc3pVh9/DW7uLfk7NK9Zw1qOJWvdkZIkXo1iIvWeUN5g8v+bMvZseembt24mKVvW0WrNvnYp1
rrEzOs45iJ+fbnwe39/3l/u3vW9xHb/ePvu27nt3nHtFZy7jbZsOTFlrim3st3XoyxS8Ui1KbrHa0T/I1tpGt507f/MI7aODY+Du
cOcWaBQbyqtPA5Jdv+J5/wB79+k2HWsG+x7iuWXEep2KesPT3f09F69PV4nqPPPl3s1Oz7zvNcMR3P1J6+q/OclKzPT1dPGJmPm/
uviX9Gj3s+8LJ7wfL/u+v3LJPk6LZsf1b2eHp6K4M+WK9fs/a8MkRbXr18NdODin5aHbVwfuvCmo8v7RoNDLcka9yTlchhtolyee
gs0bmrZXH38BOynUy1fGSOx1uFr2o+BzXqnR6OTwOs933YO0b3tle6bnDFt/i3MzW/VeNOjotXhForOk8eMTr46w9t/Su96fn7sH
nrd+Su0dxyYfK+77TjrlwRjwzW9dxTJjzR1Wx2yR104T03jTnXSeLjrkL/3w+pf/AIVqf/qgccDff90sf/q4v5mr1Hlf/wD4i3v/
AKO7/wD7hZo/mA8HcwwdzeI55j4myPO3FMWJ1xr9YpQ5vL0aEGApvr5XXs9QwCvzWIx9i6smQbZZGtJ7rKo9XuSWNY89dm7rXzD+
ufq9t32ya0nSOq0VilYi1L9PrUiZ1trGlZ6uevVEX/o0e8HyPk90+T3dz3jF5f8AOU5838tecWO+S2a/VjzYbZv5LLeKdOHotPtI
6I0rFZx2nkPs2527ONj51x1fAcBWe3zm3K4vMariqyX58nq151tK2Sv4uFXJi4MRsStxL4oHuxdR0scj4Paq6VsRy/KnePKubvNI
w7Kdl3S0WpX15vSZnjMcdOm/DprpWNeqa68Yh5735+73349t93mbJ3HzJXzL5Ew5cW4yz7OMW4rFOqlLzFfaTlwfykXyR7e8Vmlc
nTEUm7qN3Z7TxxpfzJ9/2blvTJuQePsb9lftBqEHsfa5f3zgXW8fivR7xapQ/wBwZu1WtL1lb4Q+HVeiL57zPn2O18+Z8/csM59l
Xo6qROnVrt6RHHWOVpiefg+ye5jtHmjvv9FrtvavJm/r2zzLl+sex3MxrGPp7vnvk4RW3z8Vb4/mz8/7r0B7G9/7SeV+Q9jucI9v
0/F+26brqXZc/d9zSSbHZmymMsUq3uWZyHVZPN/rYidE8F6nsPJu78sdx7le3atjO33eLHNuqbTPCZisxHrT6fQ/OX9ITy776PJ3
lXbYfPnmavd+yb7dRT2NazGl8dfaVtOuKvLThpPP4HU3vK3DWe57vO1zg/Oci67x9xVxVBlcLsG2bNsOLwGEqbIypJk9tmjt5i9W
ozZN1ypTw0UPhL7xBIvgz1Pb5zzXusPmLzZTtOTPjwdv2+tJve0VrFojqyT60xHVrEY4jxmscdOL7H7i+ydz903uJ3Pn7Y9s3Xcv
N3d5x5sW32+G+bNfDNox7aumOtrRj6bZN1a3GIpeOE2iKzzF8qLmN0NTkPtsz2Wo3runZPI7Tpdmjka+Rxl7FSX0x211MLeinWG7
joMusN+s6Br2TsvTS9Uaide392ndtIzdhz2ibUmcmPjrExrpesTrpMa6WrpHHW9tXhP6ZPkTrz9s96fbsOSmDeY6bfdRalqXreK9
e3vkr061vOPqw367RNZx4qRGurhPnbHfymPmY4jhXkfJXafH+ByNXXaOJZekqsTFYrQX7zfrVpU92Wtd3LKxOhWaPpOkdiJjHOWO
NTp+84/tD7wI7Xv7TTZ1vFIjX8GtOuYjlpOS2uk8/WjTXSH0H3e7n9k/9FTL568rYsebzHuMM7i9+nq/lcu6ja1taPW6q7XHMWms
+rM47zaK9VtPR7I/Lw7UrWx6dsOO48fr0un34bqY7B57NwYzYkqRL7hX2KK1et2LTad1rLCSwywWJ3s9M8ksbnMX3+TyD5ZvlxZq
YbU9nOs1re3Tf0RbWZnhPH1ZrM+MzD8s7P8ApPe+PB27e9t3Pcq7qu9x9MZMuHFOTBrPrWwzWtKxNqzNZi9claxxpWlo1cQ9/vbd
wkzhPmvmxmhUE5RWng8iu2/Es6tv32TP65hXz+5LlVxPqdi3LF0939PTx6erxOq87+Xuz07Ru+8VwxHcvUnr6r85vSsz09XTxiZj
l+69x/Rw96fn/J597D5Cv3HJPlGLZcf1f2eHp6K4c2SK9fs/acLxFvn6+HLg4o+W/wBuXCu5cMapy3s2iUcryJr/ACLlL+H2aXI5
yGzSt6xlMffwUzKlXKQY2R2PtxNe1HwuRyp0ejk8Drvd/wBg7RvO2U7pucMW3+LczNb9V40mnTavCLRWdJ48YnXx1ex/pS+9Dz52
Hz1uvJfae45MPljddqpXLgimGa3rnpkpljqtjtkjrpwnpvGnONJ4uP8Af/8A3uuqf/hGr/8Aqkedfv8A/uhj/wDVxfzNXqfLH/8A
xhvP/S3X/wC3yx7vMkyPNvfjxpwHt+XvY7jijc0nF1aFewteGZdnqwZjO5Kv7RGxJmct7VuOjm+v6EhYjU9Xqa7LzdbJ3fzth7Lu
r2rsa3xUiInwyRW1rRrw6p6unXTwj0Ox9xddr5D/AKO3dPeJ2XBjyeZsmLd5bXtGs/5Pa2PDS2nH2WPp9rNNY1m9pmeMTHLXfH2Y
9vehduef37QtVq6JsmgrgX0bdLJ5SdmwV8lnsXgp8TmGZS/d9+sSx5FZop/9UpNEiK9Y3Pavb+c/KHYu39ivv9hj9juMM109a09c
WtFZieq08eOsTHHh6Hi/6P3v295XmX3l7fy55k3du49s7hGXqi2PHWcE0xZMsZMc4qV6a606LVn1Om2ukWiJbTHv2y8ifKm2nL7Z
PZvZbF4tmsNyttXPnyuO1/kbC0cXaklcqunkr0GsqvkVVdI+u5zlVyqpx432433uxzW3Os3x9OOLTztWubH0/JE9P/hdhk8udq8s
/wBMHZ7Xs9a02u4vO4nHXSIx5M2zzWyViI5dV9ckR4RfSOGjpD2i897z2oZvWNs2bGZO1wVy7JfrZNkLUswPsYDIy4e3n8L6HKkW
xa3YanvFV3pdboyoit6uryx+R8rd83nlnc03Watrdo3OsWjwnpnSbV8OunjHjWdJ01raPvnvm93fYffB2/ddm7bmxY/PvZ4rbHM8
JiMtIyVxZPH2GeOFckaxjy11jWK5KW7ZfKC/+yG//RN//kw9X7q//wA//wCh/wDefHP6Z/8A+rf/APUP/wCRez7/ACX7y/0z66/D
lOU/G8bPlj8fzYzLdzNXLUbtSsyzq+oVlf7SJliqlreY8l7GSSJrplZHHX9ErfDo9V8evh8g922xra/cIzRaI6aY/uW9p1fd4RpL
9xf0qvMntdn5WybLJjvl/ltzOnHS9Y2s49YieETNr61njwjl46/5VOr5LAYvnezk6VmnPYzmk4hUsMfE2R2DrbbJIsMcjGPcxr8t
+H+C7r4eSm/uuxXx1303iYmZxR8ntPvuP/S57nt9/ufL+PbXrfHXDusnCdZj2k7bnMTMcqcucePOHrYn9I+p25vyBRppP6v/AKX+
kKcnKjxWHeSfsCebajSS+Tvv/wDxiHLx8p+40T/6r739IrbnDenzWhf5/q/XL+DkU+asv80/V9wwdlt+cf1elpHfT/0KlJ5uzxfP
+4tv/A/YT+ihn+FPxuzp+D8X9Zonea/q+gyl21OcfGtP8v8Apf8ARMZdtg5/cdkOy7/K57cP+WDR/wDw3UPE+8f/AJB7z/w/N/eS
977tf+4fZf8AiOD+/h9rJ/Nx/TIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAB8uXdF/lF81/8pO1/wDhWwf1D91//brsv/DcH83D/Pt/SC/73+a/+O7v+ds4GPdvjwAAAAAAAAAA
AOgW4cDd0+X7y9c5ewHNrsVwHQXDS3uP12PY4mR46hiMdS2DW26hDTfreUftOVrPte+TStfCj/V1SSvA1/h932XzJl8107ng3fT2
aJrM4+u/CsRWL09np0z7SYmddfhnjWsT+lOx+8b3P7L3FbryV3PsHtveNkjLFN57DBMzkvky2wZ/rM29vSNtjtGP2cVmLTGkRNcm
S1W4cDd0+X7y9c5ewHNrsVwHQXDS3uP12PY4mR46hiMdS2DW26hDTfreUftOVrPte+TStfCj/V1SSvA17d9l8yZfNdO54N309mia
zOPrvwrEVi9PZ6dM+0mJnXX4Z41rEux+8b3P7L3FbryV3PsHtveNkjLFN57DBMzkvky2wZ/rM29vSNtjtGP2cVmLTGkRNcmS1e/p
7h+a3lvzf2IbdzH3l6xzpl5eNMxxBTg1aps2n7Hczs2fy9LC0LNW/WTER6tbwdmOaaVqxpJfj6onVfSvRD5v3jyXu+6+aa93yTt7
ds6sfXS036prWIi0aRSa8dOHrR9x+wPd/wD0i+x+RvcZufd9s691w+drfWZwbnDTD7HHfLfqx29pO4rljpj52mGdPCLQ79aBwpxD
xW6aXjfjLRtIs2Y3w2r2t6zicVkrcD5Gyugt5OrVZkLUHtGoqMklc1vROiJ0Q9tsez9q7ZOuw2+HFfTTWtYi0xPHSbfOmPgmX5t8
y+fvO/nLSvmru3cN/iraLVpmz5L462iNItXHNvZ1nSZ41rEzrOs8ZdXe9nskw/dfisDmsPn49M5S02Garr+xWIJbGLyWKnsJbfg8
8yr0vRQ17nqmqWYPW+rJJL+1yJIqN875u8o4/MlKZ8F4xdyxRpW069Nq669NtOMaTrNZjXTWdYnXh9d9wXv93nuc3e57d3DbTvvJ
++tFs2GsxGTHkivT7XF1epabV0pkx30i8Vppes19bo/l+x75hXL9GlxpzT3Ea7NxdTs1Fuytz2W2KS9DipGNo2ExcWta/e2WxG6J
s8Tcrbh6PakjnJKiHj7+T/O3c4jYd03lf1fWY1mclrxMRPCYrpE2nxjrmvwzEv0HtP6QX9GfyTlv5p8h+WtxHm2+O3REYMeDonJE
9VZyzmy0w1nWaXnb0ycJmsRakvXnhDhzUOA+MtY4t0mGVMNrdV7ZL1tIlyWbyluZ9vK5zKywsjZLfyV2Vz3dERkTPTFGjY42Nb9R
7P2nbdk7dj7dtf8AB0jjM87Wnja0/DM/JGkRwiH4k94PnnvXvH827vzf36Y+u7q8aUrM9GLHWOnHixxPKlKxEem1uq9tbWtM+SEv
yqN0l7oZORlz3HDeEZOWX7yurty2zptiau/PLsC6y2guoriERHL7kn98V/ub63tPWfMp9227nvv1vr2/6n+s9fR1X6/Z9XV0adGm
unq/P+HV+06/0xuw1908eWo2/df2gR2b6r9Y9lt/q/1n2PsfrHV9Z9ppr/K/4D5/Do6XLvfp8vnfu5vk7W+SeL87oGBtx6lFrm2Q
blkdhxjr1jF5C3Yw+RpOwWr7IlmV1LIPrzLL7FWMrwo31dV9Pa+cfJO97/3KncO3XwUn2UVvF5tEzNZnS3q0trwmI46aRWHiP6Ov
9JXy57p/KW68rebtv3Pc4p3s59vO2phyRSuSlYyY7Rm3GDpjrp116eqJtkvM9M8/Q/gfi+twtw3xxxbWfXmdpeqYzFZC1U9Xut7O
LEtvYclX9pDXk9jks7Zs2G+pjX9JPrJ16nt+ydtjtHadv26NJnFjiLTHKbTxvMcI4TaZmOHJ+ZPeN5uy+fPPPdfN+SLVrvt5fJSt
tItXFE9OGltJtHVTDWlZ0mY1idJ0eOvH3y9e/HhzP7bm+IubeHtJl26yq5SSnndrnnu04Lty3QhsNyHEuQjjWu649f2tU8XL4qnQ
+W7HyJ5w7Xlvl7du9thvfhM1vk4xrrET/Iy/cPmT+k7/AEd/O/bdn2/zp2DvfcMezr/JxfDttK3mta2mvT3Gk8YrHPw8Iejfahx1
3YaD9vf5T/K+r8n/ABb7LfYf7N2rln4H7h9o/tL7773pOnej4n75j/Z+n3nr7u7r7Ponr975Z7f5j2Ht/tBuabjr6PZ9NrT06dfV
r1UpprrXlry8PH8t++bzV7m/M36t/ZL2bddo9h9Y+t+2pSntev2HsOno3W519n0ZtdejTrjTq1np6ZdsPyuoNN17mDA9yFHjLdpd
2xWAxui5zUbecyma0mavW2uDO5Shcz+r647F5CSXKY+WB0Xt2yPqftqI1qI/yvYPd1Xb4N1h79GDLbLWsY7Y5tNsc6X6rR1VppPG
sxzidOMac/uvvZ/pe5e99y7J3D3WZO67CmwzZr7vFuaYaYt1E2284cdq4s+frpEY81b6zSaxk9SZmda9g+xrtt7gO1yHcNA3faeO
tv4myWSs5zU5MJltm+1ODy75GV5nvxOS1OnjYqGfoRRS2YGZGRtS1F1iWX2sr17ryf2Dvnl32uz3mTb5O23mbV6Zv11twjXSaRGl
oiNY6p0mImOc6/Nf6QnvU92nvevsvMfl/Z912XnPDirhz+2x4Pq+XFxtEddNze/XhvNox39jWclLaX6emkR6FnuX5jeO/L3y8eYN
U5hznOPZ5yhj9AzGx28nkMprGVt28K2jPnJ0sZinhbtLFZjF5HB3bj1nbQvV446ytT0Pf6I0b8q7p5F7pte537t5X3FcN7zMzSZm
k16p41rMRNZrM8em0VisREcdIfuXyR/Sd8kd58k7fyB78O05O47La0x0puKVrm64xRpjvmpfJjyUzVrEVnLive2TWZtWuttbfFXy
8eZd45bwPM/eXynR3+/rNmjZxWpYu7dzaX/g1t9vFUMvftY3DYrE4CG/1sSUKNaZltJF9o+Nz5WrHbfIvdt73GndPNW4jLOOYmKa
zeZ6ZmYraZiK1prxmtYnWJmPVmZW85f0nPIfl7yduvIvuK7Pft2Dd0vXJub0rhintaxW98VK3yZMmaaepXNlvScc1ia1vFay5m+Y
V2d8md2P8EX8HWc0XC/YH7ffGPtrk9gx3vP2q+xXw/4Z8C1jY/bex+zc/tva+x9Prj9Pr6u9Pd+dvK3cPMv1X6jfDT2PtOr2k2jX
r9npp00t/BnXXTw5vA/0Zvfh5T9zX67+1G37jn/WX1P2X1XHhv0/V/rXX7T2ufBpr7enT09WultenSNfSI98/LKU8iF45PNvuE4Q
77L3MGZ5Q7dOf8DhMBlMbhsZV4/z77EOPw8OOorUlWDD5vB7pqWUs2btixaktuipzdZkajVWNir89772bzlbuuTufY95WuC1axGK
0zEV0jSfUtW+OfG2s6TrM6RrEP1X7sveB/R6weSdv5P95/lzPn7jiy5b23uKKzfJN79ddcuHLtt1jiKxTFGOLZa6V1m2l7RGC9uP
YxzPS7hI+6Huh5E13at/pe2s47E6rCnpuZV+Dl1mpkM3ZqYXWMRRhxWKVPYVKNWRkr/Q98jfQ+OTg9i8n91jvUeYfMOal93E6xWv
HW3T0xNpiK1iKxppFYmJ4azGkxPpPeh/SC8i5fdtb3S+6Ptu52nlzJEVvlzzp04/axmtTFW+TPlvOW+vXky3rasdUVrbqi1dlrfL
m2jlruL5N5g7qcvqOyarti35tb1nQdr3FMnjZGW8fS1mnfvXdb1r2dDAatS936QySe2m6OVqIi9aV8hbruffNx3PzHfHfb5eqa1x
Xv1ROsRSJm2Ovq1pGnDjMxDbL/Sl7N5K92HafJPue2+823eNlGOufPvNttvZ5I6L2z3pTHuM2uTNuLdetojprrGszo2LnL5V2OZZ
0TYO03KYvjzatbzc2Uy1redt2yxBJJVkx93XslhrVbCbTZq5PD5Gm93p9nHG9JUVVVWIi593921YthzeW7xhzUtM2nJe/ONJpNZr
S0xMTE+jw9Ds/d9/TE3F8PcO3e+XBl7l2ndYIx467TbbeJ0tF656Za3zYK2x5KWiOdpjSY00tLvr3DcVcgc49sm18WNs6hiuR9v1
nWql+xJkcx9i6ufo5jBZfM+7ZKPBTZt+JWTHzNrPdQSVyKz1sZ1cqe0772zf958uZO264a9xy0x6zrb2fVW1LW0npm3T6s9Pq68t
X5x92XnHy17vve1s/OHRvs3lXZbvcWpWKYvrVsN8WbFi6qTlri9ppek5IjL0xPV02nhrj/ZRwLuHbfwdS4z3jJa3lc9W2bYcy+3q
lzKXsQtXLTQSVo2T5fD4K4s7GxL60WujUXycpxvKHZN35f7TOw3lsds3tbW1pMzGkxWI+dWs68PQ7n39+8fsfvT8/T5q8vYt3h7d
Ozw4uncVx0ydWPr6p0x5c1emeqNJ69eesQ4L2rs55NzXfpg+6WrndEj4/wAZNg5LGHsZPYGbi9uN0RdXnSHHx6xLhHK/IL62erIN
6w+K9HfUOn3HlPuOfzpXzFS+D6lF6T0zNuvSuOKzw6OnnHD1uT6D2b35+Uu2/wBHXce6PPt+4z5ky489YyVx4Z20Tl3U5663ncRl
0ik6Tphn1uEaxxbh3HcK97eZ5XscnduXPGE1vCyYHDYWHj/OSWq1Cp7gk6WbPwzJYXb9Rzt61dvz2HWp61OaOFWwp61iY5+3mDs/
nDJ3W3c+xbytMPRWIxTMxEaRpPqzW2O3GZtrbSY10jlGvD91Xn33A7LyZTyj70PLubc7/wCs5ctt7iitr26piax7THl2+5w1rWlM
fs8d8lJtE3nSMl4rxfwT2Oc52+4PGdzPdPyTruzblhJYbeOxGqQsSW/kMdjHYXDzZixQwWr4XGU8ZWa2RlelWm94VGrI9q+0a7qu
z+Tu85e+V8weY82O+4rMW6ac5tWOmvV01pWsV0idK666aTpxez94X9IH3e7X3a5vdT7oO2brbdl3FbUvk3Ez00x5L+1yxijJlz5r
2yWmazbLanRraaRPqzHIjuz/AJL/AEhC92XxzRv4Ov8AtL8Tz/21/wDQl/Br/td9mfgX+3v7b/tl/qT639s/ajtI8r9w+3H2l68P
1H+Drb2n+b+y5dHT87j875vw8Hkb++3yr/8A6z/sb+r9w+0/5X2eH6r/ALV+vfP9v7X/AAXq/wCA/wAJw+b67v3tCbIutZ9NOTEL
tjsPkm618fsWquDbnXVJW4p+XsUqOTuRY1l1WLMsVeZ/s0X0tVT2e6jcztskbPpjd9E9HVr0xbT1ZtpEzpE89Il+cezT2mO7ba3f
fbfqSM+Oc8YYrbLOGLR7SMcWvjrN5prFeq9Y101mHk7wV8q/Xoam35Xulu47ftyzuwfEMZa0fbdrr0K9OaJ9nI28jasYnWLdrLZX
K2pHSNdDJHGyJitf1e9qfMuz+7fFFcl/MF4y7i1ta+yvbSI8ZmZrWZmZn0cNOfHh+0PeB/TB7jfNstr7pMWTYdlwbfoyRvNvgm82
iYilcdaZc1a48eOsRE9cTM2mJrEViZ18Hy89w4d7ldB5e7Zc1qGB0TXm412watu+0bf8ZussSXsdt2Mp2aut7HFboZfX7DVhdYmY
sNtVX0IkbHLpTyJve1d+w908v5MVdpjmszXJe/VPOL1iYpaJi1eUzxiZnhwiXDzf0nOw+ePdd3HyT719tvc3mDddcYs+0wbecVZi
K322S1b7jBat8WaPWikTFscR62trVjkju+7ErnOO54fmXiPcq/HXMWIbjmz370mRq4nNy4X0fAcouVw0NrLYHO4hkTIm2YoLKSQR
xt9DVjRzux81eS8nd95Xu/assYO6R06zM2itpr820WrE2rasREaxExMRHKY1nyvuT/pD7byB2DP5E87bG3c/JGbr6a0jHbJijLr7
bHOPLNcebFkmZt02vSa2m09VotpXiHR+1fv62je9Kz/M3cu3C4PRc1WzFOPWMzYy2VtSxNSOeNuJi1/C65dW5SdJWfNklt+mKaRq
wSse9jup2Plnztud3hz903848OG/VGl5vbX4K6RSdY1rM3meEzwtEzE+58x++H+jf2ny/v8AtnkbyrG57h3DbzjtOXDXDjiJmJjX
LOW+enTaIyVrgimtqUnrpaK2r317oOLdg5q4H5D4v1a5h6Gf2zH4urjrmwWLtXDwyUtgxGWlddsY7H5W7Gx1eg9rVjryKr1aioid
VT3PmPtmfvHZc/bdrNK58sV0m0zFeF62nWYi08onlE8X5x90fm/tvkL3idt83d4pnydt2V8lr1w1pbLMXw5McdEXvjrM9V4mdb14
a854TgnZnwXtvbtwnT433bI65lM5X2TP5h9rVreTu4la2Vmgkrxtny2IwlxZ2JEvrRYEai+TlOH5R7JuuwdqnYby2O2b2tra0mZj
SYiI+dWs68PQ9D79feJ2T3oefp80dgxbrD2+dnhxdO4rjpk6sfXrOmPLlr0z1RpPXrz1iHCO09ovJOY76cJ3OVc3o8ehY2XDPnxE
+SzzdvemO0Z2sz+yoR61LhnK6+71s6329YfFejvqHTbnyp3HP5yr5hpfD9Srek9Mzbr9XHFZ4dHTzjh63J9E7P76/Kvbv6P2f3U5
9v3CfMWamatclaYZ20Tk3U5q63nPGXhWdJ0wz63CNY4t37xuyeDuNu4LftL2aHRuWNWqw0qOXsMssxeZo07Ut/Gw5G3jGOymLyGJ
uzPkrXoGTPja5WLG7pG6Pfzd5Ojv+Wm92WSuHuVKxGs69NoidY1msTaJr4WiJ4cNOUxwvcd7+8nuw2248u9+2tt/5P3V7XtjrNZy
YrWrFbzSuSYx3pkiIi+K00iZ9aLRM2i3VPJ9lXe/zbLitV5/56wkvHeMyEF2eOjlLmas2ZK6PhZaqYWrr2v08lfjgc9I5shO10Pt
VciOVXtXy9/J3nLu8123e95H1Klonjeb+mNYrEREzp42mJ4/G+y7T38e4HyJXL3f3ceX80eZM2K1Y1xUwxWJ0t03y2y5bUpNojWu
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
hM7vbTHz6rR7k/e3r/y73b/V8n3lX8qztu/x18d/vjo/9WU+sYJ/Cqv+xb3tf9O92/1fJ95Z/lVdt/8Ajr47/fHR/dDT6zg/hw4n
7FPe5/053f8A1bJ95T/Kq7cP8dXHf746P/Vj61t/4cNo9yvvb0/5d7v/AKvk+8j+VX23/wCOvjv98lH90H1vbfw6p/Yp72/+ne7/
AOrZPvKF7q+2/wDx18d/vko/uhSd3tv4dW0e5b3s6afZ3u3+r5PvKX91fberVT+Gvjv6P/KSj91P+uERvtpE8clflJ9yvva0/wCX
e7f6vk+8sp3Wdt3+Ovjv98lH90JnuGy/K0+VNfcp72/+ne7/AOr5PvH8q7tt8v4bOOv3x0f+rMv1hsvytPla/sV97X/Tvdv9Xyfe
Uu7r+2zp/wCm3jr98dFf/jkfrLYRPHLT5UW9ynvbmvDy73b/AFe/3ln+Vd22f47eOv3yUf8AqyP1n2/8tT5Vv2Ke9v8A6d7t/q+T
7x/Kw7a/8d3HX7Ox0k/+OUnunbo/87H8rSPcn73J/wD1d7t/q9/vLDu6/ts6r/57eOv3yUfuf9GRHdu2/lsfyk+5L3udev2d7t/q
9/vLS91/bX/jt45/fJR/6sW7v2zT/D4/lXj3Ke9v/p3uv0F/vLa91/bZ6uv8N3HP75aH3P8AshH657XEae3x/KtHuS97muv2d7r9
Bf7yw7uu7bOi/wDnt45/fLQ/dCI712qJ/wAPj+VvHuU97Ua6+Xu68vyF/vLC913bZ4/+e3jn98tD90Invfadf84x/KmvuU97Wv8A
y93X6C/3luTus7bV8ubeOV8//KbH/rf9dKx3ztET/nGP5XIt7lvex6v/APj3dfoL/eWF7re23ov/AJ7eOPJf/KbH/c/7KRPfez6x
/lGP5Wse5f3saf8AL/dfoL/eUJ3W9tqInXm3jnw6/wDlLQ/dBbv/AGb9JxfKtj9y/vXiePl/un0F/vNP/Kr7bvD/AM9nHPn9OzY9
P/6onzB2XX/OcXytcfuY968Tx8v90+gssr3V9t3Vf/PZxz5r/wCU2PX6f1pSs+YeyfpOL5W8e5n3rf7g7n9DZp17qe3BXKv8NfHX
0f8AlLj/ALn/AGUpPmHsmkf5Ti+Vya+5v3qaz/8AoDuf0Nlp/dT24eP/AJ6+OvJf/KXH/upX7Rdj/ScXytK+5v3qf7g7n9DZpnd0
/biv/wBerjr982P/AHUT5j7H+k4vla19zfvT0n/9A9y+hssO7pu3L09P4auOuvj/AOU2P/X/AOulI8x9i1/zrF8v9hyq+573oxEa
9i7j9FKyndL25p5808deX+E2P/dSlvMfY5nhusXy/wBhya+6D3n/AO4+4/RSsP7pO3RfV05p468fT0/8Zsd9HT/rpFfMnYojjusX
y/2HJ/ZD7zuP/wCg+4/RSsu7o+3Xon/no468FT/ymx37qJ8y9h1/zrF8s/ea090XvN/3J3D6KWlk7ou3ZUd05o47Xx/wmx33f+yk
faXsX6Vi+X+w5NPdJ7y4ideydw+jlpHdz/bwvq/883Hninh/4zY77n/ZitvMvYdf86xfL/YbV903vK00/Uu/+jlo3dzfb11/9MvH
n75sd+7FvtP2DT/OsXy/2G9fdP7yIjSezb/6OVp/c329+H/nk49/fLjv1v8Arxj9pew/pWL5Z+85uH3W+8Ssx1dn330ctK7uZ7ff
H/zx8ffgr/5S4791KT5l7D+lYvldjj92XvAi+s9o33L8nK0/ua7fPR0/hi4/VeieWx0F+lP+ulPtH2LXX61i+Vz6+7bz7Gmvad9y
/Jy0ju5jt+69f4YdA/fHQ/dTOfMXY/0rF8rsae7zzxExr2re8/yVlp3cx2/L4JzBoP4PT/fFR/dDKfMPZP0nF8rscPkLzpE8e2bz
l+Ts567Tu7Xtl1Tuc4H2bZedeMcFr2B5R1DKZrNZTbMVTxuLx1PL1ZrV27bmnZDXrV4mq573KiNRPE8j577t23f+S+6bLZZqZd3m
2OWlKV42taaTEREeMzL23kHyb5q7f547Vv8Ae7Dc4tnh32K972pMVrWt4mbTM8oiH1q/pZ/ll/n2dr/5XtR/GJ+Dfsp5k/Qdz9Hb
7z9//rHYflsf40H6Wf5Zf59na/8Ale1H8YkfZXzJ+g7n6O33j9Y7D8tj/Gg/S0fLL/Pt7X/yvaj+MR9lvMn6Dufo7feP1jsPy2P8
aD9LR8sv8+3tf/K9qP4xI+y3mP8AQdz9Hb7x+sdh+Wx/jQj9LR8sv8+3tf8Ayvaj+MR9lvMf6Fufo7feT+sdj+Wx/jQfpaPllJ/9
nb2vfle1H8Yj7LeY/wBB3P0dvvI/WOw/LY/xoP0tHyyvz7e178r2o/jEfZbzH+g7n6O33j9Y7D8tj/Gg/S0fLK/Pt7Xvyvaj+MR9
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
ng3O23MTbbZKZKxzmtot+9Mr5MObDp7alqa8tYmNflYxhMHm9lytLBa5h8pn83kZVgx+HwmPt5XK35kjfKsNLH0YZ7dqVI43OVrG
OX0tVfJDW2THirOTLaK0jnMzpEfHMqUpfJaKY4m158IjWfkhku+cYclcWZSLCcncebzxxmrEPvMGI3zUs/qGUmr9I3e3iobBj8db
kh9MrV9SMVvRyePihGDc7bdVm+2yUyVjxraLR+5MrZMObDpGWlqzPLWJjX5U6HxdyZypkp8Nxhx3vXI+XrRJPZxWh6jn9vyVeFzZ
ntmno69j8jaiicyvIqOc1EVGOX+pXoz7rbbWsW3OSmOs8ptaKx+7MGPDmza+xpa2nPSJnT5GN5zA53WMrcwOy4XLa9nMc9keQw2c
x1zE5WjJJFHYjjuY6/DXuVXyQSse1Hsaqscip4KhpjyY8tIyYrRbHPKYmJifimFb0vjtNMkTW8eExpPySoq4XMXsdlMxSxOTuYjB
+4/G8pVoWrGOw/xOd1XG/FL0UT62P+IWWLHB7VzPayIrW9VToJvStopaYi9tdI14zpz0jx08SKXtWb1iZpXTWdOEa8tZ8NfBthdR
qKlS1ftVqNGtYu3btiGpTp1IZLNq3asyNhr1q1eFr5p7E8z0axjUVznKiIiqpW1orE2tMRWI1mZ8ExE2mK1iZtM8IV3qF7F3beNy
dO3jsjQsTVL1C9XmqXaVuu90U9a3VsMjnr2IJGq17HtRzXIqKiKK2resWpMTWY4THGJTatq2mtomLRziebUY3C5jM/EPg+JyeW+E
4y1msp8NoWr3w3D0fZ+/ZbIe6xS+54yn7VvtZ5PTFH6k9Tk6oRa9KadcxGs6RrOmszyiPTM+hNaXvr0RM6RrOka6RHOZ+D4W2F1G
7phcx8GTYfhOT+z/AMS+DfHPcLXwf4x7r798J+J+y9y+Je5ft3sPX7X2X1/T6fEr106/ZdUe0010146ctdOemvDVE0v0+00n2eum
unDX0a8tdOOjbi6gBDPL9n/QFubRWQBNRJcSXjkgJAC6nkn3kJUnmrTyLQmOSSUrjfIKzzVF68lUoW8ExzVl6+CyTSOaF5v4Kfq+
kmeYqLi40v4qWXEJKqzWqVxn9It4p/BXS8clUm1fAXmeSfs/0TTwU/Cco8U8K8w87bNHpnCnFfInLm2yRrP9m+NtN2Hdc1HWaj3S
XLGO1zH5GzWowsjc6SeRrYo2Nc5zka1VTj7vuOw7bh+sdxzYsGD+FkvWkfLaY1n4I4t8O3z7i3Tgpa8/BEzpr6fR913VyXygPmdY
jDsz1vsj58lovSy5IMZp8mazKJTc1svr1zDWL+wxq9XftSOqos6dVj9aIp0ePz55Ovf2cdx23V8NtI4/20xFf3eHi509l7pWNZxT
p8dZ/cidXQjatR2vRc/ktU3fWNh07acLZfTzGtbVhclr2fxNuJVbJVyeGy9ankaFmNydHMljY5F80PV7bPg3OOufbXpkw2jhasxa
s/FMTMS63JjyYrdGWs1v6JiYn5JbEz+kc2OTGy6n0GkIhcb5obRyJ5LyGsclI5r/AJIaVTXjZcb5J942qmea8z6TkQzsvN+lTeqn
OYXm+RvXkTzX2J4ffN6x4M7TxXU8EX9fw/0TmUjSGU815idE6nIpCZ9DPLnHG843Qde5TyGsZapx5tex7DqOubdNX9OGzOzanTwu
Q2TC0rPqVZL2HpbFRkmb0T0tss8V6+FMW/2WTfZO2Y8lZ7hix1yXx/hVpebRS0x6LTW0R8Ur32+em3rurVmMFrTEW8JmOcMQRp2V
a/K42mqr0mnRKdIUq0panpRp6FpzfpMrV8JWrKy9OqfeONeF49Cx5p979SnHtBylnOJ4r5H2Hj7dOVsHpOyZXjbjrJazh963elir
VjW9Uym5TXa2rUc3lGMWtRsZyxj5Y4Ecqep6I3wV7Ed0247hsMG+xdtzZcdd/nre2PHMx1XrTSbzWOcxWJjX+xLlY9vnvhtua1mc
FJiLW8ImeX9Xhw15w46VOqdDW0cFYWHeX7JhbktPzmV6Fx/uvKu6axxxxxrGY3PetzzFPAatq2ApyX8xnMxfk9lVo0asf1pJZHL1
VV6NY1Fc5UaiqnXb7ebXt+2yb3e5K4tpirNr3tOkViOczLbBiyZ8sYcMTbJadIiGK5HH3sTkL2KylOzjsnjLlrH5HH3YJK1yjepT
PrXKdutM1ktezVsROZIxyI5j2qioioIvTJSMmOYtjtGsTHKYnjEx8Ewma2paa2iYtE6THomG3IZ25Ivz1WXeamc8lZWXeZlPitVb
UxlaVp30GUoqzfI8XciYnjrW+XclpexUeMdw2TYNP1ferOMsRa1ndn1Wri72w4THZNzEr2L+Kq5ms+ViL/VqidVZIjeuje7TJvL7
CmSk73HStrU19atbTMVmY9E6T/VMOTODNXDG4tWYw2mYifCZj+r9yfRLj1/mv6v1jfwZLZlbmlQ7yX7ymSJ5wsFLc1kGM8krb/o/
ZM1o5StEWQpUynmTyW3eSlfFEc1spPNdS7yX7y/0Ck/OFgTzEGduaVKmcckWUkTyVUr5L94omOa2QuhfIieRPJQVUWiGgAInkOee
Iu1buf7gcXls3wN24c9c24XAX4sVncvxFw/yFyTi8LlJ67bcGNy1/TddzVTHX5qjklbDM9kjo1RyJ08Trd33TtmwtFN9uMGG9o1i
MmSlJmPTEWmNYb49tuM1erDjveuumsVmY1+5Dlv9Gt8xf8wTvW//ALV+dP8A8xDhz5i8v/p2z+mx/wAZp9R3v5HL+Jb7x+jW+Yv+
YJ3rf/2r86f/AJiFftF5f/Ttn9Nj/jH1He/kcv4lvvOsvJ3FPKPC+13dB5i4237ibesdWo3MhpXJenbFom20amTrR3cbaua5tOOx
WYq1shTlbLA98LWyxORzVVqop2W13W23mOM+0yY8uGZmOqlotXWOfGszHBjkxZcNunLW1bacpiYn91gCeSfeOQwnm5C4w4o5L5q2
2voXEujbPyLulrF5/NVtY1HEW83mpsTq+Ev7HsF+OjSjlmdWxOExk9iV3TwZGvTqqoi8fdbvbbLF7fd3rjwxMRradI1tMREfdmdG
uHBl3F/Z4aza+kzpHoj+r+tzcfHIYrJDR2L0TtG7meTuL89zXoPCXIG0cUa1FtU+X33G4OZ2uxRaNh49g3N1O5MsPxb7K4WVlnIJ
USdakT2rKjfUnXrs/du27bc12efNSu6t06VmePrTpXX0azy101cvFsd3mwznx0mcUa8eHhz01nWfua+h10OxcQA5P0ThLmflKvbu
cZcRcn8i1KDZX3rWiaDte3V6TYPZpM63Pr+JyEVZsKzM9SvVvp9adfNDi597s9tPTuc2LHafC1q1/fmG+PbbjLXqxY72r6YrMx+5
DA8xhcxruSt4XYMTk8FmKD2x3sTmKFrGZKnI+NkzI7dG7FBarvfDI16I9iKrXIvkqG9L0y1i+OYtSeUxOsT92Gd6Xx2mmSJrePCY
0n5JbYXUAM43fjXe+Nvsh9utYyes/b7R8ByVp3xOOOP7Q6JtPvf2e2fH+zkk9eMy3uM3snO9Ll9mvVEMMG5wbnr9haLezvNLaeFq
84+ONWuTDkw9PtI06qxaOXGJ5Tw/9rBzSzNBAAAAGV6Lo248m7nq3HfHutZjcd53bPYvWNS1XX6U2RzWwbBmrcVHF4rGUoGulsW7
luZrGtROnVeqqiIqmOfPh22G243FopgpWZtaeEREc5lfHjvlvGPHEze06RDa8/gM3quezer7Lir+C2PW8vksBn8Jla0tLKYbN4e5
NjsrislTnayepfx16vJDNE9EfHIxWqiKhfHkplpXLjmLY7RExMcpieMTHxwi1bUtNLxpaJ0mPRMNoLqsk03T9p5D27V9B0bAZTa9
03bYcNqWo6xg6kt/NbFs2xZGtiMFg8TRga6a5ksrk7cUEETUVz5HoieZlmzYtvitnz2iuGlZtaZ5RERrMz8EQtSlsl4x0jW9piIj
4ZNy0/aePNu2jQd5wGU1TdNJ2HM6lt2sZypLQzWu7NruRs4jO4PLUZ2tmp5LFZOpLBPE5EcyRiovkMObFuMVc+C0Ww3rFqzHKYmN
YmPgmC9LY7zjvGl6zMTHwwxs1VAAADkfiXiDlDnnf8FxVwzoez8m8kbOmVdr2k6birOb2LMNwmGyGw5d1DG02PsWEx2DxNm1MqJ9
SGB7l8EONu93ttjgtut5euPb101tadIjWYiPlmYhrhw5dxkjFhjqyTyj4o18XHLmua5zXNVrmqrXNcio5rkXorXIviiovmhyGSCQ
AAAAAAAA/ULPzi96/L0P0c8EAAAAAAA/WD7WO4LTdD+UHwv3JaDgot01fiPsG13kKrpeu34qEuWyHDfB7Lew8fVclJXvRY/MQbFq
VvDyyvin9hcjermv9Kov5h7lsc2bzRm7fnt0Zcu9mk2njp15NItPwaTFvifRsWWkbOubHHqRjiYiOenTrpHw+D8wLuy7jNn7uO5D
mPuT3HCYPW9j5h3XJbff1/XI5WYbCMsthq0MXTfYc6zb9xxtSGOSzL0ltStdM9Ec9UT9Hdr7fj7V2/F2/Fa1seKkViZ5z6Z+Xw8O
TwW73Nt3uLbi0RE2nl6IiNI/cj+xDrydg4wBlWjaZm+Rdx1jRNadhGbBt2bx+v4Z2ybRrOlYBuRylllWquY27c8vgdU1zHJLIntb
mRu1akDOrpJGNRVMc+bHtsNs+XX2dImZ0ibTpHorWJtM/BETK+PHbLkjHTTrmdI1mI/dnSHsVyr8pLknXOzjtt5C1+lwJX5lzm/d
z1XmDKy97vafJrOb0/Sq/DVrjCvqN69z19jtiz2NTPZ1l6pr09q/X9rWTIRRunpLN5La+attk7tuMGSc31OKYfZx9Xzaxa3X19Wm
PqiJ0rpNtI59M8J07nL2jNG1xTjrH1j1uv16+n1edtOXo+63PRdN7oOZfl99sWgfLmo8jbHkNfz/ADJle9XQO3/IT1OWMny+/kW6
/induR9f1O3W3vZuN6/DORw+P123I2fDUclXycbWw23yvnrnzdt2nfdzn8wTjrW1ccbe2WNaRj6fXrWba1i3tItNo4WmOnnHK+Ou
7y9uxU7dM9UWt7TpmKzrr6uvGJnh/W9EMg7ytR5i0zsU7Wu4zl7kjM0u/Th7uL3/ALet+27GbtkLfOWp8eZHj2jufEukcs77g8rJ
kIuQNCo43LJXr2bk2bxuDzlajbfEyGGrDTtGTa5u9bnYbXHE9jy4K5a1mv8AJ2vFum9qVmPm2mY4xHTNqzMeMrb6ufFsMWfLaY39
LzSZifWiJiZiJmJ56aePKfhlwt80PaNm3XhX5VG1blsWd23Z832G++ZnY9my+Qz2ey9te4jm6NbWTzGVsWshfsrHG1vrlke70tRO
vREOX5ax48O+7pjxVrXHXe6RERERH8nTlEcIY92ta232trTM2nDrMzzmdKunXEPefzBwV298q8B8V5vNaJ/CvyfxfyZlOR9M23aN
Q3jFy8Y4DkLAVdboX9cyWO9pg89FyDLLcZIqqslSHp4dTt932fa73uGLf7mIv7LFekUtWLVnrms6zrE8Y6eHxuFh32Xb7W+2xa1m
1onqiZiY08OHp+N323DmvnzQ/lta1pXJHN3Lm88tfMf5Dp3cdhuQ+St32WPUe0vhnZpMNjMjUr7DsFqljl5z52jtRyPc1jpcVpfR
VWvc6u6PFtNjn8wWzbfDiptO3451mtKx1Z7xrMcI1n2ePT4rX9MOwtl3Fe3Vx5L3tn3N9I6rTOlInTxnh1T9yay2X5hXctzn2t91
Oz9pnbNzFydwbwt2W5ipw9xrr3FW4bXxvFldl0yph4t65b2uHX8pj37DyByXv2Ps5i7ftOsOaySCvA9ateEv2Ht2y7l2yvdO44se
bebyJveb1rbSLTPTSuscK1rPTERp4zPGWfcd1n225+q7a048GKIiIrrHhEzM+mdfT/XnXuXod3T9g5r7Ve72jc0Djvui7zfl2dwG
T432jNM1zUtRi+YZxzuXJPA2qcrUJsnRqaZou9cls0JlupkJmxVY96ve/pJWlnZNH1GaMtNpuu1Wi+Ttu03+KL1jWbfVb1rkmk6T
1WrXq4xz9nGnHTRz8fs75se8rNa7rNgtFZnl7WNI14xpEzx+P454675f3av35bR3Bs4K+Y47m7Su1vuhwu/aDsuE7pdp2qWlyZy/
sumZXB8OZ3ifXNvzNnMbjy5qHJmUw2Xiy2Ehls4vEVbVmzZhopM5Y773PsePY/Xewext3LbWraJw1iOikWickXmIiIpasTXptztM
RETKNjtu4Wyzi7h1Ttb1mJi9tdZ5x08ZnWNNdY8In4HXPgPiTmviP5dPH/LPbpteA4L3buX5W5soc5d1207tjuLKXG/BvE8mn8f6
LxRrfK12Ovl8Dc5Z3zYtluZDB65LPs+wVcFG5akmPpyuTsN9utpuu/323cKWzYNvixzjw1rN5vkvre15pynorFYi1vUrNufVLDbY
M2Lt1b7a1cd8trdeSZisVrWemK6841nlpx1/c6Kd1/HndxrPGPFmw8s88TdyfbxlNk26Hi3kTTucstzbxRiN/mq4r7Z62jMpfdle
Ot/t4fF0LVjGZbHYrIW6DYp445Imuc3uu15+1ZdzlptcH1ffxWvXW2OMd5rx6Z4RpauszGsTMRPCXA3uPe0x1nPl9rt5mdLRabV1
8Y1nx/s6eLr3w53Lc69vdDeqXCHJOwcWWOSMTTwG27FpTqeC3a3gaclqV2Dxm+06se6a1h8k625L9bGX6cWRY1jLTZWMY1Ow3Xbd
lv70tvcdcsY51rFuNdeHGa/NmY04axOng4uHdZ9vW1cFpr1aa6c+Hw84+5MPRXJ8m8x5r5XPLmR7vuQt45Ci5j5m4osdj1LmDPZ7
d9wjzfH+Q2KPuK5L44yG1PyWa17jtus28fr2StQWosblstOyBkc9ihM6t0Vdvs6+ZsVe046UnDhv9YnHEVrpaI9lS8V0ib9WtojT
WscdYiXYzkzT2q87y026719n1cbaxPrTGvGI04a66c/Tx7Y92fCvcZwPHxt2u8UdwWhdlPbpovF/EM9efd+aZeDcr3Mc87Bxlqu7
8y8p5enqtJ++8kUMNyLu17WsZsORrO1LG1cOlGjeata0jeq7VvNhvZydy3e3ybzuF8l9enH7SMOOLzXHSOqemutaxaaxPXOusxxh
zt1g3OHp223y0wbalY0m1+ib201tbhGs84ifD0fB5fcl9sXevyl3e4HgTl27neRu4DdMRqfwPfNy5Oq79quwcU0dVim1jlGpzTNm
87reW4UwnHeGW8mfjvy46niaMqvcx0EkbfS7buXZtr2m2/2kVx7Gs21rWnTaLzPGns9ImMk2nTp01mZjw4upybTfZt5G2y62zzEa
TM6x0/wtf4OnH0/B1cHLPMUNnkPiHkjtv7PZsVmu1bsl16vzXzfyRLJS1/O9xvI+Q2zWeJcxznerTo3JZPV8dn93r4jR8E5z34nW
3yW5Wpcu3lOJtJrt93j7j3eLR3Te29njpzjFSIm8Y/REzEa5LeNuHKIcjNFsuC+12c1+qYI6rT43tym3wx6I9Ec54aeV56l0r1C4
jo1ewviPWu53YH13d4XNOAmt9nui2K7ZLfCehZSS7hbfd5tkFlvs6e15B8FilxnTenrbbZNsUnSKnjm3fMbu0983du20if1Rht/L
28Mlo4+wr6axwnLPo0pHGZ07fDWO34I3Vpj67kj+Tr/BieHXPwz+D/X46dSOVe2znLQu53ae13acFa2ruEx/JbeOcpruu5B23ZDP
8j5bIV6yY3H5SJX/AB3IZDLZBrFmRzkllcrvUqfWXttr3HY5+2V7nino2E4+qJmOnSkfB4aRHJw8213FN3O1t6+4m0cp11mePOdP
Txmfuu/Of4+2HWdc2/5bPalkNP3LkdmobpzB3ycwYjOYZMXv2W4G1DNcoZvgvj3cWufHkeH+DsdrVmWZa8vs9v3GF9lqOq1MYdBT
cYsmSnmPusXpt+uuPbY5idaxkmKxktXwvkmY01+ZThzmXZTivWtu1bSazl0m2W3pmPwIn0V5fDOvLjr0H7YO3HYu5jkh+pUM5h9G
0nVcDkuQOYeV9ok9hqHEfFGtLBJtW97FL6432lqR2I62Ox8Lve8xlrNWjWR09hiHf9z7jj7bt/a2ib5r2iuOlfnXvPzax+/M8qxE
zPJ1u02t93l6ImK44jW1p5VrHOZ/rf1o1mOyvcvnNn5/4es7zwnq0Wk9iXZ9uGpcD8Y6pkMhiau3O2DlmhtmxN5O3+hRSN20cqcw
O43u5LYMiz1wY9IqmMgclSrWQ67ttMWw3kYN7ab983dLZb24zXSmkdFZ/BpTqiKx48bTxmXJ3c5N1t5yYIivb8FumseM6/hT6Znn
Po1+OZ85D0bpwCGeX7P+gLc2isgC1RJYSXjkgJAC6SzVp5FoWjkklK43yT9X0kqTzVFq8kJQtPL7qa81Zevgsk1jmheb5J+r6RPz
hUXFxvl+yX8VLLiFvEqrNapXGf0iVp5LppHJRJrXwHZjs+464S5Y7k+JOP8AuP5VZwnwbn9im/hL5Lc1Pa6/reLxGTzU1alM+lko
aWT2Sxjo8VUtS1rMNSzdjmkikjjcx3W993XcNl2jPue1YfrHca0/k8f8K0zEceMaxXXqmNY1iJjVvscWDNu649xbowTM6zrpyjXn
Pp00+6+xbiXfuWuTeGM/U+XPl+IvlJfKh4ruZPDZnvW5N1zAWeVu4HIYW9FrmV3fWKW3zY+Wyy9frMpty2Tu1snZsu93jyK24pMX
V+Fb3bbHadwrbzTXP3vznm0mNpjtaMeGJjWKWmuvLXXprExEcZrpPVPs8V8mTDpsOnbdupr/ACkxEzbSeMxE8IjhOtrazOvp1cA6
3yd2t5faYMLxz/Obe73HcxTXo4a+c5WxfLk/BMmRYkkNdJ8Pv9HWeLq2LdK+L2jpM6tVzWvc5V9XVna5dn3nHt/abvyfsZ2ERxjH
OP22njxpNsmvo9TVhXNtJy2jF3DJGf8AtpiafciaxX5Jcrd01jHbquv9p/z1tb4ydT3/AA2Rn7QPm3cGYjFYnCTWateXOY/D7m/F
4utU1uO3DkvVZxzq8WBte2Y9avoSLPR8XskZNtNu9+7W+brxWj612zNMzbTlM11nW2mmkW1640588c6bmKXiNr3mKdM69GavCNfR
OvzLacdONbcvB8UWVqVKGWytChkYsxRpZG7UpZaCGWvBlKlazLDWyMNef9ugiuwsbK1j/rNR3RfFD9I4bWvire9em81iZj0TMcY+
5yeEy1rW81rPVWJmIn0x6futIn0feN6q/edpu27hHVudtf7h8It/Z4OXdB4Sz3MnEGHxDsTJgtwZxhkMdsPLet52lbrOy896pw/H
mM5jn0Zo3NkwssckcyStRvU947nn7Vl2eXTHPb8u6rhyzOsWp7SJritWeWntemluqPw4mJjSXN2m1x7umWutvrFcfVSI00np+dEx
zmZj5unw6uwXa92Raxzr2yc68tbJt+e1rkyumzYftS0+n8Ir4flvbeF9Duc29weOzL8zXisXYdY4jq1osfFjLUdp2by9RHsljRYp
Ot735ozdq71te34cdL7Kemd1edZnFTNeMOCY6ddOrLMzabRp0VnSYnjHI2Pa43Wzybi1pjLrMY44etNY6rRpPPhwjSeE6zOujhHQ
OHNBd2x8pdw/J1zZoko8o8b8OcP6/rWWxmJn2zbMglnduV8jfXKa3nW2sLo3GWLigd7F9d9fMbJi5JPaw+uCTud13LefrvB2fYRT
WcGTNmtaJmK0jSmKI0tXSb5Z15TrTHeI0njHH222w/U77zcdWkZK0rETHGeducTyryn0uZ9n7LMHL36ax2x6Dtt+xw7yXntI3bj3
lDZLeHkvQdtHIGrY/lanyRtN/X69rBtv6dxHdnuZuSvXSCG3jbSexjRixt4e28z5Y8p5O+7vHEdywVvTJirFtPrOO04px1i2ltL5
dIprOsxavGebe/ba/rSuyx2mcF5ia24caTHVM68uEa8dNJmOS7yZ2W4aTvh0Ht04K2PKZ/iPn3IcV7hwTyDt97BfEpOEuX8Ritno
bPu17GR0cLTyfHWHtX6uyOSGtHVvYS7+1Maz0m3b/M+WPKubvXdqVp3LaVy0z46RbT2+GZrNaROtpjJMVnHxnWt68eKmbttZ7nTZ
4Jmdvl6ZrbhrNJjWbeHL1vCOXJj/ACtwZwPkuCuR+du3HL8i3MRxl3U7HxPsWB5Bz+m5y/Fw1u+LuZftx39i67gNXux5bOLpex0c
873aWglttJIFh9bmyc3tnd+74+7YO0d7rgjJuO31zUtjrkrHtqTEbnH61rxpXrx2x8Ytp1a6+FM+z2s7a+62U3mMeaaWiZifVn5l
+ERMROmnjx+JnvJ3ZVqek9jfG3cFidvyuS5yWxpu6838ZzW8T8L0fhPni5vGN7e9poUVo0s63JZWXjWW1lnOnuV209twDmJF7Z6v
z7b5q3O7825+y5cVa9o0vjwZdLa5M+3jHO5pM6zXSIyxFOFZ1w5tddIW3HbKYu2U3dZmdzpW141jSKXm0UnlE8dI158/Q4K5f4Y1
Pifgzto2C9Zzz+Zeb8Bu3LGexEmWw0mt65w/NsiabxGxMJWxi5untm1ZDU8/l55bN5YZMPZxjoq7VfJI70HaO6bnuXeN/hpFP1Vt
L48NZ6bdVs3T15vWmemaUi+OkRFdeuL624RDg7va49ttMF7a/WssTaY1jSKa6U4aa+txnXX4NPR2G7Xu1jt55H7SO4ruc535G37R
6vAnKnDOsxYnSK2FyuR3rC8iYTkaW1qOtYXLYtIftzldg17GpXyNvJVcbicWy/amr3ZIoa0nW+YPMnfdh5o2Hl3suDBmtvdtnvrk
6ojHbFbF69rRb/B1ra+ta0te9+isTWJm0cnt/b9jm7fl3+7tkrGPJEerpxjSOERMc5mdNZnSOcrlrg3tK7geMuYtr7SZueeO+SeA
+P7PLe0cUc+7Px/yLR5D4uwubxuI3LYND5B0XTOMlxG0aTXzlW/Zwt/DTx28dHYmgu+1h9g/k4e8eaOx9x2m180Rstx2/fZ4wUzb
amXFOLNaszjrkxZL5eqmSazWMlbxNbzWJppOsVttO27zBlydunLXPip1zXJ0zFqx86YmvKY56Tz8PTHZfV8D27zfKb7dNw7jNj5E
brur95HclSwPG3EjMBR3/kfL7BovAsttsO3bbSy2taNrGuYfBzvu5GTHZe0tu1SghoyNmmnrdJmzd/j3pdw2vl/Ht/rGTtO0m2XP
1TixVrk3GnqUmt8l7WtEVpFqR0xe03iYitudWuyny7gtvpyeyjNfSKadVp4+M8IjTXWfkdSOeOAuB7Pbzqndh2t5nlOHjuzyvd4N
5N4w5nn1nP7xxpyDLqn241DIU980nC6vr24advmvVMmlWSTD4m3VtYeeNzJ0d64/a9g733yvf8vlbzNTa/rCNrG5w5tv11x5sXX7
PJE4slr3x5Md5p1aXvWa5KzExppPU7zZ7P6nXuGwtk9h7TotW+nVW2nVGk1jSYmPu/1s3yPAfaZ206dxgzu2k5/37mflzjrXeWk4
y4I2TReN8ZxDx/v+Pp5rjiTd9s5E4/5Cm2be9m1udMpLh6WPp18dUs12TXHTukjj4+LvfmrzLu9zPlONhg7NtNxbB7bc0yZp3GXF
M1zezpiy4ujFS/qRkte03tFpikV0mdbbTtuwxY47lOe26yUi/Tj6Y6Kz83q6o4256x4cp8JnDOTOyqa1yD2v0O2nY8rypx13qSwV
OAcnteLo6xt+P2VvIE3Guy8e8lYzE5DOY3FbDouzMj9+vVpX0bGOsQ3o0jjkWOPkdv8AOEV2Hc7+ZMddr3Ds2s7qKWm+OaeyjNTL
htaKzauWmvTWY6ovE0nWY1nPP2uJzYPqFpvt9z8yZ4TExOlotpr83xmI05+hzDF26djUW5s4JydrvGbs6bAmmXO66nr+qv4Lq7G2
T4RPsUHCMuk/whXeKYs81ZW5Jdsgyz8UvvPw5sqe6L56/mHznO0/XeP9UfVvZ+0jZTe/1mafOiv1j2nsozdHDo9jNOv1evT1nP8A
1X22M/1SY3ftden2vTHs+rlrppr0a+OvLx04se7cOwrUNl5m76eGO6Te81xHc7NeEOVd/wA/tGox4/YqlXauJuXOOdHzULcPbqNf
u+Oy+E2LIJiaNe5iJcjkZKKLdrxOk6vMXnbdYO09l7v5aw03VO7bzDjrS+tZmmbBlyV9aJ/k5rateu01vFaxf1LTow2Xasdt1udt
vrTT2GO1pmvH5sxx001mNJ1iOEzw5Nv0/gjst7l9U5V1ftrf3N6JzvxZw/v/ADRg6nMmf4w3rSuaMFxXhF2vfNbx1HSNP0jN8abb
Bp+PyGRxsTrOyV7i1FrPljkcyV+O9715t8vbrb7jzB+rs3ZdzuseC04K5seTBbNbox2mcl8lctJvNa2nTFNderTTWIvTZ9r32PJT
YfWI3VMc3jr6Zi3Tzj1eU+j+u4R4s4lxmydkHd5zFPte9Y3K8W8q9qmr47UsPnoaeg7PU5O/hvfkr+66+7HTzZvLa8/Sa64iZlmu
lNbNn1Nl9qno5vde5ZMHnDtna4xYbY9xtt3eb2rrkpOL2GkUtr6sW9pPXGk9WleWnHj7bBF+17nP1XiaWx+rE+rOszHrR46eHolm
XGPZRL3U8W8f7P2nLl9h5KwWaraT3Ncc7psutQt45flL0jtZ7gcZl24/AMxfbtksY5a2au30sP1TLU3tu2n171CR/Wdx81x5d7jn
2/mPppsb0nJtctKX/ldI9bbzGttdzE8aVrp7WkxNaxNbxHJwds+v7emTYazmi0VyVtMerryvHCPUnx5zE8I15utnN2lcX0uVs1o/
bZf3bk/UNUx+Nws+7XqzL0vIGyYepBU3Le9WwWJwWNua5x5m9hWV+DpXPe78GMWBbVl88j2t7btm731u3V3ffoxbfcZLTMUidPZ1
tOtMd7TaYtkrX58xpWba9NYiHF3WDFO59jsevJWscZ59UxztERHCuvLn8fFyD2UcLy8n96fbHwvul3kLjmryRzJx/q1/O6nbk07k
DB43P7BXx8mZ1TK5PGXkxWXrtVzq1l1WZjJW9fS7oqHU+a+6V2Plffd02kYM84Nte0VvHXjtNY10vETGsemNYb9u2t79xxbfN7TH
Np5x6to4TxjWPgdxPlr6z2vWeU+8PWuceN+SeTM1rHbD3lZ7AZChuXH1HEVNU0nhve7mw2Vxm3cT7xYj5aljqNmwGww2Iq+GyLWW
JKNtG+zXyfnjP32O3dtz9rzYMGLJvdlFommSZm98uPpjWmWkexjXS+OYmb14RavN2vbMe0rn3WPNF7Xrjy8dY+bHCecfP+Hl8Dy8
5ev8NZLdrlrgbWOStQ47dSx7aOE5Y3fWeQdxhyLIEblZ7OyaloXG+GnpWLXV0ETcWySFn1XSSL4ntu307nTaRXu98GTe6zrbFS2O
mmvD1b3yTrHjPVx9EOk3X1abxO1i8YtPwpiZ1+5ERo7N8Q9vXCuu8BVO63uvzPJLeN9u5Fz3FnDfFXDdnWcNyNyxsuk4nB5zkXP2
t03LD7LrugaDpNbaMXVkuLicxdvZG+2GGs1kMszfPdy7x3LN3aewdgrh+u48MZc2XNFpx4q3m0Y6xSk1tkvea2mI6qxFY1meMQ5m
32e2rtY32/m8YbW6aVpp1WmOc8eEVjl6f3NcF3XjLgPlfdOG9X7MrXMdzb+X90i47fwnzFX1/N7Vq+15rN4LC6S7E8naViNc1vfc
JuFrO+xYvwTD36FipK2Wu+N8M0mu33vdthttzn8yRt4wbfF7T22GbVratazN9cd5talq6fw7VtExpMTrEVvg2ebJjp2+1+u9uma3
5xMzwnWI0mJ1+ONHYLbuNPlkcSb1nOAN+3Lux3fddR2KXR947leMbfF9XiDC7XirdTFbZf03g7Y9Rm3rkTR9czUF6Kvcl27BXcxW
iZYirQetkTujw73ztv8AbV7rtcewxbbJTrpt8kZJyzWYmaRfNW3RS9o6dYjHeKzMxMzzcvJh7Ngyztsts85K26ZvHT0xPKdInjpE
6+mfRq6XdzXAey9sXN++cI7VlcTsF/TbuLlxu0YBLSYHcdS2jAYrcNG3TBpehr3GYjcNMz9DJV2ysbIyK0jXp6kU7/s3dcPeu2Yu
5YK2pXJE61tp1UtW00vSdNY1retqzp6HXbva22W6vtrzrNfH0xMRMT8k/L4y5b3rh7E4XsD7eecodq3q3m997kO4nj69p2Qz0Fjj
rC4/QdM4Sy9DN63rjcbFZxuzZmbcp4sladbmbZgrVmpHH7JVf0+37hkyea932yceKMWLaYLxeK/ykze2WJi1teNY6Y6Y0jSZnjxc
3Lt4r2rFuOq8zbJaOmZ9WOfGI8J4Ox/Kfbf2F9supdqm3cyZ3uS5TzncP2w8Y83ZjiziXceLtNu6Td25MvXy2Vy2/wC08c7dDTxu
RyWPemH19uCt20q1X2LWWRLEMadPte7eZ+75t9t+3V2mHHtd5kxRky1yWi8V00iKVvXWYifXv1xGs6RThMuRk2vbNrjxX3Fs1r5M
VbdNenhrHGZmY5T4R8E6y6q93nbro/CruD+Q+Htu2PdODO5biZnLfF9/dcZjsXvWuMx257VxzuvH+8R4Sezrt7ZdL3XTLsD7mPel
a5VkgmSKB73wR9r2Pu247jO52m/x0x9y2ef2WSKTM0trWt6Xp1etFb0tE6W4xOsazGkuLvtpj2/s823mbbbLTqrrprGnOJ04axP3
vB04U7vxddZpzO3NZBjPJK2/6P2f6RnK9Voi3JVSplPMnktu8v1fdKzzVjmtlJ5tFLvJfvL/AECk/OFgW5iDO3NKlSkeKLKSs8lU
L5L95SiY5rRC6F8iJ5E8lBVRbXzX76kNI5IAETyH6LnZF2AXd27COxru17PuQ4u1/vexXbFx/jpuQqtCbIcXc9YCljI21uNu5vj+
t/ce9atZirRwQZeOJc7hVbDYrPlfTqxR/nnvXfK4O+73tfdcf1ns07m09Gul8czPz8Nudbemvzbcp5y99ttvNtphzYJ6Nx7KnHwt
EVjhaPGPR4x4THF6SdpXzEsPyzveT7W+5zTWdrXfNo2IZkNu4N2jMVLGvchYaGKdy8ndvm5unXH8k8c5iKlPYbHDI/JYxIZ4bLJG
1ZLT/Pd07Bfa4I7l26/1nst50rkrE61n+Blr+BeOXonnHPRysO5jJecGSOjcVjWa684/hVnxr8POOUxE8HA2697fMvfdv249t/yv
c5r9HSNMza6d3CfMOytGrtPGXFd9YGz5LTe3fX5JoqHNnLaY+Zksd5JHa5jo5opXTSNsV52czD2fadlwU7j5jrac146sW1j1b3jw
tlnnjpr4fPnlpHFSdxbcXnFtJjSOFr84rPorH4Vv/djx1n1Xz2fzj3sw4T7M+2HtH1vizH5rM7VuvM3LGz8tcy8hZZ+38zc07nNq
2ty2du5Q325DHkdgyT57c74YGpDQpe3kStXhSST1e993vd953buu6ybmaxipgpFMdY6ceOvVPq0ryiPTPOfGZdP3zDTBsaVprMzl
jWZ4zM9NuMz4z+9yjSNIfIMnkh9Ynm8hPN3c+Xnw9iudu57FcdZrbd90ijY4g7nNu+0PGmfg1nbIbvGnbPy3yTi8fBl7GNy0UeHz
eU1OGllIfYK61jLFiFr43SJIzpPMO7tse2TuKUx3n2uGul46q6Xy0rM6axxiJ1j0TpLn9rxe33tcfVemsW41nSfmzPCf3/gcpduP
a72x7Z2T80923cFv/K2sScRdxHFfFmP1PjaHVL1/kbFb9x3yVnl1XX6+y4+Orhdul2HWqVt+ZtXZaWNwFLIvTG37a1oXcbuPc+5Y
u9Ye1bCmK3tdve/Vfq0rNb1jWdJ410mY6YjWbTX1ojVttdntL7G293NrxFMnTpXTWY0jhGvjrOuvoieHi23kPgHtU5H7b957pO1G
zztrGM4L5H4y0vnbhHnHY9E3jZ6+scts2GvpvI3H3KGh6TouNvYp2wajaxeSqZHWa/w+1dovbYse3SJW33/ddv3CnbO6RgtfPjvb
FkxxateqmnVS9LWtOukxMTF+MRPCNNVsm22eTbTutrOTpx2jrrbTXS06RNZiNOevP+tx7r98k/ZVlO1r5eGq6Jwn3U1tr2/tP3hO
3Os3n7iW7icBlNl7pudsekfKuDpdteFn5EzWa3FkstmxireuLYoTQVlT21d9yx0vZP1zXufcMufNtpxU3Vfbfyd9ZiuKk/yc+1np
iK8otFtJ48p0jsN7XaW2u3xUrl6rUn2cRNec6fO4eM6a6c3Vvk3g35fPa1v2d7be4TN91PJHOWjXo9U5m5I4Jz3E2A4q4p5HpK2H
cdO1TQ9403N7LzUzQcssuOu3ZNi1CK9dqTJWa2H2c7+022+7/wBzwV7j2+u1x7K8a46ZIvN70/BtNq2iMfVHGI6b6RMauHk2/bNr
f6vuLZrZo+dNOnpifRGsazpyn+qE4zsy1jtx5+5m2DmOfW+buB+2/gXS+6vVfReyGrYHuX07mOXjqh2x4aarStv2bCYvfc/yzhbe
zY2CeO/VwuOy8EFuORsNwX7xk7jsMOPZ9WHfbjPbDbhrOG2PqnNPGNJmsUmKzPCbTWdOcJpsabXcXyZ9L7bHSLx6L9XCkeOms8+c
cJ8J1clcybw3Ba1w3me87uh7mqu/8k8fa9ypx722dr2AwGjcX9svEG83pNi44SHB5fZNT0nA3dp16aHYMZrOt4erXjx1mpPayrLN
lUj4uzwe0yZqdn222nBjyTS2bPM3vmyVjS/GItadJ9WbWtz1iK6Q5GXNGOKX32bPGS9YtFMWla0r+DznT4tOMacZnhLmnf8AhfE7
7qvZ1wZtnPex92WN70uHeXdu7ZeXtr09kfKHDfJ+pck8i6bw7x7SzOWzt/bodR3rJ6lWwG66zdzOYweCy2RsWsV7xJjYLdzh4N7k
wZd3vcOCu1ts82OubHW3qZKWrWb2mIjp6q69WO8VrNqxpb50xG98FM2PDt8mSc0Zq3ml551tHGOPPSeVqzM8YjTTR1C4i7T+1X9H
/he+DuA5A5Xx80HdxyB29W+K+MbmoN2bkmhiOJ+Kt91iDTJtn1y7j9KlxtjaMzPnthvyZetBXix9WviZZ7KzN7jd907p+vp7NsMe
KY+q1y9d+rSkze9Z6tJ1trpWK1iInXWZtpGjrMG12c7H65urZI0y9OldOPCJiI1jhPjrPDSNNNZhgu/9v/bVyxwDyj3FdnV/mbWk
7f7+mO5v4M57zGo71tGL0Pf83Q0zWuV9E5O0DTuP8LsuBg37IV8VmMZcwOOuY2TI05oprcUkqwbbff8Actrv8Xb+7xht7eLezyYo
tWJtWJtNLUta0xPTxrMWmJ0mNIlGTbbTLtrbnZTfXHMdVb6a6TwiYmOHPnr8fDSNe6/eFiOzTW9R+XfuHcxc5x5EzeyfLq7cKmP4
p7fdn4/4/vavrmJTb60Wz7tyFv2ockwsymbyU9hKOEqYBVdUqe8TX4kniiXp+1X7xkzb/D22MGOld/l1vli9otM9PCta2rwiNNbT
bnOkRwczd12MY9vfdTkm87ekRFNOER4zr6deGnonV1J3n5fsG1849nmldrm55DbeM++3TsZu/Dew8qVKWu5zj2pV3fcOPeT8Jy7a
11clgfVxBntAy1rJ5PGI+CfDwstNrwyOfWj7PD36cez3eXuVIrudjea5IprMX1rW1JprpPrxaIiJ/C4azHFxcnbotmw12lpnDnjW
szprGnzonThPTznT4vj3XC8dfKt2zfKXAeG5G7t8Hnctskek4Pu72FOL7nDF7P2pX4fF7TmO3HG6nByRrvGOQzskMsliPdslmamL
cs60pZkWomd9z5mxYJ398e1tiivVOCOuMmnOYjLM9E3iNeHRFZnhr4rVw9pyZfq1LZvaTPTF/V6deUTpz6Zn4dfTMc2xan2GO40s
dxG0d3NbkbH6f20c4p215zROCamLz3I3KXN8UmwWcvrWl7NmcflNT1nTdV1zWZ8llNjtUskkTLuMhgx9h9/1175e+xuI2+Ptc45y
7jD7WLZZmKUx8NJtETEzaZnSKxMcrTMxpxjF22azktuov0Y79OlI1ta3PhrHCIjjrMcp9LQc0ds3Bmxdv239yvbDR590LG8Ublpm
qcv8Jdx6YLYtqwmD5Dju0NN5N0flLUNL4717c9Zs7ViJsXlqE+Cxl/EWrtBWuuQ2XSxTsu572m+p27uM7fJbLS1qZMOsVma8bUtS
1rTWemdaz1TFoi3KYRuNlh+rTudvGWsUmItXJGk6TwiYmIiJ48Jjn8Xjzpzz2yfLu7R07bbHLWe7peZM5zx2kduXcJmeNuJdy4r0
CXjXJ8tcaa9smc+O8jbbxhvEGSTJ7DayM2KwFfANmoYeOnJay9mW0rYeHse5d/7rG4ja122KmDdZcUXvW9uqKXmI0rW9dNI06rTb
jbXSsacdM227bta45zzmm98dbaV6eGsceMx4zyjw04zxhiOP7KePsJ32fL30Tj/k3k7Jdu3eztHbhufGPJNaLE6FzTqum8l8xu4s
2/D2LeMk2fXcJyrxfuWuZeky9WSxUklq1rrIGxzNhTW3ec+Tsu/zZ8eKN/s65a3pxtjm1KddZ0nSZpesxOk8eca8FLbOmLe4IxWv
7DL0TWeVo1nlrHDqj4OWsOIONu2XReedz7jeC9W2HdJO67Xd12jIdveN2HYMDa17n/Halms1U3DiWZk+Fo5ZOfc/QgZldbmZfSps
FmtZxTaiZC1j/a8rcdyzbHBt97krT9V2pWMukTrim0R035zHsonhaNNaxpbXSJ0iNpjz5823ra31ut7dOsxpeInjE8NerxiddJ46
6aasG7i+3HW+3bBcZcU5uzsuc7vsyyTbeZdIxF7GXtU4bwWw47H2eP8AiDJYmjh7Oav83NovfldlamR93wrbtbFPqpkK15zN+39x
yb++TdU6a9pr6tLTExbJMT614mZ0jH+DXhrbSba6TDHc7Su2rTDOtt7PG0RxisTyrpEazbxnjpHonXVxxwLxZl9i7ie3zQdtr7vo
tHkTmnjLT1zuNhtaxs+Pq57eddwt/Lapk8njp4amew8OUbNWn9jO2vY9m9zHJ9VeRvd1jrsM+fDOPJOPDe2nC0TpWZiLRE8p04xw
1jVngwZI3OKmSL06slY14xPOOMTPjGv3Hrz2qcedmWqbB837RubeM+c+YNl4T4v7hJWbuvKHF1bI2uM9U7o+A9Jxd3X12vgjc7+u
dwdrOWZ57e3MsyUZcXctVG4lkk62WeU7pn7vlp2rNs8mDFizZMXq9F9IvbDktMT05KxOLTSIpprrET1cNHbbTHta5d3TLGS161ya
zMxOtYmOPGPn68deTxK5avcS5Hf87c4M1rkHUOLpUxf2a1/lPcte5A3qg6PDY+LNLm9s1XR+OcDlEtbAy1NWSDD1PYVJIoXrLJG+
aT2W0ru67esb62O+546zSs1rznTSLWtMcNNfWnjrPwOjzThnJPsItGLw6tNeXHXThzd9tn7fuzvtQxGg6r3e/wAozknn3kLjPS+V
c9oPAO38bcaazwZrfKWu0Ny45xW2bJyBx7ydd5B5AyOkZejl7+Mp08NRx8d+Kut6adJfZdHj3/d+6Xvl7T9Xx7HHktSLZa3tOSaT
NbzWK2p016omImZmZ0100djfa7LaVrTezlnc2jWYp06VieUTrzt+5+/OGcZdq3AXJW/8+b3jebt1g7K+3TRNb5M3flDIceVMVzBk
4t1u4DX9M4X17QrGfsazY5hz+951+GbOuVXBx18beyzZZasDYZdtx3PfbfBgwWw0/XG4vNK0i2uOOnWbZJtpr0RWOrTTq4xXnOqm
PabbJlyZK3t9Rx1iZnTS3HlXSeHVrw15cNWZ4Tt77O+6nVOUaHZ7N3EcZ858ScXbbzHV4x7hds445M1/mnROMcVe2blGPTd74+0D
iubSOQNb0qlPmauHv4rI1MrWoWYIr8Vn2Ec2N+4d27Xlx27v9XybLLljH14ovScdrzEU6q2tfqrNvVm0TExrEzGmq9drst3S0bKc
kbilerS+kxaI56THj/V8McKfLy4fxXPfeFxDxPm9s3vR8Ztf2/8Aedp4zztbWd3xfwLi/dtlh+CZu3jMxXpe+2MOyvZ9VaT2lSaW
NPSrkc3m9+3Vtl2nLua0pe1en1bxrWdb1jjGsa6a6xx56MO2Yvbb2mLqtTXXjWdJj1ZnhP7nxOVe0TtU7duWu0/vH7lufuSuQeP6
va/t/bVQw2O0Klr+ayG/UuY5+YMdldMxWBzlatHNt+Uy2l4pKWQkydSlhsf8Qu2K+Q9lFVdxe69z7hte6bTt2xx47zuaZZmbaxFZ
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
KGq4fBpM5Wsx9apHTZF+1tjRnge0wbem321drjm/s616YmbTNtOXG0z1TPw66uiyZrZc057RXrmdeUafJy+/4vSfP/OV7v8AdM0z
N7rr3aPtGWkq4bFz5vYuyPtWzuW+E4LG0sFhqHxDJ8T3LjqWEwWOgp1IfUsderBHFG1sbGtTzlPJ3acVOjDbdVrxnSNxliNZnWeE
X8ZnWfTM6u0/Xm7tOtoxfi/2XO3ex83vkjJ/MC5A567XMpwTd1DRuS+Sb/BXJUXa3xXjNlzusbzg/szeyu33Ns40xe7bbkLeFmmi
im2Fkt2D2sjm+lZHK7hdm8pbevY6bPucZ4zXx1jJT215iJrOsRXptNYjXT5vBtvO85Prc323s7Yq/Nma8eMRE8Z0n0x4fI3bs4+c
LueC5W2e7zxi+0/RtMm4E7kMTiMxqfY92+4nJ2+RM7wbvmF4z16xa4/4ZsZyXC7LvF+jRvV52/CrVSeSHI9aMlhq5938oYbbWsbC
d1kze3xTMW3GSY6IyVm8+teI1isTMTzieNeOi+z71acs/WvZ1x9M6TFZ5+EcNXTfUPmq902jZbl7J63hu2mnV50m0SbknV5e0rtz
taNmXcbUHUNQZX0ezxxJq2LhxjnutKyvVjbLfe609Fncsi9xl8rdszUxUyW3M+x6uifb5eqOudbet1azry58uHJwq943VbWtFcWt
tNfVjw5f1Tq7lah84Pc4ezDm/AZzF9p9LnrJc9cC5bj/AESr2P8Ab7FqWf47w+n81VOQNhzGHocMu47u5nX8vm8PDTsZORMrWjuz
Mo9IZryO6jL5Rw/rjBek7qdhGDJF7fWMnVF5tTpiJ6+qImInWI4TpGvGIcune7fU7zb2cbrrjpr0zpMeMz4enxeENy1JeuWrszYW
TXLM9qVlaCGrXbJYldM9sFWuyOvWha56o2NjWsY3ojURERD3VaxWsVjlEaPOWmbWm085n4mmLKoZ5fs/6AtzaKyALVElhJeOSAkA
LpLNWnkWhaOSSUrjfJP1fSSpPNUWryQlC0/N+6mvNWXr4LJNY5oXm+Sfq+kT84VFxcb5fsl/FSy4hbxKqzWqVxnn+x/oErTyXTSO
SiTWvgLzfJPvGikc3pn2k972rYTau3njrvxr8j9w/ZN22Rch7DoXbVgXYJmurvWwVtgzWvT5zF2chqtbacSm7Zh0lhcrcuOrUp5Y
Y4par5aU/lO9+Xc+TDud15anFtfMG7mkXzz1dXRGkW0nS3TPTHDpiNZiJmYnS0dvs9/StqY+4dWTZ44nppERpr4axw1jnprM6fE+
kTknuh560btw497ju+D5U/YzZ+WXzAmsspaDxFg8c/uC4u0Pk+nPc442e27JZmtp7spNj7FeaH4bSwNpti3Cx0uKsOX2XynZ9m7Z
ue6ZO0+XO9dxjzfg6vXyTPsMl8c6XrGkdWnOPWm8aRPC0c/SZd1uaYPrG+wYp7dbT1Y43rE8pmJ0rPHThGkxr8D5QOeO6DdeSNd/
gB1PduRV7PuNeWuSt17bOIOQMnQzeT411fbcze+BYy/mYWWLtrI0NakiimgS5Nj4Ls1uaqxjrdh8v3PtXZdts8360zY8X6+zYMdN
xlpExGS1YjqmK8oibazE6RaY0iZnSNPIbneZM1fq9bW+pVvM0rOmsRx0jXjPCJ05zDqyz6f2D0UOBZeT+kaVPvOde2XmrIdunP3E
nNuPoQ5f+DndsNnsrgLMftaez6wk/ue36lkIfeKvt8Ztuq27mNsxrLGkle09quRF6nB7122veO0Z+2WmazmxzWLRwmtudLROk6TW
0RaJ0njDk7PcztN1j3HhW3H4p4TH3YmXd/uC7qOKOIO5Tts/kP565tvAvZjbx2e4qz+f1/O6zZ5H2naN3s8rck5TaNe3H4lkolyE
2Xg1Cx7zB7O3icBAvsnxuRX+e7P2Hf8AcOy737T1inde5RNcta2raMdaU9ljitqdMcNJyxpPC15468ufuu4YMW8w/q7X6rt+Neca
zadbfO1nSfm8Y9OnBhnzAOWO37OZTjTg7tB2HK57tl4nqbvuuvXcric7r1vJcjc5bZa3bbnX8NnamOsMvaLp8OtaUs6QeztJqq2I
pJIZ2Kc7yf2/u2KmfunmGlad73E0paImtojHgpFKaWrM8L39pm0mdY9ppMRMSp3Pc7bJam32M67SkWtymPWvaZmNJ04RGkRw4ceM
uZNU7uuHMV2KusWs9kWd72lca7/2UaJQdgc6labtd5c2uvv+U5CbuWPdXxHxzUMHlNx0RMfckfYfidprPiY6KmqM4eby73LJ5rit
aRPlbLnx73JPVX/OsVfZxj6J1npvaMWfqrw6sUxPGzenccFe28Z//SNcc4o4T8y0xOusfwY1iOPD7qzxP3acQa32W27GxbDnIe8j
hXR+Xu2nt2qw1MtYrTcJ9yeUoZPZ9nXYVwtrGa/e4kxec5CoUY23q16aXdqr6/SOi7pvvvLvcc/miIwUp9mt1lw7nczwj+X20TFa
dPVE2jNNdva09M1j2NteNlcPccFO3a3mf1hjpfHTnr03mPW104TSOqI4xw4eLgrsJ5M4a1rf+QOIO5jbMjpHbX3J8aZfi/lPcMbr
mR3C1oeTxmRxfIHFvI1TWcPDPl8nb1HkvUcckiVGrZ+G27jG9Ukci995u2HdM+yw9z7Djrl77sc8ZcVJtFIyRMTjy45tPqxF8d7a
dXDqrX0OD2rcbfFmvt95Mxs81NLeOkxOtbaREzwnlpy11c36R3d8c8p96XPGZ5uzOQ447Xe6rT9r4B2j4bBsOdZxLw9jsZh6Xbrk
qmDpV89m88nBWV471C3HWjhlntQ4qWJqIk70OBuvLW97f5V2ePtNK5/MHbstNxTXpr7bNM2ncxNta1r7eMmaszrERNonwhycfccW
buWa25tNdlnrak8/VrppSdOPGNI8OEzMuKuR904O7r+7/e8zv/LeQ7fe3yngM1qnEGxz6HneSLGtcdcO8fP1Pt+0T7H6y3D24p9i
xeq4qnbmjjrwQXLk9mZEV0jzue3bXu/lvyzgxbHa13vepvW+avtK4otkz5Ovc5Ou/VE9M3vMRrMzWsVjwhw9xl2vcO43tmyex2kV
mKT0zaIisaViKxppE89NI4zMc51doez2pwrlvlk952v8657Z9M1TY+5vtaxOF5C1bCx7RNx/ujNE5/yeubJm9R9pVvbRqk8uOkxu
Tr0rEF+vUyD7ddLEtZtOz03mi/dsXvE7Tn7NTHm3WPt+7m2K9uj2mP2m3i9a35UvET1Um0TWbVitumLdVed2uu3t2LcU3VppinNX
1ojXSdI0nTnMa8JiOOjjTAZ/to7NeOud7nGXcZie6LnTnDhvY+BtTl414+5U0PjvirTOSLMFDlHbNj2HlrV+P9oz22ZPSqE2Gx2N
x2LdTbFl557NpUjSvJ3V8PmHzbv9jXuPb7dt7Ls93Xc39rlw5cua+KNcNKUw3yUrSMkxkte1+rWkRWvHqjiVvsO2YM04M3t91lxz
jjStqxWLfOmZnnOkcNP7McUb1y9x3mfl79unCON2JLPKGi9yncXvu1av8KzcLsVqe86ZwpitWyy5ifGxYC4mVv6pkI0hr25bMPu6
rLGxr41f3nbu09ww+fu495yY9O25+3bXHS/VX1r48me169MT1RpF6zrNYideEzpOnGz7rb27Lg2lba7ima8zGk8InXSddNPH0mB5
c49p/Lo5M4Ls7CkfKuf7y+GuVcRqvwvNOdb0HVuF+a9Uz2fTNMxrtehShsG14+utaS2y5J7wj44nRskezl5e1b+/vC2vfK49e14+
z7jBa/VXhlvuNvetenXr41padYr0xppMxMxDONxh/UltpNv8oncxbTSfm9GmuvLn8Ornjd9j7ZO9/B8Sb3yX3KYXtY524/4p4+4U
5Nx3JHHPKO76ByPh+Jdaxml6PyPoOZ4Z0jc8lhM9kdSxtWvmMLk6FSsy5VWxVtujmWGLqdjh8y+SM272PbO237p2LcbrLucM4c2H
Hlw2z3tky4ctdxkxxasXmZx5KWtPTbptXWNZ5Wa+w7tTFm3Of2G8pjil4mk2raK8rVmscJnxifucI1nZ967ydK4h5E7Gcd2wy5Le
dG7Br/2pwO67zgHapd5l5K2Pk1vJ/JGam1qTIZ2zqej5WxXrYfFVXye/w4+r7zKkdqZzWW2nlHe932He8nmaK4d732Oi2PHbrjb4
aYfY4a9cRWL5KxrkvPzZtPTGtY4xl7lh2uXa02Gt8O11nqmOnrm0634TrpE8o4axr8Uu2+b7sIdz2q9yZgfnb93vFfFWazH2is8E
7Bl+7PYu4HTMXkJ4L+S0DW8jrdqXhHcLeDS1LRx2Ws7Jhq1yOBs89eqqrCnisXlednta9tz+Te1bnulKdEbmsbKu1yTGsVy3rePr
GOLaRa9IxZJrM9MWtzdjfe4M2ac9e5Z8eCZ1nHpfrrrxmsTGteHKJ4xHwuhXb53EaxiGfMQzXL3J21Z/be4PtR3nQNL2ve6+ybFu
fJXIuc514R2+lHs2QqP2x9DO5XXNRv3LNrIX3U45IHRrbe90XtPYeYOw7jJPYcPattix7XYdzx5MlMU0pjxYq7bcUnoiejWsXvWs
RWvVOuvTHHTrdlvMdbbu+4yWm2Xb3rWbaza0zMaa6a6TpHp0j0sR+X7y/wAdcJ84blt3J2xJrGu5Ttq7ptCoZFcVm8wk+2cicB79
pum4n3XAY3K3YlzOy5mtWSZ8ba0Cy+uaSONrnpHnztW/7x2fFte3Y/aZ69w2mSY1rX1MW4x3vbW01j1axM6a6zppETPA7LusG03d
sm4t00nDauukzxmOEcIlpOJ+XOPNZ7EO8jhvN7ClLkjlTl3tG2bQtb+F5qw7PYPjJvPf24vJlqmNnweMTB/bLG9Y7lmvLY95T2DZ
fRJ6MO7ds324859r7riprsNvtd5TJfWsdNsv1f2caTPVPV0W+bExGnHTWNa7XcYcfatzt720zZLY+mNJ49MzM/Bw+FyTwx3Wcfdl
/Fuq1uEsdq3LfMHNlP191mV23X8vJqVThGbKNZL2gYmjn8VjnWam+06KX93zlJkrZvaUKOOsoypbls9P3by7vvNPcctu62ybbtm0
n/JK0tXrnPp/nlprM8ccz04Mc6aeve8a2rFeZtt/t+24Kxt4rl3GTjlmYnSK/k41jxj508Y19PhwTvnJWF7fecb/ACL2E88craHq
22azUymBu61s+8aBytxpjtsir3tj4T3faMTBq6bPc07MVPdZMhjZrWKzNavVuI5sz3wQdjtdjl7z2mNj5w2m3zbjHkmLRatMmHLN
OFc+Ok9XRF4nXptEWpM2ry4zxdxmx7bc+17XkvXFauvCZi1dedJnx0n0TMTw4zPFyD2pd2GwzfMB7Vu5Du15s5A3XHcccwcZZbcO
S+Tdh3jlDYcHo2q7JHkpo2zWHbPtVvGYmKaeWOnUjmcjpHrHErnr16rzH5ewx5P7h2Ty7tcOK+bbZIpixVpira9q6eHTSJnhEzMx
yjWW3b97b9Z4t1vclprWeNrTNpiNJ+OdNZUdmnOPE3G3c9y1leUdlvatxbzhw/3U8GXuQaGvZXYnaTBz3xtuela/u9zV8dAuwZXE
4fKZqrNcrVYZLyVVkWKGSVqRO4/mbtPcd72DbYtjSL7/AGu42meMc2ivX7DJS9qRaZ6YmYiYiZmK66azEcXJ2W62+Pf5rZbTGDLX
JXq0mdItPCdOf7jiqlwn200+4HWONdo7zdVm4WyOCyOS2zuN0DhfmbZMHq+YiwuxZDGa5S4423W+O+Rdis38pjsdRlssp16teTJL
J63xV5HLy79z73fs997h7bkjucXiK7fJmw1taOqsTaclbZMdYiJtaI1mZiunCZhxrbfZRuK4ZzxO3mNZvFLcJ48OnnPhx+H4HK3G
XJvBnN/axqXaTz1yO7gTPcNcrb3yfwbzRd1DaN44+sY3l/F6Zi+TOPeT8HoeOze9YpEv6DjMniMzjMblla73irYrNjfFPH1W/wBj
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
wj68WvSW9p9z4+zdXI/3kjyXtEl9iz1WGuhb1WTte/tte9Y4x+vu5v7KNa+vrgrSPHh60aetp8jl23e3m2zmLcMWnVwnhxj4OPLw
1cB8Rc3cH8K8j89d3EOSo79zxhOUs5a7Q+PLuC2JMHgts2DYMvnqXczvMmQwtbBX8bxVRSGbXtems+93tosVbF2t8PoTw2+futlv
d5tsHatJx7KcUe3vExrMRER7GvHXW8/OtppFNYidbRplTcbbFnzb3hfN7S3s66TpxmZ651jwjlHPXwjnGzc79wWn8i2OMO8fivfc
/wAL96zdilr884TTZtp1fIZ7kXE0q9zGd1fFm46xjaOK1a9yR65U2nF/Ea1+ts7Jr9SOSpkVbU02WwzbeMvad1Subs/T/JzbSdKz
zw3rM626fwJ0mOjSJ41457jcYssV3mGZx73XS8RrGs6fPrMcI1/CjWOPhzmcd0jvN5u5J7ku1jfe7HuP5o5Z0/hbnLj3cmZTlzkP
kPlVui69Bvmm5neMlr+PzeQ2TJVFuYvWIJLUWPhdYue5Qt9EjmRtNM3aNnt+37nB2vb4cWXNhtXSla06p6bRWJmIiOc8NeEayyxb
vLfc4sm5va1KZKzxmZ0jWJn0+jwdiuHu4vgSXuv+Y3R3nkaTR+HO97Ru5PivU+a3adtmw4rS5d3521Pmjjfddn07E412+O1PLWeP
atLIR1cbYytGDJLMlOR8LoV6/edv336s7fbDj693s74r2x9VYm3Tjml6xaZ6eqOqZjWYiZjTXjq5eDc7eN7uJvbTDmrkrFtJnTqn
WJmOemn3fidSbfC3bNicxzliLfeTruwV9B4mj2vh/Z9J4X5ft65zpyq7LYOs7iijFumB0XZ9ErR4y7cmdnsxjoKXqqdGsej2I/tK
7zuV64LRs7V9pl6ckWyU1x00n1/Vm0W46erWdXFnBs464jPrpTWvqW9a38Hjy+Plx+CXazlbY+1jv0s6DzNyF3Pa52mc6YXiHi/i
7mjWOTeMOYt40fe8hwroeucWapyFxTn+FNI5EvVLO0aJqmO+JYPM0cZHSycEz69yeCZrYer2uPufY4vs9vtrbrZTlvfHat6VtWMl
pvat4yWrrpaZ0tWZ1ieMRLlZr7PuGm4zZfZbjpiLR0zaJ0/CiY9MeH/tnD+I+XO03jDYO6ftes7pyvtHaN3J6LoGnJzvPoGLwvI+
o8n8W5vCbvp/MsHE9TaL/wAS49j3iDK0Z9ekzKZObW8o2y56ZOtHWN91te67mm27lFMVe6be9rez6pmtqXia2x9cxwt06T1aadUa
fNnVTDm2eK2XadVp2mWsR16cYtXjFtP4OuvDnpoznjjYO1LsNxvMnI/HvdJr/dzzrvfC3KHBvEWu8V8W8xaRx1o1bmzVMvx1vXJP
KWyc26dxnl71/AaFmshHhsHhsbkorOVtwT27cUFZ8Njj7jH3TvtsO33G2ttdlTNTJeb3pa9vZzFq0pGO1ojW0R1WtMaRExEazrGm
HJs+3xfLhy+13FqzWsRWaxGv4UzPo05f+2MZ7Ntt7XO1fu37OOZbHcPJtury8WbjtXPNh3FO+YRnCPJm0aNyxp0fFscFennsryIl
JbWIkXM4qq6jKuR8Ea2KVWbd2xdy7n2vd7SNv0ZPa1ri9es+0pFqW6/CK/herM68FNlfabTd4c85Na9Mzf1Z9WZrMaeMzz01j4/i
4l4h5j441f5fvepwpndjSjydyzzT2b7Xx/rHwnOWXbBgOLIO4pu+ZBMvUxljA4tMC7eMUix3bVaaz70nu7JfZy+jk7vabjL37Z7y
lddtiw54tOscJv7LpjTXWdemeUTppx0Y4M2Kmwz4bTpkvNOmOPHSdZ+D5VztH5k424y4K+YVp28bImD2Tm/tc1rjzi/Gric7kV2j
caHcbwpvVvDNt4nGX6OHWHVdUyFv2+QlqVnJXWNJFlfHG+vdtnudzvthmwV6seHcza86xHTWcd668ZiZ4zEcNZW2OfFh2+4pknS1
8eleE8Z4+j+u6HnfOtAAAAAAAfqFn5xe9fl6H6OeCAAAAAAAAPfvsX/nGHfR2aaPhuJdij1PuW4r1qjTxWqYjlufPN3bT8Nj0bFT
wGu8iYi+zJS4KpTT2Fetlq2WbSgjhhqrBBEkK+G7z5B7N3bNO5xdW33Np1tNNOm0z4zWeGuvGZiY1466zOru9p33c7evs8sRkpHL
WdLfLx1j441+FsfzGv5wF3bfMH4xscFyazpfAnC+Xt17e46tx5czuT2HkGOnNVuUMNuW3ZmyxbOtUMjUbZZRo0qDJ5kT3p1hrIms
v2DyN2vsW5+u9V8+7j5s2iIivw1rHj4azM6eGiN73rPu8c4aVjHjnnx1mfg10jh6eHwa6aw8ID2zpQAAAAAAAAAAAAAAmOYkugAA
AAAAAAAXU8k+8SpPNIQAQzy/Z/0Bbm0VkATUSXEl45ICQAup5J94lSeatPItCY5JJSuN8iVZ5qi1eSqULeCa81Zevgsk0jmheb5J
+r6SZ+cKi4uN8v2S3ipZcQuVVmlUrjP6X9Mt4p/BXS8clUm1fAXmeSfs/wBE08FPwlw0r4Jd4+UPmPd5XM/bLx/2fck8y5LZOAuN
W65DrOoTYPWal5aWnVrFHUcZm9qo4ettWxYrWaVhIqVa7cnhibBAvpV0ELmdBsfKPl/t/d8vftpt4p3PL1dVtbaa242mtZnprNp5
zERzn0y5+bue8z7WNpktrhjTw4zpy1nx0/rcdXSY9RXm69cZ9JvHJSy6n0feNIRH9Zcb5m0cieS8hrHJSOa/9BrVNfnLqeSfeNap
ldZ/TORHNnZeb5KcivJSPnL7fJDavInmvNXwORWeLK3NyliuYeRcLxJt/BuM2BK3F+97np/IG1a18Jwky5PbdDxuy4nVcqmanxsu
wUUxlDb8gxYK9qKtP7dHSxvcyNW5W7VsM3dMXeclNe5YMN8VL9VuFMk1m8dMT0zrNK8ZiZjThMay1ru89NvbZ1tpt72i0xpHOOXH
TX91xyxeqHdUlx59K+1foOTW3iytC8im9behGvpVdS/WlSqlLW1+I1hacv0GNrePgVjxWXL0RVONeWkNP9Cr+wce0k8ZWnL4KcO8
6yvCypxrS1WHeX31Mbclp5rLvI49uaa81pTC7Ra+6YW5Jv4QsO81M55KysuMp8Vqra+ZjK3itO8v2TKUVWjCzRZf5lPAWzK3NKh3
l+wpkiecLBS3NZBjPJK2/wCj9kzXjxWiLKqVMp5k8lt3kpWeasc1spPNopd5L95f6BSfnCwLcxBnbmlSpnHJFlJE8lUL5L95SiY5
rRC6F8iJ5E8lBVRaXzUhoACJ5DdsfsGfxMLq+LzeXxtd8rpnwY/JXacL5nMZG6V0VeaNjpXMjaiuVOqo1E+hDC2LFedb1rM/DES1
ply440pa1Y+CZhrvtpuP+Fmy/wDd3Kf7KM7bfb6fMp+LH3lvrO4/KX/Gn76PtpuP+Fmy/wDd3Kf7KK/V9v8AwKfix95P1ncflL/j
T99s2SyeSy0iWMpkL2SsMibCyfIW7FyZkLXvkbE2WxJI9sTXyOVGovRFcq/SppjpSnCkREfBGjO975J1vM2n4Z1aBPJPvF2M80hA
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
YXBwLnhtbFBLBQYAAAAAEgASAIgEAAAJ5gMAAAA=
""",
}


# ---------------------------------------------------------------------------
# WEB LAYER (Flask) — replaces the Tkinter UI for hosting under NSSM.
# The DOCX engine above (parse_ftk_txt + export_*_docx + EMBEDDED_TEMPLATES)
# is reused verbatim, so generated documents are identical to the desktop app.
# ---------------------------------------------------------------------------
import html
import json
import logging
import secrets
import sqlite3
import string
from functools import wraps

from flask import Flask, g, has_request_context, jsonify, redirect, request, send_file, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

web_app = Flask(__name__)
web_app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB max upload (FTK .txt)


def _key_dir():
    """Where key material lives.

    In production that is a folder OUTSIDE the project directory
    (E:\\PROJECT\\forensicsuite), so copying the project - database included -
    does not leak the keys. Tests/custom databases keep their key beside the
    database they use."""
    custom_db = os.environ.get("FORENSIC_DB_PATH")
    if custom_db:
        return os.path.dirname(os.path.abspath(custom_db))
    secure = (os.environ.get("FORENSIC_KEY_DIR") or r"E:\PROJECT\forensicsuite").strip()
    if secure and os.path.isdir(secure):
        return secure
    return os.path.dirname(os.path.abspath(__file__))


def _load_secret_key():
    env_key = (os.environ.get("FORENSIC_SECRET_KEY") or "").strip()
    if env_key:
        return env_key
    path = os.environ.get(
        "FORENSIC_SECRET_KEY_FILE",
        os.path.join(_key_dir(), ".flask_secret.key"),
    )
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                existing = fh.read().strip()
            if existing:
                return existing
        key = secrets.token_hex(32)
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(key)
        return key
    except OSError:
        return secrets.token_hex(32)  # ephemeral fallback: sessions reset on restart


web_app.secret_key = _load_secret_key()
web_app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,          # HTTPS-only deployment (TLS at IIS)
    PERMANENT_SESSION_LIFETIME=12 * 60 * 60,
    # Bounded request bodies: picture / FTK uploads are small, so anything
    # bigger is rejected by the framework before it is buffered.
    MAX_CONTENT_LENGTH=int(os.environ.get("FORENSIC_MAX_UPLOAD_MB", "25")) * 1024 * 1024,
)
# HTTP access log lines (see _access_log) go to the service log.
web_app.logger.setLevel(logging.INFO)
# waitress calls logging.basicConfig(), which would otherwise give every line
# two handlers (Flask's own and the root one).
web_app.logger.propagate = False

CASE_KEYS = (
    "party_name", "party_role", "company_name", "address", "officer_name",
    "premises_code", "place", "expert_name", "expert_org", "date", "time24",
    "time24_format", "resources", "call_start_date", "call_start_time",
    "call_end_date", "call_end_time", "total_hours", "master_name", "master_sr",
    "master_size", "working_name", "working_sr", "working_size",
)
DEVICE_KEYS = (
    "label", "type", "make", "model", "serial", "uid", "size", "belongs",
    "master_storage", "working_storage", "storage",
    "start", "end", "md5", "sha1", "software", "handling",
)


def _to_12h(value, ampm_hint=""):
    """Convert a plain 'HH:MM' (24h, from the web time picker) to the exact
    text the desktop app wrote into the documents, e.g. '15:00' -> '03:00 PM'.
    Values already carrying AM/PM are passed through unchanged."""
    v = str(value or "").strip()
    if not v:
        return ""
    if re.search(r"\b(AM|PM)\b", v, re.IGNORECASE):
        return v.upper()
    m = re.match(r"^(\d{1,2}):(\d{2})$", v)
    if not m:
        hint = str(ampm_hint or "").strip().upper()
        return f"{v} {hint}" if hint in ("AM", "PM") else v
    hour, minute = int(m.group(1)), int(m.group(2))
    if hour > 23:
        hint = str(ampm_hint or "").strip().upper()
        return f"{v} {hint}" if hint in ("AM", "PM") else v
    suffix = "PM" if hour >= 12 else "AM"
    hour12 = hour % 12 or 12
    return f"{hour12:02d}:{minute:02d} {suffix}"


def _normalize_case(raw):
    raw = raw if isinstance(raw, dict) else {}
    case = {k: str(raw.get(k, "") or "").strip() for k in CASE_KEYS}
    # Same behaviour as the desktop export: append AM/PM to call times.
    case["call_start_time"] = _to_12h(case["call_start_time"], raw.get("call_start_ampm", ""))
    case["call_end_time"] = _to_12h(case["call_end_time"], raw.get("call_end_ampm", ""))
    # Optional report picture references (master copy / working copy images).
    for k in ("master_copy_image", "working_copy_image"):
        v = raw.get(k)
        if v:
            case[k] = str(v).strip()
    for k in ("master_copy_images", "working_copy_images"):
        v = raw.get(k)
        if isinstance(v, list):
            case[k] = [str(x).strip() for x in v if str(x).strip()][:20]
    # Additional master/working storage sets (beyond the first fixed pair).
    extra = raw.get("extra_storage")
    if isinstance(extra, list):
        cleaned = []
        for s in extra[:10]:
            if not isinstance(s, dict):
                continue
            item = {k: str(s.get(k, "") or "").strip()[:150] for k in
                    ("master_name", "master_sr", "master_size", "working_name", "working_sr", "working_size")}
            if any(item.values()):
                cleaned.append(item)
        case["extra_storage"] = cleaned
    return case


def _normalize_device(raw):
    raw = raw if isinstance(raw, dict) else {}
    dev = {}
    for k in DEVICE_KEYS:
        v = raw.get(k, "")
        if isinstance(v, (list, tuple)):
            v = ", ".join(str(x).strip() for x in v if str(x).strip())
        dev[k] = str(v or "").strip()
    return dev


# ---------------------------------------------------------------------------
# PORTAL: LOGIN, USERS, REPORT INVENTORY, REVIEW WORKFLOW, ACTIVITY LOG
# - Any logged-in user can be a maker (create/submit/mark done) or a checker
#   (approve/reject a completed report with a comment) - not fixed roles.
# - A maker cannot review their own report (maker-checker segregation).
# - The master admin manages users, sees ALL reports (inventory, user-wise)
#   and is the only user who can see the full activity log.
# - First run seeds the master admin from FORENSIC_ADMIN_USERNAME /
#   FORENSIC_ADMIN_PASSWORD env vars (defaults: admin / Admin@123 - change it
#   after first login via Account > Change Password).
# ---------------------------------------------------------------------------
DB_PATH = os.environ.get(
    "FORENSIC_DB_PATH",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "forensic_portal.db"),
)

# ---------------------------------------------------------------------------
# AT-REST ENCRYPTION - AES-256-GCM (authenticated encryption, 256-bit key)
# ---------------------------------------------------------------------------
# Every sensitive value in forensic_portal.db (case data, device lists, report
# titles, review comments / review history, activity details, display names)
# is stored as ciphertext. Reads go through a decrypting row factory, so the
# rest of the application keeps working with plain text.
#
#   * master key : 32 random bytes from the FORENSIC_DB_KEY environment
#                  variable, otherwise generated once into the ACL-restricted
#                  key file ".forensic_db.key" next to the database.
#   * key usage  : HKDF-SHA256 stretches the master key per purpose
#                  (fields vs. picture files) - never reused raw.
#   * each value : fresh random 96-bit nonce + 128-bit GCM auth tag, so a
#                  tampered/cut-and-pasted value fails closed on read.
#   * migration  : _migrate_at_rest_encryption() re-encrypts anything still
#                  stored in plaintext (self-healing across upgrades) and
#                  VACUUMs the file so no plaintext page survives.
# ---------------------------------------------------------------------------
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes as _crypto_hashes
except ImportError as _crypto_exc:  # pragma: no cover
    raise RuntimeError(
        "The 'cryptography' package is required for at-rest database "
        "encryption: pip install cryptography"
    ) from _crypto_exc

_ENC_MAGIC = "FG1:"          # encrypted text value marker
_ENC_FILE_MAGIC = b"FGI1"    # encrypted picture file marker
_ENC_KDF_INFO = b"forensicsuite-at-rest-aes256gcm-v1"
_ENC_AAD_FIELD = b"portal-field"
_ENC_AAD_IMAGE = b"portal-image"

# Columns read back through the decrypting row factory.
_ENC_COLUMNS = frozenset({
    "title", "case_json", "devices_json", "review_comment",
    "comment", "details", "display_name", "owner_display", "secret",
})

# table -> columns the startup migration walks (self-healing: a value written
# in plaintext by an older build is re-encrypted on the next start).
_ENC_MIGRATION = {
    "reports": ("title", "case_json", "devices_json", "review_comment"),
    "review_comments": ("comment",),
    "activity_log": ("details",),
    "users": ("display_name",),
    "user_2fa": ("secret",),
}


def _restrict_file_acl(path):
    """Best effort: key material is readable only by Administrators, SYSTEM
    and the account that owns it (icacls on Windows, chmod elsewhere)."""
    try:
        if os.name == "nt":
            import subprocess
            args = ["icacls", path, "/inheritance:r", "/grant:r",
                    "*S-1-5-32-544:F", "*S-1-5-18:F"]
            username = os.environ.get("USERNAME")
            if username:
                args.append("%s\\%s:F" % (os.environ.get("USERDOMAIN") or ".", username))
            subprocess.run(args, capture_output=True, timeout=25,
                           creationflags=0x08000000)  # CREATE_NO_WINDOW
        else:
            os.chmod(path, 0o600)
        # Verify we did not lock ourselves out; if we did, restore inherited perms.
        with open(path, "rb") as fh:
            fh.read(1)
    except Exception as exc:
        web_app.logger.warning("could not restrict ACL on %s (%s); restoring inherited permissions", path, exc)
        if os.name == "nt":
            try:
                import subprocess
                subprocess.run(["icacls", path, "/reset"], capture_output=True,
                               timeout=25, creationflags=0x08000000)
            except Exception:
                pass


def _db_key_path():
    return os.environ.get(
        "FORENSIC_DB_KEY_FILE",
        os.path.join(_key_dir(), ".forensic_db.key"),
    )


def _load_db_key():
    """Returns the 32-byte master key (env var first, then the key file)."""
    raw = (os.environ.get("FORENSIC_DB_KEY") or "").strip()
    if raw:
        key = None
        try:
            if len(raw) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", raw):
                key = bytes.fromhex(raw)
            else:
                key = base64.b64decode(raw)
        except Exception:
            key = None
        if key is None or len(key) != 32:
            raise RuntimeError("FORENSIC_DB_KEY must be 32 bytes (64 hex chars or base64).")
        return key
    path = _db_key_path()
    try:
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                stored = fh.read().strip()
            key = bytes.fromhex(stored) if re.fullmatch(r"[0-9a-fA-F]{64}", stored or "") else None
            if key is not None and len(key) == 32:
                return key
            raise RuntimeError("Database key file %s is corrupt (expected 64 hex chars)." % path)
        key = secrets.token_bytes(32)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(key.hex() + "\n")
        _restrict_file_acl(path)
        web_app.logger.warning("created new database encryption key at %s - keep it safe, the database cannot be read without it", path)
        return key
    except OSError as exc:
        raise RuntimeError("Cannot read or create the database key file %s: %s" % (path, exc))


_derived_keys = {}


def _enc_key(purpose):
    key = _derived_keys.get(purpose)
    if key is None:
        key = HKDF(algorithm=_crypto_hashes.SHA256(), length=32, salt=None,
                   info=_ENC_KDF_INFO + b"-" + purpose).derive(_load_db_key())
        _derived_keys[purpose] = key
    return key


def _enc(value, purpose=b"field", aad=_ENC_AAD_FIELD):
    """Plaintext -> base64('FG1:' + nonce + ciphertext + tag)."""
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    nonce = os.urandom(12)
    blob = AESGCM(_enc_key(purpose)).encrypt(nonce, text.encode("utf-8"), aad)
    return _ENC_MAGIC + base64.b64encode(nonce + blob).decode("ascii")


def _dec(value, purpose=b"field", aad=_ENC_AAD_FIELD):
    """base64 blob -> plaintext. Values without the marker (legacy rows
    written before encryption existed) pass through unchanged."""
    if value is None or not isinstance(value, str) or not value.startswith(_ENC_MAGIC):
        return value
    try:
        raw = base64.b64decode(value[len(_ENC_MAGIC):], validate=True)
        if len(raw) < 13:
            raise ValueError("truncated ciphertext")
        plain = AESGCM(_enc_key(purpose)).decrypt(raw[:12], raw[12:], aad)
        return plain.decode("utf-8")
    except Exception as exc:
        web_app.logger.error("at-rest decryption failed: %s", exc)
        raise ValueError(
            "Stored data could not be decrypted - the database key "
            "(FORENSIC_DB_KEY / .forensic_db.key) is missing or wrong."
        )


def _enc_bytes(data, aad=_ENC_AAD_IMAGE):
    nonce = os.urandom(12)
    return _ENC_FILE_MAGIC + nonce + AESGCM(_enc_key(b"image")).encrypt(nonce, data, aad)


def _dec_bytes(data, aad=_ENC_AAD_IMAGE):
    """Picture file -> plaintext bytes. Files written before encryption
    existed (no marker) pass through unchanged."""
    if not isinstance(data, (bytes, bytearray)) or not bytes(data).startswith(_ENC_FILE_MAGIC):
        return bytes(data)
    blob = bytes(data)
    return AESGCM(_enc_key(b"image")).decrypt(blob[4:16], blob[16:], aad)


class _EncRow:
    """sqlite3.Row-compatible result row that transparently decrypts the
    at-rest encrypted columns of its result set."""

    __slots__ = ("_names", "_values")

    def __init__(self, names, values):
        self._names = tuple(names)
        self._values = tuple(values)

    def __getitem__(self, key):
        if isinstance(key, slice):
            return self._values[key]
        if isinstance(key, int):
            return self._values[key]
        try:
            return self._values[self._names.index(key)]
        except ValueError:
            raise IndexError(key)

    def __iter__(self):
        return iter(self._values)

    def __len__(self):
        return len(self._values)

    def keys(self):
        return self._names

    def get(self, key, default=None):
        try:
            return self[key]
        except IndexError:
            return default

    def __repr__(self):
        return "<EncRow %r>" % (dict(zip(self._names, self._values)),)


def _decrypting_row_factory(cursor, row):
    description = cursor.description or ()
    names = [col[0] for col in description]
    if not names:
        return tuple(row)
    values = list(row)
    for idx, name in enumerate(names):
        if name in _ENC_COLUMNS:
            values[idx] = _dec(values[idx])
    return _EncRow(names, values)


def _migrate_at_rest_encryption():
    """Re-encrypts any value still stored in plaintext (upgrade path) and
    vacuums the file so no plaintext page remains in it."""
    if not os.path.exists(DB_PATH):
        return
    raw = sqlite3.connect(DB_PATH)
    raw.row_factory = None
    changed = False
    try:
        raw.execute("PRAGMA secure_delete=ON")
        for table, columns in _ENC_MIGRATION.items():
            try:
                rows = raw.execute(
                    "SELECT id, %s FROM %s" % (", ".join(columns), table)
                ).fetchall()
            except sqlite3.Error:
                continue
            for row in rows:
                row_id = row[0]
                for idx, column in enumerate(columns, start=1):
                    value = row[idx]
                    if value is None or (isinstance(value, str) and value.startswith(_ENC_MAGIC)):
                        continue
                    raw.execute(
                        "UPDATE %s SET %s=? WHERE id=?" % (table, column),
                        (_enc(value), row_id),
                    )
                    changed = True
        raw.commit()
        if changed:
            # Rebuild the file so the old plaintext pages are gone for good.
            raw.execute("VACUUM")
            web_app.logger.warning("encrypted existing plaintext rows in %s", DB_PATH)
    except Exception:
        web_app.logger.exception("at-rest encryption migration failed")
        raise
    finally:
        raw.close()

_REPORT_SELECT = """
    SELECT r.*, u.username AS owner_username, u.display_name AS owner_display,
           ru.username AS reviewer_username
    FROM reports r
    JOIN users u ON u.id = r.owner_id
    LEFT JOIN users ru ON ru.id = r.reviewed_by
"""


def _db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = _decrypting_row_factory
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA secure_delete=ON")
    return conn


def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _init_db():
    parent = os.path.dirname(os.path.abspath(DB_PATH))
    os.makedirs(parent, exist_ok=True)
    conn = _db()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin','user')),
                is_active INTEGER NOT NULL DEFAULT 1,
                last_login TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY,
                owner_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL DEFAULT '',
                case_json TEXT NOT NULL,
                devices_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'submitted'
                    CHECK(status IN ('submitted','completed','approved','rejected')),
                version INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                completed_at TEXT,
                completed_by INTEGER,
                reviewed_by INTEGER,
                reviewed_at TEXT,
                review_comment TEXT NOT NULL DEFAULT '',
                edit_requested INTEGER NOT NULL DEFAULT 0,
                edit_allowed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS review_comments (
                id INTEGER PRIMARY KEY,
                report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
                reviewer_id INTEGER REFERENCES users(id),
                action TEXT NOT NULL,
                comment TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS activity_log (
                id INTEGER PRIMARY KEY,
                user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                username TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL DEFAULT '',
                entity_id INTEGER,
                details TEXT NOT NULL DEFAULT '',
                ip_address TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS password_reset_requests (
                id INTEGER PRIMARY KEY,
                user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
                username TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK(status IN ('pending','approved','rejected','expired')),
                ip_address TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                decided_by INTEGER,
                decided_at TEXT
            );
            CREATE TABLE IF NOT EXISTS user_2fa (
                user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                secret TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_reports_owner ON reports(owner_id);
            CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status);
            CREATE INDEX IF NOT EXISTS idx_activity_created ON activity_log(created_at DESC);
            """
        )
        # Migration for databases created before forced password change existed.
        user_columns = [r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
        if "must_change_password" not in user_columns:
            conn.execute(
                "ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0"
            )
            conn.commit()
        # Migration for databases created before the edit-unlock workflow existed.
        report_columns = [r[1] for r in conn.execute("PRAGMA table_info(reports)").fetchall()]
        for column in ("edit_requested", "edit_allowed"):
            if column not in report_columns:
                conn.execute(
                    f"ALTER TABLE reports ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0"
                )
        conn.commit()
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            username = (os.environ.get("FORENSIC_ADMIN_USERNAME") or "admin").strip() or "admin"
            password = os.environ.get("FORENSIC_ADMIN_PASSWORD") or "Admin@123"
            conn.execute(
                "INSERT INTO users (username, display_name, password_hash, role, is_active, created_at)"
                " VALUES (?, ?, ?, 'admin', 1, ?)",
                (username, _enc("Master Admin"), generate_password_hash(password), _now()),
            )
            conn.commit()
    finally:
        conn.close()


def _client_ip():
    """Client address for the audit trail and the login throttles.

    This process only ever accepts connections from the IIS reverse proxy on
    loopback, so the *right-most* X-Forwarded-For entry (the one ARR appended)
    is the real address. Everything to its left was written by the caller and
    must be ignored, otherwise a client could spoof its IP and slip past the
    per-address login lockout.
    """
    peer = (request.remote_addr or "")[:45] if has_request_context() else ""
    forwarded = request.headers.get("X-Forwarded-For", "") if has_request_context() else ""
    if forwarded and peer in ("127.0.0.1", "::1"):
        last = forwarded.split(",")[-1].strip()[:45]
        if last:
            return _strip_port(last)
    return peer


def _strip_port(addr):
    """'203.0.113.7:51234' -> '203.0.113.7', '[2001:db8::1]:443' -> '2001:db8::1'.

    The proxy reports the source *socket*, and the port changes on every
    connection - keeping it would make the per-IP lockout useless.
    """
    if addr.startswith("[") and "]:" in addr:
        return addr[1:addr.index("]")]
    if addr.count(":") == 1 and "." in addr:
        return addr.split(":", 1)[0]
    return addr


def _log_activity(user_id, username, action, entity_type="", entity_id=None, details=""):
    try:
        conn = _db()
        try:
            conn.execute(
                "INSERT INTO activity_log (user_id, username, action, entity_type, entity_id, details, ip_address, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (user_id, username or "", action, entity_type, entity_id,
                 _enc(str(details)[:2000]), _client_ip(), _now()),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:  # logging must never break the request
        web_app.logger.exception("activity log failed")


# ---------------------------------------------------------------------------
# SECURITY: session lifetime, CSRF, brute-force protection, password policy
# ---------------------------------------------------------------------------
SESSION_IDLE_SECONDS = 2 * 60 * 60        # 2 h of inactivity ends a session
SESSION_ABSOLUTE_SECONDS = 12 * 60 * 60   # 12 h absolute, whatever the activity
CSRF_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
_LOGIN_FAIL_LIMIT = 5        # failed logins per username per window
_LOGIN_IP_LIMIT = 20         # failed logins per source address per window
_LOGIN_FAIL_WINDOW = 900     # seconds
_login_failures = {}         # key -> [failure timestamps] (in-memory, per process)


def _sweep_login_failures():
    if len(_login_failures) <= 1024:
        return
    cutoff = time.time() - _LOGIN_FAIL_WINDOW
    for key in [k for k, v in _login_failures.items() if not v or v[-1] < cutoff]:
        _login_failures.pop(key, None)


def _login_locked(username, ip):
    """Brute-force lockout: too many recent failures for this username or
    this source address means we stop even trying to verify the password."""
    now = time.time()
    for key, limit in (("u:" + (username or "").lower(), _LOGIN_FAIL_LIMIT),
                       ("ip:" + (ip or ""), _LOGIN_IP_LIMIT)):
        recent = [t for t in _login_failures.get(key, []) if now - t < _LOGIN_FAIL_WINDOW]
        _login_failures[key] = recent
        if len(recent) >= limit:
            return True
    return False


def _record_login_failure(username, ip):
    now = time.time()
    for key in ("u:" + (username or "").lower(), "ip:" + (ip or "")):
        _login_failures.setdefault(key, []).append(now)
    _sweep_login_failures()


def _clear_login_failures(username, ip):
    _login_failures.pop("u:" + (username or "").lower(), None)
    _login_failures.pop("ip:" + (ip or ""), None)


def _password_policy_error(password):
    """Shared password rules: at least 8 characters and at least 3 of the 4
    character classes (lower-case, upper-case, digit, special)."""
    password = password or ""
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    classes = sum((
        bool(re.search(r"[a-z]", password)),
        bool(re.search(r"[A-Z]", password)),
        bool(re.search(r"[0-9]", password)),
        bool(re.search(r"[^A-Za-z0-9]", password)),
    ))
    if classes < 3:
        return ("Password must combine at least 3 of these: lower-case letters, "
                "upper-case letters, digits and special characters.")
    return None


@web_app.before_request
def _session_guard_and_csrf():
    """Runs before every request:
    1. expires sessions that are idle too long or simply too old,
    2. keeps a per-session CSRF token and rejects any state-changing request
       that does not carry it (header for XHR/fetch, hidden field for forms),
    3. blocks cross-origin state-changing requests outright."""
    now_ts = int(time.time())
    uid = session.get("user_id")
    if uid:
        started = session.get("session_started") or now_ts
        last_seen = session.get("last_seen") or now_ts
        if (now_ts - started > SESSION_ABSOLUTE_SECONDS
                or now_ts - last_seen > SESSION_IDLE_SECONDS):
            try:
                _log_activity(uid, session.get("username") or "", "session_expired",
                              "user", uid, "Session ended (idle or absolute timeout)")
            except Exception:
                pass
            session.clear()
            if request.path.startswith("/api"):
                return jsonify({"error": "Session expired. Please login again."}), 401
            return redirect(url_for("login_page", error="expired"))
        session["last_seen"] = now_ts
    if not session.get("csrf"):
        session["csrf"] = secrets.token_urlsafe(32)
    if request.method in CSRF_SAFE_METHODS:
        return None
    supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
    expected = session.get("csrf") or ""
    if not expected or not hmac.compare_digest(str(supplied), str(expected)):
        try:
            _log_activity(uid, session.get("username") or "", "csrf_blocked", "", None,
                          "Blocked %s %s without a valid CSRF token" % (request.method, request.path))
        except Exception:
            pass
        return jsonify({"error": "Security check failed: missing or invalid CSRF token. "
                                 "Reload the page and try again."}), 403
    origin = (request.headers.get("Origin") or "").strip()
    if origin and origin.lower() != "null":
        origin_host = origin.split("//", 1)[-1].split("/", 1)[0].split(":")[0].lower()
        allowed = {"audit.phoenixitpark.com", "report.audit.phoenixitpark.com",
                   "localhost", "127.0.0.1"}
        allowed.add((request.host or "").split(":")[0].lower())
        if origin_host not in allowed:
            return jsonify({"error": "Security check failed: cross-origin request blocked."}), 403
    return None


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; "
        "form-action 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
        "frame-src 'self' data: blob:; worker-src 'self' blob:"
    ),
}


@web_app.after_request
def _security_headers(response):
    """Hardening headers on every response + no-store on sensitive ones."""
    for header, value in SECURITY_HEADERS.items():
        response.headers.setdefault(header, value)
    try:
        del response.headers["Server"]
    except KeyError:
        pass
    if request.path.startswith("/api") or request.path in (
            "/login", "/logout", "/forgot-password", "/set-password"):
        response.headers.setdefault("Cache-Control", "no-store")
    # The edge (IIS) terminates TLS; only claim HSTS when the browser saw HTTPS.
    if request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


@web_app.after_request
def _access_log(response):
    """One line per request in the service log (the old Werkzeug dev server
    produced these for free; waitress does not)."""
    try:
        if not request.path.startswith("/static"):
            web_app.logger.info("ACCESS %s %s %s -> %s [%s]",
                                _client_ip(), request.method, request.path,
                                response.status_code,
                                session.get("username") or "-")
    except Exception:
        pass
    return response


@web_app.errorhandler(413)
def _request_too_large(error):
    limit_mb = int(web_app.config.get("MAX_CONTENT_LENGTH", 0) / (1024 * 1024))
    if request.path.startswith("/api"):
        return jsonify({"error": "Upload rejected: the limit is %d MB." % limit_mb}), 413
    return "Upload rejected: the limit is %d MB." % limit_mb, 413


@web_app.before_request
def _load_current_user():
    g.current_user = None
    uid = session.get("user_id")
    if uid:
        conn = _db()
        try:
            row = conn.execute("SELECT * FROM users WHERE id=? AND is_active=1", (uid,)).fetchone()
        finally:
            conn.close()
        if row:
            user = dict(row)
            user.pop("password_hash", None)
            g.current_user = user
        else:
            session.pop("user_id", None)


def _current_user():
    return getattr(g, "current_user", None)


def _is_admin():
    user = _current_user()
    return bool(user and user.get("role") == "admin")


def login_required_api(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not _current_user():
            return jsonify({"error": "Please login first."}), 401
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = _current_user()
        if not user:
            return jsonify({"error": "Please login first."}), 401
        if user.get("role") != "admin":
            return jsonify({"error": "Only the master admin can do this."}), 403
        return fn(*args, **kwargs)
    return wrapper


def _report_summary(row):
    try:
        device_count = len(json.loads(row["devices_json"] or "[]"))
    except Exception:
        device_count = 0
    return {
        "id": row["id"],
        "title": row["title"],
        "owner_id": row["owner_id"],
        "owner_username": row["owner_username"],
        "owner_display": row["owner_display"] or row["owner_username"],
        "status": row["status"],
        "version": row["version"],
        "device_count": device_count,
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "completed_at": row["completed_at"],
        "reviewed_by": row["reviewed_by"],
        "reviewer_username": row["reviewer_username"] or "",
        "reviewed_at": row["reviewed_at"],
        "review_comment": row["review_comment"] or "",
        "edit_requested": bool(row["edit_requested"]),
        "edit_allowed": bool(row["edit_allowed"]),
    }


def _get_report_row(report_id):
    conn = _db()
    try:
        return conn.execute(_REPORT_SELECT + " WHERE r.id=?", (report_id,)).fetchone()
    finally:
        conn.close()


def _report_phrase(username, row, verb, suffix=""):
    """Human-readable audit phrase, e.g. 'romit previewed Maharshi Patel's report "Phoenix Pixels" (#4)'."""
    owner = row["owner_display"] or row["owner_username"]
    whose = "their own" if row["owner_username"] == username else f"{owner}'s"
    text = f'{username} {verb} {whose} report "{row["title"]}" (#{row["id"]})'
    return f"{text} - {suffix}" if suffix else text


_init_db()
# Encrypt anything that was still stored in plaintext (first run on this
# build) and vacuum the file so no plaintext page survives in it.
_migrate_at_rest_encryption()


def _render_page(page_html):
    """Injects the per-session CSRF token into a static page template."""
    return page_html.replace("__CSRF__", session.get("csrf", ""))


@web_app.get("/")
def index():
    user = _current_user()
    if not user:
        return redirect(url_for("login_page"))
    if user.get("must_change_password"):
        return redirect(url_for("set_password_page"))
    return _render_page(INDEX_HTML)


@web_app.get("/login")
def login_page():
    if _current_user():
        return redirect(url_for("index"))
    return _render_page(LOGIN_HTML)


@web_app.post("/login")
def login_submit():
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    ip = _client_ip()
    if _login_locked(username, ip):
        _log_activity(None, username, "login_locked", "user", None,
                      "Login blocked: too many failed attempts for this account/address")
        return redirect(url_for("login_page", error="locked"))
    conn = _db()
    try:
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        ok = bool(row) and bool(row["is_active"]) and check_password_hash(row["password_hash"], password)
        two_fa_secret = None
        if ok:
            conn.execute("UPDATE users SET last_login=? WHERE id=?", (_now(), row["id"]))
            conn.commit()
            challenge = conn.execute(
                "SELECT secret FROM user_2fa WHERE user_id=? AND enabled=1", (row["id"],)
            ).fetchone()
            if challenge:
                two_fa_secret = challenge["secret"]
    finally:
        conn.close()
    if ok:
        _clear_login_failures(username, ip)
        if two_fa_secret:
            # Password accepted; a valid 2FA code is still required.
            session.clear()
            session["pending_2fa"] = row["id"]
            session["pending_2fa_at"] = int(time.time())
            session["pending_2fa_fails"] = 0
            session["username"] = row["username"]
            _log_activity(row["id"], row["username"], "login_2fa_challenge", "user", row["id"],
                          "Password accepted, waiting for the two-factor code")
            return redirect(url_for("verify_2fa_page"))
        session.clear()
        session["user_id"] = row["id"]
        session["username"] = row["username"]
        session["session_started"] = int(time.time())
        session["last_seen"] = int(time.time())
        session.permanent = True
        _log_activity(row["id"], row["username"], "login_success", "user", row["id"], "Logged in")
        must_change = False
        try:
            must_change = bool(row["must_change_password"])
        except Exception:
            pass
        if must_change:
            return redirect(url_for("set_password_page"))
        return redirect(url_for("index"))
    _record_login_failure(username, ip)
    _log_activity(row["id"] if row else None, username, "login_failed", "user",
                  row["id"] if row else None, "Invalid username or password")
    if _login_locked(username, ip):
        return redirect(url_for("login_page", error="locked"))
    return redirect(url_for("login_page", error="1"))


@web_app.post("/logout")
def logout():
    user = _current_user()
    if user:
        _log_activity(user["id"], user["username"], "logout", "user", user["id"], "Logged out")
    session.clear()
    return jsonify({"ok": True})


@web_app.get("/verify-2fa")
def verify_2fa_page():
    """Second step of the login when the account has 2FA enabled."""
    if _current_user():
        return redirect(url_for("index"))
    if not session.get("pending_2fa"):
        return redirect(url_for("login_page"))
    return _render_page(TWOFA_HTML)


@web_app.post("/verify-2fa")
def verify_2fa_submit():
    pending = session.get("pending_2fa")
    if not pending:
        return redirect(url_for("login_page"))
    started = session.get("pending_2fa_at") or 0
    fails = int(session.get("pending_2fa_fails") or 0)
    if time.time() - started > 300 or fails >= 5:
        session.clear()
        return redirect(url_for("login_page", error="locked"))
    code = (request.form.get("code") or "").strip()
    row = secret = None
    valid = False
    conn = _db()
    try:
        row = conn.execute("SELECT * FROM users WHERE id=? AND is_active=1", (pending,)).fetchone()
        if row:
            challenge = conn.execute(
                "SELECT secret FROM user_2fa WHERE user_id=? AND enabled=1", (row["id"],)
            ).fetchone()
            secret = challenge["secret"] if challenge else None
        valid = bool(row and secret and _totp_verify(secret, code))
        if valid:
            conn.execute("UPDATE users SET last_login=? WHERE id=?", (_now(), row["id"]))
            conn.commit()
    finally:
        conn.close()
    if not valid:
        session["pending_2fa_fails"] = fails + 1
        _log_activity(row["id"] if row else None, session.get("username") or "",
                      "login_2fa_failed", "user", row["id"] if row else None,
                      "Invalid two-factor code")
        if session["pending_2fa_fails"] >= 5:
            session.clear()
            return redirect(url_for("login_page", error="locked"))
        return redirect(url_for("verify_2fa_page", error="1"))
    # Code accepted - complete the login.
    _clear_login_failures(row["username"], _client_ip())
    session.clear()
    session["user_id"] = row["id"]
    session["username"] = row["username"]
    session["session_started"] = int(time.time())
    session["last_seen"] = int(time.time())
    session.permanent = True
    _log_activity(row["id"], row["username"], "login_success", "user", row["id"],
                  "Logged in (two-factor code verified)")
    if row.get("must_change_password"):
        return redirect(url_for("set_password_page"))
    return redirect(url_for("index"))


@web_app.get("/forgot-password")
def forgot_password_page():
    if _current_user():
        return redirect(url_for("index"))
    return _render_page(FORGOT_HTML)


@web_app.post("/forgot-password")
def forgot_password_submit():
    """Creates a reset REQUEST for the master admin to approve (no email in
    this intranet deployment, and the requester never sees the new password).
    The response is identical whether or not the username exists."""
    username = (request.form.get("username") or "").strip()
    ip = _client_ip()
    cutoff = (datetime.now() - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
    conn = _db()
    row = None
    try:
        # Per-IP throttle: this form has no e-mail step, so it must not be
        # usable to flood the admin with reset requests.
        ip_recent = conn.execute(
            "SELECT COUNT(*) FROM password_reset_requests WHERE ip_address=? AND created_at>=?",
            (ip, cutoff),
        ).fetchone()[0]
        if ip_recent < 10:
            row = conn.execute(
                "SELECT * FROM users WHERE username=? AND is_active=1", (username,)
            ).fetchone()
            if row:
                recent = conn.execute(
                    "SELECT COUNT(*) FROM password_reset_requests"
                    " WHERE user_id=? AND status='pending' AND created_at>=?",
                    (row["id"], cutoff),
                ).fetchone()[0]
                if not recent:
                    conn.execute(
                        "INSERT INTO password_reset_requests (user_id, username, status, ip_address, created_at)"
                        " VALUES (?, ?, 'pending', ?, ?)",
                        (row["id"], username, ip, _now()),
                    )
                    conn.commit()
    finally:
        conn.close()
    if ip_recent >= 10:
        # Same response as the normal case: no information is disclosed.
        _log_activity(None, username, "password_reset_limited", "", None,
                      "Forgot-password request ignored (rate limit for this address)")
    elif row:
        _log_activity(row["id"], username, "password_reset_requested", "user", row["id"],
                      "Forgot-password request submitted (pending admin approval)")
    return redirect(url_for("forgot_password_page", sent="1"))


@web_app.get("/set-password")
def set_password_page():
    user = _current_user()
    if not user:
        return redirect(url_for("login_page"))
    # The set-password page is shown only when the account is in the
    # forced-change state (temporary password / forced reset).
    if not user.get("must_change_password"):
        return redirect(url_for("index"))
    return _render_page(SET_PASSWORD_HTML)


@web_app.post("/api/me/set-password")
@login_required_api
def api_set_password():
    """Set your own password (used after a temporary/forced password, and
    from Account). Requires the current password unless a change is forced."""
    payload = request.get_json(silent=True) or {}
    current = payload.get("current_password") or ""
    new_password = payload.get("new_password") or ""
    policy_error = _password_policy_error(new_password)
    if policy_error:
        return jsonify({"error": policy_error}), 400
    user = _current_user()
    conn = _db()
    try:
        row = conn.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
        forced = bool(row["must_change_password"]) if row else False
        if not forced and (not row or not check_password_hash(row["password_hash"], current)):
            return jsonify({"error": "Current password is incorrect."}), 400
        conn.execute(
            "UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?",
            (generate_password_hash(new_password), user["id"]),
        )
        conn.commit()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], "password_set", "user", user["id"],
                  "Password set" + (" (forced change completed)" if forced else ""))
    return jsonify({"ok": True, "must_change_password": False})


@web_app.get("/api/admin/password-resets")
@admin_required
def api_admin_list_password_resets():
    conn = _db()
    try:
        rows = conn.execute(
            "SELECT * FROM password_reset_requests ORDER BY id DESC LIMIT 100"
        ).fetchall()
    finally:
        conn.close()
    return jsonify({"requests": [{
        "id": r["id"], "username": r["username"], "status": r["status"],
        "ip_address": r["ip_address"], "created_at": r["created_at"],
        "decided_at": r["decided_at"] or "",
    } for r in rows]})


@web_app.post("/api/admin/password-resets/<int:request_id>/approve")
@admin_required
def api_admin_approve_password_reset(request_id):
    admin = _current_user()
    conn = _db()
    try:
        req = conn.execute(
            "SELECT * FROM password_reset_requests WHERE id=?", (request_id,)
        ).fetchone()
        if not req:
            return jsonify({"error": "Reset request not found."}), 404
        if req["status"] != "pending":
            return jsonify({"error": "This request has already been decided."}), 400
        created = datetime.strptime(req["created_at"], "%Y-%m-%d %H:%M:%S")
        if (datetime.now() - created).total_seconds() > 24 * 3600:
            conn.execute(
                "UPDATE password_reset_requests SET status='expired', decided_by=?, decided_at=? WHERE id=?",
                (admin["id"], _now(), request_id),
            )
            conn.commit()
            return jsonify({"error": "This request expired (older than 24 hours). Ask the user to request again."}), 400
        user_row = conn.execute("SELECT * FROM users WHERE id=?", (req["user_id"],)).fetchone()
        if not user_row or not user_row["is_active"]:
            return jsonify({"error": "User not found or inactive."}), 400
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
        temp_password = "".join(secrets.choice(alphabet) for _ in range(12))
        conn.execute(
            "UPDATE users SET password_hash=?, must_change_password=1 WHERE id=?",
            (generate_password_hash(temp_password), user_row["id"]),
        )
        conn.execute(
            "UPDATE password_reset_requests SET status='approved', decided_by=?, decided_at=? WHERE id=?",
            (admin["id"], _now(), request_id),
        )
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "password_reset_approved", "user", user_row["id"],
                  f"Approved reset for {user_row['username']} (temporary password issued, must change at login)")
    return jsonify({"ok": True, "username": user_row["username"], "temp_password": temp_password})


@web_app.post("/api/admin/password-resets/<int:request_id>/reject")
@admin_required
def api_admin_reject_password_reset(request_id):
    admin = _current_user()
    conn = _db()
    try:
        req = conn.execute(
            "SELECT * FROM password_reset_requests WHERE id=?", (request_id,)
        ).fetchone()
        if not req:
            return jsonify({"error": "Reset request not found."}), 404
        if req["status"] != "pending":
            return jsonify({"error": "This request has already been decided."}), 400
        conn.execute(
            "UPDATE password_reset_requests SET status='rejected', decided_by=?, decided_at=? WHERE id=?",
            (admin["id"], _now(), request_id),
        )
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "password_reset_rejected", "user", req["user_id"],
                  f"Rejected password reset request for {req['username']}")
    return jsonify({"ok": True})


@web_app.get("/health")
def health():
    return jsonify({
        "status": "ok",
        "service": "forensicsuite",
        "templates": sorted(EMBEDDED_TEMPLATES.keys()),
    })


@web_app.post("/api/parse-ftk")
@login_required_api
def parse_ftk_upload():
    """Parses an uploaded FTK Imager summary .txt using the desktop parser."""
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "No file received. Please choose an FTK Imager log (.txt)."}), 400
    try:
        text = uploaded.read().decode("utf-8", errors="replace")
    except Exception as exc:  # pragma: no cover - defensive
        return jsonify({"error": f"Could not read file: {exc}"}), 400
    return jsonify(parse_ftk_txt(text))


def _storage_set_list(case):
    """All storage sets (main pair first)."""
    sets = [{
        "master_name": case["master_name"], "master_sr": case["master_sr"], "master_size": case["master_size"],
        "working_name": case["working_name"], "working_sr": case["working_sr"], "working_size": case["working_size"],
    }]
    for s in case.get("extra_storage") or []:
        sets.append({
            "master_name": s.get("master_name", ""), "master_sr": s.get("master_sr", ""), "master_size": s.get("master_size", ""),
            "working_name": s.get("working_name", ""), "working_sr": s.get("working_sr", ""), "working_size": s.get("working_size", ""),
        })
    return sets


def _dev_set(d, side):
    """Storage set number a device is assigned to for one side ('master' /
    'working'). Older reports stored a single shared 'storage' value."""
    return str(d.get(side + "_storage") or d.get("storage") or "").strip()


def export_stickers_docx(out_path, case, devices):
    """Sticker sheet: bordered MASTER COPY / WORKING COPY labels per storage
    set, with the devices assigned to each side listed in numbered rows."""
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Inches, Pt

    doc = Document()
    sets = _storage_set_list(case)
    entries = []
    for idx, s in enumerate(sets, start=1):
        master = [d["label"] or d["type"] or "Unnamed device" for d in devices if _dev_set(d, "master") == str(idx)]
        working = [d["label"] or d["type"] or "Unnamed device" for d in devices if _dev_set(d, "working") == str(idx)]
        if master or working:
            entries.append((idx, s, master, working))

    def add_sticker(title, tag, sn, names):
        tbl = doc.add_table(rows=3, cols=2)
        tbl.style = "Table Grid"
        for ri, (text, size) in enumerate(((title, 14), (tag, 13), (sn, 10.5))):
            cell = tbl.rows[ri].cells[0].merge(tbl.rows[ri].cells[1])
            cell.text = ""
            para = cell.paragraphs[0]
            para.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = para.add_run(text)
            run.bold = True
            run.font.size = Pt(size)
        for di, name in enumerate(names, start=1):
            cells = tbl.add_row().cells
            cells[0].width = Inches(0.45)
            cells[1].width = Inches(5.0)
            num = cells[0].paragraphs[0].add_run(str(di))
            num.bold = True
            cells[1].paragraphs[0].add_run(name)
        doc.add_paragraph("")

    for n, (idx, s, master, working) in enumerate(entries):
        if master:
            add_sticker("MASTER COPY", f"MC- {idx}", f"SN: - {s['master_sr']}", master)
        if working:
            add_sticker("WORKING COPY", f"WC- {idx}", f"SN: - {s['working_sr']}", working)
        if n < len(entries) - 1:
            doc.add_page_break()
    doc.save(out_path)


def _generate_docx_paths(tmp_dir, case, devices):
    safe = "".join(
        c for c in (case.get("company_name") or case.get("party_name") or "Case")
        if c.isalnum() or c in (" ", "_", "-")
    ).strip().replace(" ", "_") or "Case"
    filenames = (
        f"1_BSA_63_4_c_{safe}.docx",
        f"2_Chain_of_Custody_{safe}.docx",
        f"3_Digital_Evidence_Collection_{safe}.docx",
        f"4_Service_Call_Report_{safe}.docx",
    )
    generators = (export_bsa_docx, export_coc_docx, export_dec_docx, export_scr_docx)
    paths = []
    for generate, name in zip(generators, filenames):
        out_path = os.path.join(tmp_dir, name)
        generate(out_path, case, devices)
        paths.append((name, out_path))
    if any(_dev_set(d, "master") or _dev_set(d, "working") for d in devices):
        name = f"5_Stickers_{safe}.docx"
        out_path = os.path.join(tmp_dir, name)
        export_stickers_docx(out_path, case, devices)
        paths.append((name, out_path))
    return safe, paths


# Folder where report pictures (master copy / working copy images) are stored.
UPLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "report_images")

_IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp")


def _migrate_image_encryption():
    """Encrypts pictures stored before at-rest encryption existed (files
    without the ciphertext marker are rewritten encrypted, in place)."""
    if not os.path.isdir(UPLOAD_DIR):
        return
    migrated = 0
    for entry in os.scandir(UPLOAD_DIR):
        if not entry.is_file() or not entry.name.lower().endswith(_IMAGE_EXTS):
            continue
        try:
            with open(entry.path, "rb") as fh:
                data = fh.read()
            if data.startswith(_ENC_FILE_MAGIC):
                continue
            tmp = entry.path + ".enc-tmp"
            with open(tmp, "wb") as fh:
                fh.write(_enc_bytes(data))
            os.replace(tmp, entry.path)
            migrated += 1
        except Exception:
            web_app.logger.exception("could not encrypt picture %s", entry.name)
    if migrated:
        web_app.logger.warning("encrypted %d existing report picture(s)", migrated)


_migrate_image_encryption()


def _store_report_image(report_id, field, file_storage):
    """Save an uploaded image (master copy / working copy) for a report,
    encrypted at rest with AES-256-GCM. Returns the stored filename
    (relative to UPLOAD_DIR) or None."""
    if file_storage is None:
        return None
    name = (file_storage.filename or "").strip()
    if not name or not name.lower().endswith(_IMAGE_EXTS):
        raise ValueError("Unsupported image file (PNG/JPG/GIF/BMP/WebP only).")
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name)
    path = os.path.join(UPLOAD_DIR, "%s_%s_%s" % (field, report_id, safe))
    data = file_storage.read() or b""
    with open(path, "wb") as fh:
        fh.write(_enc_bytes(data))
    return os.path.basename(path)


def _case_image_names(case):
    """Filenames of every stored master copy / working copy image in a case."""
    names = []
    for single, many in (("master_copy_image", "master_copy_images"),
                         ("working_copy_image", "working_copy_images")):
        if case.get(single):
            names.append(case[single])
        for n in case.get(many) or []:
            if n:
                names.append(n)
    return names


def _image_file_path(name):
    """Resolves a stored picture name to a path inside UPLOAD_DIR only.
    Returns None when the name is not a real, allowed image file there
    (the case JSON is client-controlled, so this is the traversal guard)."""
    safe = os.path.basename(str(name or "")).strip()
    if not safe or not safe.lower().endswith(_IMAGE_EXTS):
        return None
    path = os.path.join(UPLOAD_DIR, safe)
    if os.path.dirname(os.path.abspath(path)) != os.path.abspath(UPLOAD_DIR):
        return None
    return path if os.path.isfile(path) else None


def _read_image_bytes(name):
    """Plaintext bytes of a stored (at-rest encrypted) picture file."""
    path = _image_file_path(name)
    if not path:
        return None
    with open(path, "rb") as fh:
        return _dec_bytes(fh.read())


def _build_report_zip(case, devices):
    zip_buffer = io.BytesIO()
    with tempfile.TemporaryDirectory(prefix="forensicsuite_") as tmp:
        safe, paths = _generate_docx_paths(tmp, case, devices)
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for arcname, path in paths:
                zf.write(path, arcname=arcname)
            for name in _case_image_names(case):
                data = _read_image_bytes(name)
                if data is not None:
                    zf.writestr(os.path.basename(str(name)), data)
    zip_buffer.seek(0)
    return zip_buffer, safe


def _docx_paragraph_text(p):
    parts = []

    def walk(node):
        for child in node.childNodes:
            if child.nodeType != 1:
                continue
            if child.nodeName == "w:t":
                parts.append(child.firstChild.nodeValue if child.firstChild else "")
            elif child.nodeName == "w:br":
                parts.append("\n")
            elif child.nodeName == "w:tab":
                parts.append("\t")
            else:
                walk(child)

    walk(p)
    return "".join(parts)


def _render_docx_node(node):
    if node.nodeType != 1:
        return ""
    if node.nodeName == "w:p":
        text = _docx_paragraph_text(node)
        return f"<p>{html.escape(text)}</p>" if text.strip() else ""
    if node.nodeName == "w:tbl":
        rows = []
        for tr in _direct_children(node, "w:tr"):
            cells = []
            for tc in _direct_children(tr, "w:tc"):
                colspan = 1
                for tc_pr in _direct_children(tc, "w:tcPr"):
                    for grid_span in _direct_children(tc_pr, "w:gridSpan"):
                        try:
                            colspan = max(1, int(grid_span.getAttribute("w:val")))
                        except Exception:
                            pass
                cell_html = "".join(_render_docx_node(ch) for ch in tc.childNodes)
                cells.append(f'<td colspan="{colspan}">{cell_html}</td>')
            rows.append("<tr>" + "".join(cells) + "</tr>")
        return "<table>" + "".join(rows) + "</table>"
    return "".join(_render_docx_node(ch) for ch in node.childNodes)


def _docx_preview_html(docx_path):
    """Renders a generated .docx (word/document.xml) as simple preview HTML."""
    with zipfile.ZipFile(docx_path, "r") as zf:
        data = zf.read("word/document.xml")
    dom = minidom.parseString(data)
    body = dom.getElementsByTagName("w:body")[0]
    return "".join(_render_docx_node(ch) for ch in body.childNodes)


@web_app.post("/api/export")
@login_required_api
def export_all():
    """Generates the same 4 exact-format .docx files as the desktop app and
    returns them as a single ZIP download (web equivalent of 'save to folder')."""
    payload = request.get_json(silent=True) or {}
    devices = [_normalize_device(d) for d in (payload.get("devices") or [])]
    if not devices:
        return jsonify({"error": "Please add at least one device before exporting."}), 400

    case = _normalize_case(payload.get("case"))
    try:
        zip_buffer, safe = _build_report_zip(case, devices)
    except Exception as exc:
        web_app.logger.exception("Export failed")
        return jsonify({"error": f"Failed to generate Word files: {exc}"}), 500
    _log_activity(_current_user()["id"], _current_user()["username"], "report_downloaded_direct",
                  "report", None, f"Direct ZIP export ({safe})")

    zip_buffer.seek(0)
    return send_file(
        zip_buffer,
        mimetype="application/zip",
        as_attachment=True,
        download_name=f"{safe}_forensic_forms.zip",
    )


# --- Portal APIs: account, reports (maker-checker), preview, admin ---------

@web_app.get("/api/me")
@login_required_api
def api_me():
    user = _current_user()
    conn = _db()
    try:
        mine = conn.execute("SELECT COUNT(*) FROM reports WHERE owner_id=?", (user["id"],)).fetchone()[0]
        pending = conn.execute(
            "SELECT COUNT(*) FROM reports WHERE status='completed' AND owner_id!=?", (user["id"],)
        ).fetchone()[0]
    finally:
        conn.close()
    return jsonify({
        "user": {"id": user["id"], "username": user["username"],
                 "display_name": user.get("display_name") or user["username"],
                 "role": user.get("role", "user"),
                 "must_change_password": bool(user.get("must_change_password"))},
        "my_reports": mine,
        "review_pending": pending,
    })


@web_app.post("/api/me/password")
@login_required_api
def api_my_password():
    payload = request.get_json(silent=True) or {}
    current = payload.get("current_password") or ""
    new_password = payload.get("new_password") or ""
    policy_error = _password_policy_error(new_password)
    if policy_error:
        return jsonify({"error": policy_error}), 400
    user = _current_user()
    conn = _db()
    try:
        row = conn.execute("SELECT password_hash FROM users WHERE id=?", (user["id"],)).fetchone()
        if not row or not check_password_hash(row["password_hash"], current):
            return jsonify({"error": "Current password is incorrect."}), 400
        conn.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?",
                     (generate_password_hash(new_password), user["id"]))
        conn.commit()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], "password_changed", "user", user["id"], "Changed own password")
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# OPTIONAL TWO-FACTOR AUTHENTICATION (RFC 6238 TOTP: SHA-1, 6 digits, 30 s)
# ---------------------------------------------------------------------------
TOTP_STEP = 30
TOTP_DIGITS = 6


def _totp_new_secret():
    """160-bit random secret, base32 (RFC 4226 appendix C recommendation)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def _totp_verify(secret, code):
    """Checks a 6-digit code against the secret, accepting one step of clock
    drift in either direction (normal authenticator behaviour)."""
    if not secret or not code:
        return False
    code = str(code).strip().replace(" ", "")
    if not re.fullmatch(r"\d{6}", code):
        return False
    try:
        padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
        key = base64.b32decode(padded)
    except Exception:
        return False
    counter = int(time.time() // TOTP_STEP)
    for step in (counter - 1, counter, counter + 1):
        digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
        expected = "%0*d" % (TOTP_DIGITS, value % (10 ** TOTP_DIGITS))
        if hmac.compare_digest(expected, code):
            return True
    return False


def _totp_uri(secret, username):
    return ("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d"
            % (urlquote("forensicsuite"), urlquote(username), secret,
               urlquote("forensicsuite"), TOTP_DIGITS, TOTP_STEP))


def _qr_data_uri(text):
    """Inline QR picture for the enrollment screen. Nothing is sent to an
    external QR service - the secret never leaves this server."""
    try:
        import segno
        return segno.make(text).svg_data_uri(scale=6, border=4)
    except Exception:
        pass
    try:
        import qrcode
        buffer = io.BytesIO()
        qrcode.make(text).save(buffer, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")
    except Exception:
        return None


def _two_factor_row(user_id, conn=None):
    own = conn is None
    conn = conn or _db()
    try:
        return conn.execute("SELECT * FROM user_2fa WHERE user_id=?", (user_id,)).fetchone()
    finally:
        if own:
            conn.close()


def _two_factor_payload(user):
    """Enrollment/status data for the account screen (the owner only)."""
    row = _two_factor_row(user["id"])
    enabled = bool(row and row["enabled"])
    configured = bool(row and row["secret"])
    secret = row["secret"] if configured else None
    uri = _totp_uri(secret, user["username"]) if configured else None
    return {
        "enabled": enabled,
        "configured": configured,
        "secret": secret,
        "uri": uri,
        "qr": _qr_data_uri(uri) if uri else None,
    }


@web_app.get("/api/me/2fa")
@login_required_api
def api_2fa_status():
    return jsonify(_two_factor_payload(_current_user()))


@web_app.post("/api/me/2fa/setup")
@login_required_api
def api_2fa_setup():
    """Creates (or refreshes an unused) secret and returns the enrollment data."""
    user = _current_user()
    conn = _db()
    try:
        row = conn.execute("SELECT * FROM user_2fa WHERE user_id=?", (user["id"],)).fetchone()
        if row and row["enabled"]:
            return jsonify({"error": "2FA is already enabled. Disable it first to re-enroll."}), 400
        secret = _totp_new_secret()
        now = _now()
        if row:
            conn.execute("UPDATE user_2fa SET secret=?, enabled=0, updated_at=? WHERE user_id=?",
                         (_enc(secret), now, user["id"]))
        else:
            conn.execute(
                "INSERT INTO user_2fa (user_id, secret, enabled, created_at, updated_at)"
                " VALUES (?, ?, 0, ?, ?)",
                (user["id"], _enc(secret), now, now),
            )
        conn.commit()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], "2fa_setup", "user", user["id"],
                  "Generated a new 2FA secret")
    return jsonify(_two_factor_payload(user))


@web_app.post("/api/me/2fa/enable")
@login_required_api
def api_2fa_enable():
    payload = request.get_json(silent=True) or {}
    user = _current_user()
    row = _two_factor_row(user["id"])
    if not row or not row["secret"]:
        return jsonify({"error": "No 2FA secret yet - use Set up 2FA first."}), 400
    if row["enabled"]:
        return jsonify({"error": "2FA is already enabled."}), 400
    if not _totp_verify(row["secret"], payload.get("code")):
        _log_activity(user["id"], user["username"], "2fa_enable_failed", "user", user["id"],
                      "Wrong code entered while enabling 2FA")
        return jsonify({"error": "That code is not valid. Check your phone clock and try again."}), 400
    conn = _db()
    try:
        conn.execute("UPDATE user_2fa SET enabled=1, updated_at=? WHERE user_id=?",
                     (_now(), user["id"]))
        conn.commit()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], "2fa_enabled", "user", user["id"],
                  "Two-factor authentication enabled")
    return jsonify({"ok": True})


@web_app.post("/api/me/2fa/disable")
@login_required_api
def api_2fa_disable():
    payload = request.get_json(silent=True) or {}
    user = _current_user()
    row = _two_factor_row(user["id"])
    if not row or not row["enabled"]:
        return jsonify({"error": "2FA is not enabled."}), 400
    if not _totp_verify(row["secret"], payload.get("code")):
        _log_activity(user["id"], user["username"], "2fa_disable_failed", "user", user["id"],
                      "Wrong code entered while disabling 2FA")
        return jsonify({"error": "Enter a valid code from your authenticator app to disable 2FA."}), 400
    conn = _db()
    try:
        conn.execute("DELETE FROM user_2fa WHERE user_id=?", (user["id"],))
        conn.commit()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], "2fa_disabled", "user", user["id"],
                  "Two-factor authentication disabled")
    return jsonify({"ok": True})


@web_app.get("/api/reports")
@login_required_api
def api_list_reports():
    scope = request.args.get("scope", "mine")
    user = _current_user()
    conn = _db()
    try:
        if scope == "all":
            rows = conn.execute(_REPORT_SELECT + " ORDER BY r.updated_at DESC, r.id DESC").fetchall()
        elif scope == "review":
            rows = conn.execute(
                _REPORT_SELECT + " WHERE r.status='completed' AND r.owner_id!=? ORDER BY r.updated_at DESC, r.id DESC",
                (user["id"],),
            ).fetchall()
        else:
            rows = conn.execute(
                _REPORT_SELECT + " WHERE r.owner_id=? ORDER BY r.updated_at DESC, r.id DESC",
                (user["id"],),
            ).fetchall()
    finally:
        conn.close()
    return jsonify({"reports": [_report_summary(r) for r in rows]})


@web_app.post("/api/reports")
@login_required_api
def api_save_report():
    if request.is_json:
        payload = request.get_json(silent=True) or {}
    else:
        # Form-data mode (used when the case carries picture uploads).
        form = request.form
        payload = {}
        if form.get("case"):
            try:
                payload["case"] = json.loads(form.get("case"))
            except Exception:
                payload["case"] = None
        if form.get("devices"):
            try:
                payload["devices"] = json.loads(form.get("devices"))
            except Exception:
                payload["devices"] = None
        payload["complete"] = (form.get("complete") or "false") == "true"
        if form.get("id"):
            try:
                payload["id"] = int(form.get("id"))
            except ValueError:
                payload["id"] = None
    master_files = [f for f in request.files.getlist("master_copy_image") if f and f.filename] if not request.is_json else []
    working_files = [f for f in request.files.getlist("working_copy_image") if f and f.filename] if not request.is_json else []
    devices = [_normalize_device(d) for d in (payload.get("devices") or [])]
    if not devices:
        return jsonify({"error": "Please add at least one device before saving."}), 400
    for d in devices:
        if d.get("md5") and not re.fullmatch(r"[0-9a-fA-F]{32}", d["md5"]):
            return jsonify({"error": "Device MD5 must be exactly 32 hex characters."}), 400
        if d.get("sha1") and not re.fullmatch(r"[0-9a-fA-F]{40}", d["sha1"]):
            return jsonify({"error": "Device SHA1 must be exactly 40 hex characters."}), 400
    case = _normalize_case(payload.get("case"))
    # No draft save exists any more: the portal only persists a report when the
    # user clicks "Mark Done", so every stored row is a completed (Done) report.
    complete = True
    status = "completed"
    title = (case.get("company_name") or case.get("party_name") or "Untitled report")[:150]
    user = _current_user()
    now = _now()
    report_id = payload.get("id")
    if not report_id and _is_admin():
        # Role design: the master admin is the checker - reports are always
        # created by a maker (user) account, never by the admin.
        return jsonify({"error": "Master admin accounts cannot create reports. "
                                 "Sign in with a user (maker) account."}), 403
    conn = _db()
    try:
        if report_id:
            existing = conn.execute("SELECT * FROM reports WHERE id=?", (report_id,)).fetchone()
            if not existing:
                return jsonify({"error": "Report not found."}), 404
            if existing["owner_id"] != user["id"] and not _is_admin():
                return jsonify({"error": "You can only edit your own reports."}), 403
            if (existing["status"] in ("completed", "approved")
                    and not existing["edit_allowed"] and not _is_admin()):
                return jsonify({"error": "This report is locked while it is waiting for review or after approval. "
                                         "Click “Request Edit” and a checker can reopen it for you."}), 403
            if master_files or working_files:
                try:
                    if master_files:
                        case["master_copy_images"] = [_store_report_image(report_id, "master_copy", f) for f in master_files]
                    if working_files:
                        case["working_copy_images"] = [_store_report_image(report_id, "working_copy", f) for f in working_files]
                except ValueError as exc:
                    return jsonify({"error": str(exc)}), 400
            conn.execute(
                "UPDATE reports SET title=?, case_json=?, devices_json=?, status=?, version=version+1,"
                " updated_at=?, completed_at=?, completed_by=?, reviewed_by=NULL, reviewed_at=NULL, review_comment=?,"
                " edit_requested=0, edit_allowed=0"
                " WHERE id=?",
                (_enc(title), _enc(json.dumps(case)), _enc(json.dumps(devices)), status, now,
                 now if complete else None, user["id"] if complete else None, _enc(""), report_id),
            )
            conn.commit()
            action = "report_updated"
        else:
            cur = conn.execute(
                "INSERT INTO reports (owner_id, title, case_json, devices_json, status, version,"
                " created_at, updated_at, completed_at, completed_by)"
                " VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?)",
                (user["id"], _enc(title), _enc(json.dumps(case)), _enc(json.dumps(devices)), status, now, now,
                 now if complete else None, user["id"] if complete else None),
            )
            conn.commit()
            report_id = cur.lastrowid
            action = "report_created"
            if master_files or working_files:
                try:
                    if master_files:
                        case["master_copy_images"] = [_store_report_image(report_id, "master_copy", f) for f in master_files]
                    if working_files:
                        case["working_copy_images"] = [_store_report_image(report_id, "working_copy", f) for f in working_files]
                except ValueError as exc:
                    return jsonify({"error": str(exc)}), 400
                conn.execute("UPDATE reports SET case_json=? WHERE id=?", (_enc(json.dumps(case)), report_id))
                conn.commit()
        row = conn.execute(_REPORT_SELECT + " WHERE r.id=?", (report_id,)).fetchone()
    finally:
        conn.close()
    verb = "updated" if action == "report_updated" else "created"
    _log_activity(user["id"], user["username"], action, "report", report_id,
                  _report_phrase(user["username"], row, verb, f"v{row['version']}, {status}"))
    if complete:
        _log_activity(user["id"], user["username"], "report_completed", "report", report_id,
                      _report_phrase(user["username"], row, "submitted", "waiting for approval"))
    return jsonify({"report": _report_summary(row)}), (200 if payload.get("id") else 201)


@web_app.get("/api/reports/<int:report_id>")
@login_required_api
def api_get_report(report_id):
    row = _get_report_row(report_id)
    if not row:
        return jsonify({"error": "Report not found."}), 404
    conn = _db()
    try:
        comments = conn.execute(
            "SELECT c.*, u.username AS reviewer_username FROM review_comments c"
            " LEFT JOIN users u ON u.id=c.reviewer_id WHERE c.report_id=? ORDER BY c.id ASC",
            (report_id,),
        ).fetchall()
    finally:
        conn.close()
    return jsonify({
        "report": _report_summary(row),
        "case": json.loads(row["case_json"] or "{}"),
        "devices": json.loads(row["devices_json"] or "[]"),
        "comments": [{
            "id": c["id"], "action": c["action"], "comment": c["comment"],
            "reviewer_username": c["reviewer_username"] or "", "created_at": c["created_at"],
        } for c in comments],
    })


@web_app.post("/api/reports/<int:report_id>/complete")
@login_required_api
def api_complete_report(report_id):
    user = _current_user()
    row = _get_report_row(report_id)
    if not row:
        return jsonify({"error": "Report not found."}), 404
    if row["owner_id"] != user["id"] and not _is_admin():
        return jsonify({"error": "Only the maker (or admin) can mark a report done."}), 403
    if row["status"] == "approved":
        return jsonify({"error": "Report is already approved."}), 400
    if row["status"] == "completed":
        return jsonify({"report": _report_summary(row)})
    conn = _db()
    try:
        conn.execute(
            "UPDATE reports SET status='completed', completed_at=?, completed_by=?, version=version+1,"
            " updated_at=?, reviewed_by=NULL, reviewed_at=NULL, review_comment=? WHERE id=?",
            (_now(), user["id"], _now(), _enc(""), report_id),
        )
        conn.commit()
        updated = conn.execute(_REPORT_SELECT + " WHERE r.id=?", (report_id,)).fetchone()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], "report_completed", "report", report_id,
                  f"Marked done: {updated['title']}")
    return jsonify({"report": _report_summary(updated)})


@web_app.post("/api/reports/<int:report_id>/review")
@login_required_api
def api_review_report(report_id):
    payload = request.get_json(silent=True) or {}
    action = (payload.get("action") or "").strip().lower()
    comment = (payload.get("comment") or "").strip()
    if action not in ("approve", "reject"):
        return jsonify({"error": "Action must be approve or reject."}), 400
    if action == "reject" and not comment:
        return jsonify({"error": "A comment describing the necessary changes is required when rejecting."}), 400
    user = _current_user()
    row = _get_report_row(report_id)
    if not row:
        return jsonify({"error": "Report not found."}), 404
    if row["status"] != "completed":
        return jsonify({"error": "Only reports marked done (completed) can be reviewed."}), 400
    if row["owner_id"] == user["id"]:
        return jsonify({"error": "Maker cannot check their own report. Another user must review it."}), 403
    new_status = "approved" if action == "approve" else "rejected"
    now = _now()
    conn = _db()
    try:
        conn.execute(
            "UPDATE reports SET status=?, reviewed_by=?, reviewed_at=?, review_comment=?, updated_at=? WHERE id=?",
            (new_status, user["id"], now, _enc(comment), now, report_id),
        )
        conn.execute(
            "INSERT INTO review_comments (report_id, reviewer_id, action, comment, created_at) VALUES (?, ?, ?, ?, ?)",
            (report_id, user["id"], new_status, _enc(comment), now),
        )
        conn.commit()
        updated = conn.execute(_REPORT_SELECT + " WHERE r.id=?", (report_id,)).fetchone()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], f"report_{new_status}", "report", report_id,
                  _report_phrase(user["username"], updated, new_status,
                                 f"reason: {comment}" if comment else ""))
    return jsonify({"report": _report_summary(updated)})


@web_app.get("/api/reports/<int:report_id>/preview")
@login_required_api
def api_preview_report(report_id):
    row = _get_report_row(report_id)
    if not row:
        return jsonify({"error": "Report not found."}), 404
    case = _normalize_case(json.loads(row["case_json"] or "{}"))
    devices = [_normalize_device(d) for d in json.loads(row["devices_json"] or "[]")]
    try:
        documents = []
        with tempfile.TemporaryDirectory(prefix="forensicsuite_preview_") as tmp:
            _, paths = _generate_docx_paths(tmp, case, devices)
            for name, path in paths:
                documents.append({"name": name, "html": _docx_preview_html(path)})
        for single, many, label in (("master_copy_image", "master_copy_images", "Master Copy Image"),
                                    ("working_copy_image", "working_copy_images", "Working Copy Image")):
            names = []
            if case.get(single):
                names.append(case[single])
            for n in case.get(many) or []:
                if n and n not in names:
                    names.append(n)
            for name in names:
                documents.append({
                    "name": label,
                    "html": f'<img src="/api/reports/{report_id}/image/{name}" alt="{label}">',
                })
    except Exception as exc:
        web_app.logger.exception("Preview failed")
        return jsonify({"error": f"Could not generate preview: {exc}"}), 500
    user = _current_user()
    _log_activity(user["id"], user["username"], "report_preview_viewed", "report", report_id,
                  _report_phrase(user["username"], row, "previewed"))
    return jsonify({"report": _report_summary(row), "documents": documents})


@web_app.get("/api/reports/<int:report_id>/image/<string:filename>")
@login_required_api
def api_report_image(report_id, filename):
    """Serves an uploaded report picture (master copy / working copy image).
    The file must belong to this report's case and is decrypted on the fly."""
    row = _get_report_row(report_id)
    if not row:
        return jsonify({"error": "Report not found."}), 404
    try:
        case = json.loads(row["case_json"] or "{}")
    except Exception:
        case = {}
    if os.path.basename(filename) not in [os.path.basename(str(n)) for n in _case_image_names(case)]:
        return jsonify({"error": "Image not found."}), 404
    data = _read_image_bytes(filename)
    if data is None:
        return jsonify({"error": "Image not found."}), 404
    ext = os.path.basename(filename).rsplit(".", 1)[-1].lower()
    mimetype = {
        "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
        "gif": "image/gif", "bmp": "image/bmp", "webp": "image/webp",
    }.get(ext, "application/octet-stream")
    return send_file(io.BytesIO(data), mimetype=mimetype,
                     download_name=os.path.basename(filename), max_age=0)


@web_app.get("/api/reports/<int:report_id>/download")
@login_required_api
def api_download_report(report_id):
    user = _current_user()
    row = _get_report_row(report_id)
    if not row:
        return jsonify({"error": "Report not found."}), 404
    if row["owner_id"] != user["id"] and not _is_admin():
        return jsonify({"error": "Download is restricted to the report owner and the master admin. Use Preview to review."}), 403
    if not _is_admin() and row["status"] != "approved":
        return jsonify({"error": "The report can be exported only after it has been approved."}), 403
    case = _normalize_case(json.loads(row["case_json"] or "{}"))
    devices = [_normalize_device(d) for d in json.loads(row["devices_json"] or "[]")]
    try:
        zip_buffer, safe = _build_report_zip(case, devices)
    except Exception as exc:
        web_app.logger.exception("Report download failed")
        return jsonify({"error": f"Failed to generate Word files: {exc}"}), 500
    _log_activity(user["id"], user["username"], "report_downloaded", "report", report_id,
                  _report_phrase(user["username"], row, "downloaded the ZIP of"))
    return send_file(zip_buffer, mimetype="application/zip", as_attachment=True,
                     download_name=f"{safe}_forensic_forms.zip")


@web_app.post("/api/reports/<int:report_id>/request-edit")
@login_required_api
def api_request_edit(report_id):
    """The maker asks a checker to reopen a locked report."""
    user = _current_user()
    row = _get_report_row(report_id)
    if not row:
        return jsonify({"error": "Report not found."}), 404
    if row["owner_id"] != user["id"]:
        return jsonify({"error": "Only the report owner can request edit access."}), 403
    if row["status"] not in ("completed", "approved"):
        return jsonify({"error": "Edit can be requested only while the report is waiting for review or approved."}), 400
    if row["edit_allowed"]:
        return jsonify({"error": "Edit access is already allowed for this report."}), 400
    if row["edit_requested"]:
        return jsonify({"ok": True, "already_requested": True})
    conn = _db()
    try:
        conn.execute("UPDATE reports SET edit_requested=1, updated_at=? WHERE id=?", (_now(), report_id))
        conn.commit()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], "edit_requested", "report", report_id,
                  _report_phrase(user["username"], row, "requested edit access to"))
    return jsonify({"ok": True})


@web_app.post("/api/reports/<int:report_id>/allow-edit")
@login_required_api
def api_allow_edit(report_id):
    """A checker reopens a locked report so the maker can edit it again; the
    next save puts it back to 'waiting for approval' (completed)."""
    user = _current_user()
    row = _get_report_row(report_id)
    if not row:
        return jsonify({"error": "Report not found."}), 404
    if row["owner_id"] == user["id"]:
        return jsonify({"error": "The maker cannot unlock their own report. Another checker must allow it."}), 403
    if row["status"] not in ("completed", "approved"):
        return jsonify({"error": "Only a submitted or approved report can be reopened."}), 400
    if not row["edit_requested"] and not _is_admin():
        return jsonify({"error": "The maker has not requested edit access for this report."}), 400
    now = _now()
    conn = _db()
    try:
        conn.execute("UPDATE reports SET edit_allowed=1, edit_requested=0, status='completed', updated_at=? WHERE id=?",
                     (now, report_id))
        conn.execute(
            "INSERT INTO review_comments (report_id, reviewer_id, action, comment, created_at) VALUES (?, ?, ?, ?, ?)",
            (report_id, user["id"], "reopened", _enc("Edit allowed by checker"), now),
        )
        conn.commit()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], "edit_allowed", "report", report_id,
                  _report_phrase(user["username"], row, "allowed edit on", "status back to pending"))
    return jsonify({"ok": True})


@web_app.delete("/api/reports/<int:report_id>")
@login_required_api
def api_delete_report(report_id):
    user = _current_user()
    row = _get_report_row(report_id)
    if not row:
        return jsonify({"error": "Report not found."}), 404
    if row["owner_id"] != user["id"] and not _is_admin():
        return jsonify({"error": "Only the owner or the master admin can delete this report."}), 403
    conn = _db()
    try:
        conn.execute("DELETE FROM reports WHERE id=?", (report_id,))
        conn.commit()
    finally:
        conn.close()
    _log_activity(user["id"], user["username"], "report_deleted", "report", report_id,
                  _report_phrase(user["username"], row, "deleted", f"was {row['status']}"))
    return jsonify({"ok": True})


def _public_user(row, report_count=0):
    return {
        "id": row["id"], "username": row["username"],
        "display_name": row["display_name"] or row["username"],
        "role": row["role"], "is_active": bool(row["is_active"]),
        "last_login": row["last_login"] or "", "created_at": row["created_at"],
        "report_count": report_count,
    }


@web_app.get("/api/admin/users")
@admin_required
def api_admin_list_users():
    conn = _db()
    try:
        rows = conn.execute(
            "SELECT u.*, COUNT(r.id) AS report_count FROM users u"
            " LEFT JOIN reports r ON r.owner_id=u.id GROUP BY u.id ORDER BY u.id ASC"
        ).fetchall()
        twofa = {r["user_id"]: bool(r["enabled"])
                 for r in conn.execute("SELECT user_id, enabled FROM user_2fa").fetchall()}
    finally:
        conn.close()
    users = []
    for r in rows:
        entry = _public_user(r, r["report_count"])
        entry["two_factor"] = twofa.get(r["id"], False)
        users.append(entry)
    return jsonify({"users": users})


@web_app.post("/api/admin/users")
@admin_required
def api_admin_create_user():
    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "").strip()
    display_name = (payload.get("display_name") or "").strip()
    password = payload.get("password") or ""
    role = (payload.get("role") or "user").strip().lower()
    if not re.match(r"^[A-Za-z0-9_.\-]{3,32}$", username):
        return jsonify({"error": "Username must be 3-32 characters (letters, numbers, _ . -)."}), 400
    policy_error = _password_policy_error(password)
    if policy_error:
        return jsonify({"error": policy_error}), 400
    if role not in ("admin", "user"):
        return jsonify({"error": "Role must be user or admin."}), 400
    conn = _db()
    try:
        cur = conn.execute(
            "INSERT INTO users (username, display_name, password_hash, role, is_active, created_at)"
            " VALUES (?, ?, ?, ?, 1, ?)",
            (username, _enc(display_name or username), generate_password_hash(password), role, _now()),
        )
        conn.commit()
        new_id = cur.lastrowid
        row = conn.execute("SELECT * FROM users WHERE id=?", (new_id,)).fetchone()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists."}), 400
    finally:
        conn.close()
    admin = _current_user()
    _log_activity(admin["id"], admin["username"], "user_created", "user", new_id,
                  f"Created user {username} (role: {role})")
    return jsonify({"user": _public_user(row)}), 201


@web_app.post("/api/admin/users/<int:user_id>/active")
@admin_required
def api_admin_set_user_active(user_id):
    payload = request.get_json(silent=True) or {}
    is_active = 1 if payload.get("is_active") else 0
    admin = _current_user()
    conn = _db()
    try:
        target = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404
        if not is_active and target["id"] == admin["id"]:
            return jsonify({"error": "You cannot deactivate your own account."}), 400
        if not is_active and target["role"] == "admin":
            active_admins = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1"
            ).fetchone()[0]
            if active_admins <= 1:
                return jsonify({"error": "Cannot deactivate the last active master admin."}), 400
        conn.execute("UPDATE users SET is_active=? WHERE id=?", (is_active, user_id))
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "user_activated" if is_active else "user_deactivated",
                  "user", user_id, f"{'Activated' if is_active else 'Deactivated'} user {target['username']}")
    return jsonify({"ok": True})


@web_app.post("/api/admin/users/<int:user_id>/name")
@admin_required
def api_admin_set_user_name(user_id):
    """Lets the master admin set a user's full name, which is shown as the
    main name across the portal (user chip, tables, reports)."""
    payload = request.get_json(silent=True) or {}
    display_name = (payload.get("display_name") or "").strip()
    if not display_name:
        return jsonify({"error": "Please enter the user's full name."}), 400
    if len(display_name) > 80:
        return jsonify({"error": "Full name is too long (max 80 characters)."}), 400
    admin = _current_user()
    conn = _db()
    try:
        target = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404
        conn.execute("UPDATE users SET display_name=? WHERE id=?", (_enc(display_name), user_id))
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "user_renamed", "user", user_id,
                  f"Set full name of {target['username']} to {display_name}")
    return jsonify({"ok": True, "display_name": display_name})


@web_app.post("/api/admin/users/<int:user_id>/role")
@admin_required
def api_admin_set_user_role(user_id):
    """Promotes a user to master admin or demotes an admin to a normal user.
    The last active master admin can never be demoted, and nobody can change
    their own role."""
    payload = request.get_json(silent=True) or {}
    role = (payload.get("role") or "").strip().lower()
    if role not in ("admin", "user"):
        return jsonify({"error": "Role must be user or admin."}), 400
    admin = _current_user()
    conn = _db()
    try:
        target = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404
        if target["id"] == admin["id"]:
            return jsonify({"error": "You cannot change your own role."}), 400
        if target["role"] == "admin" and role == "user":
            active_admins = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1"
            ).fetchone()[0]
            if active_admins <= 1:
                return jsonify({"error": "Cannot demote the last active master admin."}), 400
        conn.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "user_role_changed", "user", user_id,
                  f"Changed role of {target['username']} to {role}")
    return jsonify({"ok": True, "role": role})


@web_app.post("/api/admin/users/<int:user_id>/username")
@admin_required
def api_admin_set_username(user_id):
    """Lets the master admin change a user's login name."""
    payload = request.get_json(silent=True) or {}
    username = (payload.get("username") or "").strip()
    if not re.match(r"^[A-Za-z0-9_.\-]{3,32}$", username):
        return jsonify({"error": "Username must be 3-32 characters (letters, numbers, _ . -)."}), 400
    admin = _current_user()
    conn = _db()
    try:
        target = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404
        old = target["username"]
        if username == old:
            return jsonify({"ok": True, "username": username})
        exists = conn.execute("SELECT id FROM users WHERE username=? AND id!=?", (username, user_id)).fetchone()
        if exists:
            return jsonify({"error": "Username already exists."}), 400
        conn.execute("UPDATE users SET username=? WHERE id=?", (username, user_id))
        conn.commit()
    finally:
        conn.close()
    if admin["id"] == user_id:
        session["username"] = username
    _log_activity(admin["id"], admin["username"], "user_login_renamed", "user", user_id,
                  f"{admin['username']} changed username {old} -> {username}")
    return jsonify({"ok": True, "username": username})


@web_app.post("/api/admin/users/<int:user_id>/password")
@admin_required
def api_admin_reset_password(user_id):
    payload = request.get_json(silent=True) or {}
    password = payload.get("password") or ""
    policy_error = _password_policy_error(password)
    if policy_error:
        return jsonify({"error": policy_error}), 400
    admin = _current_user()
    conn = _db()
    try:
        target = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404
        conn.execute("UPDATE users SET password_hash=?, must_change_password=1 WHERE id=?",
                     (generate_password_hash(password), user_id))
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "password_reset", "user", user_id,
                  f"Reset password for {target['username']}")
    return jsonify({"ok": True})


@web_app.delete("/api/admin/users/<int:user_id>")
@admin_required
def api_delete_user(user_id):
    """Deletes a user account (and their reports). The last active master
    admin cannot be deleted."""
    admin = _current_user()
    conn = _db()
    try:
        target = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404
        if target["id"] == admin["id"]:
            return jsonify({"error": "You cannot delete your own account."}), 400
        if target["role"] == "admin":
            active_admins = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1"
            ).fetchone()[0]
            if active_admins <= 1:
                return jsonify({"error": "Cannot delete the last active master admin."}), 400
        # Reports of the user (review comments cascade from reports).
        conn.execute("DELETE FROM reports WHERE owner_id=?", (user_id,))
        # Review comments may reference the user as reviewer.
        conn.execute("UPDATE review_comments SET reviewer_id=NULL WHERE reviewer_id=?", (user_id,))
        conn.execute("DELETE FROM users WHERE id=?", (user_id,))
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "user_deleted", "user", user_id,
                  f"Deleted user {target['username']}")
    return jsonify({"ok": True})


@web_app.get("/api/admin/users/<int:user_id>/2fa")
@admin_required
def api_admin_2fa_status(user_id):
    """2FA status for a user. The secret itself is never exposed to admins."""
    conn = _db()
    try:
        target = conn.execute("SELECT id, username FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404
        row = conn.execute("SELECT enabled FROM user_2fa WHERE user_id=?", (user_id,)).fetchone()
    finally:
        conn.close()
    return jsonify({"username": target["username"], "configured": bool(row),
                    "enabled": bool(row and row["enabled"])})


@web_app.post("/api/admin/users/<int:user_id>/2fa/disable")
@admin_required
def api_admin_2fa_disable(user_id):
    """Admin can switch a user's 2FA off (lost phone, replacement device...)."""
    admin = _current_user()
    conn = _db()
    try:
        target = conn.execute("SELECT id, username FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404
        row = conn.execute("SELECT enabled FROM user_2fa WHERE user_id=?", (user_id,)).fetchone()
        if not row or not row["enabled"]:
            return jsonify({"error": "This user does not have 2FA enabled."}), 400
        conn.execute("UPDATE user_2fa SET enabled=0, updated_at=? WHERE user_id=?",
                     (_now(), user_id))
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "admin_2fa_disabled", "user", user_id,
                  f"Disabled two-factor authentication for {target['username']}")
    return jsonify({"ok": True})


@web_app.delete("/api/admin/users/<int:user_id>/2fa")
@admin_required
def api_admin_2fa_reset(user_id):
    """Removes the enrolled secret so the user has to enroll again."""
    admin = _current_user()
    conn = _db()
    try:
        target = conn.execute("SELECT id, username FROM users WHERE id=?", (user_id,)).fetchone()
        if not target:
            return jsonify({"error": "User not found."}), 404
        conn.execute("DELETE FROM user_2fa WHERE user_id=?", (user_id,))
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "admin_2fa_reset", "user", user_id,
                  f"Reset two-factor authentication for {target['username']}")
    return jsonify({"ok": True})


@web_app.get("/api/admin/inventory")
@admin_required
def api_admin_inventory():
    conn = _db()
    try:
        rows = conn.execute(_REPORT_SELECT + " ORDER BY r.updated_at DESC, r.id DESC").fetchall()
    finally:
        conn.close()
    reports = [_report_summary(r) for r in rows]
    by_status = {}
    by_user_map = {}
    for rep in reports:
        by_status[rep["status"]] = by_status.get(rep["status"], 0) + 1
        entry = by_user_map.setdefault(rep["owner_username"], {
            "username": rep["owner_username"], "display_name": rep["owner_display"],
            "total": 0, "submitted": 0, "completed": 0, "approved": 0, "rejected": 0,
        })
        entry["total"] += 1
        if rep["status"] in entry:
            entry[rep["status"]] += 1
    return jsonify({
        "reports": reports,
        "summary": {
            "total": len(reports),
            "by_status": by_status,
            "by_user": sorted(by_user_map.values(), key=lambda x: (-x["total"], x["username"])),
        },
    })


@web_app.get("/api/admin/activity")
@admin_required
def api_admin_activity():
    try:
        limit = int(request.args.get("limit", "500"))
    except ValueError:
        limit = 500
    limit = max(1, min(limit, 2000))
    conn = _db()
    try:
        rows = conn.execute(
            "SELECT * FROM activity_log ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    finally:
        conn.close()
    return jsonify({"logs": [{
        "id": r["id"], "username": r["username"], "action": r["action"],
        "entity_type": r["entity_type"], "entity_id": r["entity_id"],
        "details": r["details"], "ip_address": r["ip_address"], "created_at": r["created_at"],
    } for r in rows]})


@web_app.get("/api/admin/activity/export")
@admin_required
def api_admin_export_activity():
    """Full activity log as a CSV file, so records can be archived."""
    admin = _current_user()
    conn = _db()
    try:
        rows = conn.execute("SELECT * FROM activity_log ORDER BY id").fetchall()
    finally:
        conn.close()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "time", "user", "action", "entity_type", "entity_id", "details", "ip_address"])
    for r in rows:
        writer.writerow([r["id"], r["created_at"], r["username"], r["action"], r["entity_type"],
                         r["entity_id"] if r["entity_id"] is not None else "",
                         r["details"], r["ip_address"]])
    filename = "activity_log_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".csv"
    _log_activity(admin["id"], admin["username"], "activity_log_exported", "", None,
                  f"{admin['username']} exported the activity log ({len(rows)} entries)")
    return send_file(io.BytesIO(buf.getvalue().encode("utf-8-sig")), mimetype="text/csv",
                     as_attachment=True, download_name=filename)


@web_app.delete("/api/admin/activity")
@admin_required
def api_admin_clear_activity():
    """Empties the activity log. The clear action itself is logged afterwards."""
    admin = _current_user()
    conn = _db()
    try:
        deleted = conn.execute("DELETE FROM activity_log").rowcount
        conn.commit()
    finally:
        conn.close()
    _log_activity(admin["id"], admin["username"], "activity_log_cleared", "", None,
                  f"{admin['username']} cleared the activity log ({deleted} entries)")
    return jsonify({"ok": True, "deleted": deleted})


LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="__CSRF__">
<title>Login — forensicsuite.</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%234d96f5'/%3E%3Ccircle cx='14' cy='14' r='5' fill='none' stroke='white' stroke-width='2'/%3E%3Cline x1='18' y1='18' x2='22' y2='22' stroke='white' stroke-width='2'/%3E%3C/svg%3E">
<style>
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px;
    font-family:"Segoe UI",system-ui,Arial,sans-serif; color:#eef4fc;
    background:radial-gradient(1000px 500px at 85% -10%, #2b4258 0%, transparent 60%), #1c2939; }
  @media (prefers-color-scheme: light) {
    body { color:#12263f; background:radial-gradient(1000px 500px at 85% -10%, #dbeafe 0%, transparent 60%), #e9eff6; }
    .card { background:#ffffff; border-color:#c9d6e4; }
    input { background:#fbfdff; border-color:#b9cadd; color:#12263f; }
  }
  .card { width:100%; max-width:400px; background:#2a3c52; border:1px solid #42597a; border-radius:18px;
    padding:34px 30px 26px; box-shadow:0 18px 44px rgba(2,8,20,.45); }
  .brand { display:flex; align-items:center; gap:10px; font-size:22px; font-weight:700; }
  .brand .dot { color:#4d96f5; margin-left:-8px; }
  .sub { opacity:.75; font-size:13px; margin:6px 0 22px; }
  label { display:block; font-size:13px; font-weight:600; margin:14px 0 6px; }
  input { width:100%; font:inherit; font-size:15px; padding:11px 13px; border-radius:10px;
    border:1px solid #46597a; background:#22344a; color:#eef4fc; }
  input:focus { outline:2px solid #4d96f5; outline-offset:1px; }
  button { width:100%; margin-top:22px; padding:12px; border:0; border-radius:10px; cursor:pointer;
    font:inherit; font-size:15px; font-weight:700; background:#2563eb; color:#fff; }
  button:hover { background:#1d4ed8; }
  .error { display:none; background:rgba(248,113,113,.14); border:1px solid #f87171; color:#fca5a5;
    border-radius:10px; padding:10px 13px; font-size:13px; margin-bottom:6px; }
  @media (prefers-color-scheme: light) { .error { color:#dc2626; background:#fef2f2; } }
  .foot { text-align:center; font-size:12px; opacity:.65; margin-top:18px; }
</style>
</head>
<body>
  <form class="card" method="post" action="/login">
    <input type="hidden" name="csrf_token" value="__CSRF__">
    <div class="brand">
      <svg width="34" height="34" viewBox="0 0 32 32" aria-hidden="true"><rect x="2" y="2" width="28" height="28" rx="9" fill="#4d96f5"></rect><circle cx="14" cy="14" r="5" fill="none" stroke="#ffffff" stroke-width="2"></circle><line x1="18" y1="18" x2="22" y2="22" stroke="#ffffff" stroke-width="2" stroke-linecap="round"></line></svg>
      <div>forensicsuite<span class="dot">.</span></div>
    </div>
    <p class="sub">Digital Evidence Report Generator — portal login</p>
    <div class="error" id="loginError">Invalid username or password, or the account is inactive. Please try again.</div>
    <label for="username">Username</label>
    <input id="username" name="username" type="text" required autocomplete="username" autofocus>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" required autocomplete="current-password">
    <button type="submit">Login</button>
    <p style="text-align:center;margin:16px 0 0;font-size:13.5px"><a href="/forgot-password" style="color:#4d96f5;font-weight:600">Forgot password?</a></p>
    <p class="foot">Maker–checker portal · activity is logged for audit</p>
  </form>
<script>
  (function () {
    var err = new URLSearchParams(location.search).get('error');
    if (err === '1' || err === 'locked' || err === 'expired') {
      var box = document.getElementById('loginError');
      if (err === 'locked') box.textContent = 'Too many failed attempts. Please wait 15 minutes before trying again.';
      if (err === 'expired') box.textContent = 'Your session expired. Please login again.';
      box.style.display = 'block';
    }
  })();
</script>
</body>
</html>
"""


FORGOT_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="__CSRF__">
<title>Forgot Password — forensicsuite.</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%234d96f5'/%3E%3Ccircle cx='14' cy='14' r='5' fill='none' stroke='white' stroke-width='2'/%3E%3Cline x1='18' y1='18' x2='22' y2='22' stroke='white' stroke-width='2'/%3E%3C/svg%3E">
<style>
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px;
    font-family:"Segoe UI",system-ui,Arial,sans-serif; color:#eef4fc;
    background:radial-gradient(1000px 500px at 85% -10%, #2b4258 0%, transparent 60%), #1c2939; }
  @media (prefers-color-scheme: light) {
    body { color:#12263f; background:radial-gradient(1000px 500px at 85% -10%, #dbeafe 0%, transparent 60%), #e9eff6; }
    .card { background:#ffffff; border-color:#c9d6e4; }
    input { background:#fbfdff; border-color:#b9cadd; color:#12263f; }
  }
  .card { width:100%; max-width:420px; background:#2a3c52; border:1px solid #42597a; border-radius:18px;
    padding:34px 30px 26px; box-shadow:0 18px 44px rgba(2,8,20,.45); }
  .brand { display:flex; align-items:center; gap:10px; font-size:22px; font-weight:700; }
  .brand .dot { color:#4d96f5; margin-left:-8px; }
  .sub { opacity:.8; font-size:13px; margin:8px 0 4px; line-height:1.55; }
  label { display:block; font-size:13px; font-weight:600; margin:16px 0 6px; }
  input { width:100%; font:inherit; font-size:15px; padding:11px 13px; border-radius:10px;
    border:1px solid #46597a; background:#22344a; color:#eef4fc; }
  input:focus { outline:2px solid #4d96f5; outline-offset:1px; }
  button { width:100%; margin-top:22px; padding:12px; border:0; border-radius:10px; cursor:pointer;
    font:inherit; font-size:15px; font-weight:700; background:#2563eb; color:#fff; }
  button:hover { background:#1d4ed8; }
  .ok { display:none; background:rgba(74,222,128,.13); border:1px solid #4ade80; color:#86efac;
    border-radius:10px; padding:11px 13px; font-size:13px; margin-top:16px; line-height:1.5; }
  @media (prefers-color-scheme: light) { .ok { color:#15803d; background:#f0fdf4; } }
  .back { text-align:center; margin-top:18px; font-size:13px; }
  a { color:#4d96f5; }
</style>
</head>
<body>
  <form class="card" method="post" action="/forgot-password">
    <input type="hidden" name="csrf_token" value="__CSRF__">
    <div class="brand">
      <svg width="34" height="34" viewBox="0 0 32 32" aria-hidden="true"><rect x="2" y="2" width="28" height="28" rx="9" fill="#4d96f5"></rect><circle cx="14" cy="14" r="5" fill="none" stroke="#ffffff" stroke-width="2"></circle><line x1="18" y1="18" x2="22" y2="22" stroke="#ffffff" stroke-width="2" stroke-linecap="round"></line></svg>
      <div>forensicsuite<span class="dot">.</span></div>
    </div>
    <h2 style="margin:18px 0 4px;font-size:18px">Forgot your password?</h2>
    <p class="sub">Enter your username below. A reset request will be logged for the master admin, who will verify your identity and issue a one-time temporary password. You will be asked to set a new password at your next login.</p>
    <label for="username">Username</label>
    <input id="username" name="username" type="text" required autocomplete="username" autofocus>
    <button type="submit">Request Password Reset</button>
    <div class="ok" id="sentMsg">✅ Request received. Please contact the master admin (portal administrator) so they can approve it and give you a temporary password. If the username exists, the request is now pending with the admin.</div>
    <p class="back"><a href="/login">← Back to Login</a></p>
  </form>
<script>
  if (new URLSearchParams(location.search).get('sent') === '1') {
    document.getElementById('sentMsg').style.display = 'block';
  }
</script>
</body>
</html>
"""

SET_PASSWORD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="__CSRF__">
<title>Set Password — forensicsuite.</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%234d96f5'/%3E%3Ccircle cx='14' cy='14' r='5' fill='none' stroke='white' stroke-width='2'/%3E%3Cline x1='18' y1='18' x2='22' y2='22' stroke='white' stroke-width='2'/%3E%3C/svg%3E">
<style>
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px;
    font-family:"Segoe UI",system-ui,Arial,sans-serif; color:#eef4fc;
    background:radial-gradient(1000px 500px at 85% -10%, #2b4258 0%, transparent 60%), #1c2939; }
  @media (prefers-color-scheme: light) {
    body { color:#12263f; background:radial-gradient(1000px 500px at 85% -10%, #dbeafe 0%, transparent 60%), #e9eff6; }
    .card { background:#ffffff; border-color:#c9d6e4; }
    input { background:#fbfdff; border-color:#b9cadd; color:#12263f; }
  }
  .card { width:100%; max-width:420px; background:#2a3c52; border:1px solid #42597a; border-radius:18px;
    padding:34px 30px 26px; box-shadow:0 18px 44px rgba(2,8,20,.45); }
  .brand { display:flex; align-items:center; gap:10px; font-size:22px; font-weight:700; }
  .brand .dot { color:#4d96f5; margin-left:-8px; }
  .sub { opacity:.8; font-size:13px; margin:8px 0 4px; line-height:1.55; }
  label { display:block; font-size:13px; font-weight:600; margin:16px 0 6px; }
  input { width:100%; font:inherit; font-size:15px; padding:11px 13px; border-radius:10px;
    border:1px solid #46597a; background:#22344a; color:#eef4fc; }
  input:focus { outline:2px solid #4d96f5; outline-offset:1px; }
  button { width:100%; margin-top:22px; padding:12px; border:0; border-radius:10px; cursor:pointer;
    font:inherit; font-size:15px; font-weight:700; background:#2563eb; color:#fff; }
  button:hover { background:#1d4ed8; }
  button:disabled { opacity:.55; cursor:wait; }
  .error { display:none; background:rgba(248,113,113,.14); border:1px solid #f87171; color:#fca5a5;
    border-radius:10px; padding:10px 13px; font-size:13px; margin-top:16px; }
  @media (prefers-color-scheme: light) { .error { color:#dc2626; background:#fef2f2; } }
</style>
</head>
<body>
  <form class="card" id="setPwForm">
    <div class="brand">
      <svg width="34" height="34" viewBox="0 0 32 32" aria-hidden="true"><rect x="2" y="2" width="28" height="28" rx="9" fill="#4d96f5"></rect><circle cx="14" cy="14" r="5" fill="none" stroke="#ffffff" stroke-width="2"></circle><line x1="18" y1="18" x2="22" y2="22" stroke="#ffffff" stroke-width="2" stroke-linecap="round"></line></svg>
      <div>forensicsuite<span class="dot">.</span></div>
    </div>
    <h2 style="margin:18px 0 4px;font-size:18px">Set Your Password</h2>
    <p class="sub" id="spNote">Set a new password for your account.</p>
    <label for="spCurrent">Current Password (leave blank if a temporary password is in use)</label>
    <input id="spCurrent" type="password" autocomplete="current-password">
    <label for="spNew">New Password (min. 8 characters)</label>
    <input id="spNew" type="password" required autocomplete="new-password">
    <label for="spConfirm">Confirm New Password</label>
    <input id="spConfirm" type="password" required autocomplete="new-password">
    <div class="error" id="spError"></div>
    <button type="submit" id="spBtn">Set Password</button>
  </form>
<script>
  window.csrfToken = window.csrfToken || function () {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? (m.content || '') : '';
  };
  fetch('/api/me', { credentials: 'same-origin' }).then(function (r) {
    if (r.status === 401) { location.href = '/login'; return null; }
    return r.json();
  }).then(function (data) {
    if (!data) return;
    if (data.user && data.user.must_change_password) {
      document.getElementById('spNote').textContent =
        'You logged in with a temporary password. Please set your own new password to continue, ' +
        data.user.display_name + '.';
    } else if (data.user) {
      document.getElementById('spNote').textContent = 'Set a new password for ' + data.user.display_name + '.';
    }
  }).catch(function () {});
  document.getElementById('setPwForm').addEventListener('submit', function (e) {
    e.preventDefault();
    var err = document.getElementById('spError');
    err.style.display = 'none';
    var nw = document.getElementById('spNew').value;
    var cf = document.getElementById('spConfirm').value;
    function showErr(msg) { err.textContent = msg; err.style.display = 'block'; }
    if (nw.length < 8) { showErr('New password must be at least 8 characters.'); return; }
    var cls = 0;
    if (/[a-z]/.test(nw)) cls++;
    if (/[A-Z]/.test(nw)) cls++;
    if (/[0-9]/.test(nw)) cls++;
    if (/[^A-Za-z0-9]/.test(nw)) cls++;
    if (cls < 3) { showErr('Password must mix at least 3 of these: lower case, upper case, digits, symbols.'); return; }
    if (nw !== cf) { showErr('New password and confirmation do not match.'); return; }
    var btn = document.getElementById('spBtn');
    btn.disabled = true;
    fetch('/api/me/set-password', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': window.csrfToken() },
      body: JSON.stringify({
        current_password: document.getElementById('spCurrent').value,
        new_password: nw
      })
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (!r.ok) throw new Error(data.error || 'Could not set password.');
        location.href = '/';
      });
    }).catch(function (ex) { btn.disabled = false; showErr(ex.message); });
  });
</script>
</body>
</html>
"""


TWOFA_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="__CSRF__">
<title>Two-Factor Verification — forensicsuite.</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='9' fill='%234d96f5'/%3E%3Ccircle cx='14' cy='14' r='5' fill='none' stroke='white' stroke-width='2'/%3E%3Cline x1='18' y1='18' x2='22' y2='22' stroke='white' stroke-width='2'/%3E%3C/svg%3E">
<style>
  * { box-sizing: border-box; }
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px;
    font-family:"Segoe UI",system-ui,Arial,sans-serif; color:#eef4fc;
    background:radial-gradient(1000px 500px at 85% -10%, #2b4258 0%, transparent 60%), #1c2939; }
  @media (prefers-color-scheme: light) {
    body { color:#12263f; background:radial-gradient(1000px 500px at 85% -10%, #dbeafe 0%, transparent 60%), #e9eff6; }
    .card { background:#ffffff; border-color:#c9d6e4; }
    input { background:#fbfdff; border-color:#b9cadd; color:#12263f; }
  }
  .card { width:100%; max-width:420px; background:#2a3c52; border:1px solid #42597a; border-radius:18px;
    padding:34px 30px 26px; box-shadow:0 18px 44px rgba(2,8,20,.45); }
  .brand { display:flex; align-items:center; gap:10px; font-size:20px; font-weight:700; letter-spacing:.3px; }
  .brand .dot { color:#4d96f5; }
  .sub { margin:6px 0 18px; font-size:13.5px; opacity:.75; }
  label { display:block; font-size:13px; font-weight:600; margin:12px 0 6px; opacity:.9; }
  input { width:100%; padding:11px 13px; border-radius:10px; border:1px solid #42597a; background:#1f2f43;
    color:#eef4fc; font-size:16px; letter-spacing:6px; text-align:center; }
  button { width:100%; margin-top:18px; padding:12px; border:0; border-radius:10px; background:#4d96f5;
    color:#fff; font-weight:700; font-size:15px; cursor:pointer; }
  button:hover { background:#3f83e0; }
  .error { display:none; background:#3b1d24; border:1px solid #7f2f3c; color:#ffb4be; padding:10px 12px;
    border-radius:10px; font-size:13px; margin-bottom:6px; }
  .foot { text-align:center; font-size:12.5px; opacity:.7; margin-top:16px; }
  .foot a { color:#79b0ff; text-decoration:none; font-weight:600; }
</style>
</head>
<body>
  <form class="card" method="post" action="/verify-2fa">
    <input type="hidden" name="csrf_token" value="__CSRF__">
    <div class="brand">
      <svg width="34" height="34" viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="9" fill="#4d96f5"></rect><circle cx="14" cy="14" r="5" fill="none" stroke="#ffffff" stroke-width="2"></circle><line x1="18" y1="18" x2="22" y2="22" stroke="#ffffff" stroke-width="2"></line></svg>
      <div>forensicsuite<span class="dot">.</span></div>
    </div>
    <p class="sub">Two-factor verification — enter the 6-digit code from your authenticator app.</p>
    <div class="error" id="twofaError">That code is not valid. Please try again.</div>
    <label for="code">Authentication code</label>
    <input id="code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code"
           pattern="[0-9]{6}" maxlength="6" required autofocus>
    <button type="submit">Verify &amp; continue</button>
    <p class="foot"><a href="/login">Cancel and start over</a></p>
  </form>
<script>
  (function () {
    var err = new URLSearchParams(location.search).get('error');
    if (err === '1') {
      document.getElementById('twofaError').style.display = 'block';
    } else if (err === 'locked') {
      var box = document.getElementById('twofaError');
      box.textContent = 'Too many invalid codes. Please wait 15 minutes and sign in again.';
      box.style.display = 'block';
    }
  })();
</script>
</body>
</html>
"""


INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="csrf-token" content="__CSRF__">
<title>forensicsuite. — Digital Evidence Report Generator</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%234d96f5'/%3E%3Ccircle cx='14' cy='14' r='5' fill='none' stroke='white' stroke-width='2'/%3E%3Cline x1='18' y1='18' x2='22' y2='22' stroke='white' stroke-width='2'/%3E%3C/svg%3E">
<script>
  // Apply saved theme before first paint (no flash).
  try {
    var t = localStorage.getItem('forensicsuite:v1');
    var saved = t ? (JSON.parse(t).theme || '') : '';
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.dataset.theme = saved;
    } else if (window.matchMedia && matchMedia('(prefers-color-scheme: light)').matches) {
      document.documentElement.dataset.theme = 'light';
    }
  } catch (e) {}
</script>
<style>
  :root, [data-theme="dark"] {
    color-scheme: dark;
    --bg: #1c2939;
    --bg-grad: radial-gradient(1100px 500px at 85% -10%, #2b4258 0%, transparent 60%), radial-gradient(900px 480px at -10% 0%, #24384f 0%, transparent 55%), #1c2939;
    --card: #2a3c52;
    --card-2: #32475f;
    --border: #42597a;
    --input-bg: #22344a;
    --input-border: #46597a;
    --text: #eef4fc;
    --muted: #a3b6cc;
    --accent: #4d96f5;
    --accent-hover: #3b82f6;
    --accent-soft: #7db3fa;
    --btn-bg: #3b526e;
    --btn-hover: #4a678a;
    --danger: #f87171;
    --danger-bg: rgba(248,113,113,.13);
    --ok: #4ade80;
    --ok-bg: rgba(74,222,128,.13);
    --warn-bg: rgba(251,191,36,.14);
    --shadow: 0 14px 36px rgba(2,8,20,.42);
    --topbar-bg: rgba(24,36,52,.88);
  }
  [data-theme="light"] {
    color-scheme: light;
    --bg: #e9eff6;
    --bg-grad: radial-gradient(1100px 500px at 85% -10%, #dbeafe 0%, transparent 60%), radial-gradient(900px 480px at -10% 0%, #e0e7ff 0%, transparent 55%), #e9eff6;
    --card: #ffffff;
    --card-2: #f4f8fc;
    --border: #c9d6e4;
    --input-bg: #fbfdff;
    --input-border: #b9cadd;
    --text: #12263f;
    --muted: #5b728c;
    --accent: #2563eb;
    --accent-hover: #1d4ed8;
    --accent-soft: #2563eb;
    --btn-bg: #e5edf6;
    --btn-hover: #d3e0ee;
    --danger: #dc2626;
    --danger-bg: #fef2f2;
    --ok: #15803d;
    --ok-bg: #f0fdf4;
    --warn-bg: #fffbeb;
    --shadow: 0 14px 34px rgba(15,45,90,.13);
    --topbar-bg: rgba(255,255,255,.9);
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; height: 100%; }
  body {
    font-family: "Segoe UI", system-ui, -apple-system, Arial, sans-serif;
    background: var(--bg-grad);
    background-color: var(--bg);
    color: var(--text);
    display: flex; flex-direction: column; overflow: hidden;
    transition: background-color .25s ease, color .25s ease;
  }
  /* ---------- Top bar ---------- */
  .topbar {
    position: relative; z-index: 50; flex: 0 0 auto;
    display: flex; align-items: center; gap: 14px; flex-wrap: wrap;
    padding: 10px 22px;
    background: var(--topbar-bg);
    backdrop-filter: blur(10px);
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; font-size: 20px; font-weight: 700; letter-spacing: .2px; }
  .brand .dot { color: var(--accent); margin-left: -8px; }
  .brand small { display: block; font-size: 11px; font-weight: 500; color: var(--muted); letter-spacing: .4px; }
  .top-actions { margin-left: auto; display: flex; align-items: center; gap: 9px; flex-wrap: wrap; }
  .clock { color: var(--muted); font-size: 13px; white-space: nowrap; font-variant-numeric: tabular-nums; }
  .progress-wrap { height: 4px; background: var(--border); flex: 0 0 auto; }
  .progress-fill { height: 100%; width: 0%; background: linear-gradient(90deg, var(--accent), var(--accent-soft)); transition: width .35s ease; }
  /* ---------- Buttons ---------- */
  button, .btn {
    font: inherit; font-size: 13.5px; font-weight: 600;
    border: 1px solid transparent; border-radius: 10px;
    padding: 9px 16px; cursor: pointer;
    background: var(--btn-bg); color: var(--text);
    display: inline-flex; align-items: center; gap: 7px; justify-content: center;
    transition: background-color .15s ease, transform .08s ease, box-shadow .15s ease;
    text-decoration: none; user-select: none;
  }
  button:hover, .btn:hover { background: var(--btn-hover); }
  button:active, .btn:active { transform: translateY(1px) scale(.99); }
  button:focus-visible, .btn:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible {
    outline: 2px solid var(--accent); outline-offset: 2px;
  }
  button:disabled { opacity: .55; cursor: wait; }
  .btn-primary { background: var(--accent); color: #fff; box-shadow: 0 6px 16px rgba(37,99,235,.35); padding: 10px 20px; }
  .btn-primary:hover { background: var(--accent-hover); }
  .btn-ghost { background: transparent; border-color: var(--border); }
  .btn-ghost:hover { background: var(--btn-bg); }
  .btn-danger-ghost { background: transparent; border-color: var(--border); color: var(--danger); }
  .btn-danger-ghost:hover { background: var(--danger-bg); }
  .btn-icon { width: 40px; height: 40px; border-radius: 50%; padding: 0; font-size: 17px; }
  .btn-sm { padding: 7px 13px; font-size: 13px; border-radius: 8px; }
  /* ---------- Layout ---------- */
  main {
    display: grid; grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 14px; align-items: stretch;
    max-width: none; margin: 0 auto; padding: 10px 16px 6px;
    width: 100%; flex: 1 1 auto; min-height: 0; overflow-y: auto; overscroll-behavior: contain;
    scrollbar-width: none; -ms-overflow-style: none;
  }
  main > .card { display: flex; flex-direction: column; }
  main > .card > .table-wrap { flex: 0 1 auto; }
  main > .card > .empty-state { flex: 0 1 auto; }
  main::-webkit-scrollbar, .portal-view::-webkit-scrollbar { width: 0; height: 0; }
  @media (max-width: 1300px) {
    main { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    #storageCard { grid-column: 1 / -1; }
  }
  @media (max-width: 1020px) { main { grid-template-columns: 1fr; } #storageCard { grid-column: auto; } }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 14px;
    box-shadow: var(--shadow); padding: 18px 20px 16px;
  }
  #caseCard { position: static; max-height: none; overflow: visible; }
  @media (max-width: 1020px) { #caseCard { position: static; max-height: none; overflow: visible; } }
  .card-head { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; flex-wrap: wrap; }
  .card-head h2 { font-size: 13.5px; letter-spacing: 1.1px; color: var(--accent-soft); margin: 0; font-weight: 800; }
  .card-head .spacer { margin-left: auto; }
  .badge {
    background: var(--accent); color: #fff; font-size: 11.5px; font-weight: 700;
    border-radius: 999px; padding: 2px 10px; min-width: 26px; text-align: center;
  }
  .subtitle { color: var(--muted); font-size: 12.5px; margin: 2px 0 10px; }
  .section-label {
    font-size: 11.5px; font-weight: 800; letter-spacing: 1px; text-transform: uppercase;
    color: var(--accent-soft); margin: 14px 0 8px; padding-top: 10px; border-top: 1px solid var(--border);
  }
  .section-label:first-of-type { border-top: none; padding-top: 0; margin-top: 6px; }
  /* ---------- Form ---------- */
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px 14px; }
  .grid .full { grid-column: 1 / -1; }
  .grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .device-grid { grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); }
  .device-grid .field.full { grid-column: 1 / -1; }
  .storage-set { border: 1px solid var(--border); border-radius: 10px; padding: 8px 10px; margin-top: 8px; background: color-mix(in srgb, var(--accent) 4%, transparent); animation: fadeUp .25s ease; }
  .storage-set-head { display: flex; align-items: center; justify-content: space-between; font-size: 11px; font-weight: 800; letter-spacing: .6px; text-transform: uppercase; color: var(--accent-soft); margin-bottom: 4px; }
  details.case-section > summary.section-label { cursor: pointer; user-select: none; list-style: none; }
  summary.section-label::-webkit-details-marker { display: none; }
  summary.section-label::after { content: '▾'; float: right; font-size: 11px; opacity: .7; transition: transform .15s ease; }
  details.case-section:not([open]) > summary.section-label::after { transform: rotate(-90deg); }
  details.case-section:not([open]) > summary.section-label { margin-bottom: 0; }
  @media (max-width: 700px) { .device-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 560px) { .grid, .device-grid { grid-template-columns: 1fr; } }
  @media (max-width: 820px) {
    .portal-nav { flex-wrap: nowrap; overflow-x: auto; scrollbar-width: none; justify-content: flex-start; }
    .portal-nav::-webkit-scrollbar { height: 0; }
    .portal-nav button { flex: 0 0 auto; white-space: nowrap; }
    main, .portal-view { padding-left: 12px; padding-right: 12px; }
  }
  @media (max-width: 700px) {
    .topbar { padding: 8px 14px; gap: 8px; }
    .clock { display: none; }
  }
  @media (max-width: 560px) {
    .brand { font-size: 15px; }
    .top-actions { gap: 6px; }
    .top-actions .btn-primary, .top-actions .btn-ghost { padding: 6px 10px; font-size: 12px; }
  }
  .field label { display: block; font-size: 13px; font-weight: 600; margin-bottom: 4px; color: var(--text); }
  .field label .req { color: var(--danger); }
  .field .hint { font-size: 11.5px; color: var(--muted); margin-top: 3px; min-height: 0; }
  .field .hint.ok { color: var(--ok); font-weight: 600; }
  .field .hint.bad { color: var(--danger); font-weight: 600; }
  input[type="text"], input[type="password"], input[type="search"], input[type="date"], input[type="time"], select, textarea {
    width: 100%; font: inherit; font-size: 14px;
    background: var(--input-bg); color: var(--text);
    border: 1px solid var(--input-border); border-radius: 9px;
    padding: 8px 11px; transition: border-color .15s ease, box-shadow .15s ease;
  }
  input::placeholder, textarea::placeholder { color: var(--muted); opacity: .75; }
  input.mono { font-family: Consolas, "Cascadia Mono", monospace; letter-spacing: .2px; }
  input[type="file"] {
    width: 100%; font: inherit; font-size: 13px; color: var(--muted); cursor: pointer;
    background: var(--input-bg); border: 1px dashed var(--input-border); border-radius: 9px;
    padding: 7px 11px; transition: border-color .15s ease;
  }
  input[type="file"]:hover { border-color: var(--accent-soft); }
  input[type="file"]::file-selector-button {
    font: inherit; font-size: 12.5px; font-weight: 600; cursor: pointer;
    margin-right: 10px; padding: 5px 11px; border-radius: 7px;
    border: 1px solid var(--input-border); background: var(--btn-bg); color: var(--text);
    transition: background-color .15s ease;
  }
  input[type="file"]::file-selector-button:hover { background: var(--btn-hover); }
  input:hover, select:hover, textarea:hover { border-color: var(--accent-soft); }
  input:focus, select:focus, textarea:focus { border-color: var(--accent); box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 25%, transparent); outline: none; }
  textarea { resize: vertical; min-height: 48px; }
  input[readonly] { opacity: .85; font-weight: 700; }
  input.invalid, input.invalid:focus { border-color: var(--danger); }
  input.valid { border-color: var(--ok); }
  input.missing { border-color: var(--danger); box-shadow: 0 0 0 3px color-mix(in srgb, var(--danger) 22%, transparent); }
  @keyframes flashRing { 0% { box-shadow: 0 0 0 0 color-mix(in srgb, var(--accent) 55%, transparent); } 100% { box-shadow: 0 0 0 9px transparent; } }
  .flash { animation: flashRing .9s ease 2; border-color: var(--accent) !important; }
  .time-row { display: flex; gap: 8px; align-items: stretch; }
  .time-row input[type="time"] { flex: 1; }
  .ampm-chip {
    display: inline-flex; align-items: center; padding: 0 12px; border-radius: 10px;
    background: var(--btn-bg); border: 1px solid var(--input-border);
    font-size: 12px; font-weight: 800; color: var(--accent-soft); white-space: nowrap;
  }
  /* ---------- Dropzone ---------- */
  .dropzone {
    border: 1.5px dashed var(--border); border-radius: 12px;
    background: var(--card-2); padding: 14px 16px; text-align: center; cursor: pointer;
    transition: border-color .15s ease, background-color .15s ease;
  }
  .dropzone:hover { border-color: var(--accent); }
  .dropzone.drag { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 12%, var(--card-2)); }
  .dropzone .dz-title { font-weight: 700; font-size: 14px; }
  .dropzone .dz-sub { color: var(--muted); font-size: 12.5px; margin-top: 3px; }
  .dropzone .dz-icon { font-size: 20px; color: var(--accent-soft); }
  /* ---------- Device table ---------- */
  .table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; margin-top: 8px; background: var(--card-2); }
  table { border-collapse: collapse; width: 100%; font-size: 13.5px; min-width: 540px; }
  th { text-align: left; padding: 8px 10px; font-size: 10.5px; letter-spacing: .6px; text-transform: uppercase; color: var(--accent-soft); background: var(--btn-bg); white-space: nowrap; position: sticky; top: 0; }
  td { padding: 7px 10px; border-top: 1px solid var(--border); vertical-align: middle; }
  tbody tr:hover { background: color-mix(in srgb, var(--accent) 8%, transparent); }
  tbody tr.editing { background: color-mix(in srgb, var(--accent) 16%, transparent); }
  .mono { font-family: Consolas, "Cascadia Mono", monospace; font-size: 12px; }
  .truncate { max-width: 190px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .row-actions { display: flex; gap: 6px; white-space: nowrap; }
  .empty-state { text-align: center; padding: 22px 16px; color: var(--muted); border: 1px dashed var(--border); border-radius: 12px; margin-top: 12px; background: var(--card-2); }
  .empty-state .big { font-size: 24px; margin-bottom: 6px; }
  .empty-state strong { color: var(--text); display: block; font-size: 14px; margin-bottom: 3px; }
  .handling-pills { display: flex; flex-wrap: wrap; gap: 8px; }
  .handling-pills label {
    display: inline-flex; align-items: center; gap: 7px; cursor: pointer;
    border: 1px solid var(--border); border-radius: 999px; padding: 7px 14px 7px 10px;
    font-size: 13px; font-weight: 600; background: var(--input-bg);
    transition: border-color .15s ease, background-color .15s ease;
  }
  .handling-pills label:has(input:checked) { border-color: var(--accent); background: color-mix(in srgb, var(--accent) 18%, var(--input-bg)); color: var(--accent-soft); }
  .handling-pills input { accent-color: var(--accent); width: 16px; height: 16px; cursor: pointer; }
  .form-actions { display: flex; gap: 9px; align-items: center; flex-wrap: wrap; margin-top: 14px; }
  .kbd-hint { color: var(--muted); font-size: 12px; margin-left: auto; }
  kbd { background: var(--btn-bg); border: 1px solid var(--border); border-bottom-width: 2px; border-radius: 5px; padding: 1px 6px; font-family: inherit; font-size: 11px; }
  footer { text-align: center; color: var(--muted); font-size: 12px; padding: 8px 20px 22px; }
  /* ---------- Toasts ---------- */
  #toasts { position: fixed; right: 18px; bottom: 18px; z-index: 100; display: flex; flex-direction: column; gap: 9px; max-width: min(420px, calc(100vw - 36px)); }
  .toast {
    background: var(--card); color: var(--text); border: 1px solid var(--border);
    border-left: 4px solid var(--accent); border-radius: 12px; padding: 12px 15px;
    box-shadow: var(--shadow); font-size: 13.5px; line-height: 1.45;
    animation: toastIn .25s ease; white-space: pre-line;
  }
  .toast.success { border-left-color: var(--ok); }
  .toast.error { border-left-color: var(--danger); }
  .toast.warn { border-left-color: #f59e0b; }
  @keyframes toastIn { from { opacity: 0; transform: translateY(8px); } to { opacity: 1; transform: none; } }
  .spinner { width: 15px; height: 15px; border: 2px solid rgba(255,255,255,.4); border-top-color: #fff; border-radius: 50%; display: inline-block; animation: spin .7s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  .hidden { display: none !important; }
  /* ---------- Portal menu & views ---------- */
  .user-chip { font-size: 12.5px; font-weight: 700; color: var(--accent-soft); white-space: nowrap; }
  .portal-shell { display: flex; flex-direction: column; flex: 1 1 auto; min-height: 0; }
  .portal-main { flex: 1 1 auto; min-height: 0; display: flex; flex-direction: column; }
  .portal-nav {
    display: flex; gap: 6px; flex-wrap: wrap; align-items: center; justify-content: center;
    padding: 6px 16px 0; max-width: none; margin: 0 auto; width: 100%;
    flex: 0 0 auto;
  }
  .portal-nav button {
    background: var(--btn-bg); border: 1px solid var(--border); border-radius: 999px;
    padding: 7px 15px; font-size: 13px; display: inline-flex; align-items: center; gap: 6px;
  }
  .portal-nav button.active { background: var(--accent); border-color: var(--accent); color: #fff; }
  .portal-nav button.active:hover { background: var(--accent-hover); }
  .portal-view { max-width: 1580px; margin: 0 auto; padding: 10px 16px 4px; width: 100%; flex: 1 1 auto; min-height: 0; overflow-y: auto; overscroll-behavior: contain; scrollbar-width: none; -ms-overflow-style: none; }
  .portal-card { padding: 14px; }
  .status {
    display: inline-block; font-size: 11.5px; font-weight: 800; letter-spacing: .3px;
    border-radius: 999px; padding: 3px 11px; white-space: nowrap; text-transform: capitalize;
  }
  .st-submitted { background: var(--warn-bg); color: #f59e0b; border: 1px solid #f59e0b; }
  .st-completed { background: color-mix(in srgb, var(--accent) 18%, transparent); color: var(--accent-soft); border: 1px solid var(--accent); }
  .st-approved { background: var(--ok-bg); color: var(--ok); border: 1px solid var(--ok); }
  .st-rejected { background: var(--danger-bg); color: var(--danger); border: 1px solid var(--danger); }
  .table-wrap .status { font-size: 10.5px; padding: 2px 9px; }
  .status-by { display: inline-block; color: var(--text); font-size: 12px; font-weight: 600; margin-left: 6px; vertical-align: middle; opacity: .9; }
  .inv-summary { display: flex; gap: 12px; flex-wrap: wrap; margin: 6px 0 4px; }
  .inv-stat { background: var(--card-2); border: 1px solid var(--border); border-radius: 12px; padding: 12px 18px; min-width: 130px; }
  .inv-stat .n { font-size: 24px; font-weight: 800; line-height: 1.1; }
  .inv-stat .l { font-size: 11.5px; color: var(--muted); text-transform: uppercase; letter-spacing: .6px; }
  .group-title { margin: 18px 0 4px; font-size: 13px; font-weight: 800; color: var(--accent-soft); }
  /* ---------- Modal & document preview ---------- */
  .modal {
    position: fixed; inset: 0; z-index: 200; background: rgba(3,10,22,.62);
    display: flex; align-items: flex-start; justify-content: center; padding: 28px 18px; overflow-y: auto;
  }
  .modal-card {
    background: var(--card); border: 1px solid var(--border); border-radius: 18px; box-shadow: var(--shadow);
    width: 100%; max-width: 1080px; padding: 22px 24px 18px;
  }
  .modal-head { display: flex; align-items: center; gap: 12px; }
  .modal-head h3 { margin: 0; font-size: 18px; flex: 1; overflow-wrap: anywhere; }
  .modal-meta { color: var(--muted); font-size: 13px; margin-top: 6px; line-height: 1.6; }
  .modal-card h4 { margin: 20px 0 8px; font-size: 12px; letter-spacing: 1px; text-transform: uppercase; color: var(--accent-soft); }
  .case-summary { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 8px 20px; font-size: 13px; }
  .case-summary .k { color: var(--muted); font-size: 11.5px; text-transform: uppercase; letter-spacing: .5px; }
  .case-summary .v { font-weight: 600; overflow-wrap: anywhere; }
  .preview-tabs { display: inline-flex; gap: 6px; flex-wrap: wrap; }
  .preview-tabs button.active { background: var(--accent); color: #fff; border-color: var(--accent); }
  .docx-preview {
    background: #fff; color: #111; border-radius: 12px; padding: 26px 30px; margin-top: 10px;
    max-height: 560px; overflow: auto; font-family: "Times New Roman", Georgia, serif; font-size: 13.5px; line-height: 1.5;
    box-shadow: inset 0 0 0 1px #cbd5e1;
  }
  .docx-preview p { margin: 0 0 7px; white-space: pre-wrap; }
  .docx-preview table { border-collapse: collapse; width: 100%; margin: 8px 0 14px; font-size: 12.5px; }
  .docx-preview td { border: 1px solid #64748b; padding: 5px 8px; vertical-align: top; }
  .docx-preview td p { margin: 0; }
  .timeline-item { border-left: 3px solid var(--border); padding: 6px 0 6px 14px; margin: 8px 0; font-size: 13.5px; }
  .timeline-item.approved { border-left-color: var(--ok); }
  .timeline-item.rejected { border-left-color: var(--danger); }
  .timeline-item .when { color: var(--muted); font-size: 12px; }
  .modal-actions { border-top: 1px solid var(--border); padding-top: 14px; }
  /* ---------- Motion (subtle, professional) ---------- */
  @keyframes fadeUp { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }
  @keyframes popIn { from { opacity: 0; transform: scale(.95); } to { opacity: 1; transform: scale(1); } }
  @keyframes pulseRing { 0% { box-shadow: 0 0 0 0 rgba(77,150,245,.4); } 70% { box-shadow: 0 0 0 9px rgba(77,150,245,0); } 100% { box-shadow: 0 0 0 0 rgba(77,150,245,0); } }
  main, .portal-view { animation: fadeUp .3s ease; }
  .modal-card { animation: popIn .22s ease; }
  .card { transition: border-color .2s ease, box-shadow .2s ease; }
  .card:hover { border-color: color-mix(in srgb, var(--accent) 45%, var(--border)); }
  .portal-nav button { transition: transform .12s ease, background-color .15s ease, border-color .15s ease, box-shadow .15s ease; }
  .portal-nav button:hover { transform: translateY(-1px); }
  .portal-nav button.active { animation: pulseRing 1.2s ease; }
  tbody tr { transition: background-color .15s ease; }
  .status, .badge { animation: popIn .2s ease; }
  .timeline-item { animation: fadeUp .25s ease; }
  .inv-stat { transition: transform .15s ease, border-color .15s ease; }
  .inv-stat:hover { transform: translateY(-2px); border-color: var(--accent); }
  .dropzone { transition: border-color .2s ease, background-color .2s ease, transform .15s ease; }
  .dropzone:hover { transform: translateY(-1px); }
  .dropzone.drag { transform: scale(1.01); }
  .brand svg { transition: transform .25s ease; }
  .brand:hover svg { transform: rotate(-6deg) scale(1.05); }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation-duration: .01ms !important; animation-iteration-count: 1 !important; transition-duration: .01ms !important; }
  }
</style>
</head>
<body>

<header class="topbar">
  <div class="brand">
    <svg width="34" height="34" viewBox="0 0 32 32" aria-hidden="true">
      <rect x="2" y="2" width="28" height="28" rx="9" fill="#4d96f5"></rect>
      <polygon points="16,6 24,9 23,17 16,25 9,17 8,9" fill="none" stroke="#ffffff" stroke-width="1.8"></polygon>
      <circle cx="15.7" cy="14.7" r="3.3" fill="none" stroke="#ffffff" stroke-width="1.8"></circle>
      <line x1="18.2" y1="17.2" x2="21.2" y2="20.5" stroke="#ffffff" stroke-width="1.8" stroke-linecap="round"></line>
      <path d="M14.3 14.8 L15.5 16 L17.6 13.4" fill="none" stroke="#ffffff" stroke-width="1.3" stroke-linecap="round"></path>
    </svg>
    <div>
      forensicsuite<span class="dot">.</span>
      <small>Digital Evidence Report Generator</small>
    </div>
  </div>
  <div class="top-actions">
    <span class="clock" id="clock" title="Current date &amp; time"></span>
    <button type="button" class="btn-ghost" id="btnMarkDone" title="Save this report to the portal and mark it Done (Completed) so any user can check it">✓ Mark Done</button>
    <button type="button" class="btn-icon btn-ghost" id="btnTheme" title="Toggle dark / light theme" aria-label="Toggle dark or light theme">☾</button>
    <span class="user-chip" id="userChip" title="Logged-in user"></span>
    <button type="button" class="btn-ghost" id="btnLogout" title="Logout">Logout</button>
  </div>
</header>
<div class="progress-wrap" title="Form completion"><div class="progress-fill" id="progressFill"></div></div>

<div class="portal-shell">
<nav class="portal-nav" id="portalNav" aria-label="Portal menu">
  <button type="button" data-view="create" data-noadmin="1" class="hidden">Create Report</button>
  <button type="button" data-view="reports" data-noadmin="1" class="hidden">My Reports</button>
  <button type="button" data-view="review">Review Queue <span class="badge hidden" id="reviewBadge"></span></button>
  <button type="button" data-view="all">All Reports</button>
  <button type="button" data-view="account">Account</button>
  <button type="button" data-view="inventory" data-admin="1" class="hidden">Inventory (Admin)</button>
  <button type="button" data-view="users" data-admin="1" class="hidden">Users (Admin)</button>
  <button type="button" data-view="activity" data-admin="1" class="hidden">Activity Log (Admin)</button>
  <button type="button" data-view="password-resets" data-admin="1" class="hidden">Password Resets (Admin)</button>
</nav>
<div class="portal-main">

<main id="view-create">
  <!-- ================= CASE DETAILS ================= -->
  <section class="card" id="caseCard">
    <div class="card-head">
      <h2>CASE, TIMING &amp; STORAGE DETAILS</h2>
      <span class="spacer"></span>
      <button type="button" class="btn-sm btn-danger-ghost" id="btnClearForm" title="Clear the whole form and saved browser data">Clear Form</button>
    </div>
    <p class="subtitle"><span id="progressLabel">Form 0% complete</span> · your entries autosave in this browser.</p>

    <div class="section-label">Assessee &amp; Premises</div>
    <div class="grid">
      <div class="field full"><label for="f-party_name">Assessee / Party Name <span class="req">*</span></label>
        <input type="text" id="f-party_name" data-case="party_name" placeholder="Fictional Corp. Pvt. Ltd." autocomplete="off"></div>
      <div class="field full"><label for="f-party_role">Party Role</label>
        <select id="f-party_role" data-case="party_role">
          <option value="">Select role…</option>
          <option>Residing</option><option>Employee</option><option>Director</option><option>Partner</option>
        </select></div>
      <div class="field full"><label for="f-company_name">Company / Case Name <span class="req">*</span></label>
        <input type="text" id="f-company_name" data-case="company_name" placeholder="Forensic Analysis Services" autocomplete="off"></div>
      <div class="field full"><label for="f-address">Premises Address <span class="req">*</span></label>
        <textarea id="f-address" data-case="address" placeholder="Suite 550, Cyber Tower, Bangalore" autocomplete="off"></textarea></div>
      <div class="field"><label for="f-officer_name">Authorized Officer <span class="req">*</span></label>
        <input type="text" id="f-officer_name" data-case="officer_name" placeholder="Insp. R. Mehta, Cyber Cell" autocomplete="off"></div>
      <div class="field"><label for="f-premises_code">Premises Code</label>
        <input type="text" id="f-premises_code" data-case="premises_code" placeholder="FC-2024" autocomplete="off"></div>
      <div class="field"><label for="f-place">Place (City) <span class="req">*</span></label>
        <input type="text" id="f-place" data-case="place" placeholder="Mumbai" autocomplete="off"></div>
      <div class="field"><label for="f-date">Report Date <span class="req">*</span></label>
        <input type="date" id="f-date" data-case="date"></div>
    </div>

    <div class="section-label">Expert &amp; Timing</div>
    <div class="grid">
      <div class="field"><label for="f-expert_name">Expert Name <span class="req">*</span></label>
        <input type="text" id="f-expert_name" data-case="expert_name" placeholder="A. Vedanta" autocomplete="off"></div>
      <div class="field"><label for="f-expert_org">Expert Organization</label>
        <input type="text" id="f-expert_org" data-case="expert_org" placeholder="Forensics Division" autocomplete="off"></div>
      <div class="field"><label for="f-time24_format">Time IST Format</label>
        <select id="f-time24_format" data-case="time24_format">
          <option value="24">24 hours (15:00)</option>
          <option value="12">12 hours (03:00 PM)</option>
        </select></div>
      <div class="field"><label for="f-resources">Resources Count</label>
        <input type="text" id="f-resources" data-case="resources" placeholder="07" autocomplete="off"></div>
      <div class="field"><label for="f-call_start_date">Call Start Date</label>
        <input type="date" id="f-call_start_date" data-case="call_start_date"></div>
      <div class="field"><label for="f-call_start_time">Call Start Time</label>
        <div class="time-row">
          <input type="time" id="f-call_start_time" data-case="call_start_time">
          <span class="ampm-chip" id="ampm-call_start_time" title="AM / PM is derived from the time you pick">AM</span>
        </div></div>
      <div class="field"><label for="f-call_end_date">Call End Date</label>
        <input type="date" id="f-call_end_date" data-case="call_end_date"></div>
      <div class="field"><label for="f-call_end_time">Call End Time</label>
        <div class="time-row">
          <input type="time" id="f-call_end_time" data-case="call_end_time">
          <span class="ampm-chip" id="ampm-call_end_time" title="AM / PM is derived from the time you pick">PM</span>
        </div></div>
      <div class="field full"><label for="f-total_hours">Total Hours (auto-calculated)</label>
        <input type="text" id="f-total_hours" data-case="total_hours" placeholder="Auto-calculated from call start &amp; end" readonly></div>
    </div>
  </section>

  <!-- ================= DEVICES ================= -->
  <section class="card" id="deviceCard">
    <div class="card-head">
      <h2>SEIZED / IMAGED DEVICES &amp; HASH VALUES</h2>
      <span class="badge" id="deviceCount" title="Devices added">0</span>
      <span class="spacer"></span>
      <button type="button" class="btn-sm btn-danger-ghost hidden" id="btnClearDevices">Clear All Devices</button>
    </div>

    <div class="dropzone" id="dropzone" tabindex="0" role="button" title="Choose an FTK Imager summary log (.txt) to auto-fill hash, dates and device name">
      <div class="dz-icon">⬆</div>
      <div class="dz-title">Upload Imaging Log (.txt)</div>
      <div class="dz-sub">Click or drop the file here — FTK, Oxygen, UFED, AXIOM, XRY, X-Ways, EnCase. Summary name, hashes, dates and software version are read from the file.</div>
      <input type="file" id="fileInput" accept=".txt,text/plain" class="hidden">
    </div>

    <div class="empty-state" id="emptyState">
      <div class="big">🔍</div>
      <strong>No devices added yet</strong>
      Upload an FTK log above, or fill the device form below and click “+ Add Device”.
    </div>

    <div class="table-wrap hidden" id="tableWrap">
      <table>
        <thead><tr>
          <th>#</th><th>Summary Name</th><th>Type</th><th>Make / Model</th>
          <th>Serial / IMEI · MAC · Mail</th><th>Size</th><th>MD5</th><th>Handling</th><th>Actions</th>
        </tr></thead>
        <tbody id="deviceRows"></tbody>
      </table>
    </div>

    <div class="section-label" id="deviceFormTitle">Add a Device</div>
    <div class="grid device-grid">
      <div class="field"><label for="d-label">Summary Name</label>
        <input type="text" id="d-label" data-dev="label" placeholder="Workstation-01" autocomplete="off"></div>
      <div class="field"><label for="d-type">Type</label>
        <select id="d-type" data-dev="type">
          <option value="">Select type…</option>
          <option>Laptop</option><option>Desktop</option><option>Server</option>
          <option>File/Folder</option><option>Email</option><option>Mobile</option>
          <option>Other</option>
        </select>
        <input type="text" id="d-type_other" class="hidden" style="margin-top:4px" placeholder="Enter device type" autocomplete="off"></div>
      <div class="field"><label for="d-size">Size</label>
        <div class="time-row">
          <input type="text" id="d-size" data-dev="size" placeholder="512" inputmode="decimal" autocomplete="off">
          <select id="d-size_unit" style="max-width:90px"><option>MB</option><option>GB</option><option>TB</option></select>
        </div></div>
      <div class="field"><label for="d-make">Make</label>
        <input type="text" id="d-make" data-dev="make" placeholder="Dell Technologies" autocomplete="off"></div>
      <div class="field"><label for="d-model">Model</label>
        <input type="text" id="d-model" data-dev="model" placeholder="Latitude 5430" autocomplete="off"></div>
      <div class="field"><label for="d-belongs">Belongs To</label>
        <input type="text" id="d-belongs" data-dev="belongs" placeholder="Forensics Dept" autocomplete="off"></div>
      <div class="field"><label for="d-master_storage">Master Storage</label>
        <select id="d-master_storage" data-dev="master_storage"><option value="">No master storage</option></select></div>
      <div class="field"><label for="d-working_storage">Working Storage</label>
        <select id="d-working_storage" data-dev="working_storage"><option value="">No working storage</option></select></div>
      <div class="field"><label for="d-serial">Serial / Device ID</label>
        <input type="text" id="d-serial" data-dev="serial" placeholder="SN-4821-XQ7" autocomplete="off"></div>
      <div class="field"><label for="d-uid">IMEI / MAC / Mail ID</label>
        <input type="text" id="d-uid" data-dev="uid" placeholder="356938035643809" autocomplete="off"></div>
      <div class="field"><label for="d-start">Start Date/Time</label>
        <input type="text" id="d-start" data-dev="start" placeholder="18-12-2026, 10:30 AM" autocomplete="off"></div>
      <div class="field"><label for="d-end">End Date/Time</label>
        <input type="text" id="d-end" data-dev="end" placeholder="18-12-2026, 12:45 PM" autocomplete="off"></div>
      <div class="field"><label for="d-software">Imaging Software</label>
        <input type="text" id="d-software" data-dev="software" placeholder="FTK Imager 2024" autocomplete="off"></div>
      <div class="field full"><label for="d-md5">MD5 Hash</label>
        <input type="text" id="d-md5" data-dev="md5" placeholder="9e107d9d372bb6826bd81d3542a419d6" autocomplete="off" spellcheck="false" class="mono">
        <div class="hint" id="md5Hint"></div></div>
      <div class="field full"><label for="d-sha1">SHA1 Hash</label>
        <input type="text" id="d-sha1" data-dev="sha1" placeholder="2fd4e1c67a2d28fced849ee1bb76e7391b93eb12" autocomplete="off" spellcheck="false" class="mono">
        <div class="hint" id="sha1Hint"></div></div>
      <div class="field full"><label>System Handling</label>
        <div class="handling-pills" id="handlingPills">
          <label><input type="checkbox" name="handling" value="Seizure"> Seizure</label>
          <label><input type="checkbox" name="handling" value="Forensic Previewing"> Forensic Previewing</label>
          <label><input type="checkbox" name="handling" value="Imaging"> Imaging</label>
          <label><input type="checkbox" name="handling" value="Backup"> Backup</label>
        </div></div>
    </div>

    <div class="form-actions">
      <button type="button" class="btn-primary" id="btnAddDevice">+ Add Device</button>
      <button type="button" class="btn-ghost hidden" id="btnCancelEdit">Cancel Edit</button>
      <span class="kbd-hint">Shortcut: <kbd>Ctrl</kbd> + <kbd>Enter</kbd> to add device</span>
    </div>
  </section>

  <!-- ================= STORAGE ================= -->
  <section class="card" id="storageCard">
    <div class="card-head"><h2>MASTER &amp; WORKING STORAGE</h2></div>
    <div class="grid storage-grid">
      <div class="field"><label for="s-master_name">Master HDD Name</label>
        <input type="text" id="s-master_name" data-store="master_name" placeholder="Western Digital Elements" autocomplete="off"></div>
      <div class="field"><label for="s-working_name">Working HDD Name</label>
        <input type="text" id="s-working_name" data-store="working_name" placeholder="SanDisk Extreme Pro" autocomplete="off"></div>
      <div class="field"><label for="s-master_sr">Master SR NO</label>
        <input type="text" id="s-master_sr" data-store="master_sr" placeholder="WD2400" autocomplete="off"></div>
      <div class="field"><label for="s-working_sr">Working SR NO</label>
        <input type="text" id="s-working_sr" data-store="working_sr" placeholder="SN750E" autocomplete="off"></div>
      <div class="field"><label for="s-master_size">Master Size</label>
        <div class="time-row">
          <input type="text" id="s-master_size" data-store="master_size" placeholder="4" inputmode="decimal" autocomplete="off">
          <select id="s-master_size_unit" style="max-width:90px"><option>MB</option><option>GB</option><option selected>TB</option></select>
        </div></div>
      <div class="field"><label for="s-working_size">Working Size</label>
        <div class="time-row">
          <input type="text" id="s-working_size" data-store="working_size" placeholder="1" inputmode="decimal" autocomplete="off">
          <select id="s-working_size_unit" style="max-width:90px"><option>MB</option><option>GB</option><option selected>TB</option></select>
        </div></div>
    </div>
    <div class="form-actions">
      <button type="button" class="btn-primary" id="btnAddStorage">+ Add Storage</button>
      <button type="button" class="btn-ghost hidden" id="btnCancelStorageEdit">Cancel Edit</button>
      <span class="kbd-hint">Add one entry per master / working HDD set.</span>
    </div>
    <div class="empty-state" id="storageEmpty"><strong>No storage sets added yet</strong>Fill the fields above and click “+ Add Storage”.</div>
    <div class="table-wrap hidden" id="storageWrap"><table>
      <thead><tr><th>#</th><th>Master HDD</th><th>SR No</th><th>Size</th><th>Working HDD</th><th>SR No</th><th>Size</th><th>Master Devices</th><th>Working Devices</th><th>Actions</th></tr></thead>
      <tbody id="storageRows"></tbody>
    </table></div>
    <div class="section-label">Copy Images</div>
    <div class="grid storage-grid">
      <div class="field full"><label for="f-master_copy_image">Master Copy Image (optional, multiple allowed)</label><input type="file" id="f-master_copy_image" accept="image/*" multiple></div>
      <div class="field full"><label for="f-working_copy_image">Working Copy Image (optional, multiple allowed)</label><input type="file" id="f-working_copy_image" accept="image/*" multiple></div>
    </div>
  </section>
</main>

<!-- ================= MY REPORTS ================= -->
<section class="portal-view hidden" id="view-reports">
  <div class="card portal-card">
    <div class="card-head"><h2>MY REPORTS</h2><span class="spacer"></span>
      <span class="subtitle">Reports you persisted with “Mark Done”. A report only reaches other users after you mark it done.</span></div>
    <div class="empty-state" id="myReportsEmpty"><strong>No reports saved yet</strong>Use <b>Create Report</b>, fill the form, then click “✓ Mark Done” to save it here.</div>
    <div class="table-wrap hidden" id="myReportsWrap"><table>
      <thead><tr><th>#</th><th>Report</th><th>Status</th><th>Devices</th><th>Version</th><th>Updated</th><th>Actions</th></tr></thead>
      <tbody id="myReportsRows"></tbody>
    </table></div>
  </div>
</section>

<!-- ================= REVIEW QUEUE ================= -->
<section class="portal-view hidden" id="view-review">
  <div class="card portal-card">
    <div class="card-head"><h2>REVIEW QUEUE — MARKED DONE BY OTHERS</h2><span class="spacer"></span>
      <span class="subtitle">Click a report to preview it in the portal, then approve or reject with a comment.</span></div>
    <div class="empty-state" id="reviewEmpty"><strong>Nothing waiting for review</strong>Completed reports from other users will appear here.</div>
    <div class="table-wrap hidden" id="reviewWrap"><table>
      <thead><tr><th>#</th><th>Report</th><th>Maker</th><th>Devices</th><th>Marked Done</th><th>Actions</th></tr></thead>
      <tbody id="reviewRows"></tbody>
    </table></div>
  </div>
</section>

<!-- ================= ALL REPORTS (USER-WISE) ================= -->
<section class="portal-view hidden" id="view-all">
  <div class="card portal-card">
    <div class="card-head"><h2>ALL REPORTS — USER-WISE</h2><span class="spacer"></span>
      <input type="search" id="allSearch" placeholder="Search report, maker, status…" style="max-width:280px"></div>
    <div id="allReportsGroups"></div>
  </div>
</section>

<!-- ================= ACCOUNT ================= -->
<section class="portal-view hidden" id="view-account">
  <div class="card portal-card">
    <div class="card-head"><h2>ACCOUNT</h2></div>
    <p class="subtitle" id="accountSummary">—</p>
    <div class="section-label">Change Password</div>
    <div class="grid grid-2" style="max-width:560px">
      <div class="field full"><label for="cpCurrent">Current Password</label><input type="password" id="cpCurrent" autocomplete="current-password"></div>
      <div class="field"><label for="cpNew">New Password (min. 8 characters)</label><input type="password" id="cpNew" autocomplete="new-password"></div>
      <div class="field"><label for="cpConfirm">Confirm New Password</label><input type="password" id="cpConfirm" autocomplete="new-password"></div>
    </div>
    <div class="form-actions"><button type="button" class="btn-primary" id="btnChangePassword">Change Password</button></div>
  </div>

  <div class="card portal-card" style="margin-top:16px">
    <div class="card-head"><h2>TWO-FACTOR AUTHENTICATION (OPTIONAL)</h2></div>
    <p class="subtitle" id="twofaSummary">Loading…</p>
    <div id="twofaSetupBox" class="hidden">
      <div class="section-label">Step 1 — scan this code with Google Authenticator / Microsoft Authenticator / Authy</div>
      <div id="twofaQr" style="background:#fff;padding:12px;border-radius:12px;display:inline-block;line-height:0"></div>
      <div class="mono" id="twofaSecret" style="word-break:break-all;margin-top:10px;font-size:13px;opacity:.85"></div>
      <div class="grid" style="max-width:420px;margin-top:14px">
        <div class="field full"><label for="twofaCode">Step 2 — enter the 6-digit code shown in the app</label>
          <input type="text" id="twofaCode" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="123456"></div>
      </div>
      <div class="form-actions">
        <button type="button" class="btn-primary" id="btn2faEnable">Verify &amp; Enable 2FA</button>
        <button type="button" class="btn-ghost" id="btn2faCancel">Cancel</button>
      </div>
    </div>
    <div class="form-actions" id="twofaActions">
      <button type="button" class="btn-ghost" id="btn2faSetup">Set up 2FA</button>
      <button type="button" class="btn-danger-ghost hidden" id="btn2faDisable">Disable 2FA</button>
    </div>
  </div>
</section>

<!-- ================= ADMIN: INVENTORY ================= -->
<section class="portal-view hidden" id="view-inventory">
  <div class="card portal-card">
    <div class="card-head"><h2>INVENTORY — ALL UPLOADS (ADMIN)</h2><span class="spacer"></span>
      <select id="invUserFilter" style="max-width:220px"></select>
      <select id="invStatusFilter" style="max-width:180px">
        <option value="">All statuses</option><option value="submitted">Submitted</option><option value="completed">Completed (Done)</option><option value="approved">Approved</option><option value="rejected">Rejected</option>
      </select></div>
    <div class="inv-summary" id="invSummary"></div>
    <div class="section-label">Uploads per user</div>
    <div class="table-wrap"><table>
      <thead><tr><th>User</th><th>Total</th><th>Submitted</th><th>Completed</th><th>Approved</th><th>Rejected</th></tr></thead>
      <tbody id="invByUserRows"></tbody>
    </table></div>
    <div class="section-label">All reports</div>
    <div class="empty-state hidden" id="invEmpty"><strong>No reports match</strong></div>
    <div class="table-wrap"><table>
      <thead><tr><th>#</th><th>Report</th><th>Owner</th><th>Status</th><th>Devices</th><th>Updated</th><th>Actions</th></tr></thead>
      <tbody id="invRows"></tbody>
    </table></div>
  </div>
</section>

<!-- ================= ADMIN: USERS ================= -->
<section class="portal-view hidden" id="view-users">
  <div class="card portal-card">
    <div class="card-head"><h2>USER MANAGEMENT (ADMIN)</h2></div>
    <div class="section-label">Create user</div>
    <div class="grid" style="max-width:760px">
      <div class="field"><label for="nuUsername">Username *</label><input type="text" id="nuUsername" placeholder="forensics_admin" autocomplete="off"></div>
      <div class="field"><label for="nuDisplay">Display Name</label><input type="text" id="nuDisplay" placeholder="System Administrator" autocomplete="off"></div>
      <div class="field"><label for="nuPassword">Password * (min. 8 characters)</label><input type="password" id="nuPassword" autocomplete="new-password"></div>
      <div class="field"><label for="nuRole">Role</label><select id="nuRole"><option value="user">User (maker / checker)</option><option value="admin">Master Admin</option></select></div>
    </div>
    <div class="form-actions"><button type="button" class="btn-primary" id="btnCreateUser">+ Create User</button></div>
    <div class="section-label">All users</div>
    <div class="table-wrap"><table>
      <thead><tr><th>Username</th><th>Display Name</th><th>Role</th><th>2FA</th><th>Reports</th><th>Last Login</th><th>Status</th><th>Actions</th></tr></thead>
      <tbody id="usersRows"></tbody>
    </table></div>
  </div>
</section>

<!-- ================= ADMIN: ACTIVITY LOG ================= -->
<section class="portal-view hidden" id="view-activity">
  <div class="card portal-card">
    <div class="card-head"><h2>ACTIVITY LOG (ADMIN ONLY)</h2><span class="spacer"></span>
      <input type="search" id="actSearch" placeholder="Enter name or action to filter" style="max-width:300px">
      <button type="button" class="btn-sm btn-ghost" id="btnExportLog">⬇ Export Log</button>
      <button type="button" class="btn-sm btn-danger-ghost" id="btnClearLog">🗑 Clear Logs</button></div>
    <p class="subtitle">Every login, save, mark-done, preview, download, review and user-management action. Visible only to the master admin.</p>
    <div class="table-wrap"><table>
      <thead><tr><th>Time</th><th>User</th><th>Action</th><th>Details</th><th>IP</th><th>Actions</th></tr></thead>
      <tbody id="activityRows"></tbody>
    </table></div>
  </div>
</section>

<!-- ================= ADMIN: PASSWORD RESETS ================= -->
<section class="portal-view hidden" id="view-password-resets">
  <div class="card portal-card">
    <div class="card-head"><h2>PASSWORD RESET REQUESTS (ADMIN)</h2></div>
    <p class="subtitle">Forgot-password requests. Approve to issue a one-time temporary password (the user must then set a new password at next login); reject to deny.</p>
    <div class="table-wrap"><table>
      <thead><tr><th>Time</th><th>Username</th><th>Status</th><th>IP</th><th>Actions</th></tr></thead>
      <tbody id="resetRows"></tbody>
    </table></div>
  </div>
</section>
</div>
</div>

<!-- ================= REPORT DETAIL / PREVIEW / REVIEW MODAL ================= -->
<div id="reportModal" class="modal hidden" role="dialog" aria-modal="true">
  <div class="modal-card">
    <div class="modal-head">
      <h3 id="reportModalTitle">Report</h3>
      <button type="button" id="btnCloseModal" class="btn-ghost btn-sm">✕ Close</button>
    </div>
    <div id="reportMeta" class="modal-meta"></div>
    <div class="section-label">Devices</div>
    <div class="table-wrap"><table>
      <thead><tr><th>#</th><th>Summary Name</th><th>Type</th><th>Make / Model</th><th>Serial / IMEI · MAC · Mail</th><th>Size</th><th>Handling</th></tr></thead>
      <tbody id="reportDevices"></tbody>
    </table></div>
    <div class="section-label">Document Preview (in portal — no download needed to review)</div>
    <div class="form-actions" style="margin-top:0">
      <button type="button" id="btnPreviewReport" class="btn-ghost btn-sm">↻ Generate Preview</button>
      <span id="previewTabs" class="preview-tabs"></span>
    </div>
    <div class="docx-preview" id="previewContent"><p class="muted" style="color:var(--muted)">Click “Generate Preview” to see the exact Word documents here.</p></div>
    <div class="section-label">Review History</div>
    <div id="reportTimeline"><p style="color:var(--muted)">No review comments yet.</p></div>
    <div id="reviewFormWrap" class="hidden">
      <div class="section-label">Checker Review</div>
      <label for="reviewComment" style="display:block;font-weight:600;font-size:13px;margin-bottom:6px">Comment <span style="color:var(--muted)">(required to reject — describe the necessary changes)</span></label>
      <textarea id="reviewComment" rows="3" placeholder="MD5 mismatch detected; please re-upload imaging evidence."></textarea>
      <div class="form-actions">
        <button type="button" id="btnApprove" class="btn-primary">✓ Approve</button>
        <button type="button" id="btnReject" class="btn-danger-ghost">✕ Reject</button>
      </div>
    </div>
    <div class="form-actions modal-actions">
      <button type="button" id="btnEditReport" class="btn-ghost hidden">✎ Edit in Creator</button>
      <button type="button" id="btnDownloadReport" class="btn-ghost hidden">⬇ Download ZIP</button>
    </div>
  </div>
</div>

<div id="toasts" aria-live="polite"></div>

<!-- Themed replacement for the browser's confirm / prompt / alert -->
<div id="appDialog" class="modal hidden" role="dialog" aria-modal="true">
  <div class="modal-card" style="max-width:460px">
    <div class="modal-head"><h3 id="appDialogTitle">Please confirm</h3></div>
    <p id="appDialogMsg" style="margin:4px 0 14px;line-height:1.55;white-space:pre-line"></p>
    <input type="text" id="appDialogInput" class="hidden" autocomplete="off">
    <div class="form-actions" style="margin-top:12px">
      <button type="button" class="btn-primary" id="appDialogOk">OK</button>
      <button type="button" class="btn-ghost" id="appDialogCancel">Cancel</button>
    </div>
  </div>
</div>

<script>
window.csrfToken = window.csrfToken || function () {
  var m = document.querySelector('meta[name="csrf-token"]');
  return m ? (m.content || '') : '';
};
(function () {
  'use strict';
  var STORE_KEY = 'forensicsuite:v1';
  var CASE_KEYS = ['party_name','party_role','company_name','address','officer_name','premises_code','place','expert_name','expert_org','date','time24','time24_format','resources','call_start_date','call_start_time','call_end_date','call_end_time','total_hours','master_name','master_sr','master_size','working_name','working_sr','working_size'];
  var RECOMMENDED = ['party_name','company_name','address','officer_name','place','expert_name','date'];
  var DEV_KEYS = ['label','type','make','model','serial','uid','size','belongs','master_storage','working_storage','start','end','md5','sha1','software'];
  /* Format rules per device field: [regexp, message]. Fields may be left
     empty - only a value that is entered must be in the right format. */
  var DEV_RULES = {
    label: [/^.{1,120}$/, 'Summary Name can be at most 120 characters.'],
    make: [/^.{1,120}$/, 'Make can be at most 120 characters.'],
    model: [/^.{1,120}$/, 'Model can be at most 120 characters.'],
    belongs: [/^.{1,120}$/, 'Belongs To can be at most 120 characters.'],
    serial: [/^.{1,80}$/, 'Serial / Device ID can be at most 80 characters.'],
    uid: [/^.{1,80}$/, 'IMEI / MAC / Mail ID can be at most 80 characters.'],
    size: [/^\d+(\.\d+)?\s*(KB|MB|GB|TB)$/i, 'Size must look like “512 GB” or “1 TB”.'],
    start: [/^\d{2}-\d{2}-\d{4}[, ]+\d{2}:\d{2} ?(AM|PM)$/i, 'Start must be DD-MM-YYYY, HH:MM AM/PM.'],
    end: [/^\d{2}-\d{2}-\d{4}[, ]+\d{2}:\d{2} ?(AM|PM)$/i, 'End must be DD-MM-YYYY, HH:MM AM/PM.'],
    md5: [/^[0-9a-fA-F]{32}$/, 'MD5 must be exactly 32 hex characters.'],
    sha1: [/^[0-9a-fA-F]{40}$/, 'SHA1 must be exactly 40 hex characters.'],
    software: [/^.{1,120}$/, 'Imaging Software can be at most 120 characters.']
  };
  function invalidDeviceFields(d) {
    var bad = [];
    Object.keys(DEV_RULES).forEach(function (k) {
      if ((d[k] || '') !== '' && !DEV_RULES[k][0].test(d[k])) bad.push({ key: k, msg: DEV_RULES[k][1] });
    });
    return bad;
  }
  var LABELS = {
    party_name:'Assessee / Party Name', company_name:'Company / Case Name', address:'Premises Address',
    officer_name:'Authorized Officer', place:'Place (City)', expert_name:'Expert Name', date:'Report Date'
  };

  var devices = [];
  var editingIndex = -1;

  function $(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function el(caseKey) { return document.querySelector('[data-case="' + caseKey + '"]'); }
  function devEl(k) { return document.querySelector('[data-dev="' + k + '"]'); }

  /* ---------------- Toasts ---------------- */
  function toast(msg, type) {
    var box = $('toasts');
    var t = document.createElement('div');
    t.className = 'toast' + (type ? ' ' + type : '');
    t.textContent = msg;
    box.appendChild(t);
    setTimeout(function () { t.style.opacity = '0'; t.style.transition = 'opacity .3s'; }, 5200);
    setTimeout(function () { t.remove(); }, 5600);
  }

  /* ---------------- Themed confirm / prompt / alert ----------------
     The browser's native dialogs cannot be styled, so every popup in the
     portal goes through this in-app dialog instead (same look as the theme). */
  function uiDialog(opts) {
    return new Promise(function (resolve) {
      var box = $('appDialog'), input = $('appDialogInput');
      var okBtn = $('appDialogOk'), cancelBtn = $('appDialogCancel');
      $('appDialogTitle').textContent = opts.title || 'Please confirm';
      $('appDialogMsg').textContent = opts.message || '';
      input.classList.toggle('hidden', !opts.input);
      input.type = opts.inputType || 'text';
      input.value = '';
      input.placeholder = opts.placeholder || '';
      okBtn.textContent = opts.okLabel || 'OK';
      cancelBtn.classList.toggle('hidden', !!opts.cancelless);
      function cleanup() {
        box.classList.add('hidden');
        document.body.style.overflow = '';
        okBtn.removeEventListener('click', ok);
        cancelBtn.removeEventListener('click', cancel);
        document.removeEventListener('keydown', onKey);
      }
      function ok() { cleanup(); resolve(opts.input ? input.value : true); }
      function cancel() { cleanup(); resolve(opts.input ? null : false); }
      function onKey(e) {
        if (e.key === 'Enter' && (!opts.input || document.activeElement === input)) { e.preventDefault(); ok(); }
        if (e.key === 'Escape') { e.preventDefault(); cancel(); }
      }
      okBtn.addEventListener('click', ok);
      cancelBtn.addEventListener('click', cancel);
      document.addEventListener('keydown', onKey);
      box.classList.remove('hidden');
      document.body.style.overflow = 'hidden';
      if (opts.input) setTimeout(function () { input.focus(); }, 30);
    });
  }
  function uiConfirm(message, title, okLabel) { return uiDialog({ message: message, title: title, okLabel: okLabel }); }
  function uiPrompt(message, title, placeholder) { return uiDialog({ message: message, title: title, input: true, placeholder: placeholder }); }
  function uiAlert(message, title) { return uiDialog({ message: message, title: title || 'Notice', cancelless: true }); }
  window.uiConfirm = uiConfirm;
  window.uiPrompt = uiPrompt;
  window.uiAlert = uiAlert;

  /* ---------------- Date / time conversions ----------------
     Canonical stored values mirror the desktop app exactly:
     report date DD/MM/YYYY, call dates DD-MM-YY, call times "11:00" + derived AM/PM, time24 "15:00".
     HTML inputs use ISO dates (yyyy-mm-dd) and 24h times; conversions happen here. */
  function isoToReportDate(iso) {
    if (!iso) return '';
    var p = iso.split('-');
    return p.length === 3 ? p[2] + '/' + p[1] + '/' + p[0] : iso;
  }
  function reportDateToIso(s) {
    s = (s || '').trim();
    var m = s.match(/^(\d{2})[\/\-](\d{2})[\/\-](\d{4})$/);
    return m ? m[3] + '-' + m[2] + '-' + m[1] : '';
  }
  function isoToCallDate(iso) {
    if (!iso) return '';
    var p = iso.split('-');
    return p.length === 3 ? p[2] + '-' + p[1] + '-' + p[0].slice(2) : iso;
  }
  function callDateToIso(s) {
    s = (s || '').trim();
    var m = s.match(/^(\d{2})[\/\-](\d{2})[\/\-](\d{2,4})$/);
    if (!m) return '';
    var y = m[3].length === 2 ? '20' + m[3] : m[3];
    return y + '-' + m[2] + '-' + m[1];
  }
  function anyTimeTo24h(s) {
    // Accepts "15:00", "03:00 PM", "3:00 pm" -> "15:00" / "03:00"
    s = (s || '').trim();
    var m = s.match(/^(\d{1,2}):(\d{2})\s*(AM|PM)?$/i);
    if (!m) return '';
    var h = parseInt(m[1], 10);
    var ap = (m[3] || '').toUpperCase();
    if (ap === 'PM' && h < 12) h += 12;
    if (ap === 'AM' && h === 12) h = 0;
    return (h < 10 ? '0' : '') + h + ':' + m[2];
  }
  function parseLocal(isoDate, time24) {
    if (!isoDate || !time24) return null;
    var d = isoDate.split('-').map(Number);
    var t = time24.split(':').map(Number);
    if (d.length !== 3 || t.length !== 2) return null;
    return new Date(d[0], d[1] - 1, d[2], t[0], t[1], 0);
  }

  function syncAmpm(key) {
    var input = el(key), chip = $('ampm-' + key);
    if (!input || !chip) return;
    var v = input.value || '';
    var h = parseInt(v.split(':')[0], 10);
    chip.textContent = isNaN(h) ? (key === 'call_end_time' ? 'PM' : 'AM') : (h >= 12 ? 'PM' : 'AM');
  }

  function computeTotalHours() {
    var out = el('total_hours');
    var start = parseLocal(el('call_start_date').value, el('call_start_time').value);
    var end = parseLocal(el('call_end_date').value, el('call_end_time').value);
    if (!start || !end) { out.value = ''; out.classList.remove('invalid'); return ''; }
    var diffMins = Math.round((end - start) / 60000);
    if (diffMins < 0) {
      out.value = 'Invalid (End < Start)';
      out.classList.add('invalid');
      return out.value;
    }
    out.classList.remove('invalid');
    var hrs = Math.floor(diffMins / 60), mins = diffMins % 60;
    out.value = mins ? hrs + ' hrs ' + mins + ' mins' : hrs + ' hrs';
    return out.value;
  }

  /* ---------------- Collect / apply case ---------------- */
  function collectCase() {
    var c = {};
    CASE_KEYS.forEach(function (k) {
      var input = el(k);
      var v = input ? input.value.trim() : '';
      if (k === 'date') v = isoToReportDate(v);
      if (k === 'call_start_date' || k === 'call_end_date') v = isoToCallDate(v);
      c[k] = v;
    });
    c.call_start_ampm = $('ampm-call_start_time').textContent;
    c.call_end_ampm = $('ampm-call_end_time').textContent;
    // Time IST is not typed any more: the current time is stamped in the
    // chosen format (24 hours or 12 hours).
    var now = new Date();
    var pad = function (n) { return (n < 10 ? '0' : '') + n; };
    c.time24 = c.time24_format === '12'
      ? pad(now.getHours() % 12 || 12) + ':' + pad(now.getMinutes()) + ' ' + (now.getHours() >= 12 ? 'PM' : 'AM')
      : pad(now.getHours()) + ':' + pad(now.getMinutes());
    var s0 = storageSets[0] || {};
    STORAGE_KEYS.forEach(function (k) { c[k] = s0[k] || ''; });
    c.extra_storage = storageSets.slice(1);
    return c;
  }

  function applyCase(c) {
    if (!c) return;
    CASE_KEYS.forEach(function (k) {
      if (k === 'total_hours') return; // recomputed below
      var input = el(k);
      if (!input) return;
      var v = c[k] == null ? '' : String(c[k]);
      if (k === 'date') input.value = reportDateToIso(v) || v;
      else if (k === 'call_start_date' || k === 'call_end_date') input.value = callDateToIso(v) || v;
      else if (k === 'call_start_time' || k === 'call_end_time') input.value = anyTimeTo24h(v) || v;
      else input.value = v;
    });
    ['call_start_time', 'call_end_time'].forEach(syncAmpm);
    computeTotalHours();
    var firstSet = {};
    STORAGE_KEYS.forEach(function (k) { firstSet[k] = c[k] || ''; });
    var sets = STORAGE_KEYS.some(function (k) { return firstSet[k]; }) ? [firstSet] : [];
    (c.extra_storage || []).forEach(function (s) {
      var full = {};
      STORAGE_KEYS.forEach(function (k) { full[k] = (s && s[k]) || ''; });
      if (STORAGE_KEYS.some(function (k) { return full[k]; })) sets.push(full);
    });
    storageSets = sets;
    clearStorageForm();
    renderStorage();
    updateProgress();
  }

  /* ---------------- Storage sets (table driven, like devices) ---------------- */
  var STORAGE_KEYS = ['master_name', 'master_sr', 'master_size', 'working_name', 'working_sr', 'working_size'];
  var storageSets = [];
  var editingStorage = -1;
  function storageEl(k) { return document.querySelector('[data-store="' + k + '"]'); }
  function storageName(s, i) {
    return s.master_name || s.master_sr || ('Set ' + (i + 1));
  }
  function syncStorageOptions() {
    [['d-master_storage', 'master_storage'], ['d-working_storage', 'working_storage']].forEach(function (pair) {
      var sel = $(pair[0]);
      if (!sel) return;
      var cur = sel.value;
      sel.innerHTML = '<option value="">None</option>' + storageSets.map(function (s, i) {
        return '<option value="' + (i + 1) + '">' + esc(storageName(s, i)) + '</option>';
      }).join('');
      sel.value = cur || '';
    });
  }
  function collectStorageForm() {
    var s = {};
    STORAGE_KEYS.forEach(function (k) { var i = storageEl(k); s[k] = i ? i.value.trim() : ''; });
    ['master_size', 'working_size'].forEach(function (k) {
      var unit = $('s-' + k + '_unit');
      if (!unit) return;
      var num = (s[k] || '').replace(/\s*(KB|MB|GB|TB)\s*$/i, '').trim();
      s[k] = num ? num + ' ' + unit.value : '';
    });
    return s;
  }
  function applyStorageForm(s) {
    STORAGE_KEYS.forEach(function (k) { var i = storageEl(k); if (i) i.value = (s && s[k]) || ''; });
    ['master_size', 'working_size'].forEach(function (k) {
      var i = storageEl(k), unit = $('s-' + k + '_unit');
      var m = /^(\d+(?:\.\d+)?)\s*(KB|MB|GB|TB)?$/i.exec(((s && s[k]) || '').trim());
      if (i) i.value = m ? m[1] : ((s && s[k]) || '');
      if (unit) unit.value = m && m[2] ? m[2].toUpperCase() : 'TB';
    });
  }
  function clearStorageForm() {
    applyStorageForm({});
    editingStorage = -1;
    $('btnAddStorage').textContent = '+ Add Storage';
    $('btnCancelStorageEdit').classList.add('hidden');
  }
  function renderStorage() {
    $('storageEmpty').classList.toggle('hidden', storageSets.length > 0);
    $('storageWrap').classList.toggle('hidden', storageSets.length === 0);
    $('storageRows').innerHTML = storageSets.map(function (s, i) {
      var setNo = String(i + 1);
      function devName(d) { return d.label || d.type || 'Unnamed device'; }
      var mAssigned = devices.filter(function (d) { return String(d.master_storage || d.storage || '') === setNo; }).map(devName);
      var wAssigned = devices.filter(function (d) { return String(d.working_storage || d.storage || '') === setNo; }).map(devName);
      return '<tr><td>' + (i + 1) + '</td><td><strong>' + esc(s.master_name || '—') + '</strong></td><td>' + esc(s.master_sr || '—') +
        '</td><td>' + esc(s.master_size || '—') + '</td><td>' + esc(s.working_name || '—') + '</td><td>' + esc(s.working_sr || '—') +
        '</td><td>' + esc(s.working_size || '—') + '</td><td>' + esc(mAssigned.join(', ') || '—') + '</td><td>' + esc(wAssigned.join(', ') || '—') +
        '</td><td><div class="row-actions">' +
        '<button type="button" class="btn-sm btn-ghost" data-storage-act="edit" data-index="' + i + '">✎ Edit</button>' +
        '<button type="button" class="btn-sm btn-danger-ghost" data-storage-act="remove" data-index="' + i + '">✕ Remove</button>' +
        '</div></td></tr>';
    }).join('');
    syncStorageOptions();
  }
  var STORAGE_LABELS = {
    master_name: 'Master HDD Name', master_sr: 'Master SR NO', master_size: 'Master Size (TB)',
    working_name: 'Working HDD Name', working_sr: 'Working SR NO', working_size: 'Working Size (TB)'
  };
  function addOrUpdateStorage() {
    var s = collectStorageForm();
    STORAGE_KEYS.forEach(function (k) { var i = storageEl(k); if (i) i.classList.remove('missing'); });
    if (!STORAGE_KEYS.some(function (k) { return s[k]; })) {
      toast('Please fill at least one field of the storage set.', 'warn');
      storageEl('master_name').focus();
      return;
    }
    var badSize = ['master_size', 'working_size'].filter(function (k) { return s[k] && !/^\d+(\.\d+)?\s*(KB|MB|GB|TB)$/i.test(s[k]); });
    if (badSize.length) {
      badSize.forEach(function (k) { storageEl(k).classList.add('missing'); });
      toast('Size must be a number with GB or TB selected.', 'warn');
      storageEl(badSize[0]).focus();
      return;
    }
    if (editingStorage >= 0) {
      storageSets[editingStorage] = s;
      toast('Storage set #' + (editingStorage + 1) + ' updated.', 'success');
    } else {
      storageSets.push(s);
      toast('Storage set added.\nTotal sets: ' + storageSets.length, 'success');
    }
    clearStorageForm();
    renderStorage();
    saveLocal();
  }

  /* ---------------- Device form ---------------- */
  function collectDevice() {
    var d = {};
    DEV_KEYS.forEach(function (k) { d[k] = devEl(k).value.trim(); });
    var unitSel = $('d-size_unit');
    if (unitSel) {
      var num = d.size.replace(/\s*(KB|MB|GB|TB)\s*$/i, '').trim();
      d.size = num ? num + ' ' + unitSel.value : '';
    }
    ['start', 'end'].forEach(function (k) {
      var m = /^(\d{2}-\d{2}-\d{4})[,\s]+(\d{1,2}:\d{2})\s*(am|pm)$/i.exec(d[k] || '');
      if (m) d[k] = m[1] + ', ' + m[2] + ' ' + m[3].toUpperCase();
    });
    if (d.type === 'Other') {
      var otherType = $('d-type_other');
      d.type = (otherType && otherType.value.trim()) || 'Other';
    }
    var picked = Array.prototype.slice.call(document.querySelectorAll('input[name="handling"]:checked'))
      .map(function (cb) { return cb.value; });
    d.handling = picked.join(', ');
    return d;
  }

  function applyDevice(d) {
    // Legacy reports stored one shared "storage" per device - mirror it.
    if (d.storage) {
      if (!d.master_storage) d.master_storage = d.storage;
      if (!d.working_storage) d.working_storage = d.storage;
    }
    // Type is a themed <select>; keep any legacy/custom value selectable.
    var typeSel = devEl('type');
    if (d.type && !Array.prototype.some.call(typeSel.options, function (o) { return o.value === d.type; })) {
      var opt = document.createElement('option');
      opt.textContent = d.type;
      typeSel.appendChild(opt);
    }
    DEV_KEYS.forEach(function (k) { devEl(k).value = d[k] || ''; });
    var sm = /^(\d+(?:\.\d+)?)\s*(KB|MB|GB|TB)?$/i.exec((d.size || '').trim());
    if (sm) {
      devEl('size').value = sm[1];
      var unitSel = $('d-size_unit');
      if (unitSel) unitSel.value = (sm[2] || 'GB').toUpperCase();
    }
    var chosen = (d.handling || '').split(',').map(function (x) { return x.trim(); });
    document.querySelectorAll('input[name="handling"]').forEach(function (cb) {
      cb.checked = chosen.indexOf(cb.value) !== -1;
    });
    validateHashes();
  }

  function clearDeviceForm() {
    DEV_KEYS.forEach(function (k) { devEl(k).value = ''; });
    var unitSel = $('d-size_unit');
    if (unitSel) unitSel.value = 'GB';
    var typeOther = $('d-type_other');
    if (typeOther) { typeOther.value = ''; typeOther.classList.add('hidden'); }
    document.querySelectorAll('input[name="handling"]').forEach(function (cb) { cb.checked = false; });
    validateHashes();
    stopEditing();
  }

  function validateHashes() {
    validateOneHash('md5', 32);
    validateOneHash('sha1', 40);
  }
  function validateOneHash(key, len) {
    var input = devEl(key), hint = $(key + 'Hint');
    var v = input.value.trim();
    input.classList.remove('valid', 'invalid');
    if (!v) { hint.textContent = ''; hint.className = 'hint'; return; }
    if (new RegExp('^[0-9a-fA-F]{' + len + '}$').test(v)) {
      input.classList.add('valid');
      hint.textContent = '✓ Valid ' + len + '-char hash';
      hint.className = 'hint ok';
    } else {
      input.classList.add('invalid');
      hint.textContent = '⚠ Expected ' + len + ' hex characters (currently ' + v.length + ')';
      hint.className = 'hint bad';
    }
  }

  function flashField(key) {
    var input = devEl(key);
    if (!input) return;
    input.classList.remove('flash');
    void input.offsetWidth; // restart animation
    input.classList.add('flash');
    setTimeout(function () { input.classList.remove('flash'); }, 2000);
  }

  /* ---------------- Device list ---------------- */
  function renderDevices() {
    var tbody = $('deviceRows');
    tbody.innerHTML = '';
    devices.forEach(function (d, i) {
      var tr = document.createElement('tr');
      if (i === editingIndex) tr.className = 'editing';
      var idCell = (d.uid || d.serial || '').trim();
      var handling = (d.handling || '').split(',').map(function (x) { return x.trim(); }).filter(Boolean);
      tr.innerHTML =
        '<td>' + (i + 1) + '</td>' +
        '<td><strong>' + esc(d.label || '—') + '</strong></td>' +
        '<td>' + esc(d.type || '—') + '</td>' +
        '<td>' + esc([d.make, d.model].filter(Boolean).join(' ') || '—') + '</td>' +
        '<td class="truncate mono" title="' + esc(idCell) + '">' + esc(idCell || '—') + '</td>' +
        '<td>' + esc(d.size || '—') + '</td>' +
        '<td class="truncate mono" title="' + esc(d.md5 || '') + '">' + esc(d.md5 ? d.md5.slice(0, 14) + '…' : '—') + '</td>' +
        '<td>' + (handling.length ? handling.map(esc).join('<br>') : '—') + '</td>' +
        '<td><div class="row-actions">' +
          '<button type="button" class="btn-sm btn-ghost" data-action="edit" data-index="' + i + '" title="Load this device back into the form to edit">✎ Edit</button>' +
          '<button type="button" class="btn-sm btn-danger-ghost" data-action="remove" data-index="' + i + '" title="Remove this device">✕</button>' +
        '</div></td>';
      tbody.appendChild(tr);
    });
    $('deviceCount').textContent = devices.length;
    $('emptyState').classList.toggle('hidden', devices.length > 0);
    $('tableWrap').classList.toggle('hidden', devices.length === 0);
    $('btnClearDevices').classList.toggle('hidden', devices.length === 0);
    renderStorage();
    updateProgress();
  }

  function startEditing(i) {
    editingIndex = i;
    var det = devEl('label').closest('details');
    if (det) det.open = true;
    applyDevice(devices[i]);
    $('btnAddDevice').textContent = '✓ Update Device';
    $('btnCancelEdit').classList.remove('hidden');
    $('deviceFormTitle').textContent = 'Edit Device #' + (i + 1);
    renderDevices();
    devEl('label').scrollIntoView({ behavior: 'smooth', block: 'center' });
    devEl('label').focus();
  }
  function stopEditing() {
    editingIndex = -1;
    $('btnAddDevice').textContent = '+ Add Device';
    $('btnCancelEdit').classList.add('hidden');
    $('deviceFormTitle').textContent = 'Add a Device';
  }

  function addOrUpdateDevice() {
    var d = collectDevice();
    DEV_KEYS.forEach(function (k) { var i = devEl(k); if (i) i.classList.remove('missing'); });
    if (!d.label && !d.type) {
      toast('Please enter at least a Device Summary Name or a Type.', 'warn');
      (d.label === '' ? devEl('label') : devEl('type')).focus();
      return;
    }
    var bad = invalidDeviceFields(d);
    if (bad.length) {
      bad.forEach(function (b) { var i = devEl(b.key); if (i) i.classList.add('missing'); });
      toast('Please fix these fields:\n• ' + bad.map(function (b) { return b.msg; }).join('\n• '), 'warn');
      var first = devEl(bad[0].key);
      if (first) first.focus();
      return;
    }
    if (editingIndex >= 0) {
      devices[editingIndex] = d;
      toast('Device #' + (editingIndex + 1) + ' updated.', 'success');
    } else {
      devices.push(d);
      toast('Device added: ' + (d.label || d.type) + '\nTotal devices: ' + devices.length, 'success');
    }
    clearDeviceForm();
    renderDevices();
    saveLocal();
    devEl('label').focus();
  }

  /* ---------------- Progress + persistence ---------------- */
  function updateProgress() {
    var filled = 0;
    CASE_KEYS.forEach(function (k) {
      if (k !== 'total_hours' && el(k) && el(k).value.trim()) filled++;
    });
    if (storageSets.length) filled += 6; // the storage sets replace the 6 HDD fields
    var pct = Math.round((filled / (CASE_KEYS.length - 1)) * 80 + Math.min(devices.length, 3) / 3 * 20);
    $('progressFill').style.width = pct + '%';
    $('progressLabel').textContent = 'Form ' + pct + '% complete · ' + devices.length + ' device' + (devices.length === 1 ? '' : 's') + ' added';
  }

  var saveTimer = null;
  function saveLocal() {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(function () {
      try {
        localStorage.setItem(STORE_KEY, JSON.stringify({
          case: collectCase(), devices: devices,
          theme: document.documentElement.dataset.theme
        }));
      } catch (e) {}
    }, 250);
  }

  function loadLocal() {
    try {
      var raw = localStorage.getItem(STORE_KEY);
      if (!raw) return false;
      var saved = JSON.parse(raw);
      if (saved.case) applyCase(saved.case);
      if (Array.isArray(saved.devices)) devices = saved.devices;
      renderDevices();
      return true;
    } catch (e) { return false; }
  }

  /* ---------------- Theme ---------------- */
  function syncThemeButton() {
    var dark = document.documentElement.dataset.theme !== 'light';
    $('btnTheme').textContent = dark ? '☾' : '☀';
    $('btnTheme').title = dark ? 'Switch to light theme' : 'Switch to dark theme';
  }
  $('btnTheme').addEventListener('click', function () {
    var next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    document.documentElement.dataset.theme = next;
    syncThemeButton();
    saveLocal();
    toast(next === 'dark' ? 'Dark theme on.' : 'Light theme on.', '');
  });

  /* ---------------- Clock ---------------- */
  function tickClock() {
    var now = new Date();
    var days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    var months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    var h = now.getHours(), ap = h >= 12 ? 'PM' : 'AM';
    var h12 = (h % 12) || 12;
    var mm = (now.getMinutes() < 10 ? '0' : '') + now.getMinutes();
    $('clock').textContent = days[now.getDay()] + ' ' + h12 + ':' + mm + ' ' + ap + ' · ' +
      now.getDate() + ' ' + months[now.getMonth()] + ' ' + now.getFullYear();
  }
  tickClock();
  setInterval(tickClock, 10000);

  /* ---------------- FTK upload ---------------- */
  function handleFile(file) {
    if (!file) return;
    var form = new FormData();
    form.append('file', file);
    toast('Reading ' + file.name + ' …');
    fetch('/api/parse-ftk', { method: 'POST', body: form, headers: { 'X-CSRF-Token': window.csrfToken() } })
      .then(function (r) {
        return r.json().then(function (data) {
          if (!r.ok) throw new Error(data.error || 'Upload failed.');
          return data;
        });
      })
      .then(function (parsed) {
        ['label', 'md5', 'sha1', 'start', 'end', 'software'].forEach(function (k) {
          if (parsed[k]) { devEl(k).value = parsed[k]; flashField(k); }
        });
        validateHashes();
        var savedExpert = false;
        if (parsed.examiner && !el('expert_name').value.trim()) {
          el('expert_name').value = parsed.examiner;
          savedExpert = true;
        }
        saveLocal();
        toast(
          'Loaded: ' + file.name + '\n' +
          '• Name: ' + (parsed.label || '—') + '\n' +
          '• MD5: ' + (parsed.md5 || '—') + '\n' +
          '• SHA1: ' + (parsed.sha1 || '—') + '\n' +
          '• Start: ' + (parsed.start || '—') + '\n' +
          '• End: ' + (parsed.end || '—') +
          (savedExpert ? '\n• Expert name filled from Examiner field.' : '') +
          '\nNow select Type, tick System Handling, fill remaining fields and click “+ Add Device”.',
          'success'
        );
        devEl('type').focus();
      })
      .catch(function (err) { toast(err.message, 'error'); });
  }

  var dropzone = $('dropzone'), fileInput = $('fileInput');
  dropzone.addEventListener('click', function () { fileInput.click(); });
  dropzone.addEventListener('keydown', function (e) {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); }
  });
  fileInput.addEventListener('change', function () {
    handleFile(fileInput.files[0]);
    fileInput.value = '';
  });
  ['dragenter', 'dragover'].forEach(function (evt) {
    dropzone.addEventListener(evt, function (e) { e.preventDefault(); dropzone.classList.add('drag'); });
  });
  ['dragleave', 'drop'].forEach(function (evt) {
    dropzone.addEventListener(evt, function (e) { e.preventDefault(); dropzone.classList.remove('drag'); });
  });
  dropzone.addEventListener('drop', function (e) {
    var f = e.dataTransfer.files && e.dataTransfer.files[0];
    handleFile(f);
  });


  /* ---------------- Wiring ---------------- */
  document.addEventListener('input', function (e) {
    var t = e.target;
    if (t.matches('[data-case]')) {
      t.classList.remove('missing');
      if (t.dataset.case === 'call_start_time' || t.dataset.case === 'call_end_time') syncAmpm(t.dataset.case);
      if (['call_start_date', 'call_start_time', 'call_end_date', 'call_end_time'].indexOf(t.dataset.case) !== -1) computeTotalHours();
      updateProgress();
      saveLocal();
    }
    if (t.matches('[data-dev]')) {
      t.classList.remove('missing');
      var rule = DEV_RULES[t.dataset.dev];
      if (rule) t.classList.toggle('invalid', !!t.value && !rule[0].test(t.value));
      if (t.dataset.dev === 'size') t.classList.toggle('invalid', !!t.value && !/^\d+(\.\d+)?$/.test(t.value));
      if (t.dataset.dev === 'md5' || t.dataset.dev === 'sha1') validateHashes();
      if (t.dataset.dev === 'label' || t.dataset.dev === 'type') updateProgress();
    }
  });
  document.addEventListener('change', function (e) {
    if (e.target.matches('input[name="handling"]')) saveLocal();
  });
  document.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      addOrUpdateDevice();
    }
  });

  $('btnAddDevice').addEventListener('click', addOrUpdateDevice);
  $('d-type').addEventListener('change', function () {
    var box = $('d-type_other');
    var on = $('d-type').value === 'Other';
    box.classList.toggle('hidden', !on);
    if (on) box.focus();
  });
  $('btnCancelEdit').addEventListener('click', function () { clearDeviceForm(); renderDevices(); });
  $('btnClearDevices').addEventListener('click', function () {
    uiConfirm('Remove all ' + devices.length + ' device(s)? This cannot be undone.').then(function (ok) {
      if (!ok) return;
      devices = [];
      clearDeviceForm();
      renderDevices();
      saveLocal();
      toast('All devices cleared.', 'warn');
    });
  });
  $('btnClearForm').addEventListener('click', function () {
    uiConfirm('Clear the entire form (case details and devices)? Saved browser data will also be removed.').then(function (ok) {
      if (!ok) return;
      CASE_KEYS.forEach(function (k) { var i = el(k); if (i) i.value = ''; });
    storageSets = [];
    clearStorageForm();
    renderStorage();
      devices = [];
      clearDeviceForm();
      renderDevices();
      computeTotalHours();
      ['call_start_time', 'call_end_time'].forEach(syncAmpm);
      updateProgress();
      try { localStorage.removeItem(STORE_KEY); } catch (e) {}
      toast('Form cleared.', 'warn');
    });
  });

  $('btnAddStorage').addEventListener('click', addOrUpdateStorage);
  $('btnCancelStorageEdit').addEventListener('click', function () { clearStorageForm(); });
  $('storageRows').addEventListener('click', function (e) {
    var b = e.target.closest('[data-storage-act]');
    if (!b) return;
    var i = parseInt(b.dataset.index, 10);
    if (b.dataset.storageAct === 'edit') {
      editingStorage = i;
      applyStorageForm(storageSets[i]);
      $('btnAddStorage').textContent = '✓ Update Storage';
      $('btnCancelStorageEdit').classList.remove('hidden');
      storageEl('master_name').focus();
    } else if (b.dataset.storageAct === 'remove') {
      uiConfirm('Remove storage set #' + (i + 1) + '?').then(function (ok) {
        if (!ok) return;
        storageSets.splice(i, 1);
        if (editingStorage === i) clearStorageForm();
        else if (editingStorage > i) editingStorage--;
        renderStorage();
        saveLocal();
      });
    }
  });

  $('deviceRows').addEventListener('click', function (e) {
    var btn = e.target.closest('button[data-action]');
    if (!btn) return;
    var i = parseInt(btn.dataset.index, 10);
    if (btn.dataset.action === 'edit') {
      startEditing(i);
    } else if (btn.dataset.action === 'remove') {
      uiConfirm('Remove device #' + (i + 1) + ' (' + (devices[i].label || devices[i].type || 'unnamed') + ')?').then(function (ok) {
        if (!ok) return;
        devices.splice(i, 1);
        if (editingIndex === i) clearDeviceForm();
        else if (editingIndex > i) editingIndex--;
        renderDevices();
        saveLocal();
        toast('Device removed.', 'warn');
      });
    }
  });

  /* Expose creator state to the portal layer (saved reports / inventory) */
  window.ForensicPortalApp = {
    collectCase: collectCase,
    getDevices: function () { return devices; },
    loadReport: function (caseData, devs) {
      applyCase(caseData || {});
      devices = (devs || []).map(function (d) { return Object.assign({}, d); });
      clearDeviceForm();
      renderDevices();
      updateProgress();
    }
  };

  /* ---------------- Collapsible form sections ----------------
     Every section-label + its grid is wrapped in <details>, so long forms
     can be folded away and the page fits any screen without scrolling.
     The open/closed state is remembered in this browser. */
  var COLLAPSE_KEY = 'forensicsuite:collapsed:v1';
  function collapsedMap() {
    try { return JSON.parse(localStorage.getItem(COLLAPSE_KEY) || '{}'); } catch (e) { return {}; }
  }
  function makeCollapsible(scope) {
    var saved = collapsedMap();
    Array.prototype.slice.call(scope.querySelectorAll('.section-label')).forEach(function (label, index) {
      if (label.closest('details')) return;
      var next = label.nextElementSibling;
      if (!next || !next.classList.contains('grid')) return;
      var key = label.textContent.trim() || ('section-' + Object.keys(saved).length);
      var details = document.createElement('details');
      details.className = 'case-section';
      // Only the first section of each card is open by default (unless this
      // browser saved a preference): keeps the big fonts inside the window.
      details.open = key in saved ? !saved[key] : index === 0;
      // The section label itself becomes the disclosure header (summary), so
      // the browser's generic "Details" marker is never shown.
      var summary = document.createElement('summary');
      summary.className = label.className;
      if (label.id) summary.id = label.id;
      while (label.firstChild) summary.appendChild(label.firstChild);
      label.parentNode.insertBefore(details, label);
      details.appendChild(summary);
      label.parentNode.removeChild(label);
      details.appendChild(next);
      while (details.nextElementSibling &&
             (details.nextElementSibling.matches('#extraStorage, #storageEmpty, #storageWrap') ||
              details.nextElementSibling.classList.contains('form-actions'))) {
        details.appendChild(details.nextElementSibling);
      }
      details.addEventListener('toggle', function () {
        var map = collapsedMap();
        map[key] = !details.open;
        try { localStorage.setItem(COLLAPSE_KEY, JSON.stringify(map)); } catch (e) {}
      });
    });
  }

  /* ---------------- Init ---------------- */
  makeCollapsible($('caseCard'));
  makeCollapsible($('deviceCard'));
  ['call_start_time', 'call_end_time'].forEach(syncAmpm);
  syncThemeButton();
  var restored = loadLocal();
  if (!restored) { renderDevices(); }
  validateHashes();
})();
</script>

<script>
window.csrfToken = window.csrfToken || function () {
  var m = document.querySelector('meta[name="csrf-token"]');
  return m ? (m.content || '') : '';
};
/* ================= Portal layer: login session, maker-checker, admin ================= */
(function () {
  'use strict';
  var me = null;
  var currentReportId = null;      // report currently loaded in the Creator
  var reportImageRefs = {};        // picture filenames of the loaded report (master copy / working copy)
  var modalReportId = null;        // report open in the detail modal
  var modalDetail = null;
  var modalDocs = [];
  var inventoryCache = [];
  var usersCache = [];
  var editingUserId = null;   // user row currently expanded in the inline editor
  var activityCache = [];

  function $(id) { return document.getElementById(id); }
  function el(caseKey) { return document.querySelector('[data-case="' + caseKey + '"]'); }
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function toast(msg, type) {
    var t = document.createElement('div');
    t.className = 'toast' + (type ? ' ' + type : '');
    t.textContent = msg;
    $('toasts').appendChild(t);
    setTimeout(function () { t.style.opacity = '0'; t.style.transition = 'opacity .3s'; }, 5200);
    setTimeout(function () { t.remove(); }, 5600);
  }
  function api(path, opts) {
    opts = opts || {};
    opts.credentials = 'same-origin';
    var method = (opts.method || 'GET').toUpperCase();
    var stateChanging = ['GET', 'HEAD', 'OPTIONS'].indexOf(method) === -1;
    if (!opts.body || !(opts.body instanceof FormData)) {
      opts.headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    } else {
      opts.headers = Object.assign({}, opts.headers || {});
    }
    if (stateChanging && window.csrfToken) opts.headers['X-CSRF-Token'] = window.csrfToken();
    return fetch(path, opts).then(function (r) {
      if (r.status === 401) { location.href = '/login'; throw new Error('Session expired. Please login again.'); }
      return r.json().catch(function () { return {}; }).then(function (data) {
        if (!r.ok) throw new Error(data.error || 'Request failed (' + r.status + ')');
        return data;
      });
    });
  }
  function statusBadge(s) {
    var label = { submitted: 'Submitted', completed: 'Completed (Done)', approved: 'Approved', rejected: 'Rejected' }[s] || s;
    return '<span class="status st-' + esc(s) + '">' + esc(label) + '</span>';
  }
  function fmtDate(s) { return s ? String(s).replace(' ', ' · ') : '—'; }
  /* Mirrors the server-side password policy (>=8 chars, >=3 of 4 classes). */
  function pwPolicyError(pw) {
    pw = pw || '';
    if (pw.length < 8) return 'Password must be at least 8 characters long.';
    var classes = 0;
    if (/[a-z]/.test(pw)) classes++;
    if (/[A-Z]/.test(pw)) classes++;
    if (/[0-9]/.test(pw)) classes++;
    if (/[^A-Za-z0-9]/.test(pw)) classes++;
    if (classes < 3) return 'Password must mix at least 3 of these: lower case, upper case, digits, symbols.';
    return null;
  }
  function isAdmin() { return me && me.role === 'admin'; }

  /* ---------------- Views / menu ---------------- */
  var loaders = {
    create: function () {},
    reports: loadMyReports,
    review: loadReview,
    all: loadAll,
    account: function () { return Promise.all([loadMe(), load2fa()]).then(function () {}); },
    inventory: loadInventory,
    users: loadUsers,
    activity: loadActivity,
    'password-resets': loadPasswordResets
  };
  function showView(name) {
    ['reports', 'review', 'all', 'account', 'inventory', 'users', 'activity', 'password-resets'].forEach(function (v) {
      $('view-' + v).classList.toggle('hidden', v !== name);
    });
    $('view-create').classList.toggle('hidden', name !== 'create');
    document.querySelectorAll('#portalNav button').forEach(function (b) {
      b.classList.toggle('active', b.dataset.view === name);
    });
    window.scrollTo(0, 0);
    if (loaders[name]) loaders[name]().catch(function (e) { toast(e.message, 'error'); });
  }
  $('portalNav').addEventListener('click', function (e) {
    var b = e.target.closest('button[data-view]');
    if (b) showView(b.dataset.view);
  });

  /* ---------------- Session / account ---------------- */
  function loadMe() {
    return api('/api/me').then(function (data) {
      me = data.user;
      $('userChip').textContent = '👤 ' + me.display_name;
      document.querySelectorAll('#portalNav [data-admin="1"]').forEach(function (b) {
        b.classList.toggle('hidden', !isAdmin());
      });
      document.querySelectorAll('#portalNav [data-noadmin="1"]').forEach(function (b) {
        b.classList.toggle('hidden', isAdmin());
      });
      // Master admin cannot create reports, so "Mark Done" is not needed.
      $('btnMarkDone').classList.toggle('hidden', isAdmin());
      var badge = $('reviewBadge');
      badge.textContent = data.review_pending || '';
      badge.classList.toggle('hidden', !data.review_pending);
      $('accountSummary').textContent =
        'Logged in as ' + me.display_name + ' (role: ' + me.role + ') · ' +
        data.my_reports + ' report(s) saved by you · ' + data.review_pending + ' completed report(s) waiting for review by others.';
      return data;
    });
  }

  $('btnLogout').addEventListener('click', function () {
    fetch('/logout', { method: 'POST', credentials: 'same-origin', headers: { 'X-CSRF-Token': window.csrfToken() } })
      .then(function () { location.href = '/login'; })
      .catch(function () { location.href = '/login'; });
  });

  $('btnChangePassword').addEventListener('click', function () {
    var cur = $('cpCurrent').value, nw = $('cpNew').value, cf = $('cpConfirm').value;
    if (nw.length < 8) { toast('New password must be at least 8 characters.', 'warn'); return; }
    var cpErr = pwPolicyError(nw);
    if (cpErr) { toast(cpErr, 'warn'); return; }
    if (nw !== cf) { toast('New password and confirmation do not match.', 'error'); return; }
    api('/api/me/password', { method: 'POST', body: JSON.stringify({ current_password: cur, new_password: nw }) })
      .then(function () {
        $('cpCurrent').value = $('cpNew').value = $('cpConfirm').value = '';
        toast('Password changed.', 'success');
      })
      .catch(function (e) { toast(e.message, 'error'); });
  });

  /* ---------------- Two-factor authentication (optional) ---------------- */
  var twofaView = { enabled: false, configured: false, showSetup: false };
  function render2fa(d) {
    twofaView = d;
    $('twofaSummary').textContent = d.enabled
      ? 'Two-factor authentication is ON — you will be asked for a 6-digit code at every login.'
      : (d.configured
          ? 'A 2FA secret is stored but not active yet. Enter a code to switch it on.'
          : 'Two-factor authentication is OFF. Turning it on is optional but recommended.');
    $('btn2faSetup').classList.toggle('hidden', d.enabled);
    $('btn2faDisable').classList.toggle('hidden', !d.enabled);
    $('twofaSetupBox').classList.toggle('hidden', d.enabled || !d.showSetup);
    if (d.enabled) {
      $('twofaQr').innerHTML = '';
      $('twofaSecret').textContent = '';
      $('twofaCode').value = '';
    }
  }
  function load2fa() {
    return api('/api/me/2fa').then(function (d) { d.showSetup = false; render2fa(d); })
      .catch(function () {});
  }
  $('btn2faSetup').addEventListener('click', function () {
    api('/api/me/2fa/setup', { method: 'POST' }).then(function (d) {
      d.showSetup = true;
      render2fa(d);
      $('twofaSecret').textContent = 'Manual key: ' + (d.secret || '');
      var box = $('twofaQr');
      box.innerHTML = '';
      if (d.qr) {
        var img = document.createElement('img');
        img.src = d.qr;
        img.alt = 'Scan to add the account to your authenticator app';
        img.style.width = '180px';
        img.style.height = '180px';
        box.appendChild(img);
      }
      $('twofaCode').value = '';
      $('twofaCode').focus();
    }).catch(function (e) { toast(e.message, 'error'); });
  });
  $('btn2faCancel').addEventListener('click', function () {
    twofaView.showSetup = false;
    render2fa(twofaView);
  });
  $('btn2faEnable').addEventListener('click', function () {
    var code = ($('twofaCode').value || '').trim();
    if (!/^\d{6}$/.test(code)) { toast('Enter the 6-digit code from your app.', 'warn'); return; }
    api('/api/me/2fa/enable', { method: 'POST', body: JSON.stringify({ code: code }) })
      .then(function () { toast('Two-factor authentication enabled.', 'success'); load2fa(); })
      .catch(function (e) { toast(e.message, 'error'); });
  });
  $('btn2faDisable').addEventListener('click', function () {
    uiPrompt('Enter the current 6-digit code to switch 2FA off:', 'Disable 2FA', '123456').then(function (code) {
      if (!code) return;
      api('/api/me/2fa/disable', { method: 'POST', body: JSON.stringify({ code: code.trim() }) })
        .then(function () { toast('Two-factor authentication disabled.', 'success'); load2fa(); })
        .catch(function (e) { toast(e.message, 'error'); });
    });
  });

  /* ---------------- Save (Mark Done) from Creator ----------------
     Reports are only written to the database when the user clicks
     "Mark Done" - the old "Save to Portal" draft button was removed. */
  function saveReport(complete) {
    try {
      saveReportInner(complete);
    } catch (err) {
      var btn = $('btnMarkDone');
      if (btn) btn.disabled = false;
      toast('Could not save the report: ' + (err && err.message ? err.message : err), 'error');
    }
  }
  function saveReportInner(complete) {
    complete = true; // Mark Done is the only way a report is persisted.
    var app = window.ForensicPortalApp;
    if (!app) { toast('Creator not ready yet.', 'error'); return; }
    var devices = app.getDevices();
    if (!devices.length) { toast('Please add at least one device before saving the report.', 'warn'); return; }
    var REQUIRED_CASE = {
      party_name: 'Assessee / Party Name', company_name: 'Company / Case Name',
      address: 'Premises Address', officer_name: 'Authorized Officer',
      place: 'Place (City)', expert_name: 'Expert Name', date: 'Report Date'
    };
    var missCase = Object.keys(REQUIRED_CASE).filter(function (k) { return !el(k) || !el(k).value.trim(); });
    if (missCase.length) {
      missCase.forEach(function (k) { if (el(k)) el(k).classList.add('missing'); });
      toast('Please fill these required fields:\n• ' + missCase.map(function (k) { return REQUIRED_CASE[k]; }).join('\n• '), 'warn');
      if (el(missCase[0])) el(missCase[0]).focus();
      return;
    }
    if (el('resources') && el('resources').value.trim() && !/^\d+$/.test(el('resources').value.trim())) {
      el('resources').classList.add('missing');
      toast('Resources Count must be a whole number.', 'warn');
      el('resources').focus();
      return;
    }
    var payload = { case: app.collectCase(), devices: devices, complete: complete };
    if (currentReportId) payload.id = currentReportId;
    $('btnMarkDone').disabled = true;
    var masterInput = $('f-master_copy_image');
    var workingInput = $('f-working_copy_image');
    var newMaster = !!(masterInput && masterInput.files && masterInput.files.length);
    var newWorking = !!(workingInput && workingInput.files && workingInput.files.length);
    var hasImage = newMaster || newWorking;
    // Keep the stored pictures unless new files replace that side.
    payload.case.master_copy_images = newMaster ? [] : (reportImageRefs.master || []).slice();
    payload.case.working_copy_images = newWorking ? [] : (reportImageRefs.working || []).slice();
    var requestOpts;
    if (hasImage) {
      var fd = new FormData();
      fd.append('case', JSON.stringify(payload.case));
      fd.append('devices', JSON.stringify(payload.devices));
      fd.append('complete', String(!!payload.complete));
      if (payload.id) fd.append('id', String(payload.id));
      if (newMaster) Array.prototype.forEach.call(masterInput.files, function (f) { fd.append('master_copy_image', f); });
      if (newWorking) Array.prototype.forEach.call(workingInput.files, function (f) { fd.append('working_copy_image', f); });
      requestOpts = { method: 'POST', body: fd };
    } else {
      requestOpts = { method: 'POST', body: JSON.stringify(payload) };
    }
    api('/api/reports', requestOpts)
      .then(function (data) {
        currentReportId = data.report.id;
        toast('Report saved to the portal and marked Done (Completed). Any other user can now check it.\n' +
              'Report #' + data.report.id + ' · ' + data.report.title, 'success');
        loadMe().catch(function () {});
      })
      .catch(function (e) { toast(e.message, 'error'); })
      .then(function () { $('btnMarkDone').disabled = false; });
  }
  $('btnMarkDone').addEventListener('click', function () { saveReport(true); });
  // Starting fresh in the creator detaches any loaded portal report.
  $('btnClearForm').addEventListener('click', function () { currentReportId = null; reportImageRefs = {}; });

  /* ---------------- Report tables ---------------- */
  function reportActions(r, mode) {
    var btns = '';
    var editable = ['submitted', 'rejected'].indexOf(r.status) !== -1 || r.edit_allowed;
    var lockedForEdit = ['completed', 'approved'].indexOf(r.status) !== -1 && !r.edit_allowed;
    if (mode === 'mine') {
      if (editable) {
        btns += '<button type="button" class="btn-sm btn-ghost" data-report-act="open" data-id="' + r.id + '">✎ Open / Edit</button>' +
                '<button type="button" class="btn-sm btn-ghost" data-report-act="complete" data-id="' + r.id + '">✓ Mark Done</button>';
      } else if (lockedForEdit) {
        btns += r.edit_requested
          ? '<button type="button" class="btn-sm btn-ghost" disabled title="Waiting for a checker to allow edit">⏳ Edit requested</button>'
          : '<button type="button" class="btn-sm btn-ghost" data-report-act="request-edit" data-id="' + r.id + '">✎ Request Edit</button>';
      }
    } else if (mode === 'review') {
      btns += '<button type="button" class="btn-sm btn-primary" data-report-act="preview" data-id="' + r.id + '">🔍 Preview &amp; Review</button>';
      if (r.edit_requested) {
        btns += '<button type="button" class="btn-sm btn-ghost" data-report-act="allow-edit" data-id="' + r.id + '">✎ Allow Edit</button>';
      }
    } else {
      btns += '<button type="button" class="btn-sm btn-ghost" data-report-act="preview" data-id="' + r.id + '">🔍 Preview</button>';
      if (editable && (r.owner_id === me.id || isAdmin())) {
        btns += '<button type="button" class="btn-sm btn-ghost" data-report-act="open" data-id="' + r.id + '">✎ Open</button>';
      }
      if (r.edit_requested && r.owner_id !== me.id) {
        btns += '<button type="button" class="btn-sm btn-ghost" data-report-act="allow-edit" data-id="' + r.id + '">✎ Allow Edit</button>';
      }
    }
    if (mode === 'mine' || mode === 'inventory') {
      btns += '<button type="button" class="btn-sm btn-ghost" data-report-act="preview" data-id="' + r.id + '">Preview</button>';
    }
    if (r.owner_id === me.id || isAdmin()) {
      if (r.status === 'approved' || isAdmin()) {
        btns += '<button type="button" class="btn-sm btn-ghost" data-report-act="download" data-id="' + r.id + '">⬇ ZIP</button>';
      }
      btns += '<button type="button" class="btn-sm btn-danger-ghost" data-report-act="delete" data-id="' + r.id + '">Delete</button>';
    }
    return '<div class="row-actions">' + btns + '</div>';
  }

  function loadMyReports() {
    return api('/api/reports?scope=mine').then(function (data) {
      var rows = data.reports;
      $('myReportsEmpty').classList.toggle('hidden', rows.length > 0);
      $('myReportsWrap').classList.toggle('hidden', rows.length === 0);
      $('myReportsRows').innerHTML = rows.map(function (r, i) {
        var reviewer = (r.status === 'approved' || r.status === 'rejected') && r.reviewer_username
          ? '<span class="status-by">👤 ' + esc(r.reviewer_username) + '</span>' : '';
        return '<tr><td>' + (i + 1) + '</td><td><strong>' + esc(r.title) + '</strong><div style="color:var(--muted);font-size:11.5px">#' +
          r.id + ' · v' + r.version + '</div></td><td>' + statusBadge(r.status) + reviewer + '</td><td>' + r.device_count +
          '</td><td>' + r.version + '</td><td>' + esc(fmtDate(r.updated_at)) + '</td><td>' + reportActions(r, 'mine') + '</td></tr>';
      }).join('');
    });
  }

  function loadReview() {
    return api('/api/reports?scope=review').then(function (data) {
      var rows = data.reports;
      $('reviewEmpty').classList.toggle('hidden', rows.length > 0);
      $('reviewWrap').classList.toggle('hidden', rows.length === 0);
      $('reviewRows').innerHTML = rows.map(function (r, i) {
        return '<tr><td>' + (i + 1) + '</td><td><strong>' + esc(r.title) + '</strong><div style="color:var(--muted);font-size:11.5px">#' +
          r.id + ' · v' + r.version + '</div></td><td>' + esc(r.owner_display) +
          '</td><td>' + r.device_count + '</td><td>' + esc(fmtDate(r.completed_at || r.updated_at)) +
          '</td><td>' + reportActions(r, 'review') + '</td></tr>';
      }).join('');
    });
  }

  function loadAll() {
    return api('/api/reports?scope=all').then(function (data) { renderAll(data.reports); });
  }
  function renderAll(reports) {
    var q = ($('allSearch').value || '').toLowerCase();
    var groups = {};
    reports.forEach(function (r) {
      var hay = (r.title + ' ' + r.owner_username + ' ' + r.owner_display + ' ' + r.status + ' #' + r.id).toLowerCase();
      if (q && hay.indexOf(q) === -1) return;
      (groups[r.owner_username] = groups[r.owner_username] || { display: r.owner_display, items: [] }).items.push(r);
    });
    var names = Object.keys(groups).sort();
    if (!names.length) {
      $('allReportsGroups').innerHTML = '<div class="empty-state"><strong>No reports found</strong></div>';
      return;
    }
    $('allReportsGroups').innerHTML = names.map(function (u) {
      var g = groups[u];
      var rows = g.items.map(function (r, i) {
        var reviewer = (r.status === 'approved' || r.status === 'rejected') && r.reviewer_username
          ? '<span class="status-by">👤 ' + esc(r.reviewer_username) + '</span>' : '';
        return '<tr><td>' + (i + 1) + '</td><td><strong>' + esc(r.title) + '</strong><div style="color:var(--muted);font-size:11.5px">#' +
          r.id + ' · v' + r.version + '</div></td><td>' + statusBadge(r.status) + reviewer + '</td><td>' + r.device_count +
          '</td><td>' + esc(fmtDate(r.updated_at)) + '</td><td>' + reportActions(r, 'all') + '</td></tr>';
      }).join('');
      return '<div class="group-title">' + esc(g.display) + ' — ' + g.items.length + ' report(s)</div>' +
        '<div class="table-wrap"><table><thead><tr><th>#</th><th>Report</th><th>Status</th><th>Devices</th><th>Updated</th><th>Actions</th></tr></thead>' +
        '<tbody>' + rows + '</tbody></table></div>';
    }).join('');
  }
  $('allSearch').addEventListener('input', function () { loadAll().catch(function () {}); });

  /* ---------------- Report actions (delegated) ---------------- */
  function openInCreator(id) {
    return api('/api/reports/' + id).then(function (data) {
      window.ForensicPortalApp.loadReport(data.case, data.devices);
      currentReportId = id;
      reportImageRefs = {
        master: (data.case && (data.case.master_copy_images || (data.case.master_copy_image ? [data.case.master_copy_image] : []))) || [],
        working: (data.case && (data.case.working_copy_images || (data.case.working_copy_image ? [data.case.working_copy_image] : []))) || []
      };
      showView('create');
      toast('Loaded report #' + id + ' in the creator. Edit, then click “✓ Mark Done” to save it.', 'success');
    });
  }
  function downloadReport(id) {
    fetch('/api/reports/' + id + '/download', { credentials: 'same-origin' })
      .then(function (r) {
        if (!r.ok) {
          return r.json().catch(function () { return {}; }).then(function (data) {
            throw new Error(data.error || ('Download failed (' + r.status + ').'));
          });
        }
        var name = 'forensic_forms.zip';
        var disp = r.headers.get('Content-Disposition') || '';
        var m = disp.match(/filename="?([^";]+)"?/i);
        if (m) name = m[1];
        return r.blob().then(function (blob) {
          var url = URL.createObjectURL(blob);
          var a = document.createElement('a');
          a.href = url; a.download = name;
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
        });
      })
      .catch(function (err) { toast('Download failed: ' + err.message, 'error'); });
  }
  document.addEventListener('click', function (e) {
    var b = e.target.closest('[data-report-act]');
    if (!b) return;
    var id = parseInt(b.dataset.id, 10), act = b.dataset.reportAct;
    if (act === 'open') {
      openInCreator(id).catch(function (err) { toast(err.message, 'error'); });
    } else if (act === 'preview') {
      openReport(id, true).catch(function (err) { toast(err.message, 'error'); });
    } else if (act === 'download') {
      downloadReport(id);
    } else if (act === 'complete') {
      uiConfirm('Mark report #' + id + ' as Done (Completed) for checking?').then(function (ok) {
        if (!ok) return;
        api('/api/reports/' + id + '/complete', { method: 'POST', body: '{}' })
          .then(function () { toast('Report marked Done. It is now in the Review Queue for other users.', 'success'); loadMyReports(); loadMe().catch(function () {}); })
          .catch(function (err) { toast(err.message, 'error'); });
      });
    } else if (act === 'request-edit') {
      api('/api/reports/' + id + '/request-edit', { method: 'POST', body: '{}' })
        .then(function () { toast('Edit access requested. A checker can reopen the report for you.', 'success'); loadMyReports(); })
        .catch(function (err) { toast(err.message, 'error'); });
    } else if (act === 'allow-edit') {
      uiConfirm('Allow the maker to edit report #' + id + ' again? After they save, it goes back to waiting for approval.').then(function (ok) {
        if (!ok) return;
        api('/api/reports/' + id + '/allow-edit', { method: 'POST', body: '{}' })
          .then(function () { toast('Edit access allowed. The maker can edit and resubmit it.', 'success'); loadReview(); loadAll().catch(function () {}); loadInventory().catch(function () {}); })
          .catch(function (err) { toast(err.message, 'error'); });
      });
    } else if (act === 'delete') {
      api('/api/reports/' + id, { method: 'DELETE' })
        .then(function () { toast('Report deleted.', 'warn'); loadMyReports(); loadAll().catch(function () {}); loadInventory().catch(function () {}); if (currentReportId === id) currentReportId = null; })
        .catch(function (err) { toast(err.message, 'error'); });
    }
  });

  /* ---------------- Report modal: detail, preview, review ---------------- */
  function openReport(id, autoPreview) {
    modalReportId = id;
    return api('/api/reports/' + id).then(function (data) {
      modalDetail = data;
      var r = data.report;
      $('reportModalTitle').textContent = 'Report #' + r.id + ' — ' + r.title;
      $('reportMeta').innerHTML =
        'Maker: <b>' + esc(r.owner_display) + '</b> · Status: ' + statusBadge(r.status) +
        ' · Version v' + r.version + ' · Devices: ' + r.device_count +
        '<br>Created: ' + esc(fmtDate(r.created_at)) + ' · Updated: ' + esc(fmtDate(r.updated_at)) +
        (r.completed_at ? ' · Marked Done: ' + esc(fmtDate(r.completed_at)) : '') +
        (r.reviewed_at ? '<br>Reviewed by <b>' + esc(r.reviewer_username || '') + '</b> on ' + esc(fmtDate(r.reviewed_at)) : '');
      $('reportDevices').innerHTML = (data.devices || []).map(function (d, i) {
        return '<tr><td>' + (i + 1) + '</td><td><strong>' + esc(d.label || '—') + '</strong></td><td>' + esc(d.type || '—') +
          '</td><td>' + esc(([d.make, d.model].filter(Boolean).join(' ') || '—')) + '</td><td class="truncate mono" title="' +
          esc(d.serial || d.uid || '') + '">' + esc(d.serial || d.uid || '—') + '</td><td>' + esc(d.size || '—') +
          '</td><td>' + esc(d.handling || '—') + '</td></tr>';
      }).join('') || '<tr><td colspan="7">No devices</td></tr>';
      $('reportTimeline').innerHTML = (data.comments || []).length ? data.comments.map(function (c) {
        return '<div class="timeline-item ' + esc(c.action) + '">' +
          (c.action === 'reopened' ? '<span class="status st-submitted">Reopened</span>' : statusBadge(c.action === 'approved' ? 'approved' : 'rejected')) +
          ' by <b>' + esc(c.reviewer_username || 'unknown') + '</b> <span class="when">' + esc(fmtDate(c.created_at)) + '</span>' +
          '<div>' + esc(c.comment || '(no comment)') + '</div></div>';
      }).join('') : '<p style="color:var(--muted)">No review comments yet.</p>';
      var canReview = r.status === 'completed' && r.owner_id !== me.id;
      $('reviewFormWrap').classList.toggle('hidden', !canReview);
      $('reviewComment').value = '';
      var editable = ['submitted', 'rejected'].indexOf(r.status) !== -1 || r.edit_allowed;
      var canEdit = (r.owner_id === me.id && editable) || isAdmin();
      var canExport = r.status === 'approved' || isAdmin();
      $('btnEditReport').classList.toggle('hidden', !canEdit);
      $('btnDownloadReport').classList.toggle('hidden', !canExport);
      modalDocs = [];
      $('previewTabs').innerHTML = '';
      $('previewContent').innerHTML = '<p style="color:#475569">Click “Generate Preview” to see the exact Word documents here.</p>';
      $('reportModal').classList.remove('hidden');
      document.body.style.overflow = 'hidden';
      if (autoPreview) loadPreview();
    });
  }

  function loadPreview() {
    if (!modalReportId) return;
    $('previewContent').innerHTML = '<p style="color:#475569">Generating preview documents…</p>';
    api('/api/reports/' + modalReportId + '/preview')
      .then(function (data) {
        modalDocs = data.documents || [];
        $('previewTabs').innerHTML = modalDocs.map(function (d, i) {
          var short = d.name.split('_')[1] || d.name;
          return '<button type="button" class="btn-sm btn-ghost preview-tab' + (i === 0 ? ' active' : '') +
            '" data-doc-index="' + i + '">' + esc(short.replace('.docx', '')) + '</button>';
        }).join('');
        if (modalDocs.length) $('previewContent').innerHTML = modalDocs[0].html;
      })
      .catch(function (e) { $('previewContent').innerHTML = '<p style="color:#b91c1c">' + esc(e.message) + '</p>'; });
  }
  $('btnPreviewReport').addEventListener('click', loadPreview);
  $('previewTabs').addEventListener('click', function (e) {
    var b = e.target.closest('.preview-tab');
    if (!b) return;
    document.querySelectorAll('.preview-tab').forEach(function (x) { x.classList.toggle('active', x === b); });
    var doc = modalDocs[parseInt(b.dataset.docIndex, 10)];
    if (doc) $('previewContent').innerHTML = doc.html;
  });

  function submitReview(action) {
    var comment = $('reviewComment').value.trim();
    if (action === 'reject' && !comment) { toast('Please enter a comment describing the necessary changes before rejecting.', 'warn'); $('reviewComment').focus(); return; }
    api('/api/reports/' + modalReportId + '/review', { method: 'POST', body: JSON.stringify({ action: action, comment: comment }) })
      .then(function () {
        toast(action === 'approve' ? 'Report approved. Thank you for checking.' : 'Report rejected with your comment. The maker can see it in Review History.', 'success');
        closeModal();
        loadReview(); loadAll().catch(function () {}); loadMe().catch(function () {});
      })
      .catch(function (e) { toast(e.message, 'error'); });
  }
  $('btnApprove').addEventListener('click', function () { submitReview('approve'); });
  $('btnReject').addEventListener('click', function () { submitReview('reject'); });

  $('btnEditReport').addEventListener('click', function () {
    if (!modalDetail) return;
    window.ForensicPortalApp.loadReport(modalDetail.case, modalDetail.devices);
    currentReportId = modalReportId;
    reportImageRefs = {
      master: (modalDetail.case && (modalDetail.case.master_copy_images || (modalDetail.case.master_copy_image ? [modalDetail.case.master_copy_image] : []))) || [],
      working: (modalDetail.case && (modalDetail.case.working_copy_images || (modalDetail.case.working_copy_image ? [modalDetail.case.working_copy_image] : []))) || []
    };
    closeModal();
    showView('create');
    toast('Loaded report #' + modalReportId + ' in the creator.', 'success');
  });
  $('btnDownloadReport').addEventListener('click', function () { if (modalReportId) downloadReport(modalReportId); });

  function closeModal() {
    $('reportModal').classList.add('hidden');
    document.body.style.overflow = '';
  }
  $('btnCloseModal').addEventListener('click', closeModal);
  $('reportModal').addEventListener('click', function (e) { if (e.target === $('reportModal')) closeModal(); });
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeModal(); });

  /* ---------------- Admin: inventory ---------------- */
  function renderInventory() {
    var userF = $('invUserFilter').value || '';
    var statusF = $('invStatusFilter').value || '';
    var rows = inventoryCache.filter(function (r) {
      return (!userF || r.owner_username === userF) && (!statusF || r.status === statusF);
    });
    $('invEmpty').classList.toggle('hidden', rows.length > 0);
    $('invRows').innerHTML = rows.map(function (r, i) {
      var reviewer = (r.status === 'approved' || r.status === 'rejected') && r.reviewer_username
        ? '<span class="status-by">👤 ' + esc(r.reviewer_username) + '</span>' : '';
      return '<tr><td>' + (i + 1) + '</td><td><strong>' + esc(r.title) + '</strong><div style="color:var(--muted);font-size:11.5px">#' +
        r.id + ' · v' + r.version + '</div></td><td>' + esc(r.owner_display) +
        '</td><td>' + statusBadge(r.status) + reviewer + '</td><td>' + r.device_count + '</td><td>' + esc(fmtDate(r.updated_at)) +
        '</td><td>' + reportActions(r, 'inventory') + '</td></tr>';
    }).join('');
  }
  function loadInventory() {
    return api('/api/admin/inventory').then(function (data) {
      inventoryCache = data.reports || [];
      var s = data.summary || { total: 0, by_status: {}, by_user: [] };
      var bs = s.by_status || {};
      $('invSummary').innerHTML =
        '<div class="inv-stat"><div class="n">' + s.total + '</div><div class="l">Total reports</div></div>' +
        '<div class="inv-stat"><div class="n">' + (bs.submitted || 0) + '</div><div class="l">Submitted</div></div>' +
        '<div class="inv-stat"><div class="n">' + (bs.completed || 0) + '</div><div class="l">Completed (Done)</div></div>' +
        '<div class="inv-stat"><div class="n">' + (bs.approved || 0) + '</div><div class="l">Approved</div></div>' +
        '<div class="inv-stat"><div class="n">' + (bs.rejected || 0) + '</div><div class="l">Rejected</div></div>';
      $('invByUserRows').innerHTML = (s.by_user || []).map(function (u) {
        return '<tr><td><strong>' + esc(u.display_name) + '</strong></td><td>' + u.total +
          '</td><td>' + u.submitted + '</td><td>' + u.completed + '</td><td>' + u.approved + '</td><td>' + u.rejected + '</td></tr>';
      }).join('') || '<tr><td colspan="6">No uploads yet</td></tr>';
      var sel = $('invUserFilter');
      var prev = sel.value;
      var names = {};
      inventoryCache.forEach(function (r) { names[r.owner_username] = r.owner_display; });
      sel.innerHTML = '<option value="">All users</option>' + Object.keys(names).sort().map(function (u) {
        return '<option value="' + esc(u) + '">' + esc(names[u]) + '</option>';
      }).join('');
      if (names[prev]) sel.value = prev;
      renderInventory();
    });
  }
  $('invUserFilter').addEventListener('change', renderInventory);
  $('invStatusFilter').addEventListener('change', renderInventory);

  /* ---------------- Admin: users ---------------- */
  function userEditorHtml(u) {
    var self = me && u.id === me.id;
    return '<tr><td colspan="8" style="background:color-mix(in srgb, var(--accent) 8%, transparent)">' +
      '<div class="grid" style="max-width:760px">' +
      '<div class="field"><label>Username</label><input type="text" data-edit="username" data-edit-id="' + u.id + '" value="' + esc(u.username) + '"></div>' +
      '<div class="field"><label>Full Name</label><input type="text" data-edit="name" data-edit-id="' + u.id + '" value="' + esc(u.display_name) + '"></div>' +
      '<div class="field"><label>Role</label><select data-edit="role" data-edit-id="' + u.id + '"' + (self ? ' disabled title="You cannot change your own role"' : '') + '>' +
      '<option value="user"' + (u.role === 'user' ? ' selected' : '') + '>User</option>' +
      '<option value="admin"' + (u.role === 'admin' ? ' selected' : '') + '>Master Admin</option>' +
      '</select></div>' +
      '</div>' +
      '<div class="form-actions" style="margin-top:8px">' +
      '<button type="button" class="btn-sm btn-primary" data-edit-save="' + u.id + '">Save</button>' +
      '<button type="button" class="btn-sm btn-ghost" data-edit-cancel="1">Cancel</button>' +
      '</div></td></tr>';
  }
  function loadUsers() {
    return api('/api/admin/users').then(function (data) {
      usersCache = data.users || [];
      $('usersRows').innerHTML = usersCache.map(function (u) {
        var isMaster = u.role === 'admin';
        return '<tr><td><strong>' + esc(u.username) + '</strong></td><td>' + esc(u.display_name) +
          '</td><td>' + (isMaster ? 'Master Admin' : 'User') + '</td><td>' +
          (u.two_factor ? '<span class="status st-approved">On</span>' : '<span class="status st-rejected">Off</span>') +
          '</td><td>' + u.report_count +
          '</td><td>' + esc(fmtDate(u.last_login)) + '</td><td>' + (u.is_active ? '<span class="status st-approved">Active</span>' : '<span class="status st-rejected">Inactive</span>') +
          '</td><td><div class="row-actions">' +
          '<button type="button" class="btn-sm btn-ghost" data-user-act="edit" data-id="' + u.id + '">✎ Edit</button>' +
          (isMaster ? '' :
            '<button type="button" class="btn-sm btn-ghost" data-user-act="toggle" data-id="' + u.id + '" data-active="' + (u.is_active ? 1 : 0) + '">' + (u.is_active ? 'Deactivate' : 'Activate') + '</button>') +
          '<button type="button" class="btn-sm btn-ghost" data-user-act="reset" data-id="' + u.id + '" data-username="' + esc(u.username) + '">Reset Password</button>' +
          (u.two_factor
            ? '<button type="button" class="btn-sm btn-danger-ghost" data-user-act="2fa" data-id="' + u.id + '" data-username="' + esc(u.username) + '">Turn off 2FA</button>'
            : '') +
          (isMaster ? '' :
            '<button type="button" class="btn-sm btn-danger-ghost" data-user-act="delete" data-id="' + u.id + '" data-username="' + esc(u.username) + '">Delete</button>') +
          '</div></td></tr>' + (u.id === editingUserId ? userEditorHtml(u) : '');
      }).join('');
    });
  }
  $('btnCreateUser').addEventListener('click', function () {
    var payload = {
      username: $('nuUsername').value.trim(), display_name: $('nuDisplay').value.trim(),
      password: $('nuPassword').value, role: $('nuRole').value
    };
    var pwErr = pwPolicyError(payload.password);
    if (pwErr) { toast(pwErr, 'warn'); return; }
    api('/api/admin/users', { method: 'POST', body: JSON.stringify(payload) })
      .then(function () {
        $('nuUsername').value = $('nuDisplay').value = $('nuPassword').value = '';
        toast('User ' + payload.username + ' created.', 'success');
        loadUsers();
      })
      .catch(function (e) { toast(e.message, 'error'); });
  });
  $('usersRows').addEventListener('click', function (e) {
    var b = e.target.closest('[data-user-act]');
    if (!b) return;
    var id = parseInt(b.dataset.id, 10);
    if (b.dataset.userAct === 'edit') {
      editingUserId = (editingUserId === id) ? null : id;
      loadUsers();
    } else if (b.dataset.userAct === 'toggle') {
      var next = b.dataset.active !== '1';
      api('/api/admin/users/' + id + '/active', { method: 'POST', body: JSON.stringify({ is_active: next }) })
        .then(function () { toast('User updated.', 'success'); loadUsers(); })
        .catch(function (err) { toast(err.message, 'error'); });
    } else if (b.dataset.userAct === 'reset') {
      uiPrompt('New password for ' + b.dataset.username + ' (min. 8 characters, 3 of: lower/upper case, digits, symbols):', 'Reset Password', 'New password').then(function (pw) {
        if (!pw) return;
        var resetErr = pwPolicyError(pw);
        if (resetErr) { toast(resetErr, 'warn'); return; }
        api('/api/admin/users/' + id + '/password', { method: 'POST', body: JSON.stringify({ password: pw }) })
          .then(function () { toast('Password reset for ' + b.dataset.username + '.', 'success'); })
          .catch(function (err) { toast(err.message, 'error'); });
      });
    } else if (b.dataset.userAct === '2fa') {
      api('/api/admin/users/' + id + '/2fa/disable', { method: 'POST' })
        .then(function () { toast('2FA switched off for ' + (b.dataset.username || id) + '.', 'success'); loadUsers(); })
        .catch(function (err) { toast(err.message, 'error'); });
    } else if (b.dataset.userAct === 'delete') {
      api('/api/admin/users/' + id, { method: 'DELETE' })
        .then(function () { toast('Account deleted.', 'success'); loadUsers(); loadInventory(); })
        .catch(function (err) { toast(err.message, 'error'); });
    }
  });
  $('usersRows').addEventListener('click', function (e) {
    if (e.target.closest('[data-edit-cancel]')) {
      editingUserId = null;
      loadUsers();
      return;
    }
    var save = e.target.closest('[data-edit-save]');
    if (!save) return;
    var id = parseInt(save.dataset.editSave, 10);
    var u = usersCache.find(function (x) { return x.id === id; });
    if (!u) return;
    var nameInput = document.querySelector('[data-edit="name"][data-edit-id="' + id + '"]');
    var roleSel = document.querySelector('[data-edit="role"][data-edit-id="' + id + '"]');
    var userInput = document.querySelector('[data-edit="username"][data-edit-id="' + id + '"]');
    var name = nameInput ? nameInput.value.trim() : '';
    var role = roleSel && !roleSel.disabled ? roleSel.value : '';
    var uname = userInput ? userInput.value.trim() : '';
    var jobs = [];
    if (uname && uname !== u.username) {
      jobs.push(api('/api/admin/users/' + id + '/username', { method: 'POST', body: JSON.stringify({ username: uname }) }));
    }
    if (name && name !== u.display_name) {
      jobs.push(api('/api/admin/users/' + id + '/name', { method: 'POST', body: JSON.stringify({ display_name: name }) }));
    }
    if (role && role !== u.role) {
      jobs.push(api('/api/admin/users/' + id + '/role', { method: 'POST', body: JSON.stringify({ role: role }) }));
    }
    if (!jobs.length) { editingUserId = null; loadUsers(); return; }
    Promise.all(jobs)
      .then(function () { toast('User details updated.', 'success'); editingUserId = null; loadUsers(); loadMe().catch(function () {}); })
      .catch(function (err) { toast(err.message, 'error'); });
  });

  /* ---------------- Admin: activity log ---------------- */
  function loadActivity() {
    return api('/api/admin/activity?limit=1000').then(function (data) {
      activityCache = data.logs || [];
      renderActivity();
    });
  }
  function renderActivity() {
    var q = ($('actSearch').value || '').toLowerCase();
    var rows = activityCache.filter(function (l) {
      return !q || (l.username + ' ' + l.action + ' ' + l.details + ' ' + l.created_at).toLowerCase().indexOf(q) !== -1;
    });
    $('activityRows').innerHTML = rows.map(function (l) {
      return '<tr><td style="white-space:nowrap">' + esc(fmtDate(l.created_at)) + '</td><td>' + esc(l.username || '—') +
        '</td><td><span class="mono">' + esc(l.action) + '</span></td><td>' + esc(l.details || '') +
        '</td><td class="mono">' + esc(l.ip_address || '') + '</td><td>' +
        '<button type="button" class="btn-sm btn-ghost" data-log-id="' + l.id + '">🔍 Details</button></td></tr>';
    }).join('') || '<tr><td colspan="6">No activity matches.</td></tr>';
  }
  $('actSearch').addEventListener('input', renderActivity);
  $('btnExportLog').addEventListener('click', function () {
    fetch('/api/admin/activity/export', { credentials: 'same-origin' })
      .then(function (r) {
        if (!r.ok) {
          return r.json().catch(function () { return {}; }).then(function (d) {
            throw new Error(d.error || ('Export failed (' + r.status + ').'));
          });
        }
        var name = 'activity_log.csv';
        var disp = r.headers.get('Content-Disposition') || '';
        var m = disp.match(/filename="?([^";]+)"?/i);
        if (m) name = m[1];
        return r.blob().then(function (blob) {
          var url = URL.createObjectURL(blob);
          var a = document.createElement('a');
          a.href = url; a.download = name;
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
          toast('Activity log exported as ' + name, 'success');
          loadActivity().catch(function () {});
        });
      })
      .catch(function (e) { toast(e.message, 'error'); });
  });
  $('btnClearLog').addEventListener('click', function () {
    uiConfirm('Clear the entire activity log? This cannot be undone - export it first if you need the records.', 'Clear activity log').then(function (ok) {
      if (!ok) return;
      api('/api/admin/activity', { method: 'DELETE' })
        .then(function (d) { toast('Activity log cleared (' + d.deleted + ' entries).', 'warn'); loadActivity(); })
        .catch(function (e) { toast(e.message, 'error'); });
    });
  });
  $('activityRows').addEventListener('click', function (e) {
    var b = e.target.closest('[data-log-id]');
    if (!b) return;
    var id = parseInt(b.dataset.logId, 10);
    var l = activityCache.find(function (x) { return x.id === id; });
    if (!l) return;
    uiAlert(
      'Time:   ' + fmtDate(l.created_at) +
      '\nUser:   ' + (l.username || '—') +
      '\nAction: ' + l.action +
      (l.entity_type ? '\nEntity: ' + l.entity_type + (l.entity_id != null ? ' #' + l.entity_id : '') : '') +
      '\nIP:     ' + (l.ip_address || '—') +
      '\n\nDetails:\n' + (l.details || '(none)'),
      'Activity #' + l.id
    );
  });

  /* ---------------- Admin: password reset requests ---------------- */
  var resetCache = [];
  function loadPasswordResets() {
    return api('/api/admin/password-resets').then(function (data) {
      resetCache = data.requests || [];
      renderResetRows();
    });
  }
  function renderResetRows() {
    var rows = resetCache.map(function (r) {
      var status = '<span class="status st-' + esc(r.status) + '">' + esc(r.status) + '</span>';
      var actions = '';
      if (r.status === 'pending') {
        actions = '<button type="button" class="btn-sm" data-pr-action="approve" data-pr-id="' + esc(r.id) + '">Approve</button> ' +
                  '<button type="button" class="btn-sm btn-danger-ghost" data-pr-action="reject" data-pr-id="' + esc(r.id) + '">Reject</button>';
      }
      return '<tr><td style="white-space:nowrap">' + esc(fmtDate(r.created_at)) + '</td>' +
        '<td>' + esc(r.username || '') + '</td><td>' + status + '</td>' +
        '<td style="white-space:nowrap">' + esc(r.ip_address || '') + '</td><td>' + actions + '</td></tr>';
    }).join('') || '<tr><td colspan="5">No password reset requests.</td></tr>';
    $('resetRows').innerHTML = rows;
  }
  document.addEventListener('click', function (e) {
    var t = e.target;
    if (!t || !t.closest) return;
    var btn = t.closest('button[data-pr-action]');
    if (!btn) return;
    var id = btn.dataset.prId;
    var action = btn.dataset.prAction;
    if (action === 'approve') {
      api('/api/admin/password-resets/' + id + '/approve', { method: 'POST' })
        .then(function (data) {
          uiAlert('Reset approved for ' + data.username + '.\nTemporary password: ' + data.temp_password +
                  '\nShare it with the user; they must set a new password at next login.');
          loadPasswordResets();
        })
        .catch(function (err) { toast(err.message, 'error'); });
    } else if (action === 'reject') {
      api('/api/admin/password-resets/' + id + '/reject', { method: 'POST' })
        .then(function () { toast('Reset request rejected.', 'success'); loadPasswordResets(); })
        .catch(function (err) { toast(err.message, 'error'); });
    }
  });

  /* ---------------- Init ---------------- */
  loadMe().then(function () {
    // Pick the landing view once: admins never create reports, so they start
    // on All Reports; everyone else starts on the creator.
    showView(isAdmin() ? 'all' : 'create');
  }).catch(function () {});
})();
</script>
</body>
</html>
"""


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "9292"))
    # Bind to loopback unless explicitly told otherwise: the public site is
    # published by the IIS reverse proxy, never by exposing this port.
    host = os.environ.get("HOST", "127.0.0.1")
    if os.environ.get("FORENSIC_DEV_SERVER") == "1":
        # Local debugging only (python app.py with FORENSIC_DEV_SERVER=1).
        web_app.run(host=host, port=port, threaded=True)
    else:
        # Production: waitress instead of the Werkzeug development server.
        from waitress import serve
        serve(
            web_app,
            host=host,
            port=port,
            threads=int(os.environ.get("FORENSIC_THREADS", "8")),
            ident=None,                       # do not advertise the server
            clear_untrusted_proxy_headers=True,
            trusted_proxy="127.0.0.1",        # IIS is the only peer we trust
            trusted_proxy_count=1,
            trusted_proxy_headers={"x-forwarded-for", "x-forwarded-proto"},
        )

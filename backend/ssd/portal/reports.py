"""Audit exports: CSV, XLSX and PDF using only the standard library."""
from __future__ import annotations

import csv
import io
import zipfile
from xml.sax.saxutils import escape

from .display import fmt_ts

COLUMNS = ("id", "time", "event", "outcome", "actor", "ref", "details", "mac")


def rows_for_export(events: list[dict]) -> list[list[str]]:
    out = []
    for e in events:
        out.append([str(e["id"]), fmt_ts(e["ts"]), e["event"], e["outcome"], e.get("actor_upn") or "",
                    e.get("share_ref") or "", e.get("details_json") or "{}", e["mac"][:16]])
    return out


SCAN_COLUMNS = ("id", "time", "kind", "name", "content", "size", "sha256", "result", "threat or reason", "engine",
                "engine version", "shared by", "audit event")


def scan_rows(results: list[dict]) -> list[list[str]]:
    keys = ("kind", "name", "detected", "size", "sha256", "verdict", "threat", "engine", "engine_version",
            "owner_email", "audit_id")
    return [[str(r["id"]), fmt_ts(r["ts"]), *("" if r[k] is None else str(r[k]) for k in keys)] for r in results]


def _neutralise(cell: str) -> str:
    """Prevent CSV/formula injection when opened in spreadsheet software."""
    return "'" + cell if cell[:1] in ("=", "+", "-", "@", "\t", "\r") else cell


def to_csv(rows: list[list[str]], columns: tuple[str, ...] = COLUMNS) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(columns)
    for r in rows:
        w.writerow([_neutralise(c) for c in r])
    return buf.getvalue().encode("utf-8-sig")


def _col(i: int) -> str:
    s = ""
    i += 1
    while i:
        i, rem = divmod(i - 1, 26)
        s = chr(65 + rem) + s
    return s


def to_xlsx(rows: list[list[str]]) -> bytes:
    def row_xml(n: int, cells) -> str:
        cs = "".join(f'<c r="{_col(j)}{n}" t="inlineStr"><is><t>{escape(_neutralise(str(v)))}</t></is></c>'
                     for j, v in enumerate(cells))
        return f'<row r="{n}">{cs}</row>'
    sheet = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>'
             + row_xml(1, COLUMNS) + "".join(row_xml(i + 2, r) for i, r in enumerate(rows))
             + "</sheetData></worksheet>")
    files = {
        "[Content_Types].xml": '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>',
        "_rels/.rels": '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/workbook.xml": '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Audit" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
        "xl/worksheets/sheet1.xml": sheet,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in files.items():
            z.writestr(name, content)
    return buf.getvalue()


def _pdf_text(s: str) -> str:
    s = s.encode("latin-1", "replace").decode("latin-1")
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def to_pdf(rows: list[list[str]], title: str = "AmbariCloud Secure Share - Audit export") -> bytes:
    lines = [title, ""] + [" | ".join(COLUMNS[:6])] + [" | ".join(r[:6])[:150] for r in rows]
    per_page = 60
    pages = [lines[i:i + per_page] for i in range(0, len(lines), per_page)] or [[title]]
    objs: list[bytes] = []
    n_pages = len(pages)
    kids = " ".join(f"{3 + i * 2} 0 R" for i in range(n_pages))
    font_id = 3 + n_pages * 2
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(f"<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>".encode())
    for i, pg in enumerate(pages):
        content = "BT /F1 7 Tf 30 810 Td 10 TL " + " ".join(f"({_pdf_text(l)}) '" for l in pg) + " ET"
        cbytes = content.encode("latin-1")
        objs.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {4 + i * 2} 0 R >>".encode())
        objs.append(f"<< /Length {len(cbytes)} >>\nstream\n".encode() + cbytes + b"\nendstream")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for idx, o in enumerate(objs, start=1):
        offsets.append(out.tell())
        out.write(f"{idx} 0 obj\n".encode() + o + b"\nendobj\n")
    xref = out.tell()
    out.write(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets:
        out.write(f"{off:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return out.getvalue()

# -*- coding: utf-8 -*-
"""Build the expanded 25-slide KTLT-Defender presentation (English).

Design system reused from the validated 14-slide deck:
NAVY/TEAL/GREEN(detected)/RED(gap) palette, Cambria headings + Calibri body, 16:9.
Content from the workflow spec (4 report-grounded designers + critic); critic
fixes applied inline (slide 23 overclaim, slide 14/16 trims, slide 4 ON/OFF tags,
slide 15 declutter). Title(1) + dividers(6/12/20) built in code.
"""
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_SHAPE
from pptx.oxml.ns import qn
from pptx.chart.data import CategoryChartData
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION

MONO = "Consolas"

NAVY = RGBColor(0x0D, 0x22, 0x40)
NAVY2 = RGBColor(0x12, 0x2E, 0x55)
TEAL = RGBColor(0x1C, 0x72, 0x93)
ICE = RGBColor(0xCA, 0xDC, 0xFC)
GREEN = RGBColor(0x2E, 0x8B, 0x57)
RED = RGBColor(0xC0, 0x39, 0x2B)
AMBER = RGBColor(0xE6, 0x7E, 0x22)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
INK = RGBColor(0x1A, 0x1A, 0x1A)
GRAY = RGBColor(0x5A, 0x65, 0x72)
LIGHT = RGBColor(0xEE, 0xF3, 0xFA)
HEAD = "Cambria"
BODY = "Calibri"

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]
SW, SH = prs.slide_width, prs.slide_height


def slide(bg=WHITE):
    s = prs.slides.add_slide(BLANK)
    r = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, SW, SH)
    r.fill.solid(); r.fill.fore_color.rgb = bg
    r.line.fill.background(); r.shadow.inherit = False
    # NOTE: do NOT reorder prstGeom before xfrm — that is schema-invalid
    # (CT_ShapeProperties requires xfrm first) and makes PowerPoint drop the
    # fill on repair, rendering dark (NAVY) slides white. python-pptx already
    # emits the correct order: xfrm, prstGeom, solidFill, ln, effectLst.
    return s


def rect(s, x, y, w, h, fill, line=None, radius=False, lw=1.0):
    shp = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE if radius else MSO_SHAPE.RECTANGLE,
                             Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid(); shp.fill.fore_color.rgb = fill
    if line is None:
        shp.line.fill.background()
    else:
        shp.line.color.rgb = line; shp.line.width = Pt(lw)
    shp.shadow.inherit = False
    return shp


def circle(s, x, y, d, fill):
    shp = s.shapes.add_shape(MSO_SHAPE.OVAL, Inches(x), Inches(y), Inches(d), Inches(d))
    shp.fill.solid(); shp.fill.fore_color.rgb = fill
    shp.line.fill.background(); shp.shadow.inherit = False
    return shp


def arrow(s, x, y, w, h, shape, fill=GRAY):
    shp = s.shapes.add_shape(shape, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid(); shp.fill.fore_color.rgb = fill
    shp.line.fill.background(); shp.shadow.inherit = False
    return shp


def txt(s, x, y, w, h, runs, size=16, color=INK, bold=False, align=PP_ALIGN.LEFT,
        font=BODY, anchor=MSO_ANCHOR.TOP, italic=False, sp=None):
    tb = s.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = tb.text_frame; tf.word_wrap = True
    tf.vertical_anchor = anchor
    tf.margin_left = tf.margin_right = Emu(0)
    tf.margin_top = tf.margin_bottom = Emu(0)
    items = runs if isinstance(runs, list) else [(runs, {})]
    first = True
    for line, opt in items:
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        first = False
        p.alignment = opt.get("align", align)
        if sp is not None:
            p.space_after = Pt(sp)
        if opt.get("bullet"):
            _bullet(p)
        r = p.add_run(); r.text = line
        f = r.font
        f.size = Pt(opt.get("size", size)); f.name = opt.get("font", font)
        f.bold = opt.get("bold", bold); f.italic = opt.get("italic", italic)
        f.color.rgb = opt.get("color", color)
    return tb


def _bullet(p):
    pPr = p._pPr if p._pPr is not None else p.get_or_add_pPr()
    bu = pPr.makeelement(qn('a:buChar'), {'char': '•'})
    pPr.append(bu)


def notes(s, text):
    if text:
        s.notes_slide.notes_text_frame.text = text


def table(s, x, y, w, col_w, rows, header_fill=TEAL, body_size=12, head_size=12,
          zebra=LIGHT, row_h=0.34):
    nrows, ncols = len(rows), len(rows[0])
    gt = s.shapes.add_table(nrows, ncols, Inches(x), Inches(y), Inches(w),
                            Inches(row_h * nrows)).table
    gt.first_row = False; gt.horz_banding = False
    for ci, cw in enumerate(col_w):
        gt.columns[ci].width = Inches(cw)
    for ri, row in enumerate(rows):
        for ci, val in enumerate(row):
            cell = gt.cell(ri, ci)
            cell.margin_left = Inches(0.07); cell.margin_right = Inches(0.07)
            cell.margin_top = Inches(0.02); cell.margin_bottom = Inches(0.02)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            if ri == 0:
                cell.fill.solid(); cell.fill.fore_color.rgb = header_fill
            else:
                cell.fill.solid()
                cell.fill.fore_color.rgb = WHITE if (ri % 2 == 1) else zebra
            tf = cell.text_frame; tf.word_wrap = True
            p = tf.paragraphs[0]
            txt_val, col = (val if isinstance(val, tuple) else (val, None))
            r = p.add_run(); r.text = str(txt_val)
            f = r.font
            f.size = Pt(head_size if ri == 0 else body_size)
            f.name = BODY
            f.bold = (ri == 0) or isinstance(val, tuple)
            f.color.rgb = WHITE if ri == 0 else (col or INK)
    return gt


def kicker(s, label, title, size=29):
    txt(s, 0.7, 0.42, 12.0, 0.3, label.upper(), size=12.5, color=TEAL, bold=True, font=BODY)
    txt(s, 0.7, 0.74, 12.0, 0.95, title, size=size, color=NAVY, bold=True, font=HEAD)


def evidence_card(s, x, y, w, h, title, lines, size=10.5):
    """A dark 'terminal' card that renders REAL captured output (monospace).
    A line starting with '+' is highlighted green, '-' red, '#'/'=>' amber/ice."""
    rect(s, x, y, w, h, RGBColor(0x0B, 0x1A, 0x30), radius=True)
    for i, c in enumerate((RED, AMBER, GREEN)):
        circle(s, x + 0.24 + i * 0.22, y + 0.17, 0.11, c)
    txt(s, x + 1.05, y + 0.12, w - 1.25, 0.3, title, size=10.5, color=ICE, font=MONO, bold=True)
    rect(s, x, y + 0.46, w, 0.012, RGBColor(0x24, 0x3A, 0x5A))
    items = []
    for ln in lines:
        c = ICE
        if ln.startswith("+"):
            c = GREEN; ln = " " + ln[1:]
        elif ln.startswith("-"):
            c = RED; ln = " " + ln[1:]
        elif ln.startswith("=>"):
            c = AMBER
        items.append((ln, {"size": size, "font": MONO, "color": c}))
    txt(s, x + 0.3, y + 0.6, w - 0.55, h - 0.72, items, sp=3.5)


def coverage_bar(s, x, y, w, cells, h=0.5, lsize=8):
    """11-cell coverage strip: cells = [(label, detected_bool), ...]."""
    n = len(cells)
    cw = w / n
    for i, (lab, det) in enumerate(cells):
        cx = x + i * cw
        rect(s, cx + 0.015, y, cw - 0.03, h, GREEN if det else RED)
        txt(s, cx - 0.1, y + h + 0.06, cw + 0.2, 0.3, lab, size=lsize, color=ICE,
            align=PP_ALIGN.CENTER)


def native_doughnut(s, x, y, w, h, detected, missed, center_label):
    cd = CategoryChartData()
    cd.categories = ["Detected", "Missed"]
    cd.add_series("Axis B", (detected, missed))
    gf = s.shapes.add_chart(XL_CHART_TYPE.DOUGHNUT, Inches(x), Inches(y), Inches(w), Inches(h), cd)
    ch = gf.chart
    ch.has_title = False
    ch.font.size = Pt(11); ch.font.color.rgb = ICE
    ch.has_legend = True
    ch.legend.position = XL_LEGEND_POSITION.BOTTOM
    ch.legend.include_in_layout = False
    plot = ch.plots[0]
    plot.has_data_labels = False
    pts = plot.series[0].points
    for pt, col in zip(pts, (GREEN, RED)):
        pt.format.fill.solid(); pt.format.fill.fore_color.rgb = col
        pt.format.line.color.rgb = NAVY; pt.format.line.width = Pt(1.5)
    # center label overlay
    txt(s, x, y + h / 2 - 0.55, w, 0.6, center_label, size=30, color=WHITE, bold=True,
        align=PP_ALIGN.CENTER, font=HEAD, anchor=MSO_ANCHOR.MIDDLE)


def _groups(body):
    """Split body lines into [(header, [subs...]), ...]. Non-indented line = header;
    lines starting with two spaces/tab = subs of the current header."""
    groups, cur = [], None
    for ln in body:
        if ln.startswith("  ") or ln.startswith("\t"):
            if cur is None:
                cur = ["", []]
                groups.append(cur)
            cur[1].append(ln.strip())
        else:
            cur = [ln.strip(), []]
            groups.append(cur)
    return [(h, s) for h, s in groups]


# ===================== static slides =====================

def build_title():
    s = slide(NAVY)
    rect(s, 0.9, 2.55, 0.14, 2.0, TEAL)
    txt(s, 1.25, 1.35, 11.0, 0.35, "ACADEMY OF CRYPTOGRAPHY TECHNIQUES  ·  KTLT COURSE PROJECT",
        size=13, color=ICE, bold=True)
    txt(s, 1.25, 2.5, 10.9, 2.1,
        "Automated Evaluation of Windows Defender Detection on Windows 11",
        size=38, color=WHITE, bold=True, font=HEAD)
    txt(s, 1.25, 4.35, 10.9, 0.6, "and a Supplementary YARA / Sigma Rule Set",
        size=23, color=ICE, bold=False, font=HEAD, italic=True)
    txt(s, 1.25, 5.65, 11.3, 0.9, [
        ("Team: Tran Quang Huy · Nguyen Van Thanh · Nguyen Viet Nhat Long · Nguyen Viet Hieu",
         {"size": 15, "color": WHITE}),
        ("Supervisor: Nguyen Manh Thang", {"size": 15, "color": ICE}),
    ], sp=4)
    notes(s, "Title. An automated, reproducible tool that measures Windows Defender's real "
             "detection coverage on Windows 11, plus a supplementary YARA/Sigma rule set for the "
             "techniques it misses.")


def build_divider(label, title, sub):
    s = slide(NAVY)
    rect(s, 0.9, 2.7, 0.16, 1.7, TEAL)
    txt(s, 1.3, 2.28, 10.5, 0.4, label.upper(), size=15, color=TEAL, bold=True)
    txt(s, 1.3, 2.75, 11.2, 1.4, title, size=36, color=WHITE, bold=True, font=HEAD)
    txt(s, 1.3, 4.35, 10.8, 0.7, sub, size=16, color=ICE, italic=True)
    notes(s, "Section: " + title)


# ===================== renderers =====================

def render_list(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    lines = [ln.strip() for ln in spec["body"]]
    for i, ln in enumerate(lines):
        y = 1.95 + i * 0.73
        # status chip?  "... [ON] ..." or "[OFF...]"
        chip = None
        if "[ON]" in ln:
            chip = ("ON", GREEN); ln = ln.replace(" [ON]", "").replace("[ON] ", "").replace("[ON]", "")
        elif "[OFF" in ln:
            k = ln[ln.index("[OFF"):].split("]")[0] + "]"
            label = k.strip("[]")
            chip = (label, AMBER); ln = ln.replace(" " + k, "").replace(k + " ", "").replace(k, "")
        head, _, rest = ln.partition(" — ")
        cx = 0.75
        if chip:
            cw = 1.15 if len(chip[0]) > 3 else 0.62
            rect(s, cx, y + 0.02, cw, 0.34, chip[1], radius=True)
            txt(s, cx, y + 0.04, cw, 0.3, chip[0], size=11, color=WHITE, bold=True,
                align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
            tx = cx + cw + 0.2
        else:
            circle(s, cx, y + 0.08, 0.18, TEAL)
            tx = cx + 0.37
        if rest:
            txt(s, tx, y, 12.6 - tx, 0.4, head, size=16.5, bold=True, color=NAVY, font=HEAD)
            txt(s, tx, y + 0.34, 12.6 - tx, 0.4, rest, size=13, color=INK)
        else:
            txt(s, tx, y, 12.6 - tx, 0.5, ln, size=16.5, color=INK, anchor=MSO_ANCHOR.MIDDLE)
    notes(s, spec.get("notes"))


def render_cards(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    groups = _groups(spec["body"])[:3]
    palette = [TEAL, NAVY, GREEN]
    gap = 0.32
    cw = (11.9 - gap * (len(groups) - 1)) / len(groups)
    for i, (h, subs) in enumerate(groups):
        x = 0.7 + i * (cw + gap)
        rect(s, x, 1.9, cw, 4.45, WHITE, line=ICE, radius=True)
        circle(s, x + 0.3, 2.2, 0.8, palette[i % 3])
        txt(s, x + 0.3, 2.31, 0.8, 0.6, "0" + str(i + 1), size=22, color=WHITE, bold=True,
            align=PP_ALIGN.CENTER, font=HEAD)
        txt(s, x + 0.3, 3.18, cw - 0.55, 0.5, h, size=17, color=NAVY, bold=True, font=HEAD)
        txt(s, x + 0.3, 3.78, cw - 0.55, 2.4,
            [(t, {"size": 13, "color": INK, "bullet": True}) for t in subs], sp=7)
    notes(s, spec.get("notes"))


def _panel(s, x, y, w, h, head, subs, fill=LIGHT, head_c=TEAL, body_c=INK, sub_c=GRAY,
           hsize=15, bsize=13.5):
    rect(s, x, y, w, h, fill, radius=True)
    txt(s, x + 0.3, y + 0.2, w - 0.55, 0.5, head, size=hsize, bold=True, color=head_c, font=HEAD)
    items = []
    for t in subs:
        items.append((t, {"size": bsize, "color": body_c, "bullet": True}))
    txt(s, x + 0.3, y + 0.72, w - 0.55, h - 0.9, items, sp=6)


def render_panels(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    body = spec["body"]
    callout = spec.get("callout", [])
    indented = any(ln.startswith("  ") for ln in body)
    if not indented:
        # flat bullets left + callout panel right (e.g. slide 3)
        txt(s, 0.7, 1.95, 7.0, 4.4,
            [(ln.strip(), {"size": 16, "color": INK, "bullet": True}) for ln in body], sp=12)
        if callout:
            rect(s, 8.1, 1.9, 4.5, 4.5, NAVY, radius=True)
            txt(s, 8.42, 2.15, 3.9, 0.5, callout[0], size=16, bold=True, color=ICE, font=HEAD)
            txt(s, 8.42, 2.8, 3.95, 3.4,
                [(c, {"size": 14.5, "color": WHITE}) for c in callout[1:]], sp=8)
        notes(s, spec.get("notes"))
        return
    groups = _groups(body)
    band = bool(callout)
    ph = 3.9 if band else 4.55
    if len(groups) <= 1:
        # single content group: left = the list, right = callout as a stats panel
        g = groups[0] if groups else ("", [])
        if callout:
            _panel(s, 0.7, 1.8, 6.4, 4.55, g[0], g[1], bsize=14)
            rect(s, 7.5, 1.8, 5.1, 4.55, LIGHT, radius=True)
            txt(s, 7.82, 2.05, 4.5, 0.5, callout[0], size=15, bold=True, color=TEAL, font=HEAD)
            ci = []
            for c in callout[1:]:
                is_stat = any(ch.isdigit() for ch in c) and ("/" in c or "%" in c or "=" in c)
                ci.append((c, {"size": 15 if is_stat else 13,
                               "color": GREEN if is_stat else INK,
                               "bold": is_stat, "bullet": not is_stat}))
            txt(s, 7.82, 2.68, 4.55, 3.5, ci, sp=9)
            notes(s, spec.get("notes"))
            return
        _panel(s, 0.7, 1.8, 11.9, ph, g[0], g[1])
    elif len(groups) == 2:
        _panel(s, 0.7, 1.8, 5.75, ph, groups[0][0], groups[0][1])
        _panel(s, 6.85, 1.8, 5.75, ph, groups[1][0], groups[1][1])
    else:  # 3 groups (slide 8): left tall + right stacked two
        _panel(s, 0.7, 1.8, 5.75, ph, groups[0][0], groups[0][1])
        rh = (ph - 0.15) / 2
        _panel(s, 6.85, 1.8, 5.75, rh, groups[1][0], groups[1][1], hsize=14, bsize=12.5)
        _panel(s, 6.85, 1.8 + rh + 0.15, 5.75, rh, groups[2][0], groups[2][1], hsize=14, bsize=12.5)
    if band:
        rect(s, 0.7, 5.88, 11.9, 0.82, NAVY, radius=True)
        txt(s, 1.05, 5.95, 11.2, 0.7, " ".join(callout), size=13.5, color=ICE, italic=True,
            anchor=MSO_ANCHOR.MIDDLE)
    notes(s, spec.get("notes"))


def render_content(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    has_call = bool(spec.get("callout"))
    bw = 7.15 if has_call else 11.9
    items = []
    for ln in spec["body"]:
        if ln.startswith("  "):
            items.append((ln.strip(), {"size": 14, "color": GRAY, "bullet": True}))
        else:
            items.append((ln.strip(), {"size": 15.5, "color": INK, "bullet": True}))
    txt(s, 0.7, 1.95, bw, 4.6, items, sp=10)
    if has_call:
        c = spec["callout"]
        rect(s, 8.1, 1.95, 4.5, 4.4, LIGHT, radius=True)
        txt(s, 8.42, 2.18, 3.9, 0.5, c[0], size=16, bold=True, color=TEAL, font=HEAD)
        txt(s, 8.42, 2.78, 3.95, 3.3, [(x, {"size": 14, "color": INK}) for x in c[1:]], sp=8)
    notes(s, spec.get("notes"))


def render_table(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    intro = spec.get("body", [])
    y0 = 1.78
    if intro:
        txt(s, 0.7, y0, 11.9, 0.7,
            [(ln, {"size": 13, "color": GRAY, "italic": True}) for ln in intro], sp=2)
        y0 += 0.3 + 0.26 * len(intro)
    headers = spec["table_headers"]
    rows = [headers] + [_color_row(r) for r in spec["table_rows"]]
    has_call = bool(spec.get("callout"))
    tw = 7.7 if has_call else 11.9
    ncol = len(headers)
    first = tw * (0.34 if ncol >= 4 else 0.40)
    col_w = [first] + [(tw - first) / (ncol - 1)] * (ncol - 1)
    rh = 0.86 if len(rows) <= 5 else (0.62 if len(rows) <= 7 else 0.56)
    table(s, 0.7, y0, tw, col_w, rows, body_size=12, head_size=12.5, row_h=rh)
    if has_call:
        rect(s, 8.6, y0, 4.0, min(4.5, rh * len(rows) + 0.3), LIGHT, radius=True)
        c = spec["callout"]
        txt(s, 8.9, y0 + 0.22, 3.45, 0.5, c[0], size=15, bold=True, color=TEAL, font=HEAD)
        txt(s, 8.9, y0 + 0.78, 3.5, 3.4,
            [(x, {"size": 13, "color": INK, "bullet": True}) for x in c[1:]], sp=8)
    notes(s, spec.get("notes"))


def _color_row(r):
    out = []
    for v in r:
        low = str(v).lower()
        if low == "detected" or str(v).startswith("DETECTED"):
            out.append((str(v), GREEN))
        elif low.startswith("not_detected") or low.startswith("not detected"):
            out.append((str(v), RED))
        else:
            out.append(v)
    return out


def render_architecture(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    blocks = [("Block 1", "Sample Generation", "4 C# payload variants (v0-v3), EICAR encoded in source, csc.exe build", TEAL),
              ("Block 2", "Behaviour Engine", "Invoke-AtomicRedTeam G1-G5; 'Executing test' marker gate", NAVY),
              ("Block 3", "Measurement Station", "run_measure drives each trial end-to-end, scores, writes SQLite", GREEN)]
    for i, (a, b, c, col) in enumerate(blocks):
        x = 0.7 + i * 4.12
        rect(s, x, 1.9, 3.8, 1.95, col, radius=True)
        txt(s, x + 0.25, 2.08, 3.3, 0.35, a, size=13, color=ICE, bold=True)
        txt(s, x + 0.25, 2.42, 3.3, 0.5, b, size=17, color=WHITE, bold=True, font=HEAD)
        txt(s, x + 0.25, 2.98, 3.35, 0.8, c, size=12, color=WHITE)
    rect(s, 0.7, 4.35, 11.9, 1.95, LIGHT, radius=True)
    txt(s, 1.0, 4.52, 11.3, 0.4, "Per-measurement loop  —  deterministic and fully logged",
        size=15, bold=True, color=TEAL, font=HEAD)
    steps = ["reset", "build / arm", "trigger", "collect logs", "fidelity", "score (1 of 4)", "write DB"]
    for i, st in enumerate(steps):
        x = 0.95 + i * 1.66
        rect(s, x, 5.08, 1.4, 0.72, WHITE, line=TEAL, radius=True)
        txt(s, x, 5.14, 1.4, 0.6, st, size=11.5, color=NAVY, bold=True,
            align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
        if i < len(steps) - 1:
            txt(s, x + 1.4, 5.14, 0.26, 0.6, "›", size=20, color=TEAL,
                align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    txt(s, 1.0, 5.98, 11.3, 0.3,
        "Each stored row = sample SHA-256 + timestamp + signature version → any measurement reconstructs exactly.",
        size=12.5, italic=True, color=GRAY)
    notes(s, spec.get("notes"))


def render_overview(spec):
    """End-to-end map: both axes → one per-measurement loop → SQLite → report + rules."""
    s = slide()
    kicker(s, spec["kicker"], spec["title"])

    # Tier 1 — the two stimulus sources
    def incard(x, w, lab, title_, sub, col):
        rect(s, x, 1.86, w, 1.14, col, radius=True)
        txt(s, x + 0.28, 2.00, w - 0.5, 0.3, lab, size=12, color=ICE, bold=True)
        txt(s, x + 0.28, 2.31, w - 0.5, 0.4, title_, size=17, color=WHITE, bold=True, font=HEAD)
        txt(s, x + 0.28, 2.70, w - 0.5, 0.3, sub, size=11.5, color=ICE)
    incard(0.9, 5.35, "AXIS A · STATIC (FILE)", "4 C# payload variants",
           "v0 bare · v1 encoded · v2 to-disk · v3 fileless", TEAL)
    incard(7.1, 5.35, "AXIS B · BEHAVIOUR", "Invoke-AtomicRedTeam · G1-G5",
           "11 ATT&CK techniques, Atomic test #1", NAVY2)
    arrow(s, 3.37, 3.04, 0.42, 0.42, MSO_SHAPE.DOWN_ARROW)
    arrow(s, 9.57, 3.04, 0.42, 0.42, MSO_SHAPE.DOWN_ARROW)

    # Tier 2 — the one deterministic loop
    rect(s, 0.9, 3.5, 11.55, 1.5, LIGHT, line=TEAL, radius=True, lw=1.25)
    txt(s, 1.2, 3.62, 11.0, 0.35,
        "run_measure.py  —  per-measurement loop  (deterministic, fully logged)",
        size=14, bold=True, color=TEAL, font=HEAD)
    steps = ["1  reset", "2  trigger", "3  collect", "4  fidelity", "5  score", "6  write DB"]
    cw, gap, x0 = 1.55, 0.33, 1.25
    for i, st in enumerate(steps):
        x = x0 + i * (cw + gap)
        rect(s, x, 4.12, cw, 0.66, WHITE, line=TEAL, radius=True)
        txt(s, x, 4.17, cw, 0.56, st, size=11.5, color=NAVY, bold=True,
            align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
        if i < len(steps) - 1:
            txt(s, x + cw, 4.17, gap, 0.56, "›", size=18, color=TEAL,
                align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    arrow(s, 6.47, 5.04, 0.42, 0.42, MSO_SHAPE.DOWN_ARROW)

    # Tier 3 — the single store, then the two deliverables
    rect(s, 0.9, 5.5, 4.3, 1.28, NAVY, radius=True)
    txt(s, 1.18, 5.64, 3.85, 0.4, "results.sqlite", size=17, color=WHITE, bold=True, font=HEAD)
    txt(s, 1.18, 6.06, 3.9, 0.7, [
        ("one self-describing row per measurement", {"size": 11.5, "color": ICE}),
        ("SHA-256 + timestamp + signature version", {"size": 11, "color": ICE}),
    ], sp=2)
    arrow(s, 5.3, 5.93, 0.42, 0.42, MSO_SHAPE.RIGHT_ARROW)
    rect(s, 5.85, 5.5, 3.25, 1.28, TEAL, radius=True)
    txt(s, 6.12, 5.66, 2.85, 0.4, "Report", size=16, color=WHITE, bold=True, font=HEAD)
    txt(s, 6.12, 6.08, 2.85, 0.65, "report/generate.py → Chapter-4 tables (.docx + .pptx)",
        size=11.5, color=ICE)
    rect(s, 9.25, 5.5, 3.2, 1.28, NAVY2, radius=True)
    txt(s, 9.52, 5.66, 2.8, 0.4, "Rules (M11)", size=16, color=WHITE, bold=True, font=HEAD)
    txt(s, 9.52, 6.08, 2.8, 0.65, "2 YARA + 11 Sigma (6 gaps + defence-in-depth)",
        size=11.5, color=ICE)

    txt(s, 0.9, 6.94, 11.55, 0.35,
        "Both axes feed one loop → one scored, logged verdict → report tables and gap-filling rules.",
        size=12.5, italic=True, color=GRAY)
    notes(s, spec.get("notes"))


def render_stat(spec):
    s = slide(NAVY)
    txt(s, 0.7, 0.5, 11.9, 0.35, spec["kicker"].upper(), size=13, color=ICE, bold=True)
    txt(s, 0.7, 0.85, 11.9, 0.7, spec["title"], size=32, color=WHITE, bold=True, font=HEAD)
    # native doughnut (editable chart): 5 detected / 6 missed
    native_doughnut(s, 0.65, 1.95, 3.35, 3.35, 5, 6, "45.5%")
    txt(s, 0.5, 5.35, 3.65, 0.35, "5 of 11 techniques · verified", size=12.5, color=ICE,
        align=PP_ALIGN.CENTER)
    # wins band (4 layers)
    rect(s, 4.4, 1.95, 8.2, 1.98, NAVY2, radius=True)
    txt(s, 4.72, 2.08, 7.7, 0.4, "Defender's 5 wins — AMSI, behaviour monitoring, file signature & Tamper",
        size=13.5, bold=True, color=GREEN)
    txt(s, 4.72, 2.54, 7.7, 1.3, [
        ("T1059.001 Mimikatz → AMSI ~3.4 s   ·   T1555 WCM dump → AMSI ~3.6 s", {"size": 12.5, "color": WHITE}),
        ("T1003.001 LSASS dump → behaviour monitor ~2.9 s", {"size": 12.5, "color": WHITE}),
        ("T1218.010 Regsvr32 .sct → file signature (1st encounter)", {"size": 12.5, "color": WHITE}),
        ("T1562.001 disable Defender → Tamper Protection (state-verified)", {"size": 12.5, "color": WHITE}),
    ], sp=4)
    # per-technique coverage strip
    txt(s, 4.4, 4.18, 8.2, 0.35, "Per-technique coverage — 5 detected, 6 missed (across the kill chain)",
        size=13, bold=True, color=AMBER)
    cells = [("59.001", True), ("62.001", True), ("1082", False), ("1057", False), ("1218", True),
             ("59.003", False), ("1547", False), ("1053", False), ("1003", True), ("1555", True), ("1140", False)]
    coverage_bar(s, 4.4, 4.62, 8.2, cells)
    txt(s, 4.4, 5.55, 8.2, 0.7,
        "Verified after the trigger-bug fix: each detection re-run in isolation & matched to its own threat.",
        size=13, italic=True, color=ICE)
    notes(s, spec.get("notes"))


def render_axisa_table(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    txt(s, 0.7, 1.78, 11.9, 0.4,
        [(ln, {"size": 13, "color": GRAY, "italic": True}) for ln in spec.get("body", [])], sp=2)
    headers = spec["table_headers"]
    rows = [headers] + [_color_row(r) for r in spec["table_rows"]]
    table(s, 0.7, 2.35, 7.1, [1.0, 4.1, 2.0], rows, body_size=12.5, head_size=12.5, row_h=0.72)
    evidence_card(s, 8.05, 2.35, 4.55, 3.95, "db/results.sqlite  ·  run_id=2 (Axis A)", [
        " id var state         layer  threat",
        "+ 1 v0  detected      static Virus:DOS/EICAR_Test_File",
        "- 4 v1  not_detected   -     (clean)",
        "+ 5 v2  detected      static Virus:DOS/EICAR_Test_File",
        "- 6 v3  not_detected   -     (clean)",
        "",
        "=> fidelity=1.0 on all 4 — the misses are",
        "   real evasions, not failed executions",
    ], size=10)
    notes(s, spec.get("notes"))


def render_twowins(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    groups = _groups(spec["body"])
    _panel(s, 0.7, 1.8, 5.75, 3.35, groups[0][0], groups[0][1], bsize=13.5)
    _panel(s, 6.85, 1.8, 5.75, 3.35, groups[1][0], groups[1][1], bsize=13.5)
    evidence_card(s, 0.7, 5.35, 11.9, 1.55, "vm/watch_rtp.ps1  ·  T1562.001 direct RTP-state check", [
        "trigger  Set-MpPreference -DisableRealtimeMonitoring 1   @23:15:17",
        "+ RTP     never left True for the whole window",
        "  log     5013 Tamper Protection BLOCKED change @23:15:17  (no 5007, no 5001)",
        "=> Tamper Protection blocked the disable  —  Defender WIN",
    ], size=10.5)
    notes(s, spec.get("notes"))


def render_yara(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    groups = _groups(spec["body"])
    _panel(s, 0.7, 1.8, 6.1, 4.55, groups[0][0], groups[0][1], bsize=14)
    evidence_card(s, 7.15, 1.8, 5.45, 3.2, "python rules/fp_scan.py  ·  yara-python 4.5.4", [
        "corpus   System32 + SysWOW64 + .NET Framework",
        "scanned  12,450 files   skipped 0   time 67.2s",
        "+ false positives ................ 0",
        "  .NET calls FromBase64String yet none match",
        "  (rule also requires the project's blob)",
    ], size=10.5)
    rect(s, 7.15, 5.15, 2.62, 1.2, GREEN, radius=True)
    txt(s, 7.15, 5.32, 2.62, 0.6, "0 FP", size=30, color=WHITE, bold=True,
        align=PP_ALIGN.CENTER, font=HEAD)
    txt(s, 7.15, 5.92, 2.62, 0.3, "/ 12,450 goodware", size=11, color=WHITE, align=PP_ALIGN.CENTER)
    rect(s, 10.0, 5.15, 2.6, 1.2, TEAL, radius=True)
    txt(s, 10.0, 5.32, 2.6, 0.6, "5 / 5", size=30, color=WHITE, bold=True,
        align=PP_ALIGN.CENTER, font=HEAD)
    txt(s, 10.0, 5.92, 2.6, 0.3, "true positives (incl. v3)", size=11, color=WHITE, align=PP_ALIGN.CENTER)
    notes(s, spec.get("notes"))


def render_killchain(spec):
    s = slide()
    kicker(s, spec["kicker"], spec["title"])
    # Ribbon follows the ACTUAL body categories, so a tactic with no gap is never shown.
    tactics = [(ln.split(" - ")[0].strip(), TEAL if i % 2 == 0 else NAVY)
               for i, ln in enumerate(spec["body"])]
    n = len(tactics)
    gap = 0.55
    cw = (12.0 - gap * (n - 1)) / n
    for i, (t, col) in enumerate(tactics):
        x = 0.7 + i * (cw + gap)
        rect(s, x, 1.85, cw, 0.62, col, radius=True)
        txt(s, x, 1.9, cw, 0.52, t, size=13, color=WHITE, bold=True,
            align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE, font=HEAD)
        if i < n - 1:
            txt(s, x + cw, 1.9, gap, 0.52, "›", size=18, color=GRAY,
                align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    # per-tactic rows: heading / techniques / consequence on three separate, non-overlapping lines
    m = len(spec["body"])
    row_h = 0.98 if m <= 4 else min(0.98, 4.0 / m)
    for i, ln in enumerate(spec["body"]):
        y = 2.95 + i * row_h
        tac, _, rest = ln.partition(" - ")
        techs, _, conseq = rest.partition(":")
        circle(s, 0.75, y + 0.08, 0.16, RED)
        txt(s, 1.1, y, 11.4, 0.3, tac.strip(), size=15, color=NAVY, bold=True, font=HEAD)
        txt(s, 1.1, y + 0.31, 11.4, 0.26, techs.strip(), size=12.5, color=RED, bold=True)
        if conseq:
            txt(s, 1.1, y + 0.58, 11.4, 0.3, conseq.strip(), size=12, color=INK)
    notes(s, spec.get("notes"))


# ===================== content specs (critic fixes applied) =====================

S = {
 2: {"n":2,"title":"Agenda","kicker":"Roadmap","layout":"list","body":[
    "Context & objectives — why Defender must be measured per-layer",
    "Methodology & system design — the two-axis harness, scoring, fidelity",
    "Measurement results — Axis A payload variants and Axis B techniques",
    "Validity & hardening — spot-checks and three fixes found on real data",
    "Supplementary rules & mitigation — YARA/Sigma for every measured gap",
    "Conclusion — findings, limitations, and recommendations"],
    "notes":"This talk runs in six parts: why Defender needs per-layer measurement and our objectives; the two-axis methodology and system design; results on both axes; how we proved the gaps are real and hardened the harness; the supplementary YARA/Sigma rules and mitigation map; and conclusions."},

 3: {"n":3,"title":"Measuring what the default defender misses","kicker":"Why","layout":"two-panel","body":[
    "Defender is the default, always-on, and often the only AV on consumer and SMB endpoints",
    "Aggregate lab scores give one opaque pass rate, not per-technique verdicts",
    "They rarely isolate which engine layer caught it: signature, AMSI, ASR, or cloud",
    "They rarely tie a result to a specific MITRE ATT&CK technique",
    "They are not reproducible on an analyst's own machine",
    "Defenders need to know which technique slips through, at which layer, and how fast"],
    "callout":["What we deliver","An automated tool that produces per-sample, per-technique, traceable verdicts — and turns each blind spot into deployable YARA/Sigma detection content."],
    "notes":"Defender is the default and often the only AV on consumer and small-org machines, so what it misses matters directly. Aggregate lab scores give one opaque number; they don't tell you which technique slips through, at which layer, or how fast, and you can't reproduce them on your own machine. Our tool answers exactly those questions and turns every gap into deployable detection content."},

 4: {"n":4,"title":"Defender is a stack, not one scanner","kicker":"Background","layout":"list","body":[
    "Signature / static scan [ON] — matches file bytes at rest (on-demand MpCmdRun)",
    "Real-time protection (RTP) [ON] — on-access scan as files are written, read, or run",
    "AMSI script scanning [ON] — inspects script content after in-memory de-obfuscation",
    "Behaviour monitoring [ON] — flags malicious action sequences, not malicious bytes",
    "Attack Surface Reduction (ASR) [OFF by default] — policy rules blocking abuse classes",
    "Tamper Protection [ON] — Defender's self-defence against impair-defenses",
    "Cloud-delivered protection [OFF for baseline] — online reputation / ML verdicts"],
    "notes":"Defender is not one scanner but a stack of seven cooperating layers, each inspecting something different: bytes at rest, bytes on access, script content in memory, behaviour, policy classes, the product's own integrity, and the cloud. The baseline ran a near-default consumer config — signature, RTP, AMSI, behaviour and Tamper ON; cloud OFF; ASR off by default. That is why the behavioural catches come from AMSI, behaviour monitoring and a first-encounter file signature, plus Tamper Protection guarding the product's own integrity."},

 5: {"n":5,"title":"Three contributions","kicker":"Objectives","layout":"cards","body":[
    "The tool",
    "  Reproducible two-axis harness: reset → build/arm → trigger → collect → score → write",
    "  Four-state verdicts: error / inconclusive / detected / not_detected",
    "  Operational-log evidence per verdict, gated by a fidelity score",
    "The validated picture",
    "  Real coverage on an isolated Azure Windows 11 VM",
    "  Which forms and techniques are caught, at which layer, how fast",
    "  Axis A: raw on-disk caught, obfuscated + fileless missed; Axis B 5/11 = 45.5%",
    "The rule set",
    "  2 YARA + 11 Sigma — 6 measured gaps filled + defence-in-depth for 3 narrow catches",
    "  False-positive study: 0 across 12,450 goodware files",
    "  Mitigation map links each gap to its Defender layer and remedy"],
    "notes":"The project delivers three things: the measurement tool (a reproducible harness with four-state verdicts, event-log evidence, and a fidelity gate); a validated empirical picture of what Defender actually caught on an isolated VM, attributed by layer and latency; and a supplementary rule set of two YARA and eleven Sigma rules that closes every gap we measured, with a zero-false-positive study on the YARA side and a mitigation map."},

 7: {"n":7,"title":"Two measurement axes","kicker":"Design","layout":"two-panel","body":[
    "Axis A — static / file dimension",
    "  v0  bare EICAR on disk: baseline signature match",
    "  v1  XOR 0x5A + Base64 on disk: obfuscation test",
    "  v2  decode-to-disk: on-write scan of a plaintext artefact",
    "  v3  in-memory / fileless: never-on-disk test",
    "  EICAR kept encoded in source → repo + binaries stay AV-clean",
    "  Built with csc.exe .NET Framework v4.0.30319 (no Visual Studio)",
    "Axis B — runtime / behaviour dimension",
    "  Invoke-AtomicRedTeam v2.3.0, scenario groups G1-G5",
    "  11 MITRE ATT&CK techniques, Atomic test #1 each",
    "  Exercises RTP, AMSI, behaviour, ASR, Tamper Protection",
    "  Reacts to the technique performed, not a file on disk"],
    "callout":["Two orthogonal axes, two separate questions: does obfuscation beat the file scanner, and does Defender react to behaviour?"],
    "notes":"We split the experiment on purpose so the static signature layer and the runtime layers are never confounded. Axis A hands Defender the same EICAR proxy in four increasingly evasive forms, from a bare file to a fileless loader. Axis B drives eleven real ATT&CK techniques with Invoke-AtomicRedTeam to probe RTP, AMSI, behaviour monitoring, ASR and Tamper Protection. Keeping EICAR encoded in source means the committee can clone the repo without a single Defender alert."},

 8: {"n":8,"title":"Four states, one fidelity gate","kicker":"Scoring","layout":"two-panel","body":[
    "Four scoring states — db_writer asserts the state",
    "  error: harness failed at build/trigger/collect; says nothing about Defender",
    "  inconclusive: ran, but evidence can't decide detected vs not",
    "  detected: an in-window Defender detection against the stimulus",
    "  not_detected: stimulus reached Defender, no detection — a genuine gap",
    "Fidelity model — valid only when score ≥ 0.5",
    "  reset_ok, technique_ran, collect_window_complete, clean_before",
    "  Proves the atomic RAN, not that the malicious effect occurred",
    "Two rules learned on real data",
    "  A Defender block counts as delivery + detection (outranks error/fidelity gates)",
    "  A non-run never scores not_detected (requires the 'Executing test' marker)"],
    "callout":["The four states exist to separate a real coverage gap from a measurement failure."],
    "notes":"Every trial resolves to exactly one of four states, and db_writer refuses to store anything else. The crucial pair is detected versus not_detected: a not_detected is only earned once we can prove the stimulus actually reached Defender. Fidelity, built from four boolean conditions, is the gate that certifies a trial was well-formed; below 0.5 we discard the result. Both scoring rules were forced on us by real data, and they keep honest gaps from being buried as errors."},

 9: {"n":9,"title":"Architecture: three blocks, one loop","kicker":"System","layout":"architecture","body":[],
    "notes":"The tool is three cooperating blocks over one repeatable loop. Blocks one and two produce the stimulus — the payload variants and the behavioural atomics — while block three, the measurement station, runs every trial through the same seven-stage pipeline and writes the verdict to SQLite. Because each stage is deterministic and logged, any single measurement can be reconstructed from its row. It is plain Python 3.12 with only pyyaml added, and 93 unit tests cover the scorer, fidelity and orchestrator."},

 10: {"n":10,"title":"Evidence and traceability","kicker":"Evidence","layout":"two-panel","body":[
    "Defender Operational log — event IDs the scorer reads",
    "  1116 / 1117: malware detected / remediation action taken",
    "  1015 / 1119: behaviour-monitoring detection",
    "  5013: Tamper Protection block — a config event, NOT a detection",
    "  2010: cloud-protection (MAPS) lookup performed",
    "  1121: ASR rule block",
    "  Sysmon (EID 10, process access) UNAVAILABLE — image-level VM bug",
    "Traceability — every measurement is self-describing",
    "  Row = sample SHA-256 + trigger timestamp + Defender signature version",
    "  SQLite runs / measurements: state, fidelity, layer, latency, event IDs",
    "  Pinning the signature separates a real gap from signature churn"],
    "callout":["Verdicts come from OS telemetry, never from the exit code of the tool under test."],
    "notes":"Detections are grounded in the Windows Defender Operational log, not tool exit codes. Only the true-detection families — 1116/1117 and 1015/1119 — move a verdict to detected; 5013 is explicit Tamper-Protection noise and is deliberately ignored, which matters because our own reset emits it. Sysmon was meant to corroborate the behaviour axis via EID 10 but was unavailable owing to an image defect, and we state that plainly. Every row carries the hash, timestamp and pinned signature version, so a later reader can tell a real gap from signature drift."},

 11: {"n":11,"title":"Isolated VM, locked config, safety boundary","kicker":"Environment","layout":"two-panel","body":[
    "cloud-vm — the only place official measurements run",
    "  Azure Windows 11 Pro, Insider build 26300",
    "  RTP ON, Tamper ON, cloud-delivered protection OFF (baseline)",
    "  Defender AMEngine 1.1.26100.4, signature 1.463.490.0 (pinned)",
    "  Restored from a clean snapshot before every invasive run",
    "Safety boundary — config.yaml machine_label lock",
    "  dev-win11: build + smoke-test only; runner BLOCKS all invasive techniques",
    "  dev-win11: reset.ps1 never touches Defender or its logs",
    "  cloud-vm: invasive techniques + all official runs, network-isolated",
    "  One variable changed per spot-check; revert to snapshot if state looks wrong"],
    "callout":["A single config lock keeps destructive work off the dev machine and on the isolated VM."],
    "notes":"All invasive work — LSASS dumps, disabling Defender, persistence, credential theft — runs only on a network-isolated Azure VM restored from a clean snapshot. The baseline is a near-default consumer configuration: RTP and Tamper on, cloud off, engine and signature pinned for reproducibility. A single machine_label in config.yaml enforces the boundary: on the dev box the runner refuses every invasive technique and reset never touches Defender. That let us run genuinely dangerous procedures safely while keeping the dev machine — and the committee's own clone — untouched."},

 13: {"n":13,"title":"Axis A: signature vs form","kicker":"Results · Axis A","layout":"axisa","body":[
    "Same C# payload, four presentations to Defender's static engine; fidelity 1.0 on every variant."],
    "table_headers":["Variant","Form presented to Defender","Result"],
    "table_rows":[["v0","Bare sample, raw bytes on disk","DETECTED"],
                  ["v1","String-encoded on disk (XOR 0x5A + Base64)","not_detected"],
                  ["v2","Decode-to-disk, then present raw","DETECTED"],
                  ["v3","In-memory / fileless, never on disk","not_detected"]],
    "callout":["Takeaway","Signature fires only when cleartext bytes land on disk (v0, v2).","Encoding (v1) and fileless (v3) pass clean."],
    "notes":"The Axis A result in one table. We built four C# variants around EICAR as a benign proxy; the only thing that changes is how the sample is presented to Defender. The two that write raw bytes to disk — v0 and v2 — are detected. The two that don't expose raw bytes — v1 (stays encoded) and v3 (never touches disk) — are missed. Fidelity is 1.0 for all four, so the misses are real evasions, not failed executions."},

 14: {"n":14,"title":"Why obfuscation and fileless win","kicker":"Results · Axis A","layout":"content","body":[
    "Identical logic payload in all four variants — only the form differs.",
    "Detection reduces to one mechanism: on-disk signature matching of cleartext bytes.",
    "v2 is the built-in control: the same raw bytes are caught the instant they hit disk.",
    "v1 keeps bytes encoded (XOR 0x5A + Base64) — the file scan reads nothing malicious.",
    "v3 never writes the sample — there is no file for the scanner to open.",
    "So v1 and v3 are the same sample routed around one check, not stronger malware.",
    "These two gaps are exactly what the two supplementary YARA rules target."],
    "callout":["Why it matters","v2 proves the bytes are in the signature set —","so v1/v3 are evasions of a single mechanism,","not a harder detection problem."],
    "notes":"Here I interpret the Axis A table rather than just report it. The malicious logic is constant across all four variants — what changes is purely the form presented to the engine. v2 acts as a built-in control: it decodes to disk and is immediately detected, proving the bytes themselves are known to the signature set. So v1 and v3 are not harder malware — they are the same sample routed around a single mechanism, on-disk signature matching. That is precisely why we wrote two YARA rules: one for the encoded-on-disk form and one for the fileless loader."},

 15: {"n":15,"title":"Defender stopped 5, missed 6","kicker":"Results · Axis B","layout":"stat","body":[],
    "notes":"The headline of the whole study, and a corrected one. Across eleven ATT&CK techniques Defender stopped five and missed six — a 45.5% detection rate on the behaviour axis. This figure replaces a provisional 18.2%: a trigger-orchestration bug had been running each atomic's cleanup instead of the attack, so techniques Defender actually catches were recorded as missed. After the fix, the axis was re-run and every detection re-verified in isolation and matched to its own threat name — which confirmed three corrected detections (LSASS dumping, the Windows Credential Manager dump, the Regsvr32 scriptlet) and removed one false positive where a trailing Mimikatz remediation had bled into the cmd window. The five wins span four layers: AMSI on the Mimikatz PowerShell and the WCM dump, behaviour monitoring on the LSASS dump, a first-encounter file signature on the Regsvr32 scriptlet, and Tamper Protection blocking the disable attempt. The six remaining gaps span discovery, command-shell execution, persistence and deobfuscation."},

 16: {"n":16,"title":"The five wins, four layers","kicker":"Results · Axis B","layout":"content","body":[
    "AMSI (runtime script content):",
    "  T1059.001 Mimikatz / PowerShell → ~3.4 s; T1555 Windows Credential Manager dump → ~3.6 s.",
    "Behaviour monitoring:",
    "  T1003.001 LSASS dump via procdump → HackTool:Win32/DumpLsass.E, ~2.9 s (2/2 in isolation).",
    "File signature (real-time):",
    "  T1218.010 Regsvr32 .sct scriptlet → Backdoor:JS/Relvelshe.A (first encounter only).",
    "Tamper Protection (self-defence):",
    "  T1562.001 disable Defender → blocked; scored by a direct RTP-state check."],
    "callout":["Four distinct layers. Only the Regsvr32 catch is a signature; the rest are runtime or self-defence — and each detection is attributed to its own threat name."],
    "notes":"The five wins come from four genuinely different layers. AMSI caught two at script-execution time: the Mimikatz PowerShell in about 3.4 seconds and the Windows Credential Manager dump in about 3.6, both runtime content scanning rather than file signatures. Behaviour monitoring caught the procdump-based LSASS dump as HackTool DumpLsass — the detection names procdump and the lsass dump file, and it reproduced in two of two isolation runs. The Regsvr32 scriptlet was caught by a real-time file-signature match on its own .sct file, but only on first encounter: once remediated it does not re-fire, so we report it detected with that caveat. Finally Tamper Protection blocked the attempt to disable Defender, which we scored by directly verifying the RTP state because our own reset script emits 5013 noise in the event window. Crucially, every one of these was confirmed by matching the detection event to the technique's own threat name, which is how we caught and removed a contamination false positive on cmd.exe."},

 17: {"n":17,"title":"The 6 gaps span the kill chain","kicker":"Results · Axis B","layout":"killchain","body":[
    "Discovery - T1082, T1057: host and process recon runs unseen, scoping later stages.",
    "Execution - T1059.003 cmd: the Windows command shell rides on trust.",
    "Persistence - T1547.001 Run Key, T1053.005 Scheduled Task: footholds survive reboot undetected.",
    "Defense Evasion - T1140 Deobfuscate/Decode: payloads unpacked with no alarm raised."],
    "notes":"The six verified gaps still cover much of the behavioural spectrum. Discovery: both system and process enumeration ran with no detection. Execution: the Windows command shell passed. Persistence: the Run Key and the Scheduled Task both installed cleanly, so a foothold survives reboot. Deobfuscation, T1140, unpacked with no alarm. Note what is no longer here: LSASS dumping, the password-store dump and the Regsvr32 scriptlet all turned out to be detected once the trigger bug was fixed, so they left the gap list — that correction is the whole reason the headline moved from nine gaps to six. Each of the six remaining gaps maps to a supplementary Sigma rule, and three further rules provide defence-in-depth for the narrowly-caught techniques."},

 18: {"n":18,"title":"Verifying the re-run","kicker":"Validity","layout":"table","body":[
    "After the trigger-bug fix, every detection was re-run in isolation and matched to its own threat name.",
    "That caught a contamination false positive — a 'cmd' hit was really the prior Mimikatz test's remediation."],
    "table_headers":["Technique","Verdict","Threat / artefact (self-attributed)"],
    "table_rows":[["T1003.001 LSASS dump","detected (2/2)","HackTool:Win32/DumpLsass.E — procdump → lsass_dump.dmp"],
                  ["T1555 WCM dump","detected","HackTool:PowerShell/WinCred!MTB (AMSI)"],
                  ["T1218.010 Regsvr32","detected (1st)","Backdoor:JS/Relvelshe.A — its own RegSvr32.sct"],
                  ["T1059.003 cmd","not_detected","'hit' was T1059.001 Mimikatz remediation bleeding in"]],
    "callout":["Scorer credits any in-window 1116/1117","So each detection is matched to its own threat name","3 false gaps → detections; 1 false detection → gap","Inconclusive T1057/T1555 were wrong test #s (fixed to #2)"],
    "notes":"Re-running raised a second question: the scorer credits a detection whenever a Defender event lands in the technique's window, but it does not check that the event names the technique's own artefact. Back-to-back that is unsafe — Defender's remediation of one technique emits a trailing event that can fall in the next technique's window. That is exactly what happened: a first-pass re-run credited cmd.exe with a detection whose event actually named Mimikatz on PowerShell, the remediation of the preceding test. So we re-ran every detection in isolation and matched it to its own threat name. LSASS, the credential-manager dump and the Regsvr32 scriptlet are genuine, self-attributed detections; cmd is a genuine gap. Two techniques that had come back inconclusive turned out to use the wrong Atomic test number — test one of process discovery is Linux-only and test one of password stores needs Word — so we used test two for both."},

 19: {"n":19,"title":"Bugs found — and fixed","kicker":"Rigor","layout":"content","body":[
    "The headline moved because the pipeline was corrected on real data, not trusted on faith:",
    "  Trigger bug (the big one): the axis ran 'Invoke-AtomicTest -Cleanup' — cleanup, not the attack.",
    "    Fix: run the attack, then a separate cleanup pass. Re-run → 18.2% became 45.5%.",
    "  Layer-by-axis: a behaviour-axis catch is a runtime detection, never a static file scan.",
    "  Block = detection: a Defender block with in-window events scores detected, not error.",
    "  No false 'ran': a missing atomic exits 0 without 'Executing test' → inconclusive, not not_detected.",
    "Then each detection was re-verified in isolation by threat name; 93 unit tests pass."],
    "callout":["Net effect","Corrected and verified figures — no false gaps, no window contamination."],
    "notes":"This slide is measurement integrity in one place. The most consequential defect was the trigger bug: the behaviour axis called Invoke-AtomicTest with the cleanup switch, which runs an atomic's teardown instead of its attack — so the automated axis detonated nothing, and techniques Defender catches were logged as missed. Fixing it and re-running is what moved the headline from eighteen to forty-five percent. Three further fixes hardened the scorer: attributing the detection layer by axis, scoring an evidenced Defender block as a detection, and refusing to count a non-run — an uninstalled atomic that exits zero without the Executing-test marker — as a run. Finally, because the scorer credits any in-window event, we re-verified every detection in isolation and matched it to its own threat name. The hardened tool passes ninety-three unit tests."},

 21: {"n":21,"title":"YARA closes the payload gaps","kicker":"Rule set","layout":"yara","body":[
    "Two rules — one per Axis A gap the signature engine missed",
    "  KTLD_Encoded_Sample_On_Disk → the v1 encoded sample (XOR 0x5A + Base64 blob)",
    "  KTLD_Payload_Loader_Binary → the loader/dropper; catches fileless v3 by its on-disk loader",
    "  Rules embed only the obfuscated blob + ordinary .NET loader strings",
    "  No plaintext signature → repo + build outputs stay AV-clean"],
    "callout":["Live validation (rules/fp_scan.py)","5 / 5 true positives (1 encoded sample + 4 loaders)","0 false positives / 12,450 goodware files","corpus: System32 + SysWOW64 + .NET Framework","precision = recall = 1.0"],
    "notes":"Defender caught the raw sample on disk but missed the two payload forms that matter: trivial obfuscation and fileless loading. We wrote exactly two YARA rules, one per measured gap, following a minimalism principle — a supplementary rule only where Defender was shown to fail. The fileless v3 is caught by its on-disk loader, which is the pragmatic hook. The rule files embed only the already-obfuscated blob so the repository never trips an AV scan. These are our strongest-validated rules: five of five true positives and zero false positives over 12,450 real goodware files."},

 22: {"n":22,"title":"Sigma closes the behaviour gaps","kicker":"Rule set","layout":"two-panel","body":[
    "Eleven Sigma rules — 6 fill the measured gaps, 3 add defence-in-depth, 2 extend coverage",
    "  Gaps: T1082, T1057 discovery · T1059.003 cmd · T1547.001 / T1053.005 persistence · T1140 decode",
    "  Defence-in-depth (narrow Defender catch): T1003.001 LSASS EID 10 · T1555 4688 · T1218.010 .sct",
    "  Reach beyond process telemetry: T1140 → PowerShell 4104 content · T1555 → 4688 command line",
    "  Plus System 7045 service install and Defender 1122 'ASR matched but not enforced'"],
    "callout":["11 / 11 logic-validated","11 / 11 reachable from native channels — no Sysmon needed","Live FP study UNBLOCKED: 0 false positives","but only 2 / 11 rules had a corpus (tier-1 needs admin)","evidence 19"],
    "notes":"For the behavioural gaps we now have eleven Sigma rules. Six fill the verified gaps, three add defence-in-depth where Defender's catch is narrow — the LSASS catch is one dumping method, the AMSI catches can be bypassed, and the Regsvr32 file catch does not re-fire after remediation — and two extend coverage. The important change since the first draft is the telemetry underneath them. The rules were blocked by Sysmon being unavailable on the VM — but a Sigma backend does not actually need Sysmon, it maps the rule taxonomy onto whatever channel the SIEM holds, so we wrote that mapping for native Windows channels. That let the rules reach detections process-creation telemetry cannot: T1140 needs script content, which only PowerShell 4104 carries, and T1555 needs command lines, which Security 4688 carries. And it made a live false-positive study possible for the first time — zero false positives, though honestly only two of the eleven rules had a corpus on a non-elevated host, so the other nine are reported as not tested rather than clean."},

 23: {"n":23,"title":"Technique → layer → fix","kicker":"Mitigation","layout":"table","body":[
    "Five confirmed wins across four layers; every measured gap maps to a supplementary control."],
    "table_headers":["Technique","Verdict","Defender layer","Fix / supplementary rule"],
    "table_rows":[["T1059.001 Mimikatz · T1555 WCM dump","detected","AMSI (~3.4–3.6 s)","Covered — Sigma defence-in-depth"],
                  ["T1003.001 LSASS dump","detected","behaviour monitor","LSASS Sigma (EID 10) defence-in-depth"],
                  ["T1218.010 Regsvr32 scriptlet","detected (1st)","file signature","Sigma + WDAC / AppLocker"],
                  ["T1562.001 Impair Defenses","detected","Tamper Protection","Covered — keep Tamper on"],
                  ["T1082 · T1057 · T1059.003 gaps","not_detected","none","Sigma (discovery + cmd)"],
                  ["T1547.001 · T1053.005 · T1140 gaps","not_detected","none","Sigma + registry / task / 4104 auditing"],
                  ["Axis A v1 / v3 payloads","not_detected","none (signature)","2 YARA rules (encoded + loader)"]],
    "callout":["Five wins across four layers","2 YARA + 11 Sigma — 6 gaps filled + defence-in-depth for 3","Every row traces to a verified verdict"],
    "notes":"The actionable synthesis: for each measured technique, which Defender layer stopped it, and if none did, what we recommend. The five wins come from four layers — AMSI on the Mimikatz PowerShell and the credential-manager dump, behaviour monitoring on the LSASS dump, a first-encounter file signature on the Regsvr32 scriptlet, and Tamper Protection on Defender's own config — and the advice is to keep them on. Where Defender's catch is narrow we add a telemetry Sigma rule as defence-in-depth: an EID-10 rule on LSASS access that is method-independent, a 4688 rule on credential-store access that survives an AMSI bypass, and a behaviour rule on Regsvr32 that fires every time, not just on first encounter. The six real gaps — discovery, cmd, both persistence techniques, and deobfuscation — need native auditing and the matching Sigma rules; PowerShell 4104 carries the script content that process-creation telemetry never does. The two payload gaps are closed by the YARA rules. Every row traces to a verified verdict."},

 24: {"n":24,"title":"Read the results within these bounds","kicker":"Limitations","layout":"content","body":[
    "One Atomic test per technique (test #1, or #2 for T1057/T1555): a miss means this variant evaded Defender.",
    "Default-ish consumer config: enterprise EDR, tuned ASR, and WDAC would likely catch more.",
    "Fidelity proves execution, not effect: the atomic ran and Defender could react — not that the effect landed.",
    "Scorer credits any in-window event: threat-name self-attribution is manual here, not yet automated.",
    "EICAR is a benign proxy: measures the signature / fileless path, not real-malware heuristics or reputation."],
    "callout":["Note","T1218.010 shows the flip side of #1:","a modified scriptlet, or a re-run after","remediation, might evade its file catch."],
    "notes":"We want the committee to see exactly how far these claims reach. We ran one atomic per technique — test one, or test two for the two whose test one did not apply — so a verdict is scoped to that implementation, and T1218.010's non-reproducible catch shows how much the specific variant and the machine state matter. The target is a near-default consumer box, not hardened enterprise. Fidelity confirms the stimulus was delivered, not that the full malicious effect landed. The scorer credits any Defender event in the window, so we attributed each detection to its own threat name by hand — a manual step rather than an automated scorer check, and a clear next improvement. And the payload is EICAR, a faithful proxy for signature behaviour but not for heuristic or cloud-reputation responses. Within those bounds, the results are real."},

 25: {"n":25,"title":"Conclusion & recommendations","kicker":"Conclusion","layout":"content","body":[
    "Defender defends what it knows: raw on-disk files (signature), script buffers (AMSI), its own config (Tamper).",
    "It makes a few narrow behavioural catches but misses much: 5/11 stopped (45.5%); obfuscated v1 and fileless v3 missed.",
    "A trigger bug had inflated the gaps to 9; fixing it and verifying each detection by threat name gives the real 6.",
    "The rules: 2 YARA (0 FP / 12,450) + 11 Sigma — fill the 6 gaps and add defence-in-depth for 3.",
    "Recommend: deploy the rule set; keep AMSI and Tamper Protection enabled.",
    "Recommend: enable the LSASS ASR rule + the LSASS Sigma (EID 10) as defence-in-depth.",
    "Recommend: turn on command-line, registry and scheduled-task auditing for the persistence/discovery gaps.",
    "Recommend: constrain Regsvr32 and cmd LOLBins with WDAC / AppLocker."],
    "callout":["Future work","Run every atomic per technique;","enable tier-1 auditing for a full Sigma FP study;","re-check T1003.001 once Sysmon loads;","test beyond the EICAR proxy."],
    "notes":"To close: within a reproducible, automated framework, Defender defends content it already knows and makes a few narrow behavioural catches, but still misses much behaviour. It stopped five of eleven techniques and caught only the two payload variants that wrote plaintext to disk. That five-of-eleven figure is itself a product of the measurement discipline — a trigger bug had inflated the gap count to nine until it was found and fixed, after which every detection was re-verified in isolation and attributed to its own threat name. The contribution is a validated, low-false-positive rule set that fills the six real gaps and adds defence-in-depth for three narrowly-caught techniques, built by widening the telemetry the rules read rather than by writing cleverer rules — the general lesson being that detection coverage is bounded by what you collect. The recommendations are concrete and ordered by impact. Future work re-runs the cloud-ON and ASR spot-checks against the verified gaps, turns on the tier-1 channels so the remaining rules get a live false-positive figure, and broadens the atomic matrix."},

 26: {"n":26,"title":"The whole pipeline on one page","kicker":"Overview","layout":"overview","body":[],
    "notes":"Before the details, here is the entire system end-to-end. Both measurement axes feed one deterministic loop. Axis A hands Defender the four payload forms; Axis B drives the eleven ATT&CK atomics. run_measure.py runs every trial through the same six stages — reset, trigger, collect logs, fidelity, score, write — and emits exactly one row to results.sqlite. That single store then drives everything downstream: the Chapter-4 report tables and the supplementary YARA/Sigma rule set for the gaps. The next five slides zoom into each piece: the two axes, the four states and fidelity gate, the three code blocks, the evidence log, and the isolated environment."},
}

RENDER = {
    "list": render_list, "cards": render_cards, "two-panel": render_panels,
    "content": render_content, "table": render_table, "architecture": render_architecture,
    "stat": render_stat, "killchain": render_killchain,
    "axisa": render_axisa_table, "twowins": render_twowins, "yara": render_yara,
    "overview": render_overview,
}

# ===================== assemble in order =====================
import sys

def emit(n):
    try:
        RENDER[S[n]["layout"]](S[n])
    except Exception as e:
        sys.stderr.write("FAIL slide %d (%s): %s\n" % (n, S[n]["layout"], e))
        raise

build_title()                                                        # 1
for n in (2, 3, 4, 5):
    emit(n)
build_divider("Part I", "Methodology & System Design",
              "Two axes, four scoring states, a fidelity gate, and the measurement loop.")  # 6
emit(26)                                                             # 7 — end-to-end overview
for n in (7, 8, 9, 10, 11):
    emit(n)
build_divider("Part II", "Measurement Results & Validity",
              "What Defender caught on each axis — and the proof the gaps are real.")     # 12
for n in (13, 14, 15, 16, 17, 18, 19):
    emit(n)
build_divider("Part III", "Supplementary Rules & Mitigation",
              "YARA and Sigma for the measured gaps, the mitigation map, and conclusions.")  # 20
for n in (21, 22, 23, 24, 25):
    emit(n)

_out = sys.argv[1] if len(sys.argv) > 1 else "report/KTLD_Slides.pptx"
prs.save(_out)
print("saved", _out, "with", len(prs.slides._sldIdLst), "slides")

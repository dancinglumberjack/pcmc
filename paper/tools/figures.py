"""Generate the paper's figures as static SVG. Usage: python -I figures.py <outdir>"""
import sys, os, html

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)

INK = "#191919"; SEC = "#666666"; GRID = "#e7e7e7"; AXIS = "#c2c2c2"
BLUE = "#257de0"; BLUE_D = "#1757ac"; BLUE_L = "#cce3fd"; ORANGE = "#f47230"
BOX = "#f4f8fe"; BOXB = "#84b9f3"; GREY = "#f5f5f5"; GREYB = "#c2c2c2"
FONT = 'font-family="Segoe UI, system-ui, -apple-system, Helvetica, Arial, sans-serif"'


def esc(s):
    return html.escape(str(s), quote=False)


def svg(w, h, body, title):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
            f'role="img" aria-label="{html.escape(title)}" {FONT}>\n'
            '<defs><marker id="ah" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
            f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{SEC}"/></marker></defs>\n'
            f'{body}\n</svg>\n')


def text(x, y, s, size=11, fill=INK, anchor="start", weight="400"):
    return f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" text-anchor="{anchor}" font-weight="{weight}">{esc(s)}</text>'


def box(x, y, w, h, lines, fill=BOX, stroke=BOXB, bold_first=True, size=10.5):
    o = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="5" fill="{fill}" stroke="{stroke}" stroke-width="1"/>']
    lh = size + 3
    y0 = y + h / 2 - (len(lines) - 1) * lh / 2 + size * 0.35
    for i, ln in enumerate(lines):
        o.append(text(x + w / 2, round(y0 + i * lh, 1), ln, size, INK if (i == 0 and bold_first) else SEC, "middle",
                      "600" if (i == 0 and bold_first) else "400"))
    return "\n".join(o)


def arrow(x1, y1, x2, y2):
    return f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{SEC}" stroke-width="1.2" marker-end="url(#ah)"/>'


def path_arrow(d):
    return f'<path d="{d}" fill="none" stroke="{SEC}" stroke-width="1.2" marker-end="url(#ah)"/>'


# ---------------------------------------------------------------- Figure: process
def fig_process():
    W, BW, BH, GAP, X0 = 760, 132, 58, 22, 10
    rows = [
        ("Before the v0.2 implementation", [
            ["v0.1 thesis", "and code"],
            ["Three AI-assistant", "reviews of v0.1"],
            ["Triage", "16 findings run,", "12 reproduced"],
            ["v0.2 design draft"],
            ["Design review", "19 blocking items"],
        ]),
        ("Before opening", [
            ["v0.2 implementation"],
            ["Red team", "49 findings"],
            ["Test batteries", "4 defects fixed"],
            ["Spec-versus-code audit", "21 mismatches"],
            ["Tag v0.2", "target pinned,", "challenge opens"],
        ]),
        ("After opening (repeats for each report)", [
            ["Report or review"],
            ["Reproduce", "on a copy of", "the opened tree"],
            ["Second agent", "tries to overturn"],
            ["Maintainers decide", "the disposition"],
            ["Erratum", "dated record", "and commit"],
        ]),
    ]
    o = []
    y = 8
    ys = []
    for label, boxes in rows:
        o.append(text(X0 if not ys else X0 + BW / 2 + 12, y + 11, label, 11, SEC, "start", "600"))
        by = y + 20
        ys.append(by)
        for i, lines in enumerate(boxes):
            x = X0 + i * (BW + GAP)
            last = (i == len(boxes) - 1)
            o.append(box(x, by, BW, BH, lines, fill=(BLUE_L if last else BOX), stroke=(BLUE if last else BOXB)))
            if i:
                o.append(arrow(x - GAP + 2, by + BH / 2, x - 2, by + BH / 2))
        y = by + BH + 26
    # row-to-row connectors (right end of a row down and round to the left start of the next)
    xr = X0 + 4 * (BW + GAP) + BW / 2
    xl = X0 + BW / 2
    for a, b in ((0, 1), (1, 2)):
        ya = ys[a] + BH
        yb = ys[b]
        ym = ya + 10
        o.append(path_arrow(f"M{xr},{ya} L{xr},{ym} L{xl},{ym} L{xl},{yb - 2}"))
    H = y - 4
    o.append(text(X0, H + 6, "Never changed after opening: the target file, its pinned digest, the test vectors and the tag.", 10.5, SEC))
    return svg(W, H + 16, "\n".join(o), "The review and correction process")


# ---------------------------------------------------------------- Figure: scoring
def fig_scoring():
    W, H = 760, 250
    o = []
    o.append(box(10, 86, 150, 70, ["Submission (JSON)", "one of five kinds:", "log, authz, anchors,", "attribution, seal"], size=10))
    o.append(box(196, 86, 150, 70, ["Pin check", "SHA-256 of the target", "equals the pinned", "digest?"], size=10))
    o.append(box(382, 86, 140, 70, ["Scorer", "runs the reference", "verifier on the", "submitter's machine"], size=10))
    o.append(arrow(162, 121, 194, 121))
    o.append(arrow(348, 121, 380, 121))
    o.append(text(364, 114, "yes", 10, SEC, "middle"))
    o.append(box(196, 196, 150, 40, ["Refuses to score"], fill=GREY, stroke=GREYB, size=10))
    o.append(arrow(271, 158, 271, 194))
    o.append(text(279, 180, "no", 10, SEC))
    ox, ow = 560, 190
    o.append(box(ox, 10, ow, 92, ["Break (8 outcomes)", "forgery, rollback, downgrade,", "escalation, revocation,", "equivocation, false-attribution,", "seal-recovery"], fill=BLUE_L, stroke=BLUE, size=10))
    o.append(box(ox, 114, ow, 40, ["Bug (1 outcome)", "over-denial"], size=10))
    o.append(box(ox, 166, ow, 40, ["No result (2 outcomes)", "none, malformed"], fill=GREY, stroke=GREYB, size=10))
    o.append(path_arrow(f"M524,110 L540,110 L540,56 L{ox - 2},56"))
    o.append(arrow(524, 126, ox - 2, 134))
    o.append(path_arrow(f"M524,140 L540,140 L540,186 L{ox - 2},186"))
    return svg(W, H, "\n".join(o), "How a challenge submission is scored")


# ---------------------------------------------------------------- bar helpers
def hbar_chart(W, groups, xmax, ticks, title, label_w=190, bar_h=14, row_h=24, note=None):
    """groups: list of (heading or None, [(label, value)])"""
    x0 = label_w
    pw = W - x0 - 56
    o = []
    y = 6
    rows = []
    for head, items in groups:
        if head:
            y += 6
            o.append(text(0, y + 11, head, 11, INK, "start", "600"))
            y += 20
        for lab, v in items:
            rows.append((y, lab, v))
            y += row_h
        y += 4
    top, bot = 4, y
    for t in ticks:
        x = x0 + pw * t / xmax
        o.insert(0, f'<line x1="{x:.1f}" y1="{top}" x2="{x:.1f}" y2="{bot}" stroke="{GRID if t else AXIS}" stroke-width="1"/>')
        o.append(text(round(x, 1), bot + 14, f"{t:,}", 10, SEC, "middle"))
    for (ry, lab, v) in rows:
        w = pw * v / xmax
        o.append(text(x0 - 8, ry + bar_h - 3, lab, 11, INK, "end"))
        o.append(f'<path d="M{x0},{ry} h{max(w - 3, 0):.1f} a3,3 0 0 1 3,3 v{bar_h - 6} a3,3 0 0 1 -3,3 h-{max(w - 3, 0):.1f} z" fill="{BLUE}"/>')
        o.append(text(round(x0 + w + 6, 1), ry + bar_h - 3, f"{v:,}", 11, INK, "start", "600"))
    H = bot + 22
    if note:
        o.append(text(0, H + 8, note, 10.5, SEC))
        H += 14
    return svg(W, H, "\n".join(o), title)


def fig_batteries():
    items = [("Vector check (Node)", 549), ("Regressions", 396), ("Scorer self-test", 264), ("Adversarial", 186),
             ("Differential", 122), ("Red-team follow-ups", 97), ("Fuzz", 93), ("Smoke", 64), ("Seal", 59)]
    assert sum(v for _, v in items) == 1830
    return hbar_chart(620, [(None, items)], 600, [0, 100, 200, 300, 400, 500, 600],
                      "Passing checks per test battery at head", label_w=150,
                      note="Passing checks at head. Failures: 0 in every battery. Total 1,830.")


def fig_findings():
    groups = [
        ("Triage of the v0.1 reviews (16 findings)", [("Reproduced", 12), ("Not reproduced", 3), ("Specification text only", 1)]),
        ("Red team on the first v0.2 implementation (49 findings)", [("Confirmed", 28), ("Contested", 21)]),
        ("Spec-versus-code audit (21 mismatches)", [("Specification wrong", 8), ("Wording", 8), ("String mismatch", 5)]),
    ]
    return hbar_chart(620, groups, 30, [0, 5, 10, 15, 20, 25, 30], "Findings before opening, by round and by verdict or kind", label_w=170)


# ---------------------------------------------------------------- Figure: timeline
def fig_timeline():
    W, H = 760, 214
    x0, x1 = 30, 730
    t0, t1 = 9 * 60 + 30, 16 * 60 + 30
    X = lambda m: x0 + (x1 - x0) * (m - t0) / (t1 - t0)
    ya = 108
    o = [f'<line x1="{x0}" y1="{ya}" x2="{x1}" y2="{ya}" stroke="{AXIS}" stroke-width="1.2"/>']
    for hr in range(10, 17):
        x = X(hr * 60)
        o.append(f'<line x1="{x:.1f}" y1="{ya - 4}" x2="{x:.1f}" y2="{ya + 4}" stroke="{AXIS}" stroke-width="1"/>')
        o.append(text(round(x, 1), ya + 18, f"{hr}:00", 10, SEC, "middle"))
    ev = [  # minute, up?, stem, code?, lines, anchor
        (9 * 60 + 51, True, 62, True, ["09:51  Opening commit, tag v0.2", "60 files; page wording fixed at 09:53"], "start"),
        (11 * 60 + 22, True, 30, True, ["11:21  Errata commit 1", "scorer, self-test, Python checker"], "start"),
        (11 * 60 + 51.5, False, 34, False, ["11:51  Errata commit 2", "text only"], "end"),
        (12 * 60 + 6, False, 66, False, ["12:05  Errata commit 3", "text and one comment"], "start"),
        (15 * 60 + 57, True, 30, False, ["15:57  Errata commit 4", "review record, text only"], "end"),
    ]
    for m, up, stem, code, lines, anc in ev:
        x = round(X(m), 1)
        ye = ya - stem if up else ya + stem
        o.append(f'<line x1="{x}" y1="{ya}" x2="{x}" y2="{ye}" stroke="{SEC}" stroke-width="1"/>')
        o.append(f'<circle cx="{x}" cy="{ya}" r="5" fill="{BLUE if code else "#ffffff"}" stroke="{BLUE}" stroke-width="2"/>')
        tx = x + (-4 if anc == "end" else 4) * (1 if True else 1)
        tx = x - 6 if anc == "end" else x + 6
        if up:
            o.append(text(tx, ye + 2 - 13, lines[0], 10.5, INK, anc, "600"))
            o.append(text(tx, ye + 2, lines[1], 10.5, SEC, anc))
        else:
            o.append(text(tx, ye + 8, lines[0], 10.5, INK, anc, "600"))
            o.append(text(tx, ye + 21, lines[1], 10.5, SEC, anc))
    ly = H - 10
    o.append(f'<circle cx="{x0 + 6}" cy="{ly - 4}" r="5" fill="{BLUE}" stroke="{BLUE}" stroke-width="2"/>')
    o.append(text(x0 + 18, ly, "commit changes executable code", 10.5, SEC))
    o.append(f'<circle cx="{x0 + 220}" cy="{ly - 4}" r="5" fill="#ffffff" stroke="{BLUE}" stroke-width="2"/>')
    o.append(text(x0 + 232, ly, "no executable code changed", 10.5, SEC))
    o.append(text(x1, ly, "Commit times, 13 December 2026 (UTC-8)", 10.5, SEC, "end"))
    return svg(W, H, "\n".join(o), "Commits on opening day")


for name, fn in (("process", fig_process), ("scoring", fig_scoring), ("batteries", fig_batteries),
                 ("findings", fig_findings), ("timeline", fig_timeline)):
    with open(os.path.join(OUT, f"fig-{name}.svg"), "w", encoding="utf-8", newline="\n") as f:
        f.write(fn())
    print("wrote", name)

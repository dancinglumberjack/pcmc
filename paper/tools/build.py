"""Build the paper HTML from its Markdown source.
Usage: python -I build.py <source.md> <figures_dir> <out.html>

Source conventions:
  [[FIGURE name | caption]]   on its own line: inserts figures/fig-<name>.svg, numbered in order
  [[TABLE name | caption]]    on its own line, directly before a Markdown table: numbered caption
  {{fig:name}} / {{tab:name}} anywhere: replaced by "Figure N" / "Table N"
"""
import sys, re, os, html
import markdown

src, figdir, out = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(src, encoding="utf-8").read().replace("\r\n", "\n")

head, sep, body = text.partition("\n---\n")
if not sep:
    raise SystemExit("no front-matter rule (---) found")
hl = [l.strip() for l in head.split("\n") if l.strip()]
title = hl[0].lstrip("# ").strip()
author = hl[1].strip("*")
date = hl[2]
status = " ".join(hl[3:])

figs, tabs = {}, {}
for m in re.finditer(r"^\[\[(FIGURE|TABLE) (\w[\w-]*) \| (.+?)\]\]$", body, re.M):
    d = figs if m.group(1) == "FIGURE" else tabs
    if m.group(2) in d:
        raise SystemExit(f"duplicate label {m.group(2)}")
    d[m.group(2)] = (len(d) + 1, m.group(3))

md = markdown.Markdown(extensions=["tables", "fenced_code", "sane_lists"])
inline = lambda s: re.sub(r"^<p>|</p>$", "", markdown.markdown(s))


def fig_html(m):
    name = m.group(1)
    n, cap = figs[name]
    svg = open(os.path.join(figdir, f"fig-{name}.svg"), encoding="utf-8").read()
    svg = re.sub(r' width="\d+" height="\d+"', "", svg, count=1)
    return f'\n\n<figure id="fig-{name}" class="w-{name}">\n{svg}<figcaption><b>Figure {n}:</b> {inline(cap)}</figcaption>\n</figure>\n\n'


def tab_html(m):
    name = m.group(1)
    n, cap = tabs[name]
    return f'\n\n<p class="tcap" id="tab-{name}"><b>Table {n}:</b> {inline(cap)}</p>\n\n'


body = re.sub(r"^\[\[FIGURE (\w[\w-]*) \| .+?\]\]$", fig_html, body, flags=re.M)
body = re.sub(r"^\[\[TABLE (\w[\w-]*) \| .+?\]\]$", tab_html, body, flags=re.M)


def ref(m):
    kind, name = m.group(1), m.group(2)
    d = figs if kind == "fig" else tabs
    if name not in d:
        raise SystemExit(f"unresolved reference {m.group(0)}")
    return f'<a href="#{kind}-{name}">{"Figure" if kind == "fig" else "Table"}&nbsp;{d[name][0]}</a>'


used = set(re.findall(r"\{\{(?:fig|tab):(\w[\w-]*)\}\}", body))
body = re.sub(r"\{\{(fig|tab):(\w[\w-]*)\}\}", ref, body)
for name in list(figs) + list(tabs):
    if name not in used:
        print("WARNING: never referenced in text:", name)

h = md.convert(body)
h = re.sub(r"<h2>Abstract</h2>\s*<p>(.*?)</p>", r'<section class="abstract"><h2>Abstract</h2><p>\1</p></section>', h, count=1, flags=re.S)
h = re.sub(r'(<p class="tcap"[^>]*>.*?</p>)\s*(<table>.*?</table>)', r'<div class="tblock">\1\2</div>', h, flags=re.S)
h = h.replace("<table>", '<table class="bt">')

CSS = r"""
@page { size: Letter; margin: 0.95in 1.05in 0.95in 1.05in; @bottom-center { content: counter(page); font: 9.5pt Cambria, Georgia, serif; color: #333; } }
@page :first { margin-top: 0.9in; }
* { box-sizing: border-box; }
html { font-size: 10.3pt; }
body { margin: 0; font-family: Cambria, "Times New Roman", Georgia, serif; color: #111; line-height: 1.38; text-align: justify; hyphens: auto; -webkit-hyphens: auto; }
h1.title { font-size: 17pt; line-height: 1.22; text-align: center; font-weight: 700; margin: 0 0 14pt; hyphens: none; }
.author { text-align: center; font-size: 12pt; margin: 0; }
.date { text-align: center; font-size: 10.5pt; margin: 3pt 0 0; color: #333; }
.status { text-align: center; font-size: 9pt; color: #444; margin: 8pt 0.6in 0; line-height: 1.3; hyphens: none; }
.abstract { margin: 18pt 0.55in 14pt; font-size: 9.8pt; }
.abstract h2 { text-align: center; font-size: 10.5pt; margin: 0 0 5pt; }
.abstract p { margin: 0; }
h2 { font-size: 12.5pt; margin: 16pt 0 5pt; text-align: left; break-after: avoid; hyphens: none; }
h3 { font-size: 10.8pt; margin: 11pt 0 3pt; text-align: left; break-after: avoid; hyphens: none; }
p { margin: 0 0 6pt; orphans: 3; widows: 3; }
ul, ol { margin: 0 0 6pt; padding-left: 1.5em; }
li { margin: 0 0 2.5pt; }
code { font-family: Consolas, "Courier New", monospace; font-size: 0.88em; hyphens: none; overflow-wrap: anywhere; }
pre { font-family: Consolas, "Courier New", monospace; font-size: 8.3pt; line-height: 1.3; background: #f6f6f6; border: 0.5pt solid #ddd; border-radius: 2pt; padding: 5pt 7pt; margin: 4pt 0 8pt; text-align: left; white-space: pre-wrap; overflow-wrap: anywhere; break-inside: avoid; hyphens: none; }
pre code { font-size: inherit; }
blockquote { margin: 4pt 1.6em 8pt; font-size: 9.8pt; }
a { color: inherit; text-decoration: none; }
figure { margin: 6pt auto 8pt; break-inside: avoid; text-align: center; }
figure svg { width: 100%; height: auto; display: block; margin: 0 auto; }
figure.w-batteries svg, figure.w-findings svg { width: 74%; } figure.w-timeline svg, figure.w-scoring svg { width: 90%; } figure.w-process svg { width: 94%; }
figcaption, .tcap { font-size: 9pt; line-height: 1.3; text-align: left; hyphens: none; }
figcaption { margin-top: 6pt; }
.tcap { margin: 10pt 0 4pt; break-after: avoid; }
.tblock { margin-bottom: 10pt; }
table.bt { border-collapse: collapse; width: 100%; font-size: 8.6pt; line-height: 1.28; text-align: left; hyphens: none; margin: 0 0 10pt; border-top: 1pt solid #111; border-bottom: 1pt solid #111; }
table.bt th { border-bottom: 0.6pt solid #111; padding: 3pt 6pt 3pt 0; font-weight: 700; vertical-align: bottom; text-align: left; }
table.bt td { padding: 2.6pt 6pt 2.6pt 0; vertical-align: top; }
table.bt tr { break-inside: avoid; }
.tblock table.bt { margin-bottom: 0; }
h2.refs + ol { font-size: 9.4pt; text-align: left; }
"""

doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>{CSS}</style></head>
<body>
<h1 class="title">{inline(title)}</h1>
<p class="author">{html.escape(author)}</p>
<p class="date">{html.escape(date)}</p>
<p class="status">{inline(status)}</p>
{h}
</body></html>
"""
doc = doc.replace("<h2>References</h2>", '<h2 class="refs">References</h2>')
open(out, "w", encoding="utf-8", newline="\n").write(doc)
print(f"figures {len(figs)}, tables {len(tabs)}, bytes {len(doc)}")

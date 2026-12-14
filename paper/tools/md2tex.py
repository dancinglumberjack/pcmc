"""Convert the paper's Markdown source to LaTeX.
Usage: python -I md2tex.py <source.md> <out.tex>
Figures are expected as figures/fig-<name>.pdf next to the .tex file.
Source conventions are those of build.py ([[FIGURE ..]], [[TABLE ..]], {{fig:..}}, {{tab:..}}).
"""
import re, sys

src, out = sys.argv[1], sys.argv[2]
text = open(src, encoding="utf-8").read().replace("\r\n", "\n")
head, sep, body = text.partition("\n---\n")
if not sep:
    raise SystemExit("no front-matter rule (---) found")
hl = [l.strip() for l in head.split("\n") if l.strip()]
title, author, date, status = hl[0].lstrip("# ").strip(), hl[1].strip("*"), hl[2], " ".join(hl[3:])

UNI = {"–": "--", "—": "---", "≥": r"$\geq$", "≤": r"$\leq$", "→": r"$\rightarrow$",
       "§": r"\S{}", "…": r"\ldots{}", "×": r"$\times$", "’": "'", "‘": "`",
       "“": "``", "”": "''", " ": "~", "−": "$-$"}
SPECIAL = {"\\": r"\textbackslash{}", "&": r"\&", "%": r"\%", "$": r"\$", "#": r"\#", "_": r"\_", "{": r"\{",
           "}": r"\}", "~": r"\textasciitilde{}", "^": r"\textasciicircum{}", "<": r"\textless{}",
           ">": r"\textgreater{}", "|": r"\textbar{}"}
FIGW = {"batteries": "0.74", "findings": "0.74", "timeline": "0.92", "scoring": "0.92", "process": "0.96"}


def esc(s):
    o = []
    for ch in s:
        if ch in SPECIAL:
            o.append(SPECIAL[ch])
        elif ch in UNI:
            o.append(UNI[ch])
        elif ord(ch) > 126:
            raise SystemExit(f"unmapped character {ch!r} (U+{ord(ch):04X}) in: {s[:60]!r}")
        else:
            o.append(ch)
    return "".join(o)


def code(s):
    e = esc(s)
    e = re.sub(r"(/|\\_|\.(?=\w)|-(?=\w)|,)", lambda m: m.group(1) + r"\allowbreak{}", e)
    return r"\texttt{" + e + "}"


def plain(s):
    """Escape running text, with straight double quotes turned into LaTeX quotes."""
    parts = s.split('"')
    o = []
    for i, p in enumerate(parts):
        o.append(esc(p))
        if i < len(parts) - 1:
            o.append("``" if i % 2 == 0 else "''")
    return "".join(o)


def inline(s):
    toks = []

    def keep(x):
        toks.append(x)
        return f"\x00{len(toks) - 1}\x00"

    s = re.sub(r"`([^`]+)`", lambda m: keep(code(m.group(1))), s)
    s = re.sub(r"\{\{(fig|tab):([\w-]+)\}\}",
               lambda m: keep(("Figure" if m.group(1) == "fig" else "Table") + r"~\ref{" + m.group(1) + ":" + m.group(2) + "}"), s)
    s = re.sub(r"\*\*(.+?)\*\*", lambda m: keep(r"\textbf{" + plain_keep(m.group(1), toks) + "}"), s)
    s = plain(s)
    while "\x00" in s:  # placeholders can nest (code inside bold)
        s = re.sub(r"\x00(\d+)\x00", lambda m: toks[int(m.group(1))], s)
    return s


def plain_keep(s, toks):
    # bold content may already hold placeholders; escape around them
    return "".join(p if p.startswith("\x00") else plain(p) for p in re.split(r"(\x00\d+\x00)", s))


def cells(line):
    line = line.strip()
    assert line.startswith("|") and line.endswith("|"), line
    out_, cur, tick = [], "", False
    for ch in line[1:-1]:
        if ch == "`":
            tick = not tick
        if ch == "|" and not tick:
            out_.append(cur.strip()); cur = ""
        else:
            cur += ch
    out_.append(cur.strip())
    return out_


def table(rows, name, cap):
    hdr, data = cells(rows[0]), [cells(r) for r in rows[2:]]
    n = len(hdr)
    for r in data:
        assert len(r) == n, (name, r)
    width = [max(len(r[i]) for r in [hdr] + data) for i in range(n)]
    xs = [w > 26 for w in width]
    if not any(xs):
        xs[width.index(max(width))] = True
    spec = "".join(r">{\raggedright\arraybackslash}X" if x else "l" for x in xs)
    o = [r"\begin{table}[htbp]", r"\centering\footnotesize",
         r"\caption{" + inline(cap) + r"}\label{tab:" + name + "}",
         r"\begin{tabularx}{\linewidth}{@{}" + spec + r"@{}}", r"\toprule",
         " & ".join(r"\textbf{" + inline(c) + "}" if c else "" for c in hdr) + r" \\", r"\midrule"]
    for r in data:
        o.append(" & ".join(inline(c) for c in r) + r" \\")
    o += [r"\bottomrule", r"\end{tabularx}", r"\end{table}"]
    return "\n".join(o)


lines = body.split("\n")
o, i, mode, pending_tab = [], 0, None, None


def close():
    global mode
    if mode in ("itemize", "enumerate"):
        o.append(r"\end{" + mode + "}")
    if mode == "abstract":
        pass
    mode = None


in_abstract = False
in_refs = False
while i < len(lines):
    ln = lines[i]
    if ln.startswith("```"):
        close()
        j = i + 1
        buf = []
        while not lines[j].startswith("```"):
            buf.append(lines[j]); j += 1
        o.append(r"\begin{lstlisting}" + "\n" + "\n".join(buf) + "\n" + r"\end{lstlisting}")
        i = j + 1
        continue
    m = re.match(r"^\[\[FIGURE ([\w-]+) \| (.+)\]\]$", ln)
    if m:
        close()
        nm = m.group(1)
        o.append("\n".join([r"\begin{figure}[htbp]", r"\centering",
                            r"\includegraphics[width=" + FIGW.get(nm, "0.95") + r"\linewidth]{figures/fig-" + nm + ".pdf}",
                            r"\caption{" + inline(m.group(2)) + r"}\label{fig:" + nm + "}", r"\end{figure}"]))
        i += 1
        continue
    m = re.match(r"^\[\[TABLE ([\w-]+) \| (.+)\]\]$", ln)
    if m:
        close()
        pending_tab = (m.group(1), m.group(2))
        i += 1
        continue
    if ln.startswith("|"):
        close()
        j = i
        while j < len(lines) and lines[j].startswith("|"):
            j += 1
        if not pending_tab:
            raise SystemExit(f"table without a [[TABLE]] marker near line {i}")
        o.append(table(lines[i:j], *pending_tab))
        pending_tab = None
        i = j
        continue
    m = re.match(r"^(#{2,3}) (.+)$", ln)
    if m:
        close()
        if in_abstract:
            o.append(r"\end{abstract}"); in_abstract = False
        lvl, t = len(m.group(1)), m.group(2).strip()
        if t == "Abstract":
            o.append(r"\begin{abstract}"); in_abstract = True
        elif t == "References":
            o.append(r"\section*{References}"); in_refs = True
        else:
            t = re.sub(r"^\d+(\.\d+)?\.?\s+", "", t)
            o.append((r"\section{" if lvl == 2 else r"\subsection{") + inline(t) + "}")
        i += 1
        continue
    m = re.match(r"^(-|\d+\.) (.+)$", ln)
    if m:
        want = "itemize" if m.group(1) == "-" else "enumerate"
        if mode != want:
            close()
            o.append(r"\begin{" + want + "}" + (r"[leftmargin=*,itemsep=1pt,topsep=3pt]" ))
            mode = want
        o.append(r"\item " + inline(m.group(2)))
        i += 1
        continue
    if not ln.strip():
        if mode in ("itemize", "enumerate"):
            # a blank line ends a list unless the next non-blank line continues it
            k = i + 1
            while k < len(lines) and not lines[k].strip():
                k += 1
            nxt = lines[k] if k < len(lines) else ""
            if not re.match(r"^(-|\d+\.) ", nxt) or (("itemize" if nxt.startswith("-") else "enumerate") != mode):
                close()
        o.append("")
        i += 1
        continue
    close()
    o.append(inline(ln))
    i += 1
close()
if in_abstract:
    o.append(r"\end{abstract}")

PRE = r"""\documentclass[10pt]{article}
\usepackage[T1]{fontenc}
\usepackage[utf8]{inputenc}
\usepackage{lmodern}
\usepackage[letterpaper,margin=1in]{geometry}
\usepackage{microtype}
\usepackage{graphicx}
\usepackage{booktabs}
\usepackage{tabularx}
\usepackage{array}
\usepackage{enumitem}
\usepackage{listings}
\usepackage[font=small,labelfont=bf]{caption}
\usepackage{xcolor}
\usepackage[hidelinks]{hyperref}
\lstset{basicstyle=\ttfamily\footnotesize,breaklines=true,breakatwhitespace=false,columns=fullflexible,
  keepspaces=true,frame=single,framerule=0.3pt,rulecolor=\color{black!25},xleftmargin=2pt,xrightmargin=2pt,
  aboveskip=6pt,belowskip=6pt,upquote=true}
\usepackage{textcomp}
\setlength{\parskip}{4pt plus 1pt}
\setlength{\parindent}{0pt}
\renewcommand{\arraystretch}{1.15}
\hypersetup{pdftitle={TITLE_PLAIN},pdfauthor={AUTHOR}}
\title{\bfseries TITLE}
\author{AUTHOR}
\date{DATE}
\begin{document}
\maketitle
\begin{center}\small\vspace{-1.2em}\begin{minipage}{0.82\linewidth}\centering STATUS\end{minipage}\end{center}
"""
pre = (PRE.replace("TITLE_PLAIN", re.sub(r"[{}\\]", "", title)).replace("TITLE", inline(title))
       .replace("AUTHOR", esc(author)).replace("DATE", esc(date)).replace("STATUS", inline(status)))
doc = pre + "\n" + "\n".join(o) + "\n\\end{document}\n"
doc = re.sub(r"\n{3,}", "\n\n", doc)
open(out, "w", encoding="utf-8", newline="\n").write(doc)
print("wrote", out, len(doc), "bytes;", doc.count(r"\begin{table}"), "tables,", doc.count(r"\begin{figure}"), "figures")

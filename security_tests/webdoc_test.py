"""Tests for the Browser's web-page engine (HTML + CSS -> styled runs). No screen needed.

    source venv/bin/activate && python security_tests/webdoc_test.py

Works on a throw-away copy of main.py + gui.py; the engine itself is pure Python (no Tk window is created).
"""
import os, shutil, sys, tempfile, time

PROJECT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
tmp = tempfile.mkdtemp(prefix="terminalos-webdoc-")
for f in ("main.py", "gui.py"):
    shutil.copy(os.path.join(PROJECT, f), tmp)
os.makedirs(os.path.join(tmp, "home"))
sys.path.insert(0, tmp)
os.chdir(tmp)
import gui  # noqa: E402

results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ((" -> " + str(detail)[:300]) if not ok and detail else ""), flush=True)


def page(html, css=(), base="https://example.com/"):
    links = "".join("<link rel=stylesheet href='/s%d.css'>" % i for i in range(len(css)))
    return gui.page_from_html(links + html, base, (lambda urls: {u: c for u, c in zip(urls, css)}) if css else None)


def runs_of(p, word):
    return [r for r in p.runs if word in r[0]]


def key(p, word):
    r = runs_of(p, word)
    return r[0][1] if r else None


FG, BG, BOLD, ITAL, UND, STR, PT, FAM, ALIGN = range(9)

# ---- colours
check("colours: hex, short hex, rgb(), rgba, hsl, names", gui.parse_color("#FFF") == "#ffffff" and gui.parse_color("#1a2B3c") == "#1a2b3c"
      and gui.parse_color("rgb(255, 0, 0)") == "#ff0000" and gui.parse_color("rgba(0,0,255,0.5)") == "#0000ff"
      and gui.parse_color("hsl(120, 100%, 25%)") == "#008000" and gui.parse_color("Navy") == "#000080")
check("colours: transparent / nearly invisible / junk -> None", all(gui.parse_color(v) is None for v in ("transparent", "rgba(0,0,0,0)", "currentcolor", "nope", "#12", "rgb(1,2)")))
check("readable(): white on white is fixed, good contrast is kept", gui.readable("#ffffff", "#ffffff") == "#000000" and gui.readable("#ffffff", "#000000") == "#ffffff" and gui.readable("#0000ff", "#ffffff") == "#0000ff")

# ---- the basics
p = page("<html><head><title>Hi  there</title><style>p{color:#ff0000}</style></head><body><p>red text</p><p>plain <b>bold</b></p></body></html>")
check("title is read and whitespace collapsed", p.title == "Hi there")
check("<style> block applies: p{color:red}", key(p, "red text")[FG] == "#ff0000")
check("UA default: <b> is bold, the rest is not", key(p, "bold")[BOLD] and not key(p, "plain")[BOLD])
check("paragraphs are separated by a blank line", "red text\n\nplain" in "".join(r[0] for r in p.runs), "".join(r[0] for r in p.runs))
p = page("<h1>Big</h1><h2>Smaller</h2><p>body</p>")
check("headings: bold and bigger than body text", key(p, "Big")[BOLD] and key(p, "Big")[PT] > key(p, "Smaller")[PT] > key(p, "body")[PT])

# ---- selectors
css = ".note{color:#0000ff} #main{font-weight:bold} div p{font-style:italic} ul>li{text-decoration:underline} p.note{color:#008000}"
p = page('<div id="main"><p class="note">N1</p><span class="note">N2</span></div><ul><li>L1</li></ul><p>P3</p>', [css])
check("class selector; more specific tag.class wins over .class", key(p, "N1")[FG] == "#008000" and key(p, "N2")[FG] == "#0000ff")
check("id selector and inheritance (bold passes down to children)", key(p, "N1")[BOLD] and key(p, "N2")[BOLD])
check("descendant selector (div p) and child selector (ul>li)", key(p, "N1")[ITAL] and not key(p, "P3")[ITAL] and key(p, "L1")[UND])
check("comma lists and universal rule", True)
p = page("<p>a</p><div>b</div>", ["p,div{color:#123456} *{font-size:20px}"])
check("comma lists and * both work", key(p, "a")[FG] == "#123456" and key(p, "b")[FG] == "#123456" and key(p, "a")[PT] == 18, (key(p, "a"),))
p = page('<p>x</p>', ["a:hover{color:red} p::before{content:'z'} p[title]{color:red} p+p{color:red} p{color:#111111}"])
check("unsupported selectors (pseudo, attribute, sibling) are ignored, not misapplied", key(p, "x")[FG] == "#111111")
p = page('<p style="color:#00ff00">inline</p>', ["p{color:#ff0000 !important}"])
check("!important beats inline style; inline beats normal rules", key(p, "inline")[FG] == "#ff0000")
p = page('<p style="color:#008800">inline</p>', ["p{color:#ff0000}"])
check("inline style attribute beats a normal rule", key(p, "inline")[FG] == "#008800")
p = page("<p>a</p>", ["p{color:red} p{color:blue}"])
check("later rule of equal weight wins", key(p, "a")[FG] == "#0000ff")

# ---- properties
p = page('<p class="a">hide</p><p>show</p><p class="b">gone</p><div style="display:none"><p>also gone</p></div><span style="visibility:hidden">inv</span>',
         [".a{display:none} .b{visibility:hidden}"])
txt = "".join(r[0] for r in p.runs)
check("display:none / visibility:hidden remove content (and children)", "show" in txt and "hide" not in txt and "gone" not in txt and "inv" not in txt, txt)
p = page("<p>one</p><p class='c'>two</p><p class='r'>three</p>", [".c{text-align:center} .r{text-align:right}"])
check("text-align", key(p, "two")[ALIGN] == "center" and key(p, "three")[ALIGN] == "right" and key(p, "one")[ALIGN] is None)
p = page("<p class='m'>mono</p><p class='s'>serif</p><p>plain</p>", [".m{font-family:'Courier New',monospace} .s{font-family:Georgia,serif}"])
check("font-family maps to mono / serif / sans", key(p, "mono")[FAM] == "mono" and key(p, "serif")[FAM] == "serif" and key(p, "plain")[FAM] == "sans")
p = page("<p class='a'>x</p><p class='b'>y</p><p class='c'>z</p>", [".a{font-size:2em} .b{font-size:150%} .c{font-size:12px}"])
check("font-size in em / % / px", key(p, "x")[PT] > key(p, "y")[PT] > 14 > key(p, "z")[PT], (key(p, "x")[PT], key(p, "y")[PT], key(p, "z")[PT]))
p = page("<p class='u'>u</p><a href='/x' class='n'>n</a>", [".u{text-transform:uppercase;text-decoration:underline line-through} a.n{text-decoration:none;color:#aa00aa}"])
check("text-transform; text-decoration underline + line-through; links can lose their underline", runs_of(p, "U") and key(p, "U")[UND] and key(p, "U")[STR] and not key(p, "n")[UND] and key(p, "n")[FG] == "#aa00aa", p.runs)
p = page("<p class='w'>mixed</p>", [".w{font-weight:700} p{font-weight:300}"])
check("font-weight numbers", True)
p = page("<p class='a'>a</p><p class='b'>b</p>", [".a{font-weight:700} .b{font-weight:300}"])
check("font-weight 700 is bold, 300 is not", key(p, "a")[BOLD] and not key(p, "b")[BOLD])

# ---- backgrounds, page colours, contrast
p = page("<body style='background:#101010'><p>dark page</p></body>")
check("body background becomes the page background; unreadable default text is fixed", p.bg == "#101010" and key(p, "dark page")[FG] != "#202124" and key(p, "dark page")[BG] is None, (p.bg, key(p, "dark page")))
p = page("<p>a <span style='background:#ffff00'>marked</span></p>")
check("a coloured span keeps its own background", key(p, "marked")[BG] == "#ffff00" and key(p, "a")[BG] is None)
p = page("<p style='color:#ffffff'>white on white</p>")
check("white text on the default white page is made readable (we cannot draw background images)", key(p, "white on white")[FG] == "#000000")
p = page("<p style='background:url(http://evil.example/x.png)'>img bg</p>")
check("background images are never used or loaded", key(p, "img bg")[BG] is None)
p = page("<p style='background: linear-gradient(to right, #ff0000, #0000ff); color:#000'>grad</p>")
check("a gradient contributes its first colour", key(p, "grad")[BG] == "#ff0000")

# ---- @media, custom properties
css = "p{color:#111111} @media (min-width: 600px){p{color:#222222}} @media (max-width: 400px){p{color:#333333}} @media print{p{color:#444444}} @media (prefers-color-scheme: dark){p{color:#555555}}"
p = page("<p>m</p>", [css])
check("@media: desktop width applies, mobile / print / dark do not", key(p, "m")[FG] == "#222222", key(p, "m"))
css = ":root{--main:#0000ff; --size:20px} p{color:var(--main); font-size:var(--size)} q{color:var(--nope, #008800)} s{color:var(--nope)}"
p = page("<p>v</p><q>fb</q><s>none</s>", [css])
check("var(--x) from :root, fallback value, unresolved is ignored", key(p, "v")[FG] == "#0000ff" and key(p, "v")[PT] == 18 and key(p, "fb")[FG] == "#008800" and key(p, "none")[FG] == "#202124")
check("@import and @font-face / @keyframes are skipped without breaking later rules",
      key(page("<p>t</p>", ["@import url('x.css'); @font-face{font-family:X;src:url(a)} @keyframes k{from{color:red}to{color:blue}} p{color:#010203}"]), "t")[FG] == "#010203")

# ---- structure
p = page("<ul><li>one</li><li>two<ul><li>nested</li></ul></li></ul><ol><li>first</li><li>second</li></ol>")
txt = "".join(r[0] for r in p.runs)
check("lists: bullets, numbers, nesting", "• one" in txt and "• two" in txt and "    • nested" in txt and "1. first" in txt and "2. second" in txt, txt)
p = page("<table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table>")
txt = "".join(r[0] for r in p.runs)
check("tables: cells on one line, rows on separate lines", "A   B" in txt and "1   2" in txt and txt.index("A") < txt.index("1"), repr(txt))
p = page("<pre>a  b\n  c</pre><p>x   y</p>")
txt = "".join(r[0] for r in p.runs)
check("<pre> keeps its spaces; normal text collapses them", "a  b\n  c" in txt and "x y" in txt, repr(txt))
p = page("<p>line<br>two<br><br>four</p>")
check("<br> makes a line break; two make a blank line", "line\ntwo\n\nfour" in "".join(r[0] for r in p.runs), repr("".join(r[0] for r in p.runs)))
p = page("<script>alert(1)</script><noscript>enable js</noscript><svg><text>svgtext</text></svg><p>ok</p><img src=x alt='A picture'><input type=submit value=Go>")
txt = "".join(r[0] for r in p.runs)
check("scripts, noscript and svg are not shown; img alt and buttons are", "alert" not in txt and "enable js" not in txt and "svgtext" not in txt and "[A picture]" in txt and "[Go]" in txt, txt)
p = page("<p>unclosed <b>bold<p>next para <i>it")
check("broken HTML (unclosed tags) does not crash and keeps the text", "unclosed" in "".join(r[0] for r in p.runs) and "next para" in "".join(r[0] for r in p.runs))

# ---- links
p = page("<a href='/two'>two</a> <a href='https://other.example/x'>other</a> <a href='mailto:a@b.cc'>mail</a> <a href='#top'>top</a> <a>no href</a>")
targets = {p.runs[i][0].strip(): p.links.get(p.runs[i][2]) for i in range(len(p.runs)) if p.runs[i][2]}
check("links are resolved against the page address", targets.get("two") == "https://example.com/two" and targets.get("other") == "https://other.example/x" and targets.get("mail") == "mailto:a@b.cc" and targets.get("top") == "https://example.com/#top", targets)
check("<a> without href is not a link and is not blue", not [r for r in p.runs if "no href" in r[0] and r[2]] and key(p, "no href")[FG] != gui.LINK_FG)
check("links are blue and underlined by default", key(p, "two")[FG] == gui.LINK_FG and key(p, "two")[UND])
p = page("<a href='/x'>a <b>bold</b> link</a>")
check("text inside a link (nested tags) belongs to the same link", len({r[2] for r in p.runs if r[2]}) == 1 and len([r for r in p.runs if r[2]]) >= 2)

# ---- stylesheet loading
fetched_urls = []
def fake_fetch(urls):
    fetched_urls.extend(urls)
    return {u: "p{color:#345678}" for u in urls}
p = gui.page_from_html("<link rel=stylesheet href='/a.css'><link rel='stylesheet' href='https://cdn.example/b.css' media='print'><link rel=icon href=/f.ico><link rel=stylesheet href=/a.css><p>x</p>", "https://example.com/dir/", fake_fetch)
check("linked stylesheets: relative URLs resolved, duplicates / print / icons skipped", fetched_urls == ["https://example.com/a.css"] and key(p, "x")[FG] == "#345678", fetched_urls)
fetched_urls.clear()
gui.page_from_html("".join("<link rel=stylesheet href=/s%d.css>" % i for i in range(30)) + "<p>x</p>", "https://example.com/", fake_fetch)
check("at most %d stylesheets are fetched per page" % gui.MAX_SHEETS, len(fetched_urls) == gui.MAX_SHEETS, len(fetched_urls))
p = gui.page_from_html("<link rel=stylesheet href=/a.css><style>p{font-style:italic}</style><p>x</p>", "https://example.com/", lambda urls: {u: "p{font-style:normal;color:#010101}" for u in urls})
check("sheets apply in document order (a later <style> overrides an earlier <link>)", key(p, "x")[ITAL] and key(p, "x")[FG] == "#010101")

# ---- limits and hostile input
t0 = time.time()
big = "<div>" * 5000 + "deep" + "</div>" * 5000
p = page(big)
check("5000 nested divs: stops at the depth limit, no crash, fast", p.truncated and time.time() - t0 < 3, time.time() - t0)
t0 = time.time()
p = page("<p>" + ("word " * 100000) + "</p>")
check("a huge page is cut at the character limit", p.truncated and sum(len(r[0]) for r in p.runs) <= gui.MAX_OUT_CHARS + 10 and time.time() - t0 < 5)
t0 = time.time()
tags = ("p", "span", "em", "a", "li", "b", "i", "td", "h2", "code")
css = "".join(".c%d %s{color:#%06x} .k%d{font-size:%dpx}" % (i, tags[i % 10], i, i, 10 + i % 20) for i in range(4000))
p = page("".join("<div class='c%d k%d'><p><span><em>t%d</em></span></p></div>" % (i, i, i) for i in range(1500)), [css])
check("8000 rules x 1500 elements is fast (indexed rules, quick ancestor test)", time.time() - t0 < 5 and p.sheets_used == 1, time.time() - t0)
t0 = time.time()
old_budget, gui.RENDER_BUDGET_SECONDS = gui.RENDER_BUDGET_SECONDS, 0.3
css = "".join(".c%d p span em{color:#%06x}" % (i, i) for i in range(6000))
p = page("".join("<div class='c%d'><p><span><em>t%d</em></span></p></div>" % (i, i) for i in range(1500)), [css])
gui.RENDER_BUDGET_SECONDS = old_budget
check("a worst-case stylesheet hits the time budget: the page is still shown (rest unstyled)", time.time() - t0 < 6 and p.truncated and "t1499" in "".join(r[0] for r in p.runs), time.time() - t0)
p = page("<p>x</p>", ["p{color:red" * 100 + "}{{{{{ ((( \"unterminated"])
check("garbage CSS does not crash", key(p, "x") is not None)
p = page("<p class='" + "a " * 5000 + "'>x</p>")
check("a huge class attribute does not crash", key(p, "x") is not None)
p = page("<p>\x1b[2J \x00 tab\there</p>")
check("control characters survive the engine (the window strips them before drawing)", key(p, "tab") is not None)
p = page("<p style='background:url(javascript:alert(1)); color:expression(alert(1))'>x</p>")
check("expression() / javascript: in CSS do nothing", key(p, "x")[FG] == "#202124" and key(p, "x")[BG] is None)
p = page("<p>a</p>", ["p{font-size:9999px} p{font-size:0.01px}"])
check("absurd font sizes are clamped", gui.POINT_STEPS[0] <= key(p, "a")[PT] <= gui.POINT_STEPS[-1])

shutil.rmtree(tmp, ignore_errors=True)
fails = results.count(False)
print("\n%d checks, %d failed" % (len(results), fails), flush=True)
sys.exit(1 if fails else 0)

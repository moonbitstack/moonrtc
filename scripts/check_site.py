"""Check the structure, language rules and wiring of the documentation site.

Run from the repository root:

    python3 scripts/check_site.py

gen_api.py regenerates docs/api.html from the interface files and
check_snippets.py compiles every MoonBit block. This script checks what a
generator cannot: the four pages, the shared chrome, anchors and assets, the
theme and scrollbar rules, the i18n dictionary, the numbers filled by
scripts/gen_api.py and the demo wiring to the compiled engine.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
PAGES = ["index.html", "guide.html", "api.html", "demo.html"]
REPO = "https://github.com/moonbitstack/moonrtc"
CJK = re.compile(r"[\u3400-\u9fff\uf900-\ufaff]")
ID_RE = re.compile(r'\bid="([^"]+)"')
HREF_RE = re.compile(r'\b(?:href|src)="([^"]+)"')
MARKER_RE = re.compile(r"<!--\s*(\w+)\s*-->(.*?)<!--\s*/\s*\1\s*-->", re.S)
ENGINE_EXPORTS = [
    "sdp_negotiate",
    "ice_punch",
    "rtp_lab",
    "srtp_lab",
    "sctp_lab",
    "turn_lab",
    "demux_probe",
    "demux_map",
]


def fail(errors, message):
    errors.append(message)


def strip_supports_not(css):
    marker = "@supports not selector(::-webkit-scrollbar)"
    while marker in css:
        start = css.index(marker)
        brace = css.index("{", start)
        depth = 0
        end = brace
        while end < len(css):
            if css[end] == "{":
                depth += 1
            elif css[end] == "}":
                depth -= 1
                if depth == 0:
                    break
            end += 1
        css = css[:start] + css[end + 1:]
    return css


CSS_FILES = ["base.css", "docs.css", "home.css", "api.css", "demo.css", "workbench.css", "responsive.css"]


def check_css(errors):
    files = [DOCS / "assets" / name for name in CSS_FILES]
    for path in files:
        if not path.exists():
            fail(errors, f"assets/{path.name} is missing")
            continue
        css = path.read_text(encoding="utf-8")
        outside = strip_supports_not(css)
        for prop in ("scrollbar-width", "scrollbar-color"):
            if prop in outside:
                fail(errors, f"{path.name}: {prop} appears outside @supports not selector(::-webkit-scrollbar)")
        if path.name not in ("home.css", "api.css", "demo.css", "responsive.css") and "::-webkit-scrollbar" not in css:
            fail(errors, f"{path.name}: webkit scrollbar rules are missing")
        for match in re.finditer(r"([^{}]+)\{([^{}]*)\}", outside):
            selector, body = match.group(1).strip(), match.group(2)
            has_left = re.search(r"border-left\s*(?:-width|-style|-color)?\s*:", body)
            has_top = re.search(r"border-top\s*(?:-width|-style|-color)?\s*:", body)
            if (has_left or has_top) and "border-radius" in body:
                line = selector.splitlines()[-1].strip()
                fail(errors, f"{path.name}: single-side border paired with radius in: {line}")

    base = (DOCS / "assets" / "base.css").read_text(encoding="utf-8")
    for needle in (
        "user-select: none",
        "user-select: text",
        "-webkit-user-select: none",
        "-webkit-user-select: text",
        "font-variant-ligatures: no-contextual",
        "prefers-reduced-motion",
        ".page-scroll",
        ".page-scroll-thumb",
        "html.has-scrolled .page-scroll-thumb",
        "width: 100vw",
        "html::-webkit-scrollbar",
    ):
        if needle not in base:
            fail(errors, f"base.css lacks {needle!r}")

    docs = (DOCS / "assets" / "docs.css").read_text(encoding="utf-8")
    for needle in (".doc-layout", ".doc-side", ".doc-fabs", ".lang-tray", ".fab-pop"):
        if needle not in docs:
            fail(errors, f"docs.css lacks {needle!r}")

    demo = (DOCS / "assets" / "workbench.css").read_text(encoding="utf-8")
    for needle in (".hex-byte", ".field-legend", ".state-ladder", ".ruler-band"):
        if needle not in demo:
            fail(errors, f"workbench.css lacks {needle!r}")

    shell = (DOCS / "assets" / "demo.css").read_text(encoding="utf-8")
    for needle in (".lab-tabs", ".lab-grid", ".lab-form", ".run-btn"):
        if needle not in shell:
            fail(errors, f"demo.css lacks {needle!r}")


def check_logo(errors):
    path = DOCS / "assets" / "logo.svg"
    if not path.exists():
        fail(errors, "assets/logo.svg is missing")
        return
    text = path.read_text(encoding="utf-8")
    for needle in (
        'xmlns="http://www.w3.org/2000/svg"',
        "viewBox=",
        "linearGradient",
        "radialGradient",
        "stroke-linecap",
        "<circle",
    ):
        if needle not in text:
            fail(errors, f"logo.svg lacks {needle}")
    if "<rect" in text:
        fail(errors, "logo.svg uses a rectangular container")
    if "#2563c9" in text.lower():
        fail(errors, "logo.svg still carries the old palette")


def check_pages(errors, generated, keys):
    for name in PAGES:
        path = DOCS / name
        if not path.exists():
            fail(errors, f"{name} is missing")
            continue
        text = path.read_text(encoding="utf-8")
        if not re.search(r'<html[^>]*\blang="en"', text):
            fail(errors, f"{name}: html lang is not en")
        if '<meta charset="utf-8">' not in text:
            fail(errors, f"{name}: charset meta is missing")
        if 'name="viewport"' not in text:
            fail(errors, f"{name}: viewport meta is missing")
        if not re.search(r"<title>[^<]+</title>", text):
            fail(errors, f"{name}: title is missing")
        if CJK.search(text):
            fail(errors, f"{name}: contains CJK text; English lives in the HTML and Chinese in i18n.js")
        if 'class="site-header"' not in text:
            fail(errors, f"{name}: site header is missing")
        if 'class="site-footer"' not in text:
            fail(errors, f"{name}: site footer is missing")
        for sheet in ("base.css", "docs.css"):
            if f'href="assets/{sheet}"' not in text:
                fail(errors, f"{name}: {sheet} is not linked")
        extra = {"index.html": ["home.css"], "api.html": ["api.css"], "demo.html": ["demo.css", "workbench.css"]}.get(name, [])
        for sheet in extra + ["responsive.css"]:
            if f'href="assets/{sheet}"' not in text:
                fail(errors, f"{name}: {sheet} is not linked")
        if 'href="assets/site.css"' in text:
            fail(errors, f"{name}: still links the removed site.css")
        if 'src="assets/site.js"' not in text:
            fail(errors, f"{name}: site.js is not loaded")
        if 'src="assets/i18n.js"' not in text:
            fail(errors, f"{name}: i18n.js is not loaded")
        if name == "demo.html" and 'src="assets/demo.js"' not in text:
            fail(errors, "demo.html: demo.js is not linked")
        if 'src="assets/logo.svg"' not in text:
            fail(errors, f"{name}: logo is not shown in the header")
        if 'class="page-scroll"' not in text:
            fail(errors, f"{name}: overlay page scrollbar is missing")
        favicon = re.search(r'<link rel="icon"[^>]*href="([^"]+)"', text)
        if not favicon:
            fail(errors, f"{name}: favicon is missing")
        else:
            href = favicon.group(1)
            if "data:image/svg+xml" not in href or "xmlns='http://www.w3.org/2000/svg'" not in href or '"' in href:
                fail(errors, f"{name}: favicon data URI lacks xmlns single-quoted attributes")

        header = re.search(r'<header class="site-header".*?</header>', text, re.S)
        footer = re.search(r'<footer class="site-footer".*?</footer>', text, re.S)
        if not header or REPO not in header.group(0):
            fail(errors, f"{name}: header lacks the GitHub repository link")
        if not footer or REPO not in footer.group(0):
            fail(errors, f"{name}: footer lacks the GitHub repository link")
        for target in ("index.html", "guide.html", "api.html", "demo.html"):
            if f'href="{target}"' not in text:
                fail(errors, f"{name}: navigation lacks {target}")
        if 'class="doc-fabs"' not in text:
            fail(errors, f"{name}: floating controls are missing")
        for fab in ("fab-help", "lang-tray", "fab-version", "data-scroll-top"):
            if fab not in text:
                fail(errors, f"{name}: floating control {fab} is missing")
        for key in re.findall(r'data-i18n(?:-ph|-aria)?="([^"]+)"', text):
            if key not in keys:
                fail(errors, f"{name}: i18n key {key!r} is missing from i18n.js")

        ids = set(ID_RE.findall(text))
        for href in HREF_RE.findall(text):
            if href.startswith(("http://", "https://", "mailto:", "data:")):
                continue
            if href.startswith("#"):
                if href[1:] not in ids:
                    fail(errors, f"{name}: unresolved anchor {href}")
                continue
            target, _, fragment = href.partition("#")
            if target.endswith((".html", ".css", ".js", ".svg")):
                file = DOCS / target
                if not file.exists():
                    fail(errors, f"{name}: missing asset {target}")
                elif fragment:
                    target_text = generated.get(target, file.read_text(encoding="utf-8"))
                    if f'id="{fragment}"' not in target_text:
                        fail(errors, f"{name}: unresolved cross-page anchor {href}")


def check_i18n(errors):
    path = DOCS / "assets" / "i18n.js"
    if not path.exists():
        fail(errors, "assets/i18n.js is missing")
        return set()
    text = path.read_text(encoding="utf-8")
    keys = set()
    empty = re.findall(r'"([^"]+)"\s*:\s*""', text)
    for key in empty:
        fail(errors, f"i18n.js: empty translation for {key}")
    for match in re.finditer(r'"([A-Za-z0-9_.-]+)"\s*:\s*"', text):
        keys.add(match.group(1))
    for needed in ("nav.overview", "nav.guide", "nav.api", "nav.demo", "fab.help", "fab.lang", "fab.version"):
        if needed not in keys:
            fail(errors, f"i18n.js lacks {needed}")
    return keys


def check_markers(errors, generated):
    sys.path.insert(0, str(ROOT / "scripts"))
    import gen_api

    version = re.search(
        r'^version\s*=\s*"([^"]+)"', (ROOT / "moon.mod").read_text(encoding="utf-8"), re.M
    ).group(1)
    expected = {
        "version": version,
        "packages": str(len(gen_api.PACKAGES)),
        "targets": "4",
        "tests": str(gen_api.count_tests()),
    }
    missing, _, _, _, total = gen_api.collect()
    expected["items"] = str(total)
    if missing:
        fail(errors, "gen_api reports missing documentation:")
        for item in missing:
            fail(errors, "  " + item)

    seen = {}
    for name in PAGES:
        text = generated.get(name, "")
        for match in MARKER_RE.finditer(text):
            key, value = match.group(1), match.group(2).strip()
            if key not in expected:
                fail(errors, f"{name}: unknown marker {key}")
                continue
            if value != expected[key]:
                fail(errors, f"{name}: marker {key} says {value!r}, expected {expected[key]!r}")
            seen.setdefault(name, set()).add(key)
    for key in ("version", "packages", "items", "targets", "tests"):
        if key not in seen.get("index.html", set()):
            fail(errors, f"index.html: marker {key} is missing")
    for key in ("version", "packages", "items"):
        if key not in seen.get("api.html", set()):
            fail(errors, f"api.html: marker {key} is missing")
    for key in ("version",):
        for name in ("guide.html", "demo.html"):
            if key not in seen.get(name, set()):
                fail(errors, f"{name}: marker {key} is missing")

    api = generated.get("api.html", "")
    api_text = re.sub(r"<!--.*?-->", "", api)
    count = f"{len(gen_api.PACKAGES)} packages"
    if count not in api_text or f"{total} public items" not in api_text:
        fail(errors, "api.html: coverage counts do not match the interface files")
    if "scripts/gen_api.py" not in api:
        fail(errors, "api.html: generator attribution is missing")


def check_guide(errors, text):
    blocks = list(re.finditer(r'<pre(?![^>]*data-nocheck)[^>]*data-lang="(?:mbt|moonbit)"[^>]*>', text))
    outputs = [m.start() for m in re.finditer(r'class="output-plate"', text)]
    if len(blocks) < 10:
        fail(errors, "guide.html: fewer code blocks than chapters")
    for index, block in enumerate(blocks):
        next_block = blocks[index + 1].start() if index + 1 < len(blocks) else len(text)
        if not any(block.end() < pos < next_block for pos in outputs):
            fail(errors, f"guide.html: a MoonBit block has no output plate")
    for match in re.finditer(r'<pre[^>]*data-out="(B\d{2})"[^>]*>(.*?)</pre>', text, re.S):
        if len(match.group(2).strip()) < 6:
            fail(errors, f"guide.html: output plate {match.group(1)} is empty")
    if "class=\"note" not in text:
        fail(errors, "guide.html: note callouts are missing")
    if 'data-spy' not in text:
        fail(errors, "guide.html: sidebar scroll spy hook is missing")


def check_demo(errors, text):
    tabs = re.findall(r'data-lab-tab="([^"]+)"', text)
    panels = re.findall(r'data-lab-panel="([^"]+)"', text)
    if tabs != ["sdp", "ice", "packet", "data", "demux"]:
        fail(errors, f"demo.html: unexpected lab tabs {tabs}")
    if panels != ["sdp", "ice", "packet", "data", "demux"]:
        fail(errors, f"demo.html: unexpected lab panels {panels}")
    if 'data-ruler' not in text or 'data-demux-legend' not in text:
        fail(errors, "demo.html: demux ruler mount is missing")
    script = (DOCS / "assets" / "demo.js").read_text(encoding="utf-8")
    if "../engine/moonrtc.js" not in script:
        fail(errors, "demo.js does not import the compiled MoonBit engine")
    for export in ENGINE_EXPORTS:
        if "engine." + export not in script:
            fail(errors, f"demo.js never calls engine.{export}")
    for forbidden in ("crypto.subtle", "createHmac", "TextEncoder", "BigInt(0)"):
        if forbidden in script:
            fail(errors, f"demo.js appears to reimplement library logic: {forbidden}")
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    if "docs/engine/" not in ignore:
        fail(errors, ".gitignore does not exclude docs/engine/")
    moonignore = (ROOT / ".moonignore").read_text(encoding="utf-8")
    if "src/examples/" not in moonignore:
        fail(errors, ".moonignore does not exclude src/examples/")
    if not (ROOT / "src" / "examples" / "browser" / "moon.pkg").exists():
        fail(errors, "src/examples/browser/moon.pkg is missing")
    glue = (ROOT / "src" / "examples" / "browser" / "moon.pkg").read_text(encoding="utf-8")
    if 'pkgtype(kind: "foreign_library")' not in glue:
        fail(errors, "browser glue is not a foreign_library package")
    if "moontls" not in glue and "moonrtc" not in glue:
        fail(errors, "browser glue does not import the library")


def check_workflow(errors):
    path = ROOT / ".github" / "workflows" / "docs.yml"
    if not path.exists():
        fail(errors, ".github/workflows/docs.yml is missing")
        return
    text = path.read_text(encoding="utf-8")
    for needle in (
        "name: Docs",
        "ubuntu-26.04",
        "actions/configure-pages@v6",
        "actions/upload-pages-artifact@v5",
        "actions/deploy-pages@v5",
        "src/examples/browser",
        "docs/engine/moonrtc.js",
        "scripts/gen_api.py",
        "scripts/check_snippets.py",
        "scripts/check_site.py",
        "git diff --exit-code",
        "path: docs",
    ):
        if needle not in text:
            fail(errors, f"docs.yml lacks {needle!r}")
    if "gh-pages" in text:
        fail(errors, "docs.yml mentions gh-pages")


def check_readme(errors):
    path = ROOT / "README.md"
    text = path.read_text(encoding="utf-8")
    if CJK.search(text):
        fail(errors, "README.md contains CJK text")
    for needle in (
        "docs/assets/logo.svg",
        "https://moonbitstack.github.io/moonrtc/",
        "https://moonbitstack.github.io/moonrtc/guide.html",
        "https://moonbitstack.github.io/moonrtc/api.html",
        "https://mooncakes.io/docs/#/moonbitstack/moonrtc",
    ):
        if needle not in text:
            fail(errors, f"README.md lacks {needle}")
    if "What's new" in text or "Changelog" in text:
        fail(errors, "README.md looks like a changelog")


def main():
    errors = []
    check_css(errors)
    check_logo(errors)
    keys = check_i18n(errors)
    generated = {name: (DOCS / name).read_text(encoding="utf-8") for name in PAGES if (DOCS / name).exists()}
    check_pages(errors, generated, keys)
    check_markers(errors, generated)
    if "guide.html" in generated:
        check_guide(errors, generated["guide.html"])
    if "demo.html" in generated:
        check_demo(errors, generated["demo.html"])
    check_workflow(errors)
    check_readme(errors)
    if errors:
        for error in errors:
            print("check_site: " + error, file=sys.stderr)
        raise SystemExit(1)
    print("check_site: 4 pages, CSS, logo, i18n, markers, guide, demo and workflow pass")


if __name__ == "__main__":
    main()

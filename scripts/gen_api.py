"""Generate docs/api.html from the package interfaces and `///` comments.

Run from the repository root:

    python3 scripts/gen_api.py

The page is committed; the Docs workflow regenerates it and fails when the
result differs. The generator lists every public entry of every
`pkg.generated.mbti`, fills the site's version and count markers on every
page, and refuses to write a page that drops an entry or an entry that has
no documentation.
"""

import html
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
DOCS = ROOT / "docs"

PACKAGES = [
    (
        "moonrtc",
        "",
        "moonbitstack/moonrtc",
        "The Peer facade. One object ties SDP, ICE, SRTP, SCTP and "
        "DataChannels together and routes every inbound datagram by its "
        "first byte.",
    ),
    (
        "sdp",
        "sdp",
        "moonbitstack/moonrtc/sdp",
        "Session Description Protocol: parse `a=` lines, serialize canonical "
        "CRLF SDP, and build the minimal DataChannel offer and answer.",
    ),
    (
        "stun",
        "stun",
        "moonbitstack/moonrtc/stun",
        "STUN message codec with XOR addresses, HMAC-SHA1 MESSAGE-INTEGRITY "
        "and CRC32 FINGERPRINT over IPv4 and IPv6.",
    ),
    (
        "turn",
        "turn",
        "moonbitstack/moonrtc/turn",
        "TURN control messages (Allocate, Refresh, CreatePermission, Send) "
        "and RFC 8656 ChannelData framing.",
    ),
    (
        "ice",
        "ice",
        "moonbitstack/moonrtc/ice",
        "Interactive Connectivity Establishment: candidate priorities, pair "
        "ordering, connectivity checks and nomination.",
    ),
    (
        "rtp",
        "rtp",
        "moonbitstack/moonrtc/rtp",
        "RTP media packets, RTCP sender/receiver reports and feedback "
        "(PLI, NACK, BYE), plus the 48-bit sequence index tracker.",
    ),
    (
        "srtp",
        "srtp",
        "moonbitstack/moonrtc/srtp",
        "SRTP and SRTCP protection: RFC 3711 key derivation, AES-CM and "
        "AES-GCM profiles, authentication tags and replay-safe indices.",
    ),
    (
        "sctp",
        "sctp",
        "moonbitstack/moonrtc/sctp",
        "User-space SCTP: the 4-way association handshake, DATA and SACK "
        "chunks, heartbeat replies and the CRC32c packet checksum.",
    ),
    (
        "dc",
        "dc",
        "moonbitstack/moonrtc/dc",
        "WebRTC DataChannels over SCTP: DCEP OPEN and ACK messages, "
        "channel state and text or binary messages.",
    ),
    (
        "demux",
        "demux",
        "moonbitstack/moonrtc/demux",
        "RFC 7983 first-byte demultiplexing of STUN, TURN ChannelData, DTLS "
        "and RTP/RTCP on one UDP port.",
    ),
    (
        "whip",
        "whip",
        "moonbitstack/moonrtc/whip",
        "RFC 9725 WHIP and WHEP HTTP signaling: session creation, trickle "
        "ICE fragments, CORS headers and resource lifetime.",
    ),
    (
        "asgi",
        "asgi",
        "moonbitstack/moonrtc/asgi",
        "ASGI 3.0 hosting for the signaling server: HTTP, WebSocket and "
        "Lifespan in one callable app for `mooncat` or `moonapi`.",
    ),
]

TYPE_RE = re.compile(
    r"^pub(?:\((?:all|open)\))?\s+(enum|struct|suberror|trait)\s+(\w+)"
)
FN_RE = re.compile(
    r"^pub(?:\((?:all|open)\))?\s+fn\s+(?:\[[^\]]*\]\s+)?(\w+(?:::\w+)?)"
)
LET_RE = re.compile(r"^pub\s+let\s+(\w+)\s*:")
IMPL_RE = re.compile(r"^pub\s+impl\s+(.+?)\s+for\s+(\w+)")
SOURCE_DECL = re.compile(
    r"^\s*(?:pub(?:\((?:all|open)\))?\s+)?"
    r"(?:fn|enum|struct|suberror|trait|let)\s+(?:\[[^\]]*\]\s+)?(\w+(?:::\w+)?)"
)


def source_files(folder):
    if folder == "":
        paths = sorted(SRC.glob("*.mbt"))
    else:
        paths = sorted((SRC / folder).glob("*.mbt"))
    for path in paths:
        if path.name.endswith(("_test.mbt", "_wbtest.mbt")):
            continue
        yield path


def docs_of(folder):
    """Map declaration keys to prose from `///` comments.

    Keys are `name` for free functions, values and types, `Type::method` for
    methods, and `Type.member` for enum variants, error variants and struct
    fields.
    """
    out = {}
    for path in source_files(folder):
        lines = path.read_text(encoding="utf-8").splitlines()
        pending = []
        owner = None
        depth = 0
        for raw in lines:
            line = raw.strip()
            if line == "///|":
                pending = []
                continue
            if line.startswith("///"):
                text = line[3:].strip()
                if text:
                    pending.append(text)
                continue
            if not line:
                pending = []
                continue
            if line.startswith("#") or line.startswith("//"):
                continue
            if owner and depth > 0:
                if line.startswith("}"):
                    owner = None
                    depth = 0
                    pending = []
                    continue
                if line.startswith("fn ") or line.startswith("pub "):
                    pending = []
                    continue
                member = re.match(r"^(?:mut\s+)?([A-Za-z_]\w*)\b", line)
                if member:
                    key = f"{owner}.{member.group(1)}"
                    if pending and key not in out:
                        out[key] = " ".join(pending)
                pending = []
                continue
            impl_m = re.match(
                r"^\s*pub\s+impl\s+(.+?)\s+for\s+(\w+)\s+with\s+fn\s+(\w+)",
                raw,
            )
            if impl_m:
                if pending:
                    out[f"{impl_m.group(2)}::{impl_m.group(3)}"] = " ".join(
                        pending
                    )
                pending = []
                continue
            m = SOURCE_DECL.match(raw)
            if m and raw.startswith(("pub", "fn ", "enum ", "struct ", "suberror ", "trait ", "let ")):
                name = m.group(1)
                if pending:
                    out.setdefault(name, " ".join(pending))
                pending = []
                if re.search(r"\b(enum|struct|suberror|trait)\b", raw) and raw.rstrip().endswith("{"):
                    type_m = re.search(r"\b(?:enum|struct|suberror|trait)\s+(\w+)", raw)
                    if type_m:
                        owner = type_m.group(1)
                        depth = 1
                continue
            pending = []
    return out


def parse_mbti(folder):
    path = (SRC / folder / "pkg.generated.mbti") if folder else (SRC / "pkg.generated.mbti")
    lines = path.read_text(encoding="utf-8").splitlines()
    items = []
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        if not line.startswith("pub"):
            index += 1
            continue
        m = TYPE_RE.match(line)
        if m:
            kind, name = m.group(1), m.group(2)
            body = []
            if line.endswith("{"):
                index += 1
                while index < len(lines) and not lines[index].startswith("}"):
                    body.append(lines[index].strip())
                    index += 1
            public_body = kind == "trait" or line.startswith("pub(all)")
            shown = body if public_body else []
            sig = line.rstrip(" {") if shown else f"pub struct {name}"
            items.append({
                "kind": kind,
                "name": name,
                "sig": sig,
                "body": shown,
                "opaque": not public_body,
            })
            index += 1
            continue
        m = FN_RE.match(line)
        if m:
            full = m.group(1)
            if "::" in full:
                owner, method = full.split("::", 1)
                items.append({"kind": "method", "name": method, "owner": owner, "sig": line})
            else:
                items.append({"kind": "fn", "name": full, "sig": line})
            index += 1
            continue
        m = LET_RE.match(line)
        if m:
            items.append({"kind": "let", "name": m.group(1), "sig": line})
            index += 1
            continue
        m = IMPL_RE.match(line)
        if m:
            items.append({"kind": "impl", "name": m.group(1), "owner": m.group(2), "sig": line})
            index += 1
            continue
        index += 1
    return items


def prose(text):
    if not text:
        return ""
    escaped = html.escape(text, quote=False)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    return f"<p>{escaped}</p>"


def anchor(*parts):
    raw = "-".join(parts).replace("::", "-").replace(" ", "-").replace("_", "-").lower()
    return re.sub(r"[^a-z0-9-]+", "-", raw).strip("-")


def sig_block(sig):
    return f'<pre class="sig" data-lang="mbti"><code>{html.escape(sig, quote=False)}</code></pre>'


def member_list(type_name, kind, body, docs):
    if not body:
        return ""
    rows = []
    for line in body:
        line = line.strip().rstrip(",")
        if not line or line.startswith("//"):
            continue
        if kind == "trait" and line.startswith("fn "):
            method = re.match(r"fn\s+(\w+)", line)
            if method:
                name = method.group(1)
                doc = docs.get(f"{type_name}.{name}", "") or docs.get(f"{type_name}::{name}", "")
                rows.append(
                    "<li>"
                    + f'<code class="member-sig">{html.escape(line)}</code>'
                    + (f"<small>{prose(doc)}</small>" if doc else "")
                    + "</li>"
                )
            continue
        m = re.match(r"^(?:mut\s+)?(\w+)\b", line)
        if not m:
            continue
        doc = docs.get(f"{type_name}.{m.group(1)}", "")
        rows.append(
            "<li>"
            + f"<code>{html.escape(line)}</code>"
            + (f"<small>{prose(doc)}</small>" if doc else "")
            + "</li>"
        )
    if not rows:
        return ""
    return f'<ul class="members">{"".join(rows)}</ul>'


def collect(strict=True):
    missing = []
    nav_parts = []
    body_parts = []
    total = 0
    package_count = 0

    for package, folder, route, intro in PACKAGES:
        package_count += 1
        items = parse_mbti(folder)
        docs = docs_of(folder)
        types = [i for i in items if i["kind"] in ("enum", "struct", "suberror", "trait")]
        fns = [i for i in items if i["kind"] == "fn"]
        lets = [i for i in items if i["kind"] == "let"]
        impls = [i for i in items if i["kind"] == "impl"]
        methods = [i for i in items if i["kind"] == "method"]
        total += len([i for i in items if i["kind"] != "impl"])

        for item in types:
            if not docs.get(item["name"]):
                missing.append(f"{package}: {item['kind']} {item['name']}")
        for item in fns + lets:
            if not docs.get(item["name"]):
                missing.append(f"{package}: {item['kind']} {item['name']}")
        for item in methods:
            if not docs.get(f"{item['owner']}::{item['name']}") and not docs.get(f"{item['owner']}.{item['name']}"):
                missing.append(f"{package}: method {item['owner']}::{item['name']}")
        for item in types:
            if item["body"] and not item["opaque"]:
                for line in item["body"]:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    if item["kind"] == "trait" and stripped.startswith("fn "):
                        continue
                    member = re.match(r"^(?:mut\s+)?(\w+)\b", stripped)
                    if member and not docs.get(f"{item['name']}.{member.group(1)}"):
                        missing.append(f"{package}: member {item['name']}.{member.group(1)}")

        pkg_anchor = anchor(package, "top")
        nav_parts.append(
            f'<li class="nav-pkg-item"><a href="#{pkg_anchor}">'
            f'<span class="nav-pkg">{package}</span>'
            f'<span class="nav-route">{route.removeprefix("moonbitstack/moonrtc/")}</span></a>'
            f'<ol class="sub">'
        )
        for item in sorted(types, key=lambda x: x["name"].lower()):
            kind_label = {"suberror": "error"}.get(item["kind"], item["kind"])
            nav_parts.append(
                f'<li><a href="#{anchor(package, item["name"])}">'
                f'<span class="nav-kind">{kind_label}</span>{item["name"]}</a></li>'
            )
        for item in sorted(fns + lets, key=lambda x: x["name"].lower()):
            kind_label = "fn" if item["kind"] == "fn" else "let"
            nav_parts.append(
                f'<li><a href="#{anchor(package, item["name"])}">'
                f'<span class="nav-kind">{kind_label}</span>{item["name"]}</a></li>'
            )
        nav_parts.append("</ol></li>")

        body_parts.append(f'<section class="api-package" id="{pkg_anchor}" data-package="{package}">')
        body_parts.append(
            f'<header class="package-head">'
            f'<span class="eyebrow">Package {package_count:02d} / {len(PACKAGES):02d}</span>'
            f'<h2 id="{anchor(package, "title")}">{package}</h2>'
            f'<p class="route"><code>{html.escape(route)}</code></p>'
            f'<p class="package-intro">{prose(intro)[3:-4]}</p>'
            f'<p class="package-meta">{len(types)} types · {len(methods)} methods · {len(fns) + len(lets)} functions and values</p>'
            f"</header>"
        )
        if not items:
            body_parts.append('<p class="empty-package">No public items in this package.</p></section>')
            continue

        for item in sorted(types, key=lambda x: (x["kind"] == "trait", x["name"].lower())):
            name = item["name"]
            item_id = anchor(package, name)
            kind_label = {"suberror": "error"}.get(item["kind"], item["kind"])
            body_parts.append(f'<article class="api-entry api-type" id="{item_id}" data-search="{html.escape(package + " " + name + " " + kind_label)}">')
            body_parts.append(
                f'<h3><span class="badge badge-{kind_label}">{kind_label}</span>'
                f'<span class="entry-name">{name}</span>'
                f'<a class="anchor-link" href="#{item_id}" aria-label="Link to {name}">#</a></h3>'
            )
            body_parts.append(prose(docs.get(name, "")))
            if item["opaque"]:
                body_parts.append(
                    sig_block(item["sig"])
                    + '<p class="opaque-note">Fields are private. Construct values through the methods below.</p>'
                )
            else:
                body_parts.append(sig_block(item["sig"] + " {"))
                members = member_list(name, item["kind"], item["body"], docs)
                if members:
                    body_parts.append(members)
            own_methods = sorted(
                [m for m in methods if m["owner"] == name], key=lambda x: x["name"].lower()
            )
            if own_methods:
                body_parts.append('<div class="method-list">')
                for method in own_methods:
                    mid = anchor(package, name, method["name"])
                    doc_key = f"{name}::{method['name']}"
                    body_parts.append(
                        f'<div class="method-entry" id="{mid}" data-search="{html.escape(package + " " + name + "::" + method["name"])}">'
                    )
                    body_parts.append(
                        f'<h4><code>{name}::{html.escape(method["name"])}</code>'
                        f'<a class="anchor-link" href="#{mid}" aria-label="Link to {name}::{method["name"]}">#</a></h4>'
                    )
                    body_parts.append(prose(docs.get(doc_key, "")))
                    body_parts.append(sig_block(method["sig"]))
                    body_parts.append("</div>")
                body_parts.append("</div>")
            own_impls = sorted({i["name"] for i in impls if i["owner"] == name})
            if own_impls:
                body_parts.append(prose("Implements " + ", ".join(f"`{n}`" for n in own_impls) + "."))
            body_parts.append("</article>")

        if fns or lets:
            body_parts.append('<h3 class="group-title">Functions and values</h3>')
            for item in sorted(fns + lets, key=lambda x: x["name"].lower()):
                name = item["name"]
                item_id = anchor(package, name)
                kind_label = "fn" if item["kind"] == "fn" else "let"
                body_parts.append(
                    f'<article class="api-entry api-{kind_label}" id="{item_id}" '
                    f'data-search="{html.escape(package + " " + name + " " + kind_label)}">'
                )
                body_parts.append(
                    f'<h4><span class="badge badge-{kind_label}">{kind_label}</span>'
                    f'<span class="entry-name">{name}</span>'
                    f'<a class="anchor-link" href="#{item_id}" aria-label="Link to {name}">#</a></h4>'
                )
                body_parts.append(prose(docs.get(name, "")))
                body_parts.append(sig_block(item["sig"]))
                body_parts.append("</article>")

        body_parts.append("</section>")

        # Every public line in the interface must leave a trace on the page.
        mbti_path = (SRC / folder / "pkg.generated.mbti") if folder else SRC / "pkg.generated.mbti"
        page_so_far = "\n".join(body_parts)
        for raw in mbti_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line.startswith("pub"):
                continue
            m = TYPE_RE.match(line)
            if m:
                if f'id="{anchor(package, m.group(2))}"' not in page_so_far:
                    missing.append(f"{package}: entry dropped from page: {line}")
                continue
            m = FN_RE.match(line)
            if m:
                full = m.group(1)
                if "::" in full:
                    owner, method = full.split("::", 1)
                    if f'id="{anchor(package, owner, method)}"' not in page_so_far:
                        missing.append(f"{package}: method dropped from page: {line}")
                elif f'id="{anchor(package, full)}"' not in page_so_far:
                    missing.append(f"{package}: function dropped from page: {line}")
                continue
            m = LET_RE.match(line)
            if m and f'id="{anchor(package, m.group(1))}"' not in page_so_far:
                missing.append(f"{package}: value dropped from page: {line}")
            m = IMPL_RE.match(line)
            if m and f'id="{anchor(package, m.group(2))}"' not in page_so_far:
                missing.append(f"{package}: impl owner missing from page: {line}")

    return missing, nav_parts, body_parts, package_count, total


def fill_markers(text, numbers):
    for key, value in numbers.items():
        text = re.sub(
            rf"(<!--\s*{key}\s*-->).*?(<!--\s*/\s*{key}\s*-->)",
            lambda m, v=value: m.group(1) + v + m.group(2),
            text,
            flags=re.S,
        )
    return text


def count_tests():
    total = 0
    for path in SRC.rglob("*.mbt"):
        text = path.read_text(encoding="utf-8")
        total += len(re.findall(r'^(?:async )?test "', text, re.M))
    return total


def main():
    missing, nav_parts, body_parts, package_count, total = collect()
    if missing:
        print("gen_api: missing documentation or page entries:", file=sys.stderr)
        for item in missing:
            print("  " + item, file=sys.stderr)
        raise SystemExit(1)

    version = re.search(
        r'^version\s*=\s*"([^"]+)"', (ROOT / "moon.mod").read_text(encoding="utf-8"), re.M
    ).group(1)
    numbers = {
        "version": version,
        "packages": str(package_count),
        "items": str(total),
        "targets": "4",
        "tests": str(count_tests()),
    }
    template = (ROOT / "scripts" / "templates" / "api.html").read_text(encoding="utf-8")
    page = (
        template.replace("<!-- nav -->", "\n".join(nav_parts))
        .replace("<!-- body -->", "\n".join(body_parts))
    )
    page = fill_markers(page, numbers)
    out = DOCS / "api.html"
    out.write_text(page, encoding="utf-8", newline="\n")

    for name in ("index.html", "guide.html", "demo.html"):
        path = DOCS / name
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        filled = fill_markers(text, numbers)
        if filled != text:
            path.write_text(filled, encoding="utf-8", newline="\n")
    print(f"docs: {package_count} packages, {total} public items, {count_tests()} tests, version {version}")


if __name__ == "__main__":
    main()

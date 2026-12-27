#!/usr/bin/env python3
"""Check repository-local Markdown links without fetching external URLs."""

import html
import re
import sys
import unicodedata
from collections import defaultdict
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING = re.compile(r"^ {0,3}#{1,6}[ \t]+(.+)")
CODE = re.compile(r"(?<!`)(`+)(?!`)(.*?)\1(?!`)")
# Inline links/images and reference definitions. Preserve balanced parentheses
# in file names and ignore optional link titles.
LINK = re.compile(
    r"(?<!\\)(?:\]\(\s*|^ {0,3}\[[^\]]+\]:\s*)"
    r"(?:<([^>]+)>|((?:\\.|[^\s()\\]|\([^()\s]*\))+))"
)
HTML_LINK = re.compile(r"""<(?:a|img)\b[^>]*?\b(?:href|src)\s*=\s*["']([^"']+)["']""", re.I)
HTML_ID = re.compile(r"""<\w+\b[^>]*?\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.I)
# Ignore descriptors (e.g. 2x or 760w) and keep commas inside data URLs.
SRCSET_URL = re.compile(r"(?:^|,)\s*(data:\S*[^,\s]|[^,\s]+)[^,]*", re.I)


class PictureSources(HTMLParser):
    def __init__(self, links):
        super().__init__()
        self.links = links
        self.in_picture = False

    def handle_starttag(self, tag, attrs):
        if tag == "picture":
            self.in_picture = True
        elif tag == "source" and self.in_picture:
            srcset = dict(attrs).get("srcset") or ""
            for url in SRCSET_URL.findall(srcset):
                self.links.append((self.getpos()[0], url))

    def handle_endtag(self, tag):
        if tag == "picture":
            self.in_picture = False


def slug(title):
    """GitHub preserves separate spaces as hyphens and keeps literal _ and -."""
    title = re.sub(r"<[^>]+>", "", title)
    title = re.sub(r"!?\[([^]]*)\]\([^)]*\)", r"\1", title)
    title = re.sub(r"(?<!\w)_{1,2}([^_]+)_{1,2}(?!\w)", r"\1", title)
    title = html.unescape(CODE.sub(r"\2", title)).strip().lower()
    return "".join(
        "-" if c == " " else c for c in title
        if c in " -" or unicodedata.category(c)[0] in "LMN" or unicodedata.category(c) == "Pc"
    )


def parse(path):
    text = path.read_text(encoding="utf-8")
    text = re.sub(r"<!--.*?-->", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)
    anchors, links = set(), []
    sources = PictureSources(links)
    fence = previous = ""
    for number, line in enumerate(text.splitlines(), 1):
        if number > 1:
            sources.feed("\n")
        line = re.sub(r"^(?: {0,3}> ?)+", "", line)
        if fence:
            if re.fullmatch(r" {0,3}" + fence[0] + "{" + str(len(fence)) + r",}\s*", line):
                fence = ""
            continue
        if match := FENCE.match(line):
            fence = match[1]
            previous = ""
            continue
        if line.startswith(("    ", "\t")) and not sources.in_picture:
            previous = ""
            continue

        title = ""
        if match := HEADING.match(line):
            title = re.sub(r"\s+#+\s*$", "", match[1])
        elif previous and re.fullmatch(r" {0,3}(?:=+|-+)\s*", line):
            title = previous
        previous = "" if title else line.strip()
        if title:
            base = candidate = slug(title)
            index = 0
            while candidate in anchors:
                index += 1
                candidate = f"{base}-{index}"
            anchors.add(candidate)

        line = CODE.sub("", line)
        sources.feed(line)
        anchors.update(HTML_ID.findall(line))
        for match in LINK.finditer(line):
            links.append((number, match[1] or match[2]))
        for target in HTML_LINK.findall(line):
            links.append((number, target))
    sources.close()
    return anchors, links


def check(root):
    pages = {
        path: parse(path) for path in sorted(root.rglob("*.md"))
        if ".git" not in path.parts and path.resolve().is_relative_to(root)
    }
    broken = defaultdict(list)
    for page, (_, links) in pages.items():
        for number, raw in links:
            url = urlsplit(html.unescape(re.sub(r"\\([()])", r"\1", raw)))
            if url.scheme or url.netloc:
                continue
            name, anchor = unquote(url.path), unquote(url.fragment)
            base = root if name.startswith("/") else page.parent
            target = (base / name.lstrip("/")).resolve() if name else page
            location = f"{page.relative_to(root)}:{number}"
            if not target.is_relative_to(root) or not target.exists():
                broken[f"missing path {raw}"].append(location)
                continue
            if anchor:
                if target.is_dir():
                    target /= "README.md"
                if target not in pages or anchor not in pages[target][0]:
                    broken[f"missing anchor {target.relative_to(root)}#{anchor}"].append(location)
    for error, locations in sorted(broken.items()):
        print(f"{error} ({', '.join(locations)})", file=sys.stderr)
    print(f"Checked {len(pages)} Markdown files, {len(broken)} broken targets.")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(check(ROOT))

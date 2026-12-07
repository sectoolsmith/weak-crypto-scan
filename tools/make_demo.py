#!/usr/bin/env python3
"""Build assets/demo.svg, the picture at the top of the README, from real scanner output.

    python3 tools/make_demo.py            # writes assets/demo.svg
    python3 tools/make_demo.py OUT.svg    # writes somewhere else, to look at it first

What it does:

  1. copies the files of demo/legacy-app, without its README, to a temporary folder and commits them to a
     git repository of their own, with a fixed author, date and message. The commit id in the picture is
     then the same on every machine, and it changes only when the demo's code changes;
  2. clones that repository, which is how a developer would have it on disk, and puts a copy of the
     scanner next to the clone;
  3. runs the two commands that the picture shows, in that folder;
  4. draws what they printed as a terminal window.

The project gets a repository of its own only to keep the paths short enough for the picture. Nothing in
the picture is invented or reordered. The output is cut in two places, each marked with an ellipsis: the
folder of the output file, and the list of rules without hits, of which one line is kept.

It needs bash, git, grep, cut and column, so it runs on Linux and macOS. Run it when the demo project or
the scanner's summary changes. The tests do not need it.

Fonts: the picture names a font stack and embeds nothing. Every named family is under the SIL Open Font
License 1.1 (JetBrains Mono: github.com/JetBrains/JetBrainsMono; IBM Plex Mono: github.com/IBM/plex;
Source Code Pro: github.com/adobe-fonts/source-code-pro). ui-monospace and monospace are CSS keywords.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo", "legacy-app")
SCANNER = os.path.join(ROOT, "skills", "weak-crypto-scan", "scripts", "scan_weak_crypto.py")
OUT_SVG = os.path.join(ROOT, "assets", "demo.svg")

CMD1 = "python3 scan_weak_crypto.py legacy-app --out hits.tsv"
CMD2 = "grep -w weak hits.tsv | cut -f2,4- | column -ts $'\\t'"
BAR_TEXT = "demo/legacy-app, a small project that is vulnerable on purpose"

# The scratch commit. Fixed values give the same commit id everywhere; noon UTC keeps the date the same
# in every time zone a maintainer is likely to be in.
COMMIT_ENV = {
    "GIT_AUTHOR_NAME": "demo", "GIT_AUTHOR_EMAIL": "demo@example.invalid",
    "GIT_COMMITTER_NAME": "demo", "GIT_COMMITTER_EMAIL": "demo@example.invalid",
    "GIT_AUTHOR_DATE": "2026-12-06T12:00:00+00:00", "GIT_COMMITTER_DATE": "2026-12-06T12:00:00+00:00",
    # no settings from this machine: no signing, no templates, no line-ending conversion
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
}
COMMIT_MESSAGE = "legacy-app: the demo project"

MAX_COLS = 102
FONT_PX = 13
CHAR_W = FONT_PX * 0.62           # a little more than the widest common monospace advance
LINE_H = 19
PAD_X = 24
BAR_H = 34
PAD_TOP = 24
PAD_BOTTOM = 16
ELLIPSIS = "…"


def run(argv, cwd, env=None):
    r = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit("command failed (%d): %s\n%s" % (r.returncode, " ".join(argv), r.stderr))
    return r.stdout


def shell(cmd, cwd, env):
    """Run one of the commands of the picture exactly as it is shown. Returns its output lines."""
    return run(["bash", "-c", cmd], cwd, env).rstrip("\n").split("\n")


def prepare(work):
    """work/legacy-app becomes a clone of a scratch repository that holds the demo project."""
    env = dict(os.environ, **COMMIT_ENV)
    origin = os.path.join(work, "origin", "legacy-app")
    shutil.copytree(DEMO, origin, ignore=shutil.ignore_patterns(".DS_Store", "*.tsv", "__pycache__", "*.md"))
    run(["git", "init", "-q"], origin, env)
    run(["git", "symbolic-ref", "HEAD", "refs/heads/main"], origin, env)
    run(["git", "add", "-A"], origin, env)
    run(["git", "commit", "-q", "-m", COMMIT_MESSAGE], origin, env)
    run(["git", "clone", "-q", origin, os.path.join(work, "legacy-app")], work, env)
    shutil.copy(SCANNER, os.path.join(work, "scan_weak_crypto.py"))
    return env


def cut_at_word(text, limit):
    """Longest prefix of text that ends at a word boundary and is at most limit characters."""
    if len(text) <= limit:
        return text
    head = text[:limit]
    return head[: head.rfind(" ")].rstrip(" ,")


def main():
    out_svg = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else OUT_SVG
    work = tempfile.mkdtemp(prefix="weak-crypto-demo-")
    try:
        env = prepare(work)
        out1 = shell(CMD1, work, env)
        out2 = shell(CMD2, work, env)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    lines = []           # each line: list of (text, css class)
    lines.append([("$ ", "p"), (CMD1, "c")])
    in_no_hits = False
    for raw in out1:
        if in_no_hits:
            if raw.startswith("  "):
                continue                      # the rest of the "no hits" list
            in_no_hits = False
        if raw.startswith("targets:") and "output:" in raw:
            head, path = raw.split("output:", 1)
            lines.append([(head + "output: ", ""), (ELLIPSIS + "/", "d"), (os.path.basename(path.strip()), "")])
        elif raw.startswith("no hits from"):
            lines.append([(cut_at_word(raw, MAX_COLS - 2) + ", ", ""), (ELLIPSIS, "d")])
            in_no_hits = True
        else:
            lines.append([(raw, "")])
    lines.append([("", "")])
    lines.append([("$ ", "p"), (CMD2, "c")])
    lines.extend([(raw, "")] for raw in out2)

    widest = max(sum(len(t) for t, _ in ln) for ln in lines)
    if widest > MAX_COLS:
        sys.exit("a line is wider than the picture (%d columns, room for %d): shorten the code line in the "
                 "demo project, do not cut it here" % (widest, MAX_COLS))

    # the description for screen readers is built from the same output, so it cannot drift from the picture
    text1 = "\n".join(out1)
    hits = re.search(r"raw hits: (\d+)", text1).group(1)
    table = text1.split("\nrule ", 1)[1].split("\nno hits from", 1)[0].split("\n")[1:]
    rules = [row.split()[0] for row in table if row.strip()]
    title = "weak-crypto-scan: the scanner on the demo project"
    desc = ("Terminal output. scan_weak_crypto.py reads the default branch of a small demo project that is "
            "vulnerable on purpose and reports %s raw hits from %d rules: %s. A second command lists the %d lines "
            "that rules of the kind 'weak' matched, each with its rule, file, line number and code. Values that "
            "look like secrets are shown as <redacted:N>."
            % (hits, len(rules), ", ".join(rules), len(out2)))

    width = int(round(PAD_X * 2 + MAX_COLS * CHAR_W))
    height = BAR_H + PAD_TOP + LINE_H * len(lines) + PAD_BOTTOM - (LINE_H - FONT_PX)

    o = []
    o.append('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" role="img" '
             'aria-labelledby="demo-title demo-desc">' % (width, height, width, height))
    o.append('<title id="demo-title">%s</title>' % escape(title))
    o.append('<desc id="demo-desc">%s</desc>' % escape(desc))
    o.append('<style>')
    o.append('.t{font-family:ui-monospace,"JetBrains Mono","IBM Plex Mono","Source Code Pro",monospace;'
             'font-size:%dpx;fill:#c9d1d9;white-space:pre}' % FONT_PX)
    o.append('.p{fill:#3fb950}.c{fill:#f0f6fc;font-weight:600}.d{fill:#8b949e}.b{fill:#8b949e;font-size:12px}')
    o.append('</style>')
    o.append('<rect x="0.5" y="0.5" width="%d" height="%d" rx="10" fill="#0d1117" stroke="#30363d"/>'
             % (width - 1, height - 1))
    o.append('<path d="M0.5 %d V10.5 a10 10 0 0 1 10 -10 H%d a10 10 0 0 1 10 10 V%d Z" fill="#161b22" stroke="#30363d"/>'
             % (BAR_H, width - 10.5, BAR_H))
    for i, colour in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        o.append('<circle cx="%d" cy="%d" r="6" fill="%s"/>' % (PAD_X - 2 + i * 20, BAR_H // 2, colour))
    o.append('<text class="t b" x="%d" y="%d" text-anchor="middle">%s</text>'
             % (width // 2, BAR_H // 2 + 4, escape(BAR_TEXT)))

    y = BAR_H + PAD_TOP
    for ln in lines:
        spans = ['<tspan%s>%s</tspan>' % (' class="%s"' % cls if cls else "", escape(text)) for text, cls in ln if text]
        if spans:
            o.append('<text class="t" x="%d" y="%d" xml:space="preserve">%s</text>' % (PAD_X, y, "".join(spans)))
        y += LINE_H
    o.append('</svg>')

    os.makedirs(os.path.dirname(out_svg), exist_ok=True)
    with open(out_svg, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(o) + "\n")
    print("%s: %d lines, widest %d columns, %dx%d" % (out_svg, len(lines), widest, width, height))
    for ln in lines:
        print("  | " + "".join(t for t, _ in ln))


if __name__ == "__main__":
    main()

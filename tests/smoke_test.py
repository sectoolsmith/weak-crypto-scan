#!/usr/bin/env python3
"""End-to-end checks of the scanner's command line, run on the demo project and on the sample projects under evals/.

    python tests/smoke_test.py                    # everything
    python tests/smoke_test.py --scanner COPY.py  # test a modified copy of the scanner

Needs Python 3.9+ and git. Most git checks also need bash, because the sample repositories are built by the
place-files.sh scripts of evals/multi-repo-branches and evals/shared-library-pin; without bash those checks are
skipped and the script says so.

The demo and the sample projects are deliberately vulnerable, and every "secret" in them is made up.
"""
from __future__ import annotations

import argparse
import errno
import html
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "weak-crypto-scan")
EVALS = os.path.join(ROOT, "evals")
DEMO = os.path.join(ROOT, "demo", "legacy-app")
PROBLEMS = []

# (sample project, [(rule, path) that must be reported], [made-up secrets that must never reach the output])
PLAIN_SAMPLES = [
    (os.path.join("node-service-audit", "files", "shop-api"),
     [("HASH_MD5", "src/auth/password.js"), ("MATH_RANDOM", "src/auth/otp.js"), ("HASH_MD5", "src/auth/otp.js"),
      ("JWT_DECODE", "src/auth/token.js"), ("SECRET_DEFAULT", "src/config.js"), ("KEY_ASSIGN", "src/utils/crypto.js"),
      ("STATIC_IV", "src/utils/crypto.js"), ("TLS_OFF", "src/services/mailer.js"), ("SIG_COMPARE", "src/payments/webhook.js"),
      ("MD5_CALL", "src/payments/gateway.js"), ("CSPRNG_GOOD", "src/services/partner-keys.js")],
     ["k3y-F0r", "dev-only-jwt"]),
    (os.path.join("md5-sha1-quick-question", "files", "inventory-service"),
     [("JAVA_DOTNET_CRYPTO", "src/main/java/com/example/inventory/security/PasswordService.java"),
      ("JAVA_DOTNET_CRYPTO", "src/main/java/com/example/inventory/downloads/DownloadLinkSigner.java"),
      ("SIG_COMPARE", "src/main/java/com/example/inventory/downloads/DownloadLinkSigner.java"),
      ("SECRET_DEFAULT", "src/main/java/com/example/inventory/downloads/DownloadLinkSigner.java"),
      ("SIG_ALG_WEAK", "src/main/java/com/example/inventory/integration/SupplierFeedClient.java"),
      ("JAVA_DOTNET_CRYPTO", "src/main/java/com/example/inventory/web/ETagFilter.java"),
      ("JAVA_DOTNET_CRYPTO", "src/main/java/com/example/inventory/exports/ExportDeduplicator.java")],
     ["dl-sign"]),
]
# demo/legacy-app is the project in the picture at the top of the README. These are all of its hits: (rule, path, line).
DEMO_ROWS = [
    ("HASH_MD5", "src/accounts.js", 7), ("HASH_OTHER", "src/accounts.js", 7),
    ("HASH_SHA1", "src/accounts.js", 12), ("HASH_OTHER", "src/accounts.js", 12),
    ("MATH_RANDOM", "src/accounts.js", 17),
    ("SECRET_DEFAULT", "src/config.js", 4), ("HARD_KEY", "src/config.js", 7),
    ("TLS_OFF", "src/http.js", 6),
    ("RSA", "src/keys.js", 6), ("KEY_SIZE", "src/keys.js", 6), ("RSA", "src/keys.js", 9), ("RSA", "src/keys.js", 10),
    ("JWT_SIGN", "src/session.js", 7), ("JWT_DECODE", "src/session.js", 13),
    ("CIPHER_NOIV", "src/vault.js", 10), ("CIPHER_ALGO", "src/vault.js", 10), ("ECB", "src/vault.js", 10),
    ("PRIVKEY", "tls/server.key", 1),
]
DEMO_SECRETS = ["EXAMPLE-vault-key", "EXAMPLE-session-secret"]
GIT_SECRETS = ["gw-hmac", "billing-dev-secret"]
REPOS = ("billing-api", "gateway", "notifications")


def check(ok, what, detail=""):
    print("%-4s %s%s" % ("ok" if ok else "FAIL", what, "" if ok or not detail else "\n       " + str(detail)[:600]))
    if not ok:
        PROBLEMS.append(what)
    return ok


def read(path):
    with open(path, encoding="utf8") as fh:
        return fh.read()


def git(cwd, *args):
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", LC_ALL="C")
    return subprocess.run(["git", "-C", cwd] + list(args), capture_output=True, text=True, env=env).stdout


class Scanner:
    def __init__(self, path, tmp):
        self.path, self.tmp, self.n = path, tmp, 0

    def run(self, *args, strict=False):
        """Run the scanner. Returns (exit code, stdout, stderr).

        It runs inside the temporary folder: a scan without --out writes weak-crypto-findings.tsv to the
        current folder, and that must not land in the repository the test was started from.
        strict=True makes Python report every warning as an error, so a file or a process left open shows.
        A scanner that does not come back within ten minutes ends the test with an error.
        """
        python = [sys.executable] + (["-W", "error"] if strict else [])
        r = subprocess.run(python + [self.path] + list(args), capture_output=True, text=True,
                           encoding="utf8", errors="replace", cwd=self.tmp, timeout=600)
        return r.returncode, r.stdout, r.stderr

    def scan(self, *args, strict=False):
        """Scan into a fresh TSV. Returns (exit code, summary text, rows, path of the TSV, raw text of the TSV)."""
        self.n += 1
        out = os.path.join(self.tmp, "scan-%02d.tsv" % self.n)
        code, stdout, stderr = self.run(*(list(args) + ["--out", out]), strict=strict)
        text = read(out) if os.path.isfile(out) else ""
        rows = [tuple(line.split("\t")) for line in text.split("\n")[1:] if line]
        return code, stdout + stderr, rows, out, text


def pairs(rows, repo=None):
    return {(r[1], r[3]) for r in rows if repo is None or r[0] == repo}


def find_bash():
    """bash, and on Windows the one that ships with Git rather than the WSL launcher in System32."""
    if os.name == "nt":
        for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"), os.environ.get("LocalAppData")):
            for rel in (("Git", "bin", "bash.exe"), ("Programs", "Git", "bin", "bash.exe")):
                cand = os.path.join(base or "", *rel)
                if base and os.path.isfile(cand):
                    return cand
    return shutil.which("bash")


# ---------------------------------------------------------------------------
def check_metadata(sc):
    """Versions agree, every rule is documented, the skill's front matter is within the published limits."""
    version = re.search(r'^VERSION = "([^"]+)"', read(sc.path), re.M).group(1)
    skill_md = read(os.path.join(SKILL, "SKILL.md"))
    front = skill_md.split("---")[1] if skill_md.startswith("---") else ""
    check(sc.run("--version")[1].strip() == version, "--version prints %s" % version)
    check(re.search(r'^\s*version:\s*"?%s"?\s*$' % re.escape(version), front, re.M) is not None,
          "SKILL.md metadata.version is %s" % version)
    plugin = json.loads(read(os.path.join(ROOT, ".claude-plugin", "plugin.json")))
    market = json.loads(read(os.path.join(ROOT, ".claude-plugin", "marketplace.json")))
    check(plugin.get("version") == version, "plugin.json version is %s" % version)
    check(plugin.get("name") == "weak-crypto-scan" and [p.get("name") for p in market.get("plugins", [])] == ["weak-crypto-scan"],
          "plugin and marketplace manifests name the plugin weak-crypto-scan")

    name = re.search(r"^name:\s*(\S+)\s*$", front, re.M)
    desc = re.search(r"^description:\s*(.+)$", front, re.M)
    check(name is not None and name.group(1) == os.path.basename(SKILL), "SKILL.md name equals its folder name")
    check(desc is not None and len(desc.group(1)) <= 1024 and not re.search(r"[<>]", desc.group(1)),
          "SKILL.md description is at most 1024 characters and has no angle brackets")
    check(len(skill_md.split("\n")) <= 500, "SKILL.md is at most 500 lines")

    code, out, _ = sc.run("--list-rules")
    rules = [line.split()[0] for line in out.split("\n") if re.match(r"[A-Z][A-Z0-9_]+\s+(weak|review|inventory|good)\s", line)]
    check(code == 0 and len(rules) > 40, "--list-rules lists the rule pack (%d names)" % len(rules))
    for label, path in (("references/triage.md", os.path.join(SKILL, "references", "triage.md")),
                        ("README.md", os.path.join(ROOT, "README.md"))):
        text = read(path) if os.path.isfile(path) else ""
        missing = [r for r in rules if "`%s`" % r not in text]
        check(not missing, "%s names every rule" % label, "missing: " + ", ".join(missing))
    for rel in re.findall(r"`((?:scripts|references)/[\w./-]+)`", skill_md):
        check(os.path.isfile(os.path.join(SKILL, rel)), "SKILL.md points at an existing file: %s" % rel)


def check_plain_folders(sc):
    """Folders that are not git repositories: both engines agree, expected rules fire, made-up secrets stay masked."""
    for rel, expect, secrets in PLAIN_SAMPLES:
        name = os.path.basename(rel)
        folder = os.path.join(sc.tmp, "plain", name)
        shutil.copytree(os.path.join(EVALS, rel), folder)
        code, summary, rows, _, text = sc.scan(folder)
        check(code == 0 and "1 scanned, 0 skipped, 0 failed" in summary and "(plain folder)" in summary,
              "%s: scanned as a plain folder" % name, summary)
        missing = sorted(set(expect) - pairs(rows))
        check(not missing, "%s: the expected rules fire (%d hits)" % (name, len(rows)), "missing: %s" % missing)
        leaked = [s for s in secrets if s in text or s in summary]
        check(not leaked, "%s: made-up secrets are masked" % name, "leaked: %s" % leaked)
        _, _, _, _, raw = sc.scan(folder, "--no-redact")
        check(all(s in raw for s in secrets), "%s: --no-redact shows the lines as they are" % name)
        code2, _, rows2, _, _ = sc.scan(folder, "--engine", "python")
        check(code2 == 0 and sorted(rows2) == sorted(rows), "%s: the built-in engine gives the same rows" % name)

    folder = os.path.join(sc.tmp, "plain", "shop-api")
    code, out, err = sc.run(folder, "--out", "-", "--rules", "JWT_*,TLS_OFF")
    lines = out.split("\n")
    rules = {line.split("\t")[1] for line in lines[1:] if line}
    check(code == 0 and lines[0].split("\t") == ["repo", "rule", "kind", "path", "line", "text"] and "raw hits" in err,
          "--out - writes the hits to stdout and the summary to stderr")
    check(rules and all(r.startswith("JWT_") or r == "TLS_OFF" for r in rules), "--rules keeps only the named rules", sorted(rules))
    check(sc.run(folder, "--rules", "NO_SUCH_RULE")[0] == 1, "an unknown rule name is an error")
    check(sc.run(os.path.join(sc.tmp, "does-not-exist"))[0] == 1, "a missing path is an error (exit code 1)")


def picture_lines():
    """The text lines of assets/demo.svg, the picture at the top of the README."""
    svg = read(os.path.join(ROOT, "assets", "demo.svg"))
    return [html.unescape(re.sub(r"<[^>]+>", "", body)) for body in re.findall(r'<text class="t" [^>]*>(.*?)</text>', svg)]


def check_demo(sc):
    """demo/legacy-app gives exactly the hits that its README and the picture in the main README show."""
    folder = os.path.join(sc.tmp, "plain", "legacy-app")
    shutil.copytree(DEMO, folder)
    code, summary, rows, _, text = sc.scan(folder)
    got = sorted((r[1], r[3], int(r[4])) for r in rows)
    check(code == 0 and got == sorted(DEMO_ROWS), "legacy-app: the demo gives exactly the expected hits (%d)" % len(rows),
          "not expected: %s   missing: %s   After a deliberate change, update DEMO_ROWS and demo/legacy-app/README.md."
          % (sorted(set(got) - set(DEMO_ROWS)), sorted(set(DEMO_ROWS) - set(got))))
    leaked = [s for s in DEMO_SECRETS if s in text or s in summary]
    check(not leaked, "legacy-app: made-up secrets are masked", "leaked: %s" % leaked)
    code2, _, rows2, _, _ = sc.scan(folder, "--engine", "python")
    check(code2 == 0 and sorted(rows2) == sorted(rows), "legacy-app: the built-in engine gives the same rows")
    claim = "%d raw hits from %d rules" % (len(rows), len({r[1] for r in rows}))
    check(claim in read(os.path.join(DEMO, "README.md")) and claim in read(os.path.join(ROOT, "README.md")),
          "legacy-app: both READMEs state the same numbers (%s)" % claim)

    # The picture is real output, and it has to stay that way: every number and every line it shows must
    # be what the scanner reports now. tools/make_demo.py rebuilds it.
    pic = picture_lines()
    stale = []
    if not any("raw hits: %d " % len(rows) in line for line in pic):
        stale.append("the number of raw hits")
    per_rule = {}
    for r in rows:
        per_rule[(r[1], r[2])] = per_rule.get((r[1], r[2]), 0) + 1
    for (rule, kind), n in sorted(per_rule.items()):
        if not any(re.match(r"%s\s+%s\s+%d\s+1$" % (re.escape(rule), kind, n), line) for line in pic):
            stale.append("the table row of %s" % rule)
    for r in rows:
        shown = r"\s+".join(re.escape(part) for part in (r[1], r[3], r[4], r[5])) + "$"
        if r[2] == "weak" and not any(re.match(shown, line) for line in pic):
            stale.append("the line %s %s:%s" % (r[1], r[3], r[4]))
    kinds = ("weak", "review", "inventory", "good")
    table = [line for line in pic if re.match(r"[A-Z][A-Z0-9_]+\s+(%s)\s+\d+\s+\d+$" % "|".join(kinds), line)]
    listed = [line for line in pic if re.match(r"[A-Z][A-Z0-9_]+\s+\S+\s+\d+\s+\S", line) and line.split()[1] not in kinds]
    if len(table) != len(per_rule):
        stale.append("the number of table rows")
    if len(listed) != sum(1 for r in rows if r[2] == "weak"):
        stale.append("the number of listed lines")
    check(not stale, "legacy-app: the picture in the README shows this output and nothing more",
          "out of date: %s. Rebuild it with tools/make_demo.py." % ", ".join(stale))


def piped(sc, text, *args):
    """Run the scanner with text on standard input."""
    return subprocess.run([sys.executable, sc.path] + list(args), input=text, capture_output=True, text=True,
                          encoding="utf8", errors="replace", cwd=sc.tmp, timeout=600)


def check_mask(sc):
    """--mask shows a whole file with its secret values masked, for reading a file that holds some."""
    shop = os.path.join(sc.tmp, "plain", "shop-api")
    config, cipher = os.path.join(shop, "src", "config.js"), os.path.join(shop, "src", "utils", "crypto.js")
    code, out, err = sc.run("--mask", config, cipher)
    leaked = [s for s in ("k3y-F0r", "dev-only-jwt") if s in out + err]
    check(code == 0 and "<redacted:" in out and not leaked, "--mask shows files with the made-up secrets masked",
          "leaked: %s" % leaked)
    check("createCipheriv('aes-256-cbc'" in out and "process.env.JWT_SECRET" in out and out.count("==> ") == 2
          and "\n     1  " in out and "masked" in err,
          "--mask keeps the code readable: names, calls and line numbers stay", out[:400])
    r = piped(sc, read(config), "--mask")
    check(r.returncode == 0 and "dev-only-jwt" not in r.stdout and "process.env.JWT_SECRET" in r.stdout,
          "--mask reads standard input when no file is named", r.stderr)
    check(sc.run("--mask", os.path.join(sc.tmp, "does-not-exist.js"))[0] == 1, "--mask on a missing file is an error")


def state(services, names=REPOS):
    """Everything that would change if a clone were disturbed."""
    out = []
    for name in names:
        d = os.path.join(services, name)
        out.append((name, git(d, "symbolic-ref", "-q", "--short", "HEAD").strip(), git(d, "rev-parse", "HEAD").strip(),
                    git(d, "for-each-ref", "--format=%(refname) %(objectname)"), git(d, "stash", "list"),
                    git(d, "status", "--porcelain=v1", "--untracked-files=all")))
    return out


def check_git(sc, bash):
    """Three clones with remotes: the default branch is read from git, and nothing in the clones is disturbed."""
    sample = os.path.join(sc.tmp, "sample")
    os.makedirs(sample)
    script = os.path.join(EVALS, "multi-repo-branches", "place-files.sh").replace(os.sep, "/")
    built = subprocess.run([bash, script], cwd=sample, capture_output=True, text=True)
    services, remotes = os.path.join(sample, "services"), os.path.join(sample, "remotes")
    if not check(built.returncode == 0 and os.path.isdir(os.path.join(services, "gateway", ".git")),
                 "the sample repositories are built", built.stderr):
        return
    before = state(services)
    check([s[1] for s in before] == ["feature/password-hashing", "main", "main"] and "app/reports.py" in before[0][5],
          "billing-api starts on a feature branch with an uncommitted change")

    code, summary, rows, main_tsv, text = sc.scan(services)
    check(code == 0 and "3 scanned, 0 skipped, 0 failed" in summary and summary.count("origin/main") == 3,
          "a folder of clones is scanned at each remote's default branch", summary)
    check(("PY_HASH", "app/auth.py") in pairs(rows, "billing-api"),
          "billing-api: the MD5 password hash on main is reported although a fixed branch is checked out")
    check({("HARD_KEY", "internal/sign/sign.go"), ("TLS_OFF", "internal/proxy/upstream.go")} <= pairs(rows, "gateway"),
          "gateway: hardcoded key and switched-off TLS verification are reported")
    check(not pairs(rows, "notifications") and "almost no files at this ref" in summary,
          "notifications: an empty default branch is called out, not passed off as clean")
    check("not the commit checked out" in summary, "the summary says when the scanned commit is not the checkout")
    check("never fetched" not in summary and "last fetch" not in summary, "clones made a moment ago are not called out of date",
          summary)
    leaked = [s for s in GIT_SECRETS if s in text or s in summary]
    check(not leaked, "made-up secrets in the clones are masked", "leaked: %s" % leaked)
    r = piped(sc, git(os.path.join(services, "gateway"), "show", "origin/main:internal/sign/sign.go"), "--mask")
    check(r.returncode == 0 and "gw-hmac" not in r.stdout and "hmac.New(sha256.New, signingKey)" in r.stdout,
          "--mask reads a file piped from git show, so a branch that is not checked out can be read safely", r.stderr)

    billing = os.path.join(services, "billing-api")
    _, _, at_main, billing_main_tsv, _ = sc.scan(services, "--only", "billing-api")
    code, _, at_head, head_tsv, _ = sc.scan(billing, "--ref", "HEAD")
    check(code == 0 and ("PY_HASH", "app/auth.py") not in pairs(at_head) and ("KDF", "app/auth.py") in pairs(at_head),
          "--ref HEAD reads the checked-out branch, where the password hash is fixed")
    check(pairs(at_main) == pairs(rows, "billing-api"), "--only picks one repo out of the folder")
    code, out, _ = sc.run("--diff", billing_main_tsv, head_tsv)
    check(code == 0 and any(l.startswith("-\tbilling-api\tPY_HASH\t") for l in out.split("\n"))
          and any(l.startswith("+\tbilling-api\tKDF\t") for l in out.split("\n")), "--diff shows what a branch removes and adds", out)
    code, summary, on_disk, _, _ = sc.scan(billing, "--worktree")
    check(code == 0 and "(working tree)" in summary and pairs(on_disk) == pairs(at_head), "--worktree reads the files on disk")

    code, summary, rows_dev, _, _ = sc.scan(os.path.join(services, "notifications"), "--ref", "origin/develop")
    check(code == 0 and {("HASH_SHA1", "src/webhooks/sign.js"), ("TLS_OFF", "src/deliver.js")} <= pairs(rows_dev),
          "--ref origin/develop reads a branch that was never checked out", summary)
    code, summary, _, _, _ = sc.scan(os.path.join(services, "gateway"), "--ref", "no-such-branch")
    check(code == 1 and "SKIPPED" in summary, "an unknown ref is skipped and reported (exit code 1)", summary)
    code, summary, rows_skip, _, _ = sc.scan(services, "--skip", "gateway", "--rules", "TLS_*")
    check(code == 0 and {r[0] for r in rows_skip} == {"billing-api"} and {r[1] for r in rows_skip} == {"TLS_OFF"},
          "--skip and --rules narrow the scan")

    code, summary, _, _, bare_text = sc.scan(remotes)
    check(code == 0 and bare_text == text, "bare repositories give the same hits as their clones", summary)
    code, summary, rows_all, _, _ = sc.scan(sample)
    names = {r[0] for r in rows_all}
    check(code == 0 and "6 scanned" in summary and {"services/billing-api", "remotes/gateway"} <= names,
          "repositories two levels down are found and named by their path", summary)
    code, summary, _, _, _ = sc.scan(services, "--fetch")
    check(code == 0 and "fetch failed" not in summary, "--fetch refreshes the remote-tracking refs", summary)

    check(state(services) == before, "after all scans every clone is exactly as it was (branch, commit, refs, stash, files)")


def check_shared_library(sc, bash):
    """A service that pins a library of the team's own: what the scanner does with each way of getting at that code.

    Step 5 of SKILL.md tells the reader which command to use in each case. These checks hold those statements.
    """
    sample = os.path.join(sc.tmp, "shared")
    os.makedirs(sample)
    script = os.path.join(EVALS, "shared-library-pin", "place-files.sh").replace(os.sep, "/")
    built = subprocess.run([bash, script], cwd=sample, capture_output=True, text=True)
    repos = os.path.join(sample, "repos")
    service, library = os.path.join(repos, "bookings-api"), os.path.join(repos, "platform-auth")
    if not check(built.returncode == 0 and os.path.isdir(os.path.join(library, ".git")),
                 "the service and its shared library are built", built.stderr):
        return
    names = ("bookings-api", "platform-auth")
    before = state(repos, names)
    lock = json.loads(read(os.path.join(service, "package-lock.json")))
    pinned = lock["packages"]["node_modules/@corp/platform-auth"]["resolved"].rsplit("#", 1)[-1]
    check(pinned == git(library, "rev-parse", "v2.3.0").strip() != git(library, "rev-parse", "origin/main").strip()
          and "lib/internal-client.js" in before[1][5],
          "the service pins the library at the commit of v2.3.0, and the library's clone is on a newer main with an "
          "uncommitted change")

    # How step 5 reads the pin: the lock file's lines for the library, with a user name or token cut out of the URL.
    # Not through --mask, which takes a full commit id for a secret and hides a package named after "auth".
    recipe = ("git -C repos/bookings-api show origin/main:package-lock.json | grep -n -A3 'platform-auth' "
              "| sed -E 's#//[^/@ ]*@#//#'")
    shown = subprocess.run([bash, "-c", recipe], cwd=sample, capture_output=True, text=True).stdout
    check(pinned in shown and "git.corp.example" in shown and "git@" not in shown,
          "the lock-file lines for the library show the pinned commit, with the user name cut out of the URL", shown)
    masked = piped(sc, git(service, "show", "origin/main:package-lock.json"), "--mask").stdout
    check('"version": "2.3.0"' in masked and pinned not in masked and "platform-auth" not in masked,
          "--mask hides the pinned commit and the library's name, which is why step 5 does not use it for this", masked)

    code, summary, rows, _, _ = sc.scan(repos)
    lib_main = pairs(rows, "platform-auth")
    check(code == 0 and "2 scanned, 0 skipped, 0 failed" in summary
          and {("ECB", "src/utils/vault.js"), ("MATH_RANDOM", "src/services/receipts.js")} <= pairs(rows, "bookings-api"),
          "bookings-api: ECB and the Math.random() token in the service's own code are reported", summary)
    check(("MATH_RANDOM", "lib/api-keys.js") in lib_main and ("KDF", "lib/passwords.js") in lib_main
          and ("HARD_KEY", "lib/passwords.js") not in lib_main,
          "a plain scan reads the library's main branch, which is not the code the service runs")

    weak_at_pin = {("HASH_SHA1", "lib/passwords.js"), ("HARD_KEY", "lib/passwords.js"),
                   ("HASH_MD5", "lib/request-signing.js"), ("SECRET_DEFAULT", "lib/request-signing.js")}
    code, summary, at_pin, _, text = sc.scan(library, "--ref", pinned)
    check(code == 0 and weak_at_pin <= pairs(at_pin) and ("MATH_RANDOM", "lib/api-keys.js") not in pairs(at_pin)
          and ("KDF", "lib/passwords.js") not in pairs(at_pin),
          "--ref with the pinned commit reads the library as the service runs it", summary)
    check("svc-sign" not in text and "svc-sign" not in summary, "the made-up secret in the library is masked")
    code, summary, at_tag, _, _ = sc.scan(library, "--ref", "v2.3.0")
    check(code == 0 and sorted(at_tag) == sorted(at_pin), "--ref with the release tag gives the same rows", summary)
    code, summary, both, _, _ = sc.scan(repos, "--ref", pinned)
    check(code == 0 and "1 scanned, 1 skipped, 0 failed" in summary and "SKIPPED: ref" in summary
          and {r[0] for r in both} == {"platform-auth"},
          "one --ref for both repositories: the one without that commit is skipped and named", summary)

    # An installed copy of the library, as `npm ci` would leave it: inside the service's work tree, ignored by git.
    installed = os.path.join(service, "node_modules", "@corp", "platform-auth")
    for rel in git(library, "ls-tree", "-r", "--name-only", pinned).split("\n"):
        if rel:
            dest = os.path.join(installed, *rel.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(subprocess.run(["git", "-C", library, "show", "%s:%s" % (pinned, rel)], capture_output=True).stdout)
    _, _, on_disk, _, _ = sc.scan(service, "--worktree", "--no-default-excludes")
    _, _, in_place, _, _ = sc.scan(installed, "--worktree", "--no-default-excludes")
    check(not in_place and not any("node_modules" in r[3] for r in on_disk),
          "an installed copy inside the service's work tree is not scanned in place: git ignores it")
    copy = os.path.join(sc.tmp, "copy-of-platform-auth")
    shutil.copytree(installed, copy)
    code, summary, copied, _, _ = sc.scan(copy)
    check(code == 0 and "(plain folder)" in summary and pairs(copied) == pairs(at_pin),
          "a copy of it in a scratch folder is scanned, with the same hits as the pinned commit", summary)
    shutil.rmtree(os.path.join(service, "node_modules"))

    check(state(repos, names) == before, "after all scans both clones are exactly as they were")


def file_url(folder):
    """The file:// address of a folder, on Windows as well."""
    folder = os.path.abspath(folder).replace(os.sep, "/")
    return "file://" + urllib.parse.quote(folder if folder.startswith("/") else "/" + folder, safe="/:")


def copy_clone(src, dst):
    """Copy a clone. The socket that git's file-system monitor may keep in .git cannot be copied, and is not needed."""
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("fsmonitor--daemon.ipc"))


ENGINES = ((), ("--engine", "python"))


def engine_name(eng):
    return " ".join(eng) or "default engine"


def no_traceback(summary):
    return "Traceback" not in summary and "Exception ignored" not in summary


def check_unreadable(sc):
    """When git cannot hand over a file of the commit that is scanned, the repository is FAILED with both engines.

    It is never reported as scanned, and the run never ends in a traceback. The usual case is a partial clone
    (git clone --filter=blob:none) on a machine that cannot reach the remote: git downloads a file's content when
    it is first read, and that download fails.
    """
    top = os.path.join(sc.tmp, "unreadable")
    up = os.path.join(top, "upstream")
    os.makedirs(up)
    trouble, heard = [], []

    def make(cwd, *args, feed=b""):
        """Run git while the repositories are built. Returns what it printed; a failure is kept in trouble."""
        cmd = ["git", "-C", cwd, "-c", "user.name=smoke", "-c", "user.email=smoke@example.invalid",
               "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false",
               "-c", "protocol.file.allow=always"]
        r = subprocess.run(cmd + list(args), input=feed, capture_output=True,
                           env=dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C"))
        heard.append(r.stderr.decode("utf8", "replace"))
        if r.returncode != 0:
            trouble.append("git %s: %s" % (" ".join(args[:2]), r.stderr.decode("utf8", "replace").strip()[:200]))
        return r.stdout.decode("utf8", "replace").strip()

    def commit(name, lines, message):
        with open(os.path.join(up, name), "a", encoding="utf8", newline="\n") as fh:
            fh.write(lines)
        make(up, "add", "-A")
        make(up, "commit", "-q", "--no-verify", "-m", message)

    # One upstream and three clones of it. "last" and "middle" are partial clones that hold every file's content
    # but one: the newest version of the last file (z.py), or of a file in the middle (b.py). "full" holds all.
    # a.py has a weak line in every clone, and it is read before the file that is missing: a scan that fails
    # must not report it either.
    weak = "import hashlib\ndigest = hashlib.md5(data).hexdigest()\n"
    make(up, "init", "-q")
    make(up, "symbolic-ref", "HEAD", "refs/heads/main")
    for name in ("a.py", "b.py", "c.py"):
        with open(os.path.join(up, name), "w", encoding="utf8", newline="\n") as fh:
            fh.write(weak if name == "a.py" else "def %s():\n    return 1\n" % name[0])
    commit("z.py", "def z():\n    return 1\n", "first")
    make(up, "config", "uploadpack.allowFilter", "true")
    make(up, "config", "uploadpack.allowAnySHA1InWant", "true")
    last, middle, full = (os.path.join(top, name) for name in ("last", "middle", "full"))
    make(top, "clone", "-q", "--filter=blob:none", file_url(up), "last")
    commit("z.py", weak, "second")
    make(last, "fetch", "-q", "origin")
    make(top, "clone", "-q", "--filter=blob:none", file_url(up), "middle")
    commit("b.py", weak, "third")
    make(middle, "fetch", "-q", "origin")
    make(top, "clone", "-q", file_url(up), "full")
    # how many objects of the commit that will be scanned each clone does not hold
    lacking = [sum(line.startswith("?") for line in
                   git(d, "rev-list", "--objects", "--missing=print", "--no-walk", "origin/main").split("\n"))
               for d in (last, middle, full)]
    if subprocess.run(["git", "-C", up, "grep", "-qP", "hashlib", "HEAD"], capture_output=True).returncode != 0:
        print("note: this git has no PCRE support: where a check says \"default engine\", the built-in one ran")

    def partial_clones():
        # While the remote can be reached, git downloads the missing file during the scan.
        got = []
        for n, eng in enumerate(ENGINES):
            reachable = os.path.join(top, "reachable-%d" % n)
            copy_clone(last, reachable)
            code, summary, rows, _, _ = sc.scan(reachable, *eng)
            got.append((code, sorted(r[1:] for r in rows)))
        check(got[0][0] == 0 and got[0] == got[1] and {r[2] for r in got[0][1] if r[0] == "PY_HASH"} == {"a.py", "z.py"},
              "a partial clone that can reach its remote: the missing file is downloaded, and both engines give the same rows",
              got)

        # Without the remote, git cannot hand the file over. The scan must say so, with a reason. git 2.39 and
        # later end with a "fatal:" line there. Older ones only report the file's object as missing: the reason
        # is then git grep's note, an "error:" line, or the built-in engine's own line, which names the file.
        for clone in (last, middle):
            make(clone, "config", "remote.origin.url", file_url(os.path.join(top, "no-such-remote")))
        before = state(top, ("last", "middle"))
        for name in ("last", "middle"):
            for eng in ENGINES:
                code, summary, rows, out, _ = sc.scan(os.path.join(top, name), *eng, strict=True)
                expected = r"FAILED: ((fatal|error): %s)" % (r"|git cannot read [bz]\.py \(object " if eng else "")
                check(code == 1 and "0 scanned, 0 skipped, 1 failed" in summary and not rows and os.path.isfile(out)
                      and re.search(expected, summary) and no_traceback(summary),
                      "a partial clone that cannot reach its remote is FAILED, with a reason: the %s file is missing (%s)"
                      % (name, engine_name(eng)), summary)
        both = os.path.join(top, "both")
        copy_clone(middle, os.path.join(both, "partial"))
        copy_clone(full, os.path.join(both, "full"))
        for eng in ENGINES:
            code, summary, rows, _, _ = sc.scan(both, *eng, strict=True)
            check(code == 1 and "1 scanned, 0 skipped, 1 failed" in summary and ("PY_HASH", "z.py") in pairs(rows, "full")
                  and not pairs(rows, "partial") and no_traceback(summary),
                  "the complete clone next to it is still scanned and reported (%s)" % engine_name(eng), summary)
        check(state(top, ("last", "middle")) == before, "after the failed scans both partial clones are exactly as they were")

    if any("filtering not recognized" in line for line in heard):
        # Seen on macOS with git 2.39, when the temporary folder had non-ASCII letters in its name: git did not
        # apply the upstream's uploadpack.allowFilter, so the clones came out complete.
        print("skip the checks on partial clones: this git ignored --filter for a repository in the temporary folder")
        if trouble:
            check(False, "the repositories for the checks on files that git cannot read are built", trouble)
    elif check(not trouble and lacking == [1, 1, 0], "two partial clones are built, each without the content of one file",
               trouble or "objects not in the clones: %s" % lacking):
        partial_clones()
    if trouble:
        return

    # Three commits that list an entry whose object is not in the repository, as in a damaged repository. Two
    # list a file like that: next to the files of HEAD, and as the only file, where git grep finds no line and so
    # ends with exit code 1. git grep names such a file and carries on, and git cat-file answers that the object
    # is missing. The third commit lists a folder like that, which ends git grep and git ls-tree.
    absent = make(full, "hash-object", "--stdin", feed=b"an object that is never stored\n")
    listing = make(full, "ls-tree", "HEAD")
    a_file, a_folder = "100644 blob %s\tabsent.py\n" % absent, "040000 tree %s\tabsent\n" % absent
    holed, lone, hollow = (make(full, "commit-tree", "-m", "an entry without its object",
                                make(full, "mktree", "--missing", feed=entries.encode()))
                           for entries in (listing + "\n" + a_file, a_file, listing + "\n" + a_folder))
    if not check(not trouble and len({holed, lone, hollow}) == 3 and min(len(holed), len(lone), len(hollow)) >= 40,
                 "three commits that list a file or a folder without its object are built", trouble):
        return

    # git also writes "error:" lines that do not mean a file was left out. One is about an entry in
    # objects/info/alternates that leads nowhere: every file is still read, so the repository is scanned.
    stale = os.path.join(top, "stale")
    copy_clone(full, stale)
    os.makedirs(os.path.join(stale, ".git", "objects", "info"), exist_ok=True)
    with open(os.path.join(stale, ".git", "objects", "info", "alternates"), "a", encoding="utf8", newline="\n") as fh:
        fh.write(os.path.join(top, "no-such-store", "objects").replace(os.sep, "/") + "\n")
    make(stale, "ls-tree", "-r", "HEAD")
    if "alternate" not in heard[-1]:
        print("note: this git says nothing about a stale alternates entry: the checks that mention one test less here")
    want = sorted(r[1:] for r in sc.scan(full)[2])
    for eng in ENGINES:
        code, summary, rows, _, _ = sc.scan(stale, *eng, strict=True)
        check(code == 0 and "1 scanned, 0 skipped, 0 failed" in summary and len(want) == 3
              and sorted(r[1:] for r in rows) == want and no_traceback(summary),
              "a complete repository is scanned in full although git complains about a stale alternates entry (%s)"
              % engine_name(eng), summary)

    # Each commit fails, with a reason of one line. For the file the reason names it. Where git complains about
    # the stale entry as well, that complaint is not the reason.
    kinds = ((holed, r"FAILED: .*absent\.py", "a commit with a file that git cannot read is FAILED and the file is named"),
             (lone, r"FAILED: .*absent\.py", "a commit whose only file git cannot read is FAILED and the file is named"),
             (hollow, r"FAILED: \S", "a commit with a folder that git cannot read is FAILED, with a reason of one line"))
    for repo, where in ((full, ""), (stale, ", also where git complains about a stale alternates entry")):
        for eng in ENGINES:
            for ref, reason, label in kinds:
                code, summary, rows, out, _ = sc.scan(repo, "--ref", ref, *eng, strict=True)
                check(code == 1 and "0 scanned, 0 skipped, 1 failed" in summary and not rows and os.path.isfile(out)
                      and re.search(reason, summary) and not re.search(r"^(fatal|error|warning):|FAILED: .*alternate", summary, re.M)
                      and no_traceback(summary), "%s%s (%s)" % (label, where, engine_name(eng)), summary)

    # A fourth commit lists such a file under a name that holds control characters. A terminal acts on those: with
    # a carriage return and "erase the line" in it, the name would write over the row of the failed repository. In
    # the summary each control character is shown as "?": a tab, DEL and those above U+007F as well.
    known = len(trouble)
    odd = make(full, "commit-tree", "-m", "a file name with control characters",
               make(full, "mktree", "-z", "--missing",
                    feed=b"100644 blob %s\todd\rname\x1b[2K\x07\xc2\x9b\t\x7f\xc2\x85.py\0" % absent.encode()))
    if len(trouble) > known or len(odd) < 40:
        print("skip the check on control characters in a file name: this git does not build a commit with such a name")
        return
    for eng in ENGINES:
        code, summary, rows, out, _ = sc.scan(full, "--ref", odd, *eng, strict=True)
        told = [line for line in summary.split("\n") if "FAILED" in line]
        named = r"FAILED: git cannot read odd\?name\?\[2K\?{5}\.py \(object %s\)$" % absent if eng else r"FAILED: .*name.*\.py"
        check(code == 1 and "0 scanned, 0 skipped, 1 failed" in summary and not rows and len(told) == 1
              and re.search(named, told[0]) and not re.search(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]", summary)
              and no_traceback(summary),
              "control characters in the name of a file that git cannot read are shown as \"?\" in the summary (%s)"
              % engine_name(eng), summary)


class Shim:
    """A module as the scanner sees it, with some of its names replaced."""

    def __init__(self, real, **names):
        self.real = real
        self.__dict__.update(names)

    def __getattr__(self, name):
        return getattr(self.real, name)


class FakePipe(io.BytesIO):
    """A pipe of the stand-in for git. It can fail as a pipe to a process that has ended does."""

    def __init__(self, data=b"", write=None, since=1, close=None, first=None):
        super().__init__(data)
        self.fail_write, self.since, self.fail_close, self.first, self.asked = write, since, close, first, 0

    def write(self, data):
        self.asked += 1
        if self.asked == 1 and self.first:
            self.first()                    # git starts on the first request, and writes what it has to say
        if self.fail_write and self.asked >= self.since:
            raise self.fail_write
        return len(data)

    def read(self, size=-1):
        if size is None or size < 0:
            raise RuntimeError("a read to the end of the pipe: with a real git that waits until git ends")
        if size >= 1 << 63:
            raise OverflowError("cannot fit 'int' into an index-sized integer")
        if size >= 1 << 60:
            raise MemoryError()             # as when Python cannot get the memory for an answer of that size
        return super().read(size)

    def close(self):
        failing = self.fail_close and not self.closed
        super().close()
        if failing:
            raise self.fail_close


class FakeGit:
    """Stands in for "git cat-file --batch" inside the scanner: it answers with prepared bytes, whatever is asked.

    said is what git writes to standard error, which it does when the first request comes. write, close and kill
    are errors to raise: on the request number "since" and every later one, when a pipe is closed, and when the
    process is stopped.
    """

    def __init__(self, answer, said=b"", kill=None, **pipe):
        self.answer, self.said, self.fail_kill, self.pipe, self.killed = answer, said, kill, pipe, False

    def __call__(self, cmd, stderr=None, **_):      # the scanner calls this as subprocess.Popen
        if stderr is None:
            raise RuntimeError("what git says is not taken: it would be written to the scanner's own standard error")

        def say():
            if hasattr(stderr, "write"):
                stderr.write(self.said)
                stderr.flush()
        self.stdin = FakePipe(first=say, **self.pipe)
        self.stdout = FakePipe(self.answer, close=self.pipe.get("close"))
        return self

    def kill(self):
        self.killed = True
        if self.fail_kill:
            raise self.fail_kill

    def wait(self, timeout=None):
        if not self.killed:
            raise RuntimeError("the scanner waits for a git that it has not stopped")
        return 0


def check_answers(sc):
    """What each engine makes of git's answers. A stand-in for git inside the scanner gives most of them.

    So these checks do not depend on what one version of git does when it cannot read a file, or on how one
    system reports a broken pipe.
    """
    spec = importlib.util.spec_from_file_location("scanner_under_test", sc.path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
        answers(sc, mod)
    finally:
        del sys.modules[spec.name]


def answers(sc, mod):
    """The checks of check_answers. mod is the scanner, loaded as a module."""
    repo = os.path.join(sc.tmp, "answers")
    os.makedirs(repo)
    for name in ("a.py", "b.py", "c.py"):
        with open(os.path.join(repo, name), "w", encoding="utf8", newline="\n") as fh:
            fh.write("import hashlib\ndigest = hashlib.md5(%s).hexdigest()\n" % name[0])
    base = ["git", "-C", repo, "-c", "user.name=smoke", "-c", "user.email=smoke@example.invalid",
            "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false"]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "--no-verify", "-m", "first"]):
        subprocess.run(base + args, capture_output=True)
    objects = [line.split()[2] for line in git(repo, "ls-tree", "-r", "HEAD").split("\n") if line]
    good = subprocess.run(["git", "-C", repo, "cat-file", "--batch"], input="\n".join(objects + [""]).encode(),
                          capture_output=True).stdout
    parts, rest = [], good                  # git's answer for each file: "<object> blob <size>", the content, a newline
    while rest:
        end = rest.index(b"\n") + 1 + int(rest[:rest.index(b"\n")].split()[2]) + 1
        parts.append(rest[:end])
        rest = rest[end:]
    if not check(len(objects) == 3 and len(parts) == 3, "a small repository is built for the checks with a stand-in for git",
                 "%d files, %d answers from git" % (len(objects), len(parts))):
        return

    # Two kinds of damage, with the real git. First an object file whose first bytes give a size that no memory
    # holds: git 2.39 answers with that size, and Python cannot read that many bytes.
    sized = os.path.join(sc.tmp, "damaged-object")
    copy_clone(repo, sized)
    loose = os.path.join(sized, ".git", "objects", objects[1][:2], objects[1][2:])
    if os.path.isfile(loose):
        os.chmod(loose, 0o644)
        with open(loose, "wb") as fh:
            fh.write(zlib.compress(b"blob 18446744073709551615\x00" + b"digest = 1\n"))
        for eng in ENGINES:
            code, summary, rows, out, _ = sc.scan(sized, *eng, strict=True)
            check(code == 1 and "0 scanned, 0 skipped, 1 failed" in summary and not rows and os.path.isfile(out)
                  and no_traceback(summary),
                  "a damaged object with a size that no memory holds fails the repository (%s)" % engine_name(eng), summary)
    else:
        print("skip the check on a damaged object: this git did not store the file as an object file of its own")
    # Then an index file that git cannot read. git 2.39 cannot list the files of the working tree then, which the
    # built-in engine needs, while git grep reads them from the disk. What must not come out is a scan without hits.
    unlisted = os.path.join(sc.tmp, "damaged-index")
    copy_clone(repo, unlisted)
    with open(os.path.join(unlisted, ".git", "index"), "wb") as fh:
        fh.write(b"this is no index file")
    for eng in ENGINES:
        code, summary, rows, out, _ = sc.scan(unlisted, "--worktree", *eng, strict=True)
        check(((code == 1 and "0 scanned, 0 skipped, 1 failed" in summary and not rows)
               or (code == 0 and "1 scanned, 0 skipped, 0 failed" in summary and len(rows) == 3))
              and os.path.isfile(out) and no_traceback(summary),
              "a working tree with an index file that git cannot read is FAILED, or scanned in full from the disk (%s)"
              % engine_name(eng), summary)

    target = mod.resolve(mod.discover([repo], False, True)[0], "HEAD", False)
    tree = mod.resolve(mod.discover([repo], True, True)[0], "HEAD", False)      # the same repository as a working tree

    def scan(engine="python", temporary_file=None, target=target, **stand_in):
        """The rows that an engine finds in the repository, or the error that ends the scan.

        stand_in replaces subprocess.Popen or subprocess.run inside the scanner, temporary_file tempfile.TemporaryFile.
        """
        mod.subprocess = Shim(subprocess, **stand_in) if stand_in else subprocess
        mod.tempfile = Shim(tempfile, TemporaryFile=temporary_file) if temporary_file else tempfile
        try:
            return sorted(mod.scan_target(target, engine, [], True, 300))
        except mod.ScanError as e:
            return "ScanError: %s" % e
        except Exception as e:      # what must not happen: any other error ends the whole run in a traceback
            return "%s: %s" % (type(e).__name__, e)
        finally:
            mod.subprocess, mod.tempfile = subprocess, tempfile

    def failed(got, reason=None):
        """True if the scan ended as a failed repository: with exactly this reason, where one is given."""
        return isinstance(got, str) and got.startswith("ScanError: ") and reason in (None, got[len("ScanError: "):])

    def unanswered(n):
        return "git gave no complete answer for %s.py (object %s)" % ("abc"[n], objects[n])

    # The built-in engine asks "git cat-file --batch" for each file. It takes nothing but a complete answer.
    want = scan()
    if not check(isinstance(want, list) and len(want) == 3 and scan(Popen=FakeGit(good)) == want,
                 "the built-in engine reads the same from a stand-in for git as from git", want):
        return
    first, obj = parts[1][:parts[1].index(b"\n")], parts[1].split()[0]      # the answer for b.py: its first line, its object
    absent = "git cannot read b.py (object %s)" % objects[1]
    spoiled = {                             # what git answers, and the reason that the scan must give
        "git ends before it answers": (b"", unanswered(0)),
        "git ends inside the first line of an answer": (parts[0] + first[:-3], unanswered(1)),
        "git ends after the first line of an answer": (parts[0] + first + b"\n", unanswered(1)),
        "git ends inside a file": (parts[0] + parts[1][:-9], unanswered(1)),
        "the last byte of a file does not come": (good[:-2], unanswered(2)),
        "the newline after a file does not come": (good[:-1], unanswered(2)),
        "another byte comes in place of that newline": (good[:-1] + b"X", unanswered(2)),
        "git does not have the object": (parts[0] + obj + b" missing\n" + parts[2], absent),
        "a first line that is not an answer": (parts[0] + b"this is no answer\n" + parts[2], unanswered(1)),
        "an empty first line": (parts[0] + b"\n" + parts[2], unanswered(1)),
        "a size that is not a number": (parts[0] + obj + b" blob lots\n" + parts[2], unanswered(1)),
        "a size below zero": (parts[0] + obj + b" blob -5\n" + parts[2], unanswered(1)),
    }
    wrong = {what: got for what, got, reason in ((what, scan(Popen=FakeGit(answer)), reason)
                                                 for what, (answer, reason) in spoiled.items()) if not failed(got, reason)}
    check(not wrong, "an answer from git that is cut short, garbled or missing fails the repository, and the reason "
          "names the file (%d kinds)" % len(spoiled), wrong)
    # A size that no memory holds, which git 2.39 gives for some damaged objects: Python cannot read that many bytes.
    wrong = {}
    for size in (2 ** 64 - 1, 2 ** 62):
        got = scan(Popen=FakeGit(parts[0] + obj + b" blob %d\n" % size + parts[1][len(first) + 1:] + parts[2]))
        if not failed(got, "b.py is too large to read: git gives its size as %d bytes" % size):
            wrong[size] = got
    check(not wrong, "a size that no memory holds fails the repository, and the reason gives the file and that size", wrong)

    gone, denied = BrokenPipeError(errno.EPIPE, "Broken pipe"), PermissionError(errno.EACCES, "Access is denied")
    invalid = OSError(errno.EINVAL, "Invalid argument")
    broken = {
        "a write to a git that has ended raises BrokenPipeError": dict(write=gone),
        "it raises OSError with EINVAL, which is how Python reports it on Windows": dict(write=invalid),
        "the write for a later file fails": dict(write=gone, since=3),
        "and neither the pipes nor the process can be closed": dict(write=invalid, close=gone, kill=denied),
    }
    wrong = {what: got for what, got in ((what, scan(Popen=FakeGit(good, **how))) for what, how in broken.items())
             if not failed(got)}
    check(not wrong, "a pipe to git that breaks fails the repository (BrokenPipeError, and OSError with EINVAL)", wrong)
    got = scan(Popen=FakeGit(good, close=invalid, kill=denied))
    check(got == want, "a git that cannot be stopped or closed at the end does not spoil a complete scan", got)

    # When git ends, the reason that is reported is its own: its first "fatal:" line, or else its last "error:" line.
    # Only a line that begins with one of these words counts, and a long one is cut at 200 characters.
    noise = (b"warning: one\nhint: two\nWarning: Permanently added 'host.example' (ED25519) to the list of known hosts.\n"
             b"12:00:00.000000 git.c:460               trace: built-in: git cat-file --batch\n"
             b"remote: error: not at the start of its line\nremote: fatal: nor is this\n")
    cut = parts[0] + parts[1][:-9]          # git ends inside b.py
    line, whole = b"fatal: not a line of its own\n", b"fatal: the reason\n"
    told = [(noise + b"error: said first\nfatal: the reason\nfatal: said later\n", "fatal: the reason"),
            (noise + b"error: said when git started\nerror: the reason\n" + noise, "error: the reason"),
            (b"fatal: the reason\r\nfatal: said later\r\n", "fatal: the reason"),
            (b"fatal: the reason\n" + noise * 40, "fatal: the reason"),
            (b"warning: a lot is said before it\n" * 10000 + b"fatal: the reason\n", "fatal: the reason"),
            (b"fatal: " + b"r" * 300 + b"\n", "fatal: " + "r" * 193),
            (b"error: " + b"e" * 150 + b"\n", "error: " + "e" * 150),
            # Of a lot of output, the lines that begin in the last 100,000 bytes are looked at. Here those bytes
            # begin with a whole line, which counts. Then one byte more begins in the middle of a line, at its
            # "fatal:", which does not count: not after eight bytes of that line, and not after one.
            (b"warning: before\n" + whole + b"w" * (100000 - len(whole) - 1) + b"\n", "fatal: the reason"),
            (b"remote: " + line + b"w" * (100000 - len(line)) + b"\n", unanswered(1)),
            (b"r" + line + b"w" * (100000 - len(line)) + b"\n", unanswered(1)),
            (noise, unanswered(1)),
            (b"", unanswered(1))]
    wrong = [(got, reason) for got, reason in ((scan(Popen=FakeGit(cut, said=text)), reason) for text, reason in told)
             if not failed(got, reason)]
    check(not wrong, "when git ends inside a file, the reason reported is its first \"fatal:\" line or else its last "
          "\"error:\" line, also after warnings and a lot of other output; without such a line the file is named", wrong)
    # When git answers that it does not have an object, it runs on, and what it wrote need not be about that file.
    got = scan(Popen=FakeGit(spoiled["git does not have the object"][0], said=b"error: about something else\nfatal: this too\n"))
    check(failed(got, absent), "when git answers that an object is missing, the reason names the file, whatever else git wrote", got)

    def says(word, text, code=None):
        """A subprocess.run for the scanner: git runs for real, then what the git command "word" wrote is replaced.

        text replaces its standard error, and code its exit code where one is given.
        """
        def run(cmd, **kw):
            r = subprocess.run(cmd, **kw)
            if word in cmd:
                r.stderr, r.returncode = text, r.returncode if code is None else code
            return r
        return run

    # Before it reads a file, the built-in engine lists them: with "git ls-tree" at a commit, with "git ls-files"
    # in a working tree. When that fails, the reason is one line of git's. Of two "error:" lines it is the last,
    # which is the one about what failed.
    stale = b"error: unable to normalize alternate object path: /no/such/objects\n"
    got = [scan(run=says("ls-tree", stale + b"error: Could not read 0123456789abcdef\n", 1)),
           scan(run=says("ls-tree", stale + b"fatal: not a tree object\n", 128)),
           scan(run=says("ls-tree", b"warning: one\n", 3)),
           scan(run=says("ls-tree", stale + b"fatal: said before the end\n", -15))]
    check(failed(got[0], "error: Could not read 0123456789abcdef") and failed(got[1], "fatal: not a tree object")
          and failed(got[2], "git ls-tree failed with exit code 3") and failed(got[3], "git ls-tree was killed by signal 15"),
          "when git ls-tree fails, the reason reported is one line: git's \"fatal:\" line, or else its last \"error:\" "
          "line, or else the exit code; when it is killed, the signal", got)
    got = [scan(target=tree), scan(target=tree, run=says("ls-files", b"warning: one\nfatal: index file corrupt\n", 128)),
           scan(target=tree, run=says("ls-files", b"", 1)), scan(target=tree, run=says("ls-files", b"", -9))]
    check(isinstance(got[0], list) and len(got[0]) == 3 and failed(got[1], "fatal: index file corrupt")
          and failed(got[2], "git ls-files failed with exit code 1") and failed(got[3], "git ls-files was killed by signal 9"),
          "in a working tree the built-in engine fails the repository when git cannot list the files, with a reason "
          "of the same kind", got)

    wrong = []
    for error in (FileNotFoundError(errno.ENOENT, "No usable temporary directory found"),
                  PermissionError(errno.EACCES, "Permission denied")):
        def no_folder(*_, error=error, **__):
            raise error
        got = [scan(temporary_file=no_folder), scan(Popen=FakeGit(cut, said=b"fatal: nobody sees this\n"), temporary_file=no_folder)]
        if got[0] != want or not failed(got[1], unanswered(1)):
            wrong.append((type(error).__name__, got))
    check(not wrong, "without a folder for temporary files the built-in engine works, and still fails a file it does not get",
          wrong)

    # The default engine runs "git grep". Here too git runs for real, and the stand-in then changes what git grep
    # wrote to standard error, and its exit code where one is given.
    if subprocess.run(["git", "-C", repo, "grep", "-qP", "hashlib", "HEAD"], capture_output=True).returncode != 0:
        print("skip the checks of what the default engine makes of git's messages: this git has no PCRE support")
        return

    # What git writes about a stale entry in objects/info/alternates, about a damaged commit-graph file, and when
    # the first of two remotes of a partial clone cannot be reached: in each case it goes on to read every file.
    other = (b"warning: one\nerror: unable to normalize alternate object path: /no/such/objects\n"
             b"error: commit-graph file is too small\nfatal: '/no/such/remote' does not appear to be a git repository\n"
             b"fatal: Could not read from remote repository.\n")
    got = [scan("git"), scan("git", run=says("grep", other))]
    check(got[0] == want and got[1] == want,
          "the default engine scans a repository in full when git complains about something other than a file", got)
    unread = b"error: '%s:b.py': unable to read " % target.sha.encode()
    traced = b"12:00:00.000000 usage.c:84                  " + unread.replace(b"error: ", b"error ") + obj + b"\n"
    long = (obj * 2)[:64]                   # an object name as long as those of a SHA-256 repository
    noted = [                               # what git grep writes, its exit code where it is not git's own, the object named
        ("alone", unread + obj + b"\n", None, obj),
        ("where git grep found no line in the other files, and so ends with exit code 1", unread + obj + b"\n", 1, obj),
        ("with a carriage return at the end of the line", unread + obj + b"\r\n", None, obj),
        ("between other lines", other + unread + obj + b"\nwarning: said later\n", None, obj),
        ("with the object name of a SHA-256 repository", unread + long + b"\n", None, long),
        ("after the copy of the line that git's tracing writes", traced + unread + obj + b"\n", None, obj),
    ]
    wrong = {what: got for what, got, name in ((what, scan("git", run=says("grep", text, code)), name)
                                               for what, text, code, name in noted)
             if not failed(got, (unread + name).decode())}
    got = scan("git", run=says("grep", traced))
    if not (failed(got) and got.endswith("error '%s:b.py': unable to read %s" % (target.sha, objects[1]))):
        wrong["with nothing but that copy"] = got
    check(not wrong, "the default engine fails a repository when git grep notes a file that it could not read, and "
          "shows git's own line (%d forms)" % (len(noted) + 1), wrong)
    got = [scan("git", run=says("grep", b"warning: one\nhint: two\nfatal: the reason\nerror: said later\n", 128)),
           scan("git", run=says("grep", b"warning: one\n", 2)),
           scan("git", run=says("grep", stale + b"fatal: said before the end\n", -9))]
    check(failed(got[0], "fatal: the reason") and failed(got[1], "git grep failed with exit code 2")
          and failed(got[2], "git grep was killed by signal 9"),
          "when git grep itself fails, the reason reported is git's \"fatal:\" line, or else the exit code; when it "
          "is killed, the signal", got)
    got = scan("git", run=says("grep", b"warning: one\nfatal: pcre2_match failed with error code -47: match limit exceeded\n", 128))
    check(got == want, "git's regex limit is recognised behind a warning, and the built-in engine takes over", got)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--scanner", default=os.path.join(SKILL, "scripts", "scan_weak_crypto.py"), help="scanner to test")
    args = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="weak-crypto-smoke-")
    try:
        sc = Scanner(os.path.abspath(args.scanner), tmp)
        print("scanner: %s   python %s" % (sc.path, sys.version.split()[0]))
        check_metadata(sc)
        check_plain_folders(sc)
        check_demo(sc)
        check_mask(sc)
        bash = find_bash()
        if shutil.which("git") and bash:
            check_git(sc, bash)
            check_shared_library(sc, bash)
        else:
            print("skip the checks on the sample repositories: they need git and bash")
        if shutil.which("git"):
            check_unreadable(sc)
            check_answers(sc)
        else:
            print("skip the checks on files that git cannot read: they need git")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("")
    print("smoke test passed" if not PROBLEMS else "smoke test FAILED: %d problem(s)" % len(PROBLEMS))
    return 1 if PROBLEMS else 0


if __name__ == "__main__":
    sys.exit(main())

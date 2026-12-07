#!/usr/bin/env python3
"""End-to-end checks of the scanner's command line, run on the demo project and on the sample projects under evals/.

    python tests/smoke_test.py                    # everything
    python tests/smoke_test.py --scanner COPY.py  # test a modified copy of the scanner

Needs Python 3.9+ and git. The git checks also need bash, because the sample repositories are built by the
place-files.sh scripts of evals/multi-repo-branches and evals/shared-library-pin; without bash those checks are
skipped and the script says so.

The demo and the sample projects are deliberately vulnerable, and every "secret" in them is made up.
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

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

    def run(self, *args):
        """Run the scanner. Returns (exit code, stdout, stderr).

        It runs inside the temporary folder: a scan without --out writes weak-crypto-findings.tsv to the
        current folder, and that must not land in the repository the test was started from.
        """
        r = subprocess.run([sys.executable, self.path] + list(args), capture_output=True, text=True,
                           encoding="utf8", errors="replace", cwd=self.tmp)
        return r.returncode, r.stdout, r.stderr

    def scan(self, *args):
        """Scan into a fresh TSV. Returns (exit code, summary text, rows, path of the TSV, raw text of the TSV)."""
        self.n += 1
        out = os.path.join(self.tmp, "scan-%02d.tsv" % self.n)
        code, stdout, stderr = self.run(*(list(args) + ["--out", out]))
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
                          encoding="utf8", errors="replace", cwd=sc.tmp)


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
            print("skip the git checks: they need git and bash")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("")
    print("smoke test passed" if not PROBLEMS else "smoke test FAILED: %d problem(s)" % len(PROBLEMS))
    return 1 if PROBLEMS else 0


if __name__ == "__main__":
    sys.exit(main())

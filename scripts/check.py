"""Read-only local review of a release directory, file, ZIP or Git history."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import zipfile

LIMIT = 4 * 1024 * 1024
TOTAL = 64 * 1024 * 1024
COUNT = 3000
RULES = {
    "email": r"(?<![\w.+-])[\w.+-]{1,100}@(?!(?:users\.)?noreply\.github\.com\b)[\w.-]{1,150}\.[a-z]{2,24}\b",
    "user_home": r"(?:[a-z]:[\\/]+(?:Users|Documents and Settings)[\\/]+|/(?:Users|home)/)[^/\\\s]+",
    "private_key": r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    "token": r"\b(?:gh[pousr]_|github_pat_|sk-(?:proj-)?|xox[baprs]-)[a-z0-9_-]{16,}",
    "secret_assignment": r"""(?:password|passwd|secret|api[_-]?key|access[_-]?token|authorization)["']?\s*[:=]\s*["']?(?:bearer\s+)?[^\s"'<>$,{}]{8,}""",
    "sensitive_url": r"""https?://(?:[^\s/?#]+:[^\s/?#]+@|[^\s#]{0,2048}[?&](?:token|key|signature|sig|access_token|x-amz-signature)=)""",
    "possible_phone_cn": r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)",
}
PATTERNS = [(key, re.compile(value, re.I)) for key, value in RULES.items()]
PRIVATE = re.compile(r"(^|[/\\])(?:\.env(?:\..+)?|id_(?:rsa|ed25519)|\.netrc|\.npmrc|credentials(?:\.json)?|[^/\\]+\.(?:pem|p12|pfx|key|kdbx))$", re.I)


def digest(b):
    return hashlib.sha256(b).hexdigest()[:12]


def linked(p):
    return p.is_symlink() or getattr(p, "is_junction", lambda: False)()


class Audit:
    def __init__(self, terms):
        self.terms = [s.casefold() for s in terms]
        self.rows = []
        self.items = 0
        self.size = 0
        self.stopped = False

    def note(self, kind, rule, location, line=None):
        row = dict(kind=kind, rule=rule, location=location)
        if line is not None:
            row["line"] = line
        self.rows.append(row)

    def text(self, value, loc):
        for key, pattern in PATTERNS:
            match = pattern.search(value)
            if match:
                self.note("review", key, loc, value.count("\n", 0, match.start()) + 1)
        if self.terms and any(s in value.casefold() for s in self.terms):
            self.note("review", "custom_term", loc)

    def name(self, name, loc):
        self.text(name, loc + "/name")
        if PRIVATE.search(name):
            self.note("review", "sensitive_filename", loc)

    def room(self, n, loc):
        if self.stopped:
            raise OverflowError
        self.items += 1
        if self.items > COUNT or self.size + n > TOTAL:
            self.stopped = True
            raise OverflowError
        if n > LIMIT:
            self.note("gap", "large_item", loc)
            return False
        self.size += n
        return True

    def data(self, b, loc, depth=0, is_zip=False):
        if b.startswith(b"version https://git-lfs.github.com/spec/v1"):
            self.note("gap", "lfs_pointer", loc)
            return
        if is_zip or b.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            if depth >= 2:
                self.note("gap", "nested_zip", loc)
                return
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                if z.comment:
                    self.data(z.comment, loc + "/comment", depth + 1)
                for i, info in enumerate(z.infolist(), 1):
                    at = loc + "/zip:" + str(i)
                    self.name(info.orig_filename, at)
                    if info.extra:
                        self.note("gap", "zip_extra_metadata", at)
                    if info.comment:
                        self.data(info.comment, at + "/comment", depth + 1)
                    if stat.S_ISLNK(info.external_attr >> 16) or info.flag_bits & 1:
                        self.note("gap", "link_or_encrypted", at)
                    elif self.room(info.file_size, at) and not info.is_dir():
                        self.data(z.read(info), at, depth + 1, info.filename.lower().endswith(".zip"))
            return
        try:
            encoding = "utf-16" if b.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
            value = b.decode(encoding)
            if "\0" in value:
                self.note("gap", "binary", loc)
                return
        except UnicodeError:
            self.note("gap", "binary_or_other_encoding", loc)
            return
        self.text(value, loc)

    def path(self, p, relative="."):
        loc = "path:" + digest(relative.encode("utf-8", "surrogatepass"))
        self.name(p.name if relative == "." else relative, loc)
        if linked(p):
            self.note("gap", "link", loc)
        elif p.name.casefold() == ".git":
            self.note("gap", "git_metadata_excluded", loc)
        elif p.is_dir():
            for child in sorted(p.iterdir(), key=lambda x: x.name):
                self.path(child, child.name if relative == "." else relative + "/" + child.name)
        elif p.is_file():
            if self.room(p.stat().st_size, loc):
                with p.open("rb") as f:
                    b = f.read(LIMIT + 1)
                if len(b) > LIMIT:
                    self.note("gap", "changed_size", loc)
                else:
                    self.data(b, loc, is_zip=p.suffix.lower() == ".zip")
        else:
            self.note("gap", "missing_or_special", loc)

    def history(self, path):
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1", GIT_TERMINAL_PROMPT="0")

        def git(*args):
            return subprocess.check_output(["git", "-C", str(path), *args],
                                           env=env, stderr=subprocess.DEVNULL, timeout=15)

        if git("rev-parse", "--show-prefix").strip():
            raise ValueError
        if git("rev-parse", "--is-shallow-repository").strip() != b"false":
            self.note("gap", "shallow_history", "git")
        refs = git("for-each-ref", "--format=%(objecttype) %(objectname) %(refname)")
        for i, ref in enumerate(refs.splitlines(), 1):
            kind, oid, name = ref.split(b" ", 2)
            where = "ref:" + str(i)
            self.data(name, where)
            if kind == b"tag":
                if self.room(int(git("cat-file", "-s", oid.decode())), where):
                    self.data(git("cat-file", "tag", oid.decode()), where)
            elif kind != b"commit":
                self.note("gap", "non_commit_ref", where)
        seen = set()
        commits = git("rev-list", "--max-count=301", "--all", "HEAD").decode().splitlines()
        if len(commits) > 300:
            self.note("gap", "commit_limit", "git")
        for commit in commits[:300]:
            at = "commit:" + commit[:12]
            if self.room(int(git("cat-file", "-s", commit)), at):
                self.data(git("cat-file", "commit", commit), at)
            for entry in git("ls-tree", "-r", "-z", commit).split(b"\0"):
                if not entry:
                    continue
                meta, name = entry.split(b"\t", 1)
                mode, kind, obj = meta.decode().split()
                loc = at + "/blob:" + obj[:12]
                self.name(name.decode("utf-8"), loc)
                if obj in seen:
                    continue
                seen.add(obj)
                if kind != "blob":
                    self.note("gap", "submodule", loc)
                elif self.room(int(git("cat-file", "-s", obj)), loc):
                    self.data(git("cat-file", "blob", obj), loc, is_zip=name.lower().endswith(b".zip"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--history", action="store_true", help="Inspect local Git commits instead of working files")
    parser.add_argument("--terms-file", type=Path, help="Private UTF-8 terms, one per line, outside target")
    args = parser.parse_args()
    audit = Audit([])
    try:
        if args.terms_file:
            terms = [s.strip() for s in args.terms_file.read_text(encoding="utf-8-sig").splitlines() if s.strip()]
            if not terms or args.target.resolve() in args.terms_file.resolve().parents or args.terms_file.resolve() == args.target.resolve():
                raise ValueError
            audit = Audit(terms)
        if args.history:
            audit.history(args.target)
        else:
            audit.path(args.target)
    except OverflowError:
        audit.note("gap", "total_limit", "scan")
    except Exception as e:
        audit.note("gap", type(e).__name__, "scan")
    gaps = any(r["kind"] == "gap" for r in audit.rows)
    code = 2 if gaps else int(bool(audit.rows))
    print(json.dumps(dict(items=audit.items, findings=audit.rows, exit_code=code), indent=2))
    sys.exit(code)


if __name__ == "__main__":
    main()

"""Web links for the commit hashes on an idea.

The commits of an idea can live in any repo of the workspace -- the project's own, a submodule of
it (`app/`), another project's, or the workspace repo itself -- so each hash is looked up in those
repos, the project's own first, and linked to the origin of the repo that holds it.
"""
import os
import re
import subprocess
from itertools import chain
from urllib.parse import urlsplit, urlunsplit

from django.conf import settings

# Origins on these link to themselves; any other host is reached through GIT_WEB_HOST, because a
# clone URL (another port, an internal name) does not say where the web pages are.
PUBLIC_HOSTS = ("github.com", "gitlab.com", "codeberg.org")

HASH_RE = re.compile(r"[0-9a-fA-F]{4,64}")


def web_repo_url(origin):
    """`https://host/owner/repo` for a clone URL, or None when it has no known web page."""
    if "://" in origin:
        parts = urlsplit(origin)
        host, path = parts.hostname, parts.path
    else:
        # scp form, user@host:owner/repo; a local path has no "host:" part.
        match = re.fullmatch(r"(?:[^@/:]+@)?([^/:]+):(.+)", origin)
        host, path = match.groups() if match else (None, "")
    path = path.strip("/").removesuffix(".git")
    if not host or not path:
        return None
    if host in PUBLIC_HOSTS:
        return f"https://{host}/{path}"
    web_host = settings.GIT_WEB_HOST or _parent_url(settings.GIT_WEB_BASE)
    return f"{web_host}/{path}" if web_host else None


def _parent_url(url):
    """`url` without its last path segment: the host part of the older GIT_WEB_BASE."""
    if not url:
        return ""
    parts = urlsplit(url)
    return urlunsplit(parts._replace(path=parts.path.rpartition("/")[0]))


def web_urls(hashes, folder, other_folders):
    """The web link of each of `hashes` (same order), None where there is none.

    Searches `folder`, then the workspace repo, then `other_folders`, each with its submodules,
    and stops as soon as every hash is found; `other_folders` is only read if it gets that far.
    """
    urls = {}
    missing = list(dict.fromkeys(h for h in hashes if HASH_RE.fullmatch(h)))
    if not missing:
        return [None] * len(hashes)
    searched = False
    for repo in _repos(chain([folder, ""], other_folders)):
        searched = True
        found = _lookup(repo, missing)
        if found:
            repo_url = web_repo_url(_git(repo, "config", "--get", "remote.origin.url").strip())
            if repo_url:
                urls.update((commit, f"{repo_url}/commit/{full}") for commit, full in found.items())
            missing = [commit for commit in missing if commit not in found]
        if not missing:
            break
    # No repo to look in at all (the workspace is not mounted here): guess from the folder name.
    if not searched and settings.GIT_WEB_BASE:
        urls = {commit: f"{settings.GIT_WEB_BASE}/{folder}/commit/{commit}" for commit in missing}
    return [urls.get(commit) for commit in hashes]


def _repos(folders):
    """The checked-out repos of `folders` (relative to the workspace root), each one once."""
    seen = set()

    def walk(path):
        path = os.path.normpath(path)
        if path in seen:
            return
        seen.add(path)
        if os.path.exists(os.path.join(path, ".git")):
            yield path
        # `app/` also when unlisted: the code repo of a two-repo project.
        for sub in [*_submodules(path), "app"]:
            child = os.path.join(path, sub)
            if os.path.exists(os.path.join(child, ".git")):
                yield from walk(child)

    for folder in folders:
        yield from walk(os.path.join(settings.WORKSPACE_ROOT, folder))


def _submodules(path):
    try:
        with open(os.path.join(path, ".gitmodules"), encoding="utf-8") as f:
            return re.findall(r"^\s*path\s*=\s*(.+?)\s*$", f.read(), re.MULTILINE)
    except (OSError, UnicodeDecodeError):
        return []


def _lookup(repo, hashes):
    """{hash: full hash} for those of `hashes` that name a commit in `repo`."""
    out = _git(repo, "cat-file", "--batch-check", input="".join(f"{h}^{{commit}}\n" for h in hashes))
    found = {}
    # One line per input: "<full> commit <size>", or "<input> missing"/"ambiguous".
    for commit, line in zip(hashes, out.splitlines()):
        fields = line.split()
        if len(fields) == 3 and fields[1] == "commit":
            found[commit] = fields[0]
    return found


def _git(repo, *args, input=None):
    """stdout of a read-only git command in `repo`, "" if git cannot run."""
    # A partial clone would otherwise ask its remote for every hash it does not have.
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    try:
        return subprocess.run(
            ["git", "-C", repo, *args],
            input=input, env=env, capture_output=True, text=True, timeout=5,
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""

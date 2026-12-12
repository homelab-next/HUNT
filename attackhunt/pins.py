"""The commit and the sha256 each download must match, read from pins.toml before anything is fetched.

Nothing here writes a pin: changing one is an edit of pins.toml by a person, after `--record` has shown the hash.
"""

import hashlib
import re
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PINS = Path(__file__).parent / "pins.toml"
HOSTS = ("codeload.github.com", "rules.emergingthreats.net")
KEYS = {"name", "repo", "commit", "url", "sha256"}
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")


def read(path=None):
    """{name: pin} of a pins file, checked: a fault raises ValueError."""
    try:
        data = tomllib.loads(Path(path or PINS).read_bytes().decode("utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError(f"cannot read the pins: {str(error)[:200]}") from None
    rows = data.get("source")
    if not isinstance(rows, list) or set(data) - {"source"}:
        raise ValueError("the pins file is a list of [[source]]")
    found = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) - KEYS or not NAME.fullmatch(str(row.get("name", ""))):
            raise ValueError(f"a pin has an unknown key or a bad name: {str(row)[:100]}")
        name = row["name"]
        if name in found:
            raise ValueError(f"{name} is pinned twice")
        if "url" in row:
            if urllib.parse.urlsplit(str(row["url"])).hostname not in HOSTS or not str(row["url"]).startswith("https://"):
                raise ValueError(f"{name}: the url is an https address on the list of hosts")
        elif not re.fullmatch(r"[0-9a-f]{40}", str(row.get("commit", ""))) or not row.get("repo"):
            raise ValueError(f"{name}: a repo and a full 40-character commit are needed")
        if not re.fullmatch(r"[0-9a-f]{64}|", str(row.get("sha256", ""))):
            raise ValueError(f"{name}: sha256 is 64 hex digits, or empty until it has been recorded")
        found[name] = row
    return found


def pin_of(name, pins):
    if name not in pins:
        raise ValueError(f"{name}: no pin in pins.toml")
    return pins[name]


def url_of(pin):
    """The address a pinned source is fetched from: its commit, never a branch."""
    return pin.get("url") or f"https://codeload.github.com/{pin['repo']}/tar.gz/{pin['commit']}"


def check_url(url):
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in HOSTS:
        raise ValueError(f"{url[:100]} is not an https address on the list of hosts")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def opener():
    return urllib.request.build_opener(_Redirects)


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def verify(name, path, pin, record=False):
    """The tarball's sha256, after it matched the pin. An empty pin passes only with record. Raises ValueError."""
    found = sha256_of(path)
    if pin.get("sha256") != found and not (record and not pin.get("sha256")):
        raise ValueError(f"{name}: the tarball hashes to {found}, the pin says {pin.get('sha256') or 'nothing'}; "
                         "run with --record to see a hash, and edit pins.toml if you accept it")
    return found


def fetch(name, folder, pinmap, limit, record=False, filename=None):
    """The pinned source's tarball in folder, fetched by its commit when it is not there, and checked against its
    sha256 either way. A download that does not match is deleted, not kept."""
    pin = pin_of(name, pinmap)
    path = Path(folder) / (filename or f"{name}.tar.gz")
    if not path.is_file():
        url = url_of(pin)
        check_url(url)
        part, size = path.with_suffix(".part"), 0
        try:
            with opener().open(urllib.request.Request(url, headers={"User-Agent": "attackhunt"}), timeout=300) \
                    as response, open(part, "wb") as handle:
                while chunk := response.read(1 << 20):
                    size += len(chunk)
                    if size > limit:
                        raise ValueError(f"{name}: the tarball is larger than {limit} bytes")
                    handle.write(chunk)
            verify(name, part, pin, record)
        except BaseException:
            part.unlink(missing_ok=True)
            raise
        part.rename(path)
    else:
        verify(name, path, pin, record)
    return path

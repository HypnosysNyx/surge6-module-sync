#!/usr/bin/env python3
"""Fetch public QX/Loon sources, then compile them using pinned Script-Hub."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parent
MAX_BYTES = 2_000_000
TYPES = {"qx-rewrite", "loon-plugin"}
HTML = re.compile(r"\A\s*(?:<!--.*?-->\s*)*<(?:!doctype\b|html\b|head\b|body\b|title\b|script\b)", re.I | re.S)
SECTIONS = re.compile(r"^\[([^\]]+)\](?:\s*[#;].*)?$")
ASSIGN = re.compile(r"^[^=]+?\s*=\s*\S")
RULE = re.compile(
    r"^(?:DOMAIN(?:-SUFFIX|-KEYWORD|-SET|-WILDCARD)?|IP-CIDR6?|IP-ASN|GEOIP|"
    r"RULE-SET|USER-AGENT|URL-REGEX|PROCESS-NAME|DEST-PORT|SRC-(?:IP|PORT)|"
    r"IN-PORT|SUBNET|PROTOCOL|NETWORK|SCRIPT|HOSTNAME-TYPE|DEVICE-NAME|"
    r"CELLULAR-RADIO|AND|OR|NOT|FINAL),\s*\S", re.I
)
ASSIGN_SECTIONS = {
    "General", "Host", "Proxy", "Proxy Group", "Panel", "MITM", "SSID Setting",
    "WireGuard", "Port Forwarding", "DNS", "Local DNS Mapping",
}
SECTION_NAMES = {name.casefold(): name for name in ASSIGN_SECTIONS | {
    "Rule", "Script", "URL Rewrite", "Body Rewrite", "Header Rewrite",
    "Map Local", "Map Remote", "IP Rewrite",
}}
CREDENTIAL = re.compile(
    r"(?ix) -----BEGIN[\x20A-Z]*PRIVATE[\x20]KEY-----"
    r"|\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b"
    r"|\b(?:gh[pousr]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|sk-(?:proj-)?[a-z0-9_-]{20,}"
    r"|AKIA[A-Z0-9]{16}|eyJ[a-z0-9_-]{8,}\.eyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{12,})\b"
    r"|\b(?:bearer|basic)[ \t]+[a-z0-9+/_=-]{16,}"
    r"""|(?:[?&]|^|[\s,;"'])"""
    r"(?:[a-z0-9_-]*(?:token|password|passwd|secret|cookie|authorization|api[-_]?key|uuid|private[-_]?key))"
    r"""["']?\s*[:=]\s*["']?(?!true\b|false\b|none\b|null\b|optional\b|never\b)"""
    r"""[a-z0-9._+/=-]{4,}(?=$|[\s&,;"'#])""",
    re.M
)


class Invalid(ValueError):
    """An error that is safe to report without including source contents."""


def check_credentials(value):
    if CREDENTIAL.search(value) or CREDENTIAL.search(unquote(value)):
        raise Invalid("credential-pattern")


def public_https(url):
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise Invalid("invalid-https-url") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or any(c.isspace() for c in url)
            or parsed.fragment or "/_end_/" in url):
        raise Invalid("invalid-https-url")
    check_credentials(url)
    return url


class PublicRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, url):
        public_https(url)
        return super().redirect_request(req, fp, code, msg, headers, url)


def decode_body(raw, content_type=""):
    if not raw.strip():
        raise Invalid("empty")
    if len(raw) > MAX_BYTES:
        raise Invalid("size-limit")
    try:
        value = raw.decode("utf-8-sig")
    except UnicodeError:
        raise Invalid("non-utf8") from None
    if content_type in ("text/html", "application/xhtml+xml") or HTML.match(value):
        raise Invalid("html")
    if "\0" in value:
        raise Invalid("nul-byte")
    return value


def inspect_module(raw, content_type="", check_credentials_enabled=True):
    body = decode_body(raw, content_type)
    if check_credentials_enabled:
        check_credentials(body)
    names = re.findall(r"(?m)^#!name\s*=\s*([^\r\n]+)", body)
    if len(names) != 1 or not names[0].strip() or re.search(r"(?mi)^#!error\s*=", body):
        raise Invalid("invalid-name-or-parser-error")
    content = {}
    section = ""
    for line in body.splitlines():
        line = line.strip()
        if match := SECTIONS.fullmatch(line):
            section = SECTION_NAMES.get(match[1].casefold(), "")
        elif section and line and not line.startswith(("#", ";", "//")):
            content.setdefault(section, []).append(line)
    valid = []
    for section, lines in content.items():
        if section == "Rule":
            ok = any(RULE.match(line) and (line.upper().startswith("FINAL,") or line.count(",") >= 2)
                     for line in lines)
        elif section == "Script":
            ok = any(ASSIGN.match(line) and re.search(r"\btype\s*=", line)
                     and re.search(r"\bscript-path\s*=\s*[^,]+", line) for line in lines)
        elif section == "URL Rewrite":
            ok = any(len(line.split()) >= 3 and line.split()[2] in
                     ("302", "307", "header", "reject", "reject-200", "reject-dict", "reject-array",
                      "reject-img", "reject-drop", "reject-tinygif", "reject-404") for line in lines)
        elif section == "Body Rewrite":
            ok = any(re.match(r"^http-(?:request|response)(?:-jq)?\s+\S+\s+\S", line) for line in lines)
        elif section == "Header Rewrite":
            ok = any(re.match(r"^http-(?:request|response)\s+\S+\s+header-\S+\s+\S", line) for line in lines)
        elif section == "Map Local":
            ok = any(re.match(r"^\S+\s+(?:data-type|data|status-code|header)\s*=", line) for line in lines)
        elif section in {"Map Remote", "IP Rewrite"}:
            ok = any(len(line.split()) >= 2 for line in lines)
        elif section in ASSIGN_SECTIONS:
            ok = any(ASSIGN.match(line) for line in lines)
        else:
            ok = False
        if ok:
            valid.append(section)
    if not valid:
        raise Invalid("no-valid-sections")
    return names[0].strip(), valid


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def fetch(source):
    url = source["upstream_url"]
    opener = build_opener(PublicRedirect())
    for attempt in range(3):
        status = None
        try:
            req = Request(url, headers={"User-Agent": "script-hub/1.0.0"})
            with opener.open(req, timeout=15) as response:
                status = response.status
                if status != 200:
                    raise Invalid(f"http-{status}")
                content_type = response.headers.get("Content-Type", "").split(";", 1)[0].lower()
                raw = response.read(MAX_BYTES + 1)
                body = decode_body(raw, content_type)
                return dict(body=body, http_status=status, final_url=public_https(response.url),
                            source_sha256=sha256(raw).hexdigest())
        except Invalid as error:
            return dict(error=str(error), http_status=status)
        except HTTPError as error:
            status = error.code
            error.close()
            if status not in {408, 425, 429, 500, 502, 503, 504} or attempt == 2:
                return dict(error=f"http-{status}", http_status=status)
        except (URLError, TimeoutError, OSError):
            if attempt == 2:
                return dict(error="download-failed", http_status=status)
        time.sleep(attempt + 1)


def load_sources(path):
    values = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(values, list) or not values:
        raise Invalid("invalid-source-list")
    ids, slugs = set(), set()
    for row in values:
        if (type(row["id"]) is not int or row["id"] < 1 or row["id"] in ids
                or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", row["slug"]) or row["slug"] in slugs
                or not row["name"].strip() or row["name"] != row["name"].strip()
                or any(c in row["name"] for c in "\r\n")
                or row["source_type"] not in TYPES or type(row["enabled"]) is not bool
                or not isinstance(row["arguments"], dict)):
            raise Invalid("invalid-source-row")
        public_https(row["upstream_url"])
        check_credentials(row["name"])
        for key, val in row["arguments"].items():
            if not re.fullmatch(r"\w+", key, re.ASCII) or not re.fullmatch(r"[^\r\n,]+", val):
                raise Invalid("invalid-argument")
            check_credentials(f"{key}={val}")
        if "policy_argument" in row and row["policy_argument"] not in row["arguments"]:
            raise Invalid("unknown-policy-argument")
        ids.add(row["id"])
        slugs.add(row["slug"])
    return values


def parser_input(source, fetched):
    url = source["upstream_url"]
    options = {"type": source["source_type"], "target": "surge-module", "del": "true", "jqEnabled": "true"}
    if args := source["arguments"]:
        options["argument"] = "&".join(f"{k}={quote(v, safe='')}" for k, v in args.items())
    if key := source.get("policy_argument"):
        options["policy"] = source["arguments"][key]
    request = f"http://script.hub/file/_start_/{url}/_end_/{source['slug']}.sgmodule?{urlencode(options)}"
    return dict(url=url, request=request, body=fetched["body"])


def compile_sources(jobs):
    if not jobs:
        return []
    command = ["node", str(ROOT / "convert.mjs")]
    if os.getenv("SURGE_SYNC_ISOLATE_NETWORK") == "1":
        command = ["bwrap", "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev",
                   "--proc", "/proc", "--", *command]
    try:
        proc = subprocess.run(command, input=json.dumps(jobs), text=True, encoding="utf-8",
                              capture_output=True, timeout=max(25, 6 * len(jobs)), check=True)
        results = json.loads(proc.stdout)
        if len(results) != len(jobs):
            raise Invalid("parser-result-count")
        return results
    except (OSError, ValueError, subprocess.SubprocessError):
        return [{"error": "converter-process-failed"} for _ in jobs]


def unique_script_names(body):
    # Surge script labels identify rules. Preserve their order and keep the
    # first label stable for references from other sections.
    lines = body.splitlines()
    indices = {}
    script = False
    for index, line in enumerate(lines):
        if match := SECTIONS.fullmatch(line.strip()):
            script = match[1].casefold() == "script"
        elif script and not line.lstrip().startswith(("#", ";", "//")) and ASSIGN.match(line):
            indices.setdefault(line.split("=", 1)[0].strip(), []).append(index)
    used = set(indices)
    for name, positions in indices.items():
        suffix = 2
        for index in positions[1:]:
            while f"{name} ({suffix})" in used:
                suffix += 1
            label = f"{name} ({suffix})"
            lines[index] = f"{label} = {lines[index].split('=', 1)[1].lstrip()}"
            used.add(label)
    return "\n".join(lines)


def render_module(source, parsed, synced_at):
    if parsed.get("error"):
        raise Invalid(parsed["error"])
    if parsed.get("status") != 200 or not isinstance(parsed.get("body"), str):
        raise Invalid("parser-response-invalid")
    body = parsed["body"]
    inspect_module(body.encode(), check_credentials_enabled=False)
    if re.search(r"(?i)https?://(?:[\w-]+\.)?script\.hub(?:[:/]|$)", "\n".join(
            line for line in body.splitlines() if not line.lstrip().startswith(("#", ";", "//")))):
        raise Invalid("script-hub-runtime-dependency")
    descriptions = re.findall(r"(?m)^#!desc\s*=\s*(\S[^\r\n]*)", body)
    context = " · " + descriptions[0].strip() if descriptions else ""
    cleaned = re.sub(r"(?m)^#!(?:name|desc)\s*=[^\n]*\n?", "", body).strip()
    policy = source.get("policy_argument")
    for key, value in source["arguments"].items():
        if key == policy:
            if not re.search(rf",\s*{re.escape(value)}\s*(?:,|$)", cleaned, re.M):
                raise Invalid("policy-argument-not-applied")
            continue
        placeholder = "{{{" + key + "}}}"
        defaults = re.search(r"(?m)^#!arguments\s*=(.*)$", cleaned)
        matches = bool(defaults and re.search(
            rf'(?:^|,)\s*{re.escape(key)}\s*:\s*(?:{re.escape(value)}|"{re.escape(value)}")\s*(?:,|$)',
            defaults[1]))
        if not matches and placeholder in cleaned:
            cleaned = cleaned.replace(placeholder, value)
        elif not matches:
            raise Invalid("module-argument-not-applied")
    header = (f"#!name={source['name']}\n"
              f"#!desc=上游 {source['upstream_url']} · 同步 {synced_at[:10]} UTC{context}\n")
    raw = (header + unique_script_names(cleaned) + "\n").encode()
    _, sections = inspect_module(raw)
    return raw, sections


def atomic_write(path, raw):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        try:
            os.fchmod(temp.fileno(), 0o644)
            temp.write(raw)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(temp.name, path)
        finally:
            Path(temp.name).unlink(missing_ok=True)


def verify(sources, dist):
    manifest = json.loads((dist / "manifest.json").read_text(encoding="utf-8"))
    rows = {row["id"]: row for row in manifest["modules"]}
    expected = {s["slug"] + ".sgmodule" for s in sources if s["enabled"]}
    if set(rows) != {s["id"] for s in sources} or {p.name for p in dist.glob("*.sgmodule") if p.name != "all-in-one.sgmodule"} != expected:
        raise Invalid("manifest-or-file-set-mismatch")
    sections = set()
    for source in sources:
        row = rows[source["id"]]
        if not source["enabled"]:
            if row["status"] != "disabled":
                raise Invalid("disabled-status-mismatch")
            continue
        file = source["slug"] + ".sgmodule"
        if row["status"] != "ok" or row["http_status"] != 200 or row["file"] != file:
            raise Invalid(f"#{source['id']}: sync-incomplete")
        raw = (dist / file).read_bytes()
        name, valid = inspect_module(raw)
        if (name != source["name"] or row["upstream_url"] != source["upstream_url"]
                or sha256(raw).hexdigest() != row["sha256"] or valid != row["sections"]
                or not re.search(rb"(?m)^#!desc=\S", raw)):
            raise Invalid(f"#{source['id']}: manifest-mismatch")
        sections.update(valid)
        print(f"OK #{source['id']:03} {file} bytes={len(raw)} sections={','.join(valid)}")
    check_credentials((dist / "manifest.json").read_text(encoding="utf-8"))
    print(f"verified={len(expected)} missing=0 empty=0 html=0 credential_patterns=0 "
          f"sha256_mismatch=0 sections={len(sections)}")


def synchronize(sources, dist, workers, allow_partial):
    active = [source for source in sources if source["enabled"]]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        inputs = dict(zip((source["id"] for source in active), pool.map(fetch, active)))
    jobs = [source for source in active if "body" in inputs[source["id"]]]
    converted = dict(zip((source["id"] for source in jobs),
                         compile_sources([parser_input(s, inputs[s["id"]]) for s in jobs])))
    synced_at = utc_now()
    report = []
    for source in sources:
        ident = source["id"]
        path = dist / (source["slug"] + ".sgmodule")
        row = dict(id=ident, file=path.name, upstream_url=source["upstream_url"],
                   sha256=None, synced_at=synced_at, status="disabled", sections=[])
        report.append(row)
        if not source["enabled"]:
            continue
        fetched = inputs[ident]
        row.update({k: v for k, v in fetched.items() if k not in {"body", "error"}})
        try:
            if "error" in fetched:
                raise Invalid(fetched["error"])
            raw, sections = render_module(source, converted[ident], synced_at)
            atomic_write(path, raw)
            row.update(status="ok", sha256=sha256(raw).hexdigest(), sections=sections)
        except (Invalid, OSError) as error:
            reason = str(error) if isinstance(error, Invalid) else "output-write-failed"
            row.update(status="failed", error=reason, retained=path.is_file())
            if row["retained"]:
                previous = path.read_bytes()
                row["sha256"] = sha256(previous).hexdigest()
                try:
                    row["sections"] = inspect_module(previous)[1]
                except Invalid:
                    row["retained_valid"] = False
        print(f"#{ident:03} HTTP {row.get('http_status') or '-'} {row['status']} "
              f"{path.name} {'/'.join(row['sections']) or row.get('error', '')}"
              + (f" retained={row['retained']}" if row["status"] == "failed" else ""))
    counts = {status: sum(row["status"] == status for row in report)
              for status in ("ok", "failed", "disabled")}
    manifest = dict(schema=1, synced_at=synced_at, counts=counts, modules=report)
    payload = json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
    check_credentials(payload)
    atomic_write(dist / "manifest.json", payload.encode())
    print(" ".join(f"{key}={value}" for key, value in counts.items()))
    return int(counts["failed"] != 0 and not allow_partial)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sources", type=Path, default=ROOT / "sources.json")
    parser.add_argument("--dist", type=Path, default=ROOT / "dist")
    parser.add_argument("--workers", type=int, default=8, choices=range(1, 17),
                        metavar="1..16")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--allow-partial", action="store_true")
    action.add_argument("--verify", action="store_true")
    args = parser.parse_args()
    try:
        sources = load_sources(args.sources)
        args.dist.mkdir(parents=True, exist_ok=True)
        with (args.dist / ".sync.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if args.verify:
                verify(sources, args.dist)
                return 0
            return synchronize(sources, args.dist, args.workers, args.allow_partial)
    except (Invalid, KeyError, TypeError, AttributeError, OSError, ValueError) as error:
        parser.exit(2, f"error: {str(error) if isinstance(error, Invalid) else type(error).__name__}\n")


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Merge public Surge modules and validate the result before replacing dist files."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import fcntl
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from sync_modules import (ROOT, SECTIONS, Invalid, atomic_write, check_credentials,
                          decode_body, public_https)

BUNDLE = 'all-in-one.sgmodule'
MANIFEST = 'bundle-manifest.json'
BUILTINS = {'DIRECT', 'REJECT', 'REJECT-TINYGIF', 'REJECT-NO-DROP', 'REJECT-DROP'}
SECTIONS_ORDER = ('General', 'Host', 'Rule', 'URL Rewrite', 'Header Rewrite', 'Body Rewrite',
                  'Map Local', 'Map Remote', 'IP Rewrite', 'SSID Setting', 'Script', 'Panel', 'MITM')
LIST_KEYS = {'General': {'skip-proxy', 'force-http-engine-hosts', 'always-real-ip',
                         'always-raw-tcp-hosts', 'tun-excluded-routes', 'dns-server',
                         'encrypted-dns-server'}, 'MITM': {'hostname', 'client-source-address'}}
MITM_KEYS = LIST_KEYS['MITM'] | {'skip-server-cert-verify', 'tcp-connection', 'h2'}
PLACEHOLDER = re.compile(r'\{\{\{([^{}]+)\}\}\}')
LIST_OPERATOR = re.compile(r'^%(APPEND|INSERT)%\s*(.*)$', re.S)
SCRIPT_URL = re.compile(r'''(?:^|,)\s*script-path\s*=\s*(?:"([^"]+)"|'([^']+)'|([^,\s]+))''')
SCRIPT_REFERENCE = re.compile(r'''(\bscript-name\s*=\s*)(?:"([^"]+)"|([^,]+))''')
HOST = re.compile(r'-?(?:[a-z0-9*?_-]+(?:\.[a-z0-9*?_-]+)*|<[a-z-]+>)(?::\d{1,5})?', re.I | re.ASCII)
PRIVATE_PATH = re.compile(r'(?i)(?<![\w./-])(?:/home/[\w.-]+/|/Users/[\w.-]+/|[A-Z]:[\\/]Users[\\/]|file[:][/][/])')
SERVICE = 'https://services.nssurge.com/v1/'
VERSION = '6012000'


def safe(value):
    check_credentials(value)
    if PRIVATE_PATH.search(value) or PRIVATE_PATH.search(unquote(value)):
        raise Invalid('private-path-pattern')


def fields(line, nested=False):
    """Split on field commas, keeping quoted values and logical rule operands intact."""
    parts, start, depth, quote, escaped = [], 0, 0, None, False
    for pos, ch in enumerate(line):
        if escaped:
            escaped = False
        elif ch == '\\':
            escaped = True
        elif quote:
            if ch == quote:
                quote = None
        elif ch in ('"', "'") and (not line[start:pos].strip() or line[pos - 1] in '=:' or line[pos - 1].isspace()):
            quote = ch
        elif nested and ch == '(':
            depth += 1
        elif nested and ch == ')':
            depth -= 1
        elif ch == ',' and not depth:
            parts.append(line[start:pos].strip())
            start = pos + 1
    parts.append(line[start:].strip())
    return parts


def assignment(line):
    key, equals, value = line.partition('=')
    if not key.strip() or not equals:
        raise Invalid('expected key=value')
    return key.strip(), value.strip()


def read_sections(body, module=False):
    sections = {}
    header = {}
    section = None
    # Some legacy modules embed sample Surge sections inside C-style comments.
    if module:
        body = re.sub(r'(?ms)^[ \t]*/\*.*?^[ \t]*\*/[ \t]*$', '', body.replace('\r', ''))
    else:
        body = body.replace('\r', '')
    for line in body.splitlines():
        line = line.strip()
        if module and section == 'Host':
            line = line.split(' //', 1)[0].rstrip()
        if section is None and module and line.startswith('#!') and '=' in line:
            key, value = assignment(line[2:])
            header[key.casefold()] = value
        elif module and section and line.startswith('#!PROFILE-VERSION-REQUIRED 10 '):
            # Legacy version 10 is supported on the iOS 6 target.
            sections[section].append(line.removeprefix('#!PROFILE-VERSION-REQUIRED 10 '))
        elif line.startswith('#!include'):
            raise Invalid('unresolved include')
        elif match := SECTIONS.fullmatch(line):
            section = match[1]
            sections.setdefault(section, [])
        elif line and not line.startswith(('#', ';', '//')):
            if section is None:
                raise Invalid('content before first section')
            sections[section].append(line)
    return header, sections


class AssetRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, url):
        parsed = urlsplit(url)
        # GitHub hands out short-lived signed release URLs. Only the public source
        # URL is recorded. The signed redirect is never persisted or logged.
        if parsed.hostname != 'release-assets.githubusercontent.com':
            public_https(url)
        elif (parsed.scheme != 'https' or parsed.username is not None
              or parsed.password is not None):
            raise Invalid('unsafe release redirect')
        return super().redirect_request(req, fp, code, msg, headers, url)


def download(url, *, script=False):
    public_https(url)
    opener = build_opener(AssetRedirect())
    max_bytes = 2_000_000
    for attempt in range(3):
        try:
            headers = {'User-Agent': 'Surge iOS/3500'}
            if script:
                headers['Range'] = 'bytes=0-4095'
            with opener.open(Request(url, headers=headers), timeout=12) as response:
                body = response.read(4096 if script else max_bytes + 1)
                kind = response.headers.get_content_type()
                if script and len(body) == 4096:
                    # A range can stop mid-character. Decode only a complete prefix.
                    body = body.decode('utf-8-sig', errors='ignore').encode()
                return response.status, decode_body(body, kind)
        except HTTPError as error:
            status = error.code
            error.close()
            if status in {404, 410} or status not in {403, 408, 425, 429, 500, 502, 503, 504}:
                return status, None
        except Invalid:
            raise
        except URLError as error:
            status = 'network-' + type(error.reason).__name__
        except (TimeoutError, OSError) as error:
            status = 'network-' + type(error).__name__
        if attempt < 2:
            time.sleep(attempt + 1)
    return status, None


def load_module(source, dist, cache):
    url = source['url']
    if source['source_kind'] == 'local_dist':
        if not re.fullmatch(r'dist/[a-z0-9-]+\.sgmodule', url) or url == f'dist/{BUNDLE}':
            raise Invalid('invalid local_dist path')
        return 'local', decode_body((dist / Path(url).name).read_bytes())
    if source['source_kind'] != 'native_url':
        raise Invalid('unknown source_kind')
    public_https(url)
    if cache and (cached := cache / (sha256(url.encode()).hexdigest() + '.sgmodule')).is_file():
        return 'cache', decode_body(cached.read_bytes())
    status, body = download(url)
    if body is None and source.get('fallback_sha256') and (
            isinstance(status, str) or status in {403, 408, 425, 429, 500, 502, 503, 504}):
        snapshot = ROOT / 'vendor' / 'upstream' / (source['slug'] + '.sgmodule')
        raw = snapshot.read_bytes()
        if sha256(raw).hexdigest() != source['fallback_sha256']:
            raise Invalid(f'{source["slug"]}: upstream snapshot hash mismatch')
        return f'snapshot ({status})', decode_body(raw)
    if cache and body is not None:
        atomic_write(cached, body.encode())
    return status, body


def module_lines(source, body):
    header, sections = read_sections(body, module=True)
    if not header.get('name') or not sections or header.get('error'):
        raise Invalid('invalid module header or sections')
    if header.get('system', 'ios').casefold() not in {'ios', 'mac,ios', 'ios,mac'}:
        raise Invalid('unexpected module platform restriction')
    defaults = {}
    for item in fields(header.get('arguments', '')):
        key, sep, val = item.partition(':')
        if sep:
            val = val.strip()
            defaults[key.strip()] = val[1:-1] if val.startswith('"') and val.endswith('"') else val
    arguments = {**defaults, **source['arguments']}
    missing = set()
    used = set()

    def replace(match):
        key = match[1]
        if key not in arguments:
            missing.add(key)
            return ''
        used.add(key)
        return arguments[key]

    for name, lines in sections.items():
        sections[name] = [PLACEHOLDER.sub(replace, line) for line in lines]
        if any('{{{' in line or '}}}' in line for line in sections[name]):
            raise Invalid('unexpanded template')
    if missing:
        raise Invalid('missing arguments ' + ', '.join(sorted(missing)))
    return sections, sorted(used), header.get('requirement', '')


def normalize_script(line, source):
    key, value = assignment(line)
    match = SCRIPT_URL.search(value)
    if not match:
        raise Invalid('script-path is missing')
    group = next(i for i in (1, 2, 3) if match[i])
    url = match[group]
    if not urlsplit(url).scheme and source['source_kind'] == 'native_url':
        url = urljoin(source['url'], url)
        start, end = match.span(group)
        value = value[:start] + url + value[end:]
    public_https(url)
    value = re.sub(r'(?<=,)\s*require-body\s*=', ' requires-body=', value)
    pattern = re.search(r'((?:^|,)\s*pattern\s*=\s*)(.*?)(?=,\s*[a-z][\w-]*\s*=|$)', value)
    if pattern and ',' in pattern[2] and not pattern[2].startswith('"'):
        start, end = pattern.span(2)
        quoted = '"' + re.sub(r'(?<!\\)"', r'\\"', pattern[2].rstrip()) + '"'
        value = value[:start] + quoted + value[end:]
    return url, f'{key} = {value}'


def unique_label(label, slug, taken):
    if label.casefold() not in taken:
        return label
    candidate = f'{slug} {label}'
    i = 2
    while candidate.casefold() in taken:
        candidate = f'{slug} {label} ({i})'
        i += 1
    return candidate


def rule_parts(line):
    kind, sep, operand = line.partition(',')
    if not sep:
        raise Invalid('missing Rule fields')
    parts = [kind.strip().upper(), *fields(operand, nested=kind.strip().upper() in {'AND', 'OR', 'NOT'})]
    index = 1 if parts[0] == 'FINAL' else 2
    if len(parts) <= index or not parts[index]:
        raise Invalid('missing Rule target')
    return parts, index


def normalize_body_rewrite(line):
    kind, pattern, expression = line.split(None, 2)
    if kind.endswith('-jq') or '"' not in expression:
        return line
    if expression.startswith('storefrontId" : ".*" storefrontId" : "'):
        search, replacement = expression.split(' storefrontId', 1)
        tokens = [search, 'storefrontId' + replacement]
    elif '\\"' in expression and expression.startswith('"') and expression.endswith('"'):
        # Already quoted, including JSON strings escaped by the upstream.
        return line
    else:
        tokens = expression.split()
    if len(tokens) % 2:
        raise Invalid('ambiguous Body Rewrite parameters')
    for index, token in enumerate(tokens):
        if '"' in token and not (token.startswith('"') and token.endswith('"')):
            tokens[index] = '"' + re.sub(r'(?<!\\)"', r'\\"', token) + '"'
    return f'{kind} {pattern} ' + ' '.join(tokens)


def set_value(settings, section, key, value, source, report):
    match = LIST_OPERATOR.fullmatch(value)
    if key not in LIST_KEYS[section] and not match:
        previous = settings.setdefault(key, value)
        if previous != value:
            raise Invalid(f'conflicting [{section}] {key}')
        return
    op, value = match.groups() if match else ('override', value)
    if op == 'override':
        raise Invalid(f'list override [{section}] {key} requires an explicit merge operator')
    items = settings.setdefault(key, {'INSERT': {}, 'APPEND': {}})
    if not isinstance(items, dict):
        raise Invalid(f'inconsistent [{section}] {key} operator')
    for item in fields(value):
        if not item:
            continue
        if section == 'MITM' and key == 'hostname':
            try:
                safe(item)
            except Invalid:
                if source.get('drop_opaque_hosts') is True:
                    report['omissions'].append({'section': section, 'reason': 'credential-like hostname removed'})
                    continue
                raise
            if not HOST.fullmatch(item):
                try:
                    ipaddress.IPv6Address(item.removeprefix('-'))
                except ValueError:
                    raise Invalid('invalid MITM hostname') from None
        label = item.casefold() if section == 'MITM' and key == 'hostname' else item
        items[op].setdefault(label, item)


def map_rule(line, source, allowed, names, report):
    parts, index = rule_parts(line)
    if parts[0] == 'FINAL':
        raise Invalid('module FINAL would shadow base profile')
    if parts[0] == 'SCRIPT' and parts[1] in names:
        parts[1] = names[parts[1]]
    target = parts[index]
    resolved = source['policy_map'].get(target, target)
    if resolved == target and target not in allowed and target.casefold() == 'proxy':
        resolved = source['arguments'].get('PROXY', '全球手动场景')
    if resolved not in allowed:
        raise Invalid(f'unknown Rule policy {resolved!r}')
    if target != resolved:
        report['policy_mappings'][target] = resolved
    parts[index] = resolved
    return ','.join(parts), tuple(parts[:index] + parts[index+1:])


def merged_settings(settings, section):
    lines = []
    for key, value in settings.items():
        if isinstance(value, dict):
            first = value['INSERT']
            rest = {k: v for k, v in value['APPEND'].items() if k not in first}
            # Surge allows one assignment per key. Prefer INSERT when upstream
            # supplies both operators so its priority-sensitive entries stay first.
            if first or rest:
                operator = 'INSERT' if first else 'APPEND'
                contents = [*first.values(), *rest.values()]
                if section == 'MITM' and key == 'hostname':
                    contents.sort(key=lambda item: not item.startswith('-'))
                lines.append(f'{key} = %{operator}% ' + ', '.join(contents))
        else:
            lines.append(f'{key} = {value}')
    return lines


def render(sections):
    return '\n'.join(f'[{name}]\n' + '\n'.join(lines) + '\n' for name, lines in sections.items() if lines)


def gather(sources, dist, cache, workers):
    reports = {s['slug']: {'id': s['id'], 'slug': s['slug'], 'name': s['name'], 'record_ids': s['record_ids'],
                           'url': s['url'], 'status': 'disabled', 'contributed_lines': 0,
                           'omissions': [], 'policy_mappings': {}, 'script_renames': {},
                           'panel_renames': {}} for s in sources}
    inputs, failures = [], []
    jobs = [s for s in sources if s['enabled']]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        downloads = pool.map(lambda s: load_module(s, dist, cache), jobs)
        for s, (status, body) in zip(jobs, downloads):
            report = reports[s['slug']]
            report['fetch'] = status
            if body is None:
                if status in {404, 410} and s.get('known_dead_source'):
                    report.update(status='omitted', reason=s['known_dead_source'])
                    continue
                failures.append(f'{s["slug"]}: upstream download failed ({status})')
                continue
            report['source_sha256'] = sha256(body.encode()).hexdigest()
            if reason := s.get('exclude_reason'):
                report.update(status='omitted', reason=reason)
                continue
            try:
                sections, used, requirement = module_lines(s, body)
                report['expanded_arguments'] = used
                if requirement:
                    report['source_requirement'] = requirement
                for name in sections:
                    if name not in SECTIONS_ORDER and not name.startswith('Ruleset '):
                        raise Invalid(f'unsupported section [{name}]')
                for name, reason in s.get('exclude_sections', {}).items():
                    if lines := sections.pop(name, []):
                        report['omissions'].append(dict(section=name, reason=reason, lines=len(lines)))
                scripts = []
                for line in sections.get('Script', []):
                    if not line.startswith(('#', ';', '//')):
                        scripts.append(normalize_script(line, s))
                inputs.append((s, sections, scripts, report))
            except Invalid as error:
                raise Invalid(f'{s["slug"]}: {error}') from None
        if failures:
            raise Invalid('; '.join(failures))
        urls = sorted({url for _, _, scripts, _ in inputs for url, _ in scripts})
        probes = dict(zip(urls, pool.map(lambda u: download(u, script=True)[0], urls)))
    for i, (url, status) in enumerate(probes.items(), 1):
        if status not in {200, 206, 404, 410}:
            raise Invalid(f'script dependency {i} failed ({status}): {url}')
    return inputs, reports, probes


def assemble(inputs, reports, probes, allowed):
    output = defaultdict(list)
    counts = Counter()
    names = {'Host': {}, 'Script': {}, 'Panel': {}}
    settings = {'General': {}, 'MITM': {}}
    seen = defaultdict(set)
    rule_matches = {}
    script_entries = {}
    rewrite_responses = {
        'reject-200': 'data-type=text data="" status-code=200',
        'reject-dict': 'data-type=text data="{}" status-code=200 header="Content-Type:application/json"',
        'reject-img': 'data-type=tiny-gif status-code=200',
    }
    required = []
    for source, sections, scripts, row in inputs:
        slug = source['slug']
        labels = {}
        for url, line in scripts:
            key, value = assignment(line)
            if probes[url] in {404, 410}:
                row['omissions'].append(dict(section='Script', reason=f'HTTP {probes[url]}', url=url))
                continue
            if (key, value) in script_entries:
                counts['Script'] += 1
                labels.setdefault(key, script_entries[key, value])
                continue
            safe(line)
            label = unique_label(key, slug, names['Script'])
            names['Script'][label.casefold()] = value
            labels.setdefault(key, label)
            if label != key:
                row['script_renames'][key] = label
            output['Script'].append(f'{label} = {value}')
            script_entries[key, value] = label
            row['contributed_lines'] += 1
        for name, lines in sections.items():
            if name == 'Script':
                continue
            for line in lines:
                target_section = name
                if name == 'URL Rewrite':
                    pattern, _, action = line.rsplit(None, 2)
                    if action in rewrite_responses:
                        line = f'{pattern} {rewrite_responses[action]}'
                        target_section = 'Map Local'
                        row['converted_rewrites'] = row.get('converted_rewrites', 0) + 1
                if name == 'Body Rewrite':
                    line = normalize_body_rewrite(line)
                if name == 'Rule':
                    line, match = map_rule(line, source, allowed, labels, row)
                    if match in rule_matches and rule_matches[match] != line:
                        row['omissions'].append(dict(section='Rule', reason='earlier rule with same match',
                                                     rule=line, selected=rule_matches[match]))
                        continue
                    rule_matches[match] = line
                elif name == 'Host':
                    key, value = assignment(line)
                    if key.casefold() in names[name] and names[name][key.casefold()] != value:
                        row['omissions'].append(dict(section='Host', reason='earlier mapping for same host', host=key))
                        continue
                    names[name][key.casefold()] = value
                    line = f'{key} = {value}'
                elif name == 'Panel':
                    key, value = assignment(line)
                    value = re.sub(r'(?<=,)\s*"icon-color"\s*:', ' icon-color=', value)
                    if ref := SCRIPT_REFERENCE.search(value):
                        script = (ref[2] or ref[3]).strip()
                        if script not in labels:
                            row['omissions'].append(dict(section='Panel', reason='referenced script unavailable', panel=key))
                            continue
                        value = SCRIPT_REFERENCE.sub(lambda m: m[1] + '"' + labels[script] + '"', value, count=1)
                    label = unique_label(key, slug, names[name])
                    if label != key:
                        row['panel_renames'][key] = label
                    names[name][label.casefold()] = value
                    line = f'{label} = {value}'
                elif name in settings:
                    key, value = assignment(line)
                    if name == 'MITM' and key not in MITM_KEYS:
                        raise Invalid(f'{slug}: module cannot set MITM {key}')
                    set_value(settings[name], name, key, value, source, row)
                    continue
                safe(line)
                if line in seen[target_section]:
                    counts[target_section] += 1
                    continue
                seen[target_section].add(line)
                output[target_section].append(line)
                row['contributed_lines'] += 1
        if row['contributed_lines'] or any(name in settings and sections[name] for name in sections):
            row['status'] = 'merged'
            if row.get('source_requirement'):
                required.append(row['source_requirement'])
        else:
            row.update(status='deduplicated', reason='no unique rules or live scripts')
    for section, assignments in settings.items():
        output[section] = merged_settings(assignments, section)
    return ({name: output[name] for name in (*SECTIONS_ORDER, *sorted(set(output) - set(SECTIONS_ORDER))) if output[name]},
            dict(counts), list(dict.fromkeys(required)))


def policy_names(profile):
    return {assignment(line)[0] for section in ('Proxy', 'Proxy Group') for line in profile.get(section, [])}


def redact_profile(text):
    _, base = read_sections(text)
    allowed = {'General', 'SSID Setting', 'Proxy Group', 'Rule', 'MITM'}
    if set(base) - allowed - {s for s in base if s.startswith('Ruleset ')}:
        raise Invalid('unsupported section in private profile')
    url_pattern = re.compile(r'https?://[^\s,"\)]+', re.I)
    urls, ssids = {}, {}

    def replace_url(match):
        url = match[0]
        if url not in urls:
            path = urlsplit(url).path
            suffix = re.search(r'\.[A-Za-z]{2,8}$', path)
            urls[url] = f'https://syntax-check.example/resource-{len(urls)+1}' + (suffix[0] if suffix else '')
        return urls[url]

    def ssid_alias(value):
        return ssids.setdefault(value, f'SyntaxCheckWiFi{len(ssids)+1}')

    for section, lines in base.items():
        redacted = []
        for line in lines:
            line = url_pattern.sub(replace_url, line)
            if section == 'SSID Setting':
                key, val = assignment(line)
                if key.casefold() not in {'default', 'cellular'}:
                    line = f'{ssid_alias(key)} = {val}'
            elif section == 'Proxy Group':
                line = re.sub(r'(\bSSID:)\s*([^=,]+?)(?=\s*=)', lambda m: m[1] + ssid_alias(m[2]), line)
            if re.search(r'(?i)(?:^|[,\s])(?:http-api|external-controller-access|ca-p12|ca-passphrase|'
                         r'password|username|psk|secret|token|authorization|uuid|private-key)\s*=', line):
                raise Invalid('sensitive setting in private profile')
            safe(line)
            redacted.append(line)
        base[section] = redacted
    print(f'private_profile_redacted_urls={len(urls)} redacted_ssids={len(ssids)}')
    return base


def overlay(base, module):
    profile = {section: list(lines) for section, lines in base.items()}
    for section, lines in module.items():
        existing = profile.setdefault(section, [])
        if section in {'General', 'MITM'}:
            values = dict(assignment(line) for line in existing)
            for line in lines:
                key, value = assignment(line)
                if match := LIST_OPERATOR.fullmatch(value):
                    op, value = match.groups()
                    pair = (value, values.get(key)) if op == 'INSERT' else (values.get(key), value)
                    value = ', '.join(v for v in pair if v)
                values[key] = value
            profile[section] = [f'{key} = {value}' for key, value in values.items()]
        elif section == 'Host':
            new_hosts = {assignment(line)[0].casefold() for line in lines}
            profile[section] = [*lines, *(line for line in existing if assignment(line)[0].casefold() not in new_hosts)]
        else:
            profile[section] = [*lines, *existing]
    return profile


def official_request(path, payload=None):
    command = ['curl', '--noproxy', '*', '-sS', '--connect-timeout', '10', '--max-time', '45',
               '--retry', '2', '--retry-delay', '1', '-w', '\n%{http_code}', SERVICE + path]
    if payload is not None:
        # curl retries can consistently replay a file, unlike a consumed stdin pipe.
        with TemporaryDirectory() as directory:
            profile = Path(directory) / 'syntax.conf'
            profile.write_text(payload, encoding='utf-8')
            proc = subprocess.run([*command, '-H', 'Content-Type: text/plain', '--data-binary',
                                   '@' + str(profile)], capture_output=True)
    else:
        proc = subprocess.run(command, capture_output=True)
    body, _, http = proc.stdout.rpartition(b'\n')
    if proc.returncode or http != b'200':
        raise Invalid(f'official {path}: curl_exit={proc.returncode} HTTP {http.decode(errors="replace")} '                      f'payload_bytes={len(payload.encode()) if payload is not None else 0}')
    try:
        return json.loads(body)
    except ValueError:
        raise Invalid('invalid official response') from None


def official_validate(profile, label):
    payload = render(profile)
    data = official_request('config/validate', payload)
    valid = data.get('valid') is True
    print(f'official_{label} curl_exit=0 HTTP=200 valid={str(valid).lower()} '
          f'official_syntax_errors={0 if valid else 1} payload_bytes={len(payload.encode())}', flush=True)
    if not valid:
        detail = data.get('error') or {}
        message = detail.get('message', '') if isinstance(detail, dict) else str(detail)
        try:
            safe(message)
        except Invalid:
            message = 'diagnostic withheld by credential scan'
        raise Invalid(f'official {label}: {message[:1200]}')
    return {'version': VERSION, 'valid': True, 'official_syntax_errors': 0}


def validation_fixture(policies):
    return {'General': ['dns-server = system'], 'Proxy Group': [f'{p} = select, DIRECT' for p in policies],
            'Rule': ['FINAL,DIRECT']}


def validate_bundle(sections, policies, private_base=None):
    version = official_request('version').get('version')
    print(f'official_version curl_exit=0 HTTP=200 version={version}', flush=True)
    if version != VERSION:
        raise Invalid(f'unexpected official parser version {version}')
    receipt = official_validate(overlay(validation_fixture(policies), sections), 'bundle_fixture')
    if private_base is not None:
        official_validate(private_base, 'redacted_base')
        official_validate(overlay(private_base, sections), 'bundle_on_redacted_base')
    return receipt


def valid_sources(payload):
    sources = json.loads(payload)
    if not isinstance(sources, list) or not sources:
        raise Invalid('expected nonempty source list')
    ids, slugs, urls = set(), set(), set()
    for row in sources:
        if (type(row['enabled']) is not bool or type(row['id']) is not int
                or not re.fullmatch(r'[a-z0-9][a-z0-9-]*', row['slug'])
                or row['id'] in ids or row['slug'] in slugs or row['url'] in urls
                or not isinstance(row['arguments'], dict) or not isinstance(row['policy_map'], dict)
                or not isinstance(row['notes'], str) or not row['record_ids']
                or any(type(n) is not int for n in row['record_ids'])):
            raise Invalid('invalid or duplicate source entry')
        for key, value in row['arguments'].items():
            if not isinstance(value, str) or '\n' in value or '\r' in value:
                raise Invalid('invalid static argument')
            safe(f'{key}={value}')
        ids.add(row['id'])
        slugs.add(row['slug'])
        urls.add(row['url'])
    return sources


def target_policies(sections):
    targets = set()
    for line in sections.get('Rule', []):
        parts, index = rule_parts(line)
        targets.add(parts[index])
    return targets


def verify_bundle(dist, allowed):
    raw = (dist / BUNDLE).read_bytes()
    report_text = (dist / MANIFEST).read_text(encoding='utf-8')
    safe(report_text)
    report = json.loads(report_text)
    body = decode_body(raw)
    safe(body)
    header, sections = read_sections(body, module=True)
    if (report['sha256'] != sha256(raw).hexdigest() or report['bytes'] != len(raw)
            or report['sections'] != {key: len(lines) for key, lines in sections.items()}
            or report['official'] != {'version': VERSION, 'valid': True, 'official_syntax_errors': 0}
            or set(report['policies']) != target_policies(sections)
            or set(report['policies']) - allowed
            or header.get('name') != 'Sky 4.89 全量聚合模块' or header.get('system') != 'ios'
            or '{{{' in body or '}}}' in body):
        raise Invalid('aggregate manifest, metadata or policy mismatch')
    for section in ('Script', 'Panel', 'Host', 'General', 'MITM'):
        keys = [assignment(line)[0].casefold() for line in sections.get(section, [])]
        if len(keys) != len(set(keys)):
            raise Invalid(f'duplicate [{section}] key')
    scripts = {assignment(line)[0] for line in sections.get('Script', [])}
    for line in sections.get('Panel', []):
        match = SCRIPT_REFERENCE.search(assignment(line)[1])
        if match and (match[2] or match[3]).strip() not in scripts:
            raise Invalid('dangling Panel script')
    print(f'verified_bundle bytes={len(raw)} sha256={report["sha256"]} dangling_policies=0 '
          'templates=0 duplicate_keys=0 credential_patterns=0')
    return sections


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sources', type=Path, default=ROOT / 'bundle_sources.json')
    parser.add_argument('--policies', type=Path, default=ROOT / 'bundle_policies.json')
    parser.add_argument('--dist', type=Path, default=ROOT / 'dist')
    parser.add_argument('--profile', type=Path, help='private local profile, redacted in memory before validation')
    parser.add_argument('--source-cache', type=Path, help='explicit offline cache for reviewed module inputs')
    parser.add_argument('--verify', action='store_true', help='verify the built files and their validation receipt')
    parser.add_argument('--scan', nargs='+', type=Path, help='scan text files for credentials and private paths')
    args = parser.parse_args()
    try:
        if args.scan:
            hits = 0
            for path in args.scan:
                try:
                    safe(path.read_text(encoding='utf-8'))
                except Invalid as error:
                    print(f'{path}: {error}')
                    hits += 1
            print(f'sensitive_scan files={len(args.scan)} hits={hits}')
            return int(hits != 0)
        raw_sources = args.sources.read_text(encoding='utf-8')
        safe(raw_sources)
        sources = valid_sources(raw_sources)
        raw_policies = args.policies.read_text(encoding='utf-8')
        safe(raw_policies)
        policies = json.loads(raw_policies)
        if (not isinstance(policies, list) or not all(isinstance(p, str) and re.fullmatch(r'[^,=\r\n]+', p) for p in policies)
                or len(policies) != len(set(policies))):
            raise Invalid('invalid CI policy names')
        allowed = set(policies) | BUILTINS
        private_base = None
        if args.profile:
            private_text = args.profile.read_text(encoding='utf-8-sig')
            _, private_sections = read_sections(private_text)
            actual = policy_names(private_sections)
            if not set(policies) <= actual:
                raise Invalid('a public fixture policy is absent from the local profile')
            private_base = redact_profile(private_text)
            print(f'local_profile_policy_names_read={len(actual)} fixture_policies_matched={len(policies)}')
        args.dist.mkdir(parents=True, exist_ok=True)
        with (args.dist / '.sync.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if args.verify:
                sections = verify_bundle(args.dist, allowed)
                if private_base is not None:
                    validate_bundle(sections, policies, private_base)
                return 0
            if args.source_cache:
                args.source_cache.mkdir(parents=True, exist_ok=True)
            inputs, reports, probes = gather(sources, args.dist, args.source_cache, 16)
            sections, duplicates, requirements = assemble(inputs, reports, probes, allowed)
            merged = sum(r['status'] == 'merged' for r in reports.values())
            date = datetime.now(timezone.utc).date().isoformat()
            header = ('#!name=Sky 4.89 全量聚合模块\n'
                      f'#!desc={merged} 个模块 · 同步 {date} UTC\n#!system=ios\n')
            if requirements:
                header += '#!requirement=' + ' && '.join(f'({r})' for r in requirements) + '\n'
            body = header + '\n' + render(sections)
            safe(body)
            if '{{{' in body or '}}}' in body:
                raise Invalid('residual placeholder')
            data = body.encode()
            report = dict(schema=1, sync_date=date, bytes=len(data), sha256=sha256(data).hexdigest(),
                          input_records=sum(len(s['record_ids']) for s in sources if s['enabled']),
                          source_counts=dict(Counter(r['status'] for r in reports.values())),
                          sections={s: len(lines) for s, lines in sections.items()}, duplicates=duplicates,
                          policies=sorted(target_policies(sections)),
                          mitm_hostnames=len(fields(LIST_OPERATOR.fullmatch(
                              assignment(next(line for line in sections['MITM'] if line.startswith('hostname =')))[1])[2])),
                          script_http_counts=dict(Counter(probes.values())),
                          modules=list(reports.values()))
            receipt = validate_bundle(sections, policies, private_base)
            report['official'] = receipt
            report_text = json.dumps(report, ensure_ascii=False, indent=2) + '\n'
            safe(report_text)
            with TemporaryDirectory(dir=args.dist) as staging:
                stage = Path(staging)
                (stage / BUNDLE).write_bytes(data)
                (stage / MANIFEST).write_text(report_text, encoding='utf-8')
                verify_bundle(stage, allowed)
                atomic_write(args.dist / BUNDLE, data)
                atomic_write(args.dist / MANIFEST, report_text.encode())
            print(f'built records={report["input_records"]} sources={len(sources)} '
                  f'status={report["source_counts"]} script_http={report["script_http_counts"]}')
    except (Invalid, OSError, ValueError, TypeError, KeyError, StopIteration) as error:
        # Pending network/validation failures leave the published bundle intact.
        message = str(error) if isinstance(error, Invalid) else type(error).__name__
        try:
            safe(message)
        except Invalid:
            message = 'diagnostic withheld by credential scan'
        parser.exit(2, f'error: {message}\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

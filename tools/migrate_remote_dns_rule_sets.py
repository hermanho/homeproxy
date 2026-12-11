#!/usr/bin/env python3
"""Emit a reviewable UCI batch for DNS response-IP migration from reviewed snapshots.

This tool never fetches remote URLs or applies changes. Snapshots must be supplied by the operator.
"""
import argparse
import hashlib
import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

UCI_NAME = re.compile(r'[A-Za-z0-9_]+')
ANONYMOUS_DNS_RULE = re.compile(r'@dns_rule\[[0-9]+\]')


def uci_sections(path):
    sections = {}
    current = None
    for raw in Path(path).read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        parts = shlex.split(line, comments=True)
        if not parts:
            continue
        if parts[0] == 'config' and len(parts) >= 2:
            name = parts[2] if len(parts) >= 3 else f'@{parts[1]}[{sum(1 for s in sections.values() if s["type"] == parts[1])}]'
            current = {'type': parts[1], 'name': name, 'opts': {}}
            sections[name] = current
        elif current and parts[0] in ('option', 'list') and len(parts) >= 3:
            key, value = parts[1], ' '.join(parts[2:])
            if parts[0] == 'list':
                current['opts'].setdefault(key, []).append(value)
            else:
                current['opts'][key] = value
    return sections


def read_snapshot(path, sing_box):
    p = Path(path)
    if not p.is_file():
        raise ValueError(f'snapshot not found: {path}')
    snapshot = p.read_bytes()
    with tempfile.TemporaryDirectory() as temporary:
        binary = Path(temporary) / 'snapshot.srs'
        if snapshot.lstrip().startswith(b'{'):
            source = Path(temporary) / 'snapshot.json'
            source.write_bytes(snapshot)
            proc = subprocess.run([sing_box, 'rule-set', 'compile', str(source), '-o', str(binary)],
                                  text=True, capture_output=True)
            if proc.returncode:
                raise ValueError(f'native compile failed for {path}: {proc.stderr.strip()}')
        else:
            binary.write_bytes(snapshot)
        proc = subprocess.run([sing_box, 'rule-set', 'decompile', str(binary), '-o', '/dev/stdout'],
                              text=True, capture_output=True)
        if proc.returncode:
            raise ValueError(f'native decompile failed for {path}: {proc.stderr.strip()}')
    data = json.loads(proc.stdout)
    if not isinstance(data, dict) or not isinstance(data.get('rules'), list) or not data['rules']:
        raise ValueError(f'{path} is not a non-empty supported headless rule-set')
    return data['rules'], hashlib.sha256(snapshot).hexdigest()


def classify_rules(rules):
    ip = domain = False
    for rule in rules:
        if rule.get('type') == 'logical':
            a, b = classify_rules(rule.get('rules', []))
            ip |= a; domain |= b
            continue
        ip |= bool(rule.get('ip_cidr') or rule.get('ip_set'))
        domain |= bool(rule.get('domain') or rule.get('domain_suffix') or rule.get('domain_keyword') or rule.get('domain_regex'))
    return ip, domain


def has_combined_domain_ip(rules):
    """Mixed top-level branches, including logical subrules, require review."""
    for rule in rules:
        ip, domain = classify_rules([rule])
        if ip and domain:
            return True
    return False


def q(s):
    return "'" + s.replace("'", "'\\''") + "'"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--uci', required=True, help='UCI config file or output from uci -n export homeproxy')
    ap.add_argument('--candidate', required=True, help='generated sing-box candidate JSON')
    ap.add_argument('--sing-box', required=True, help='exact sing-box 1.14.7 executable')
    ap.add_argument('--snapshot', action='append', default=[], metavar='SECTION=PATH', help='exact reviewed source JSON or binary SRS snapshot; one for each referenced remote set')
    ap.add_argument('--output-prefix', required=True, help='output prefix; writes reviewable .batch and evidence .batch.json')
    args = ap.parse_args()
    prefix = Path(args.output_prefix)
    created = []
    try:
        for suffix in ('.batch', '.batch.json'):
            out = Path(str(prefix) + suffix)
            with out.open('x'):
                pass
            created.append(out)
        config = json.loads(Path(args.candidate).read_text())
        sections = uci_sections(args.uci)
        rule_sets = {s['name']: s for s in sections.values() if s['type'] == 'ruleset'}
        dns_rules = [s for s in sections.values() if s['type'] == 'dns_rule' and s['opts'].get('enabled') == '1']
        native_sets = {item['tag']: item for item in (config.get('route', {}).get('rule_set') or [])}
        snapshots = {}
        for item in args.snapshot:
            if '=' not in item:
                raise ValueError(f'invalid --snapshot {item!r}; expected SECTION=PATH')
            name, path = item.split('=', 1)
            if not UCI_NAME.fullmatch(name):
                raise ValueError(f'unsafe UCI section identifier: {name!r}')
            if name in snapshots:
                raise ValueError(f'duplicate snapshot for {name}')
            if name not in rule_sets:
                raise ValueError(f'{name} is not a configured ruleset section')
            snapshots[name] = path

        updates = []
        affected = []
        skipped = []
        for dns in dns_rules:
            opts = dns['opts']
            refs = opts.get('rule_set', [])
            if isinstance(refs, str): refs = [refs]
            if not refs or (opts.get('action', 'route') != 'route'):
                continue
            # Existing source or response choices (including an explicit response=0)
            # represent operator intent; never replace them.
            if opts.get('rule_set_ip_cidr_match_source') == '1' or 'rule_set_ip_cidr_match_response' in opts:
                continue
            remote_refs = []
            classes = []
            for name in refs:
                if not isinstance(name, str) or not UCI_NAME.fullmatch(name):
                    raise ValueError(f'unsafe or malformed rule-set reference in {dns["name"]}: {name!r}')
                rs = rule_sets.get(name)
                if not rs or rs['opts'].get('enabled') != '1':
                    raise ValueError(f'{dns["name"]} references missing/disabled rule set {name}')
                if rs['opts'].get('type') != 'remote':
                    continue
                if rs['opts'].get('format') not in ('source', 'binary'):
                    raise ValueError(f'unsupported/missing UCI rule-set format for {name}')
                tag = 'cfg-' + name + '-rule'
                native = native_sets.get(tag)
                if not native or native.get('type') != 'remote':
                    raise ValueError(f'candidate does not contain configured remote tag {tag}')
                uopts = rs['opts']
                if native.get('url') != uopts.get('url') or native.get('format') != uopts.get('format'):
                    raise ValueError(f'candidate URL/format for {tag} does not match UCI; regenerate candidate from this exact config')
                if name not in snapshots:
                    raise ValueError(f'missing exact reviewed snapshot for referenced remote rule set {name}')
                rules, digest = read_snapshot(snapshots[name], args.sing_box)
                has_ip, has_domain = classify_rules(rules)
                remote_refs.append(name)
                classes.append({'section': name, 'destination_ip': has_ip, 'domain': has_domain,
                                'combined_domain_ip_branch': has_combined_domain_ip(rules),
                                'snapshot': snapshots[name], 'sha256': digest})
            if not remote_refs:
                continue
            if any(item['destination_ip'] for item in classes):
                reasons = []
                if any(item['combined_domain_ip_branch'] for item in classes):
                    reasons.append('a headless branch combines domain and destination IP matchers')
                if any(opts.get(key) for key in ('domain', 'domain_suffix', 'domain_keyword', 'domain_regex')):
                    reasons.append('the DNS rule has inline domain selectors')
                if reasons:
                    skipped.append({'dns_rule': dns['name'], 'reasons': reasons, 'rule_sets': classes})
                    continue
                # A destination CIDR in any referenced set establishes the legacy response filter.
                section_name = dns['name']
                if not (UCI_NAME.fullmatch(section_name) or ANONYMOUS_DNS_RULE.fullmatch(section_name)):
                    raise ValueError(f'unsafe UCI DNS rule identifier: {section_name!r}')
                updates.append((section_name, 'rule_set_ip_cidr_match_response', '1'))
                affected.append({'dns_rule': dns['name'], 'rule_sets': classes})

        # Validate the exact candidate as supplied. The batch is intentionally emitted
        # for operator review; regenerate the candidate from the updated UCI before deploy.
        check = subprocess.run([args.sing_box, 'check', '-c', args.candidate], text=True, capture_output=True)
        if check.returncode:
            raise ValueError(f'generated candidate does not validate: {check.stderr.strip()}')
        batch = '\n'.join(f"set homeproxy.{section}.{key}={q(value)}" for section, key, value in updates) + ('\n' if updates else '')
        Path(str(prefix) + '.batch').write_text(batch)
        report = {'updates': [{'section': s, 'option': k, 'value': v} for s,k,v in updates], 'evidence': affected, 'skipped_for_review': skipped, 'input_candidate_validation': 'passed; regenerate from updated UCI and validate before deployment', 'changed': bool(updates)}
        Path(str(prefix) + '.batch.json').write_text(json.dumps(report, indent=2) + '\n')
        print(json.dumps(report, indent=2))
    except Exception as exc:
        for path in created:
            try: path.unlink()
            except FileNotFoundError: pass
        print(f'migration refused: {exc}', file=sys.stderr)
        return 2
    return 0

if __name__ == '__main__':
    raise SystemExit(main())

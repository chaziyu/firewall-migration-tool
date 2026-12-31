"""Capture FortiGate validation contracts using repository synthetic inputs only."""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
from typing import Any

from scripts.benchmarks.fortigate_relationships_snapshot import (
    DEFAULT_FIXTURES, _fingerprint, _plan_summary, _workbook_shape,
)

ROOT = Path(__file__).resolve().parents[2]
BASE = Path('src/fwmigrate/vendors/fortigate/validation')
EDGE_SOURCE = '''\
config vdom
 edit root
  config system interface
   edit wan
    set role wan
    set ip 999.1.1.1 255.255.255.0
    set allowaccess https ssh
   next
   edit fl
    set type aggregate
    set fortilink enable
    set fortilink-split-interface enable
    set member "wan" "missing" "missing"
    set min-links 5
   next
  end
  config firewall address
   edit "dup"
    set subnet 10.0.0.0 255.255.255.0
   next
   edit "dup"
    set subnet 10.1.0.0 255.255.255.0
   next
  end
  config firewall policy
   edit 1
    set name "disabled"
    set status disable
    set srcintf "missing"
    set dstintf "wan"
    set srcaddr "dup"
    set dstaddr "missing"
    set service "missing"
    set nat enable
   next
  end
  config firewall schedule recurring
   edit "bad-days"
    set day monday invalid
   next
  end
 next
 edit other
  config firewall address
   edit "dup"
    set subnet 10.2.0.0 255.255.255.0
   next
  end
 next
 end
'''


def sources(root: Path, names: tuple[str, ...]) -> dict[str, str]:
    from scripts.benchmarks.benchmark_fortigate_topology_scaling import make_source

    result = {}
    for name in names:
        if name == 'validation-edge-unknown':
            result[name] = EDGE_SOURCE
        elif name == 'validation-empty':
            result[name] = ''
        elif name == 'validation-edge-746':
            result[name] = '#config-version=FG100E-7.4.6-FW-build2573-240511\n' + EDGE_SOURCE
        elif name == 'validation-native-backup':
            result[name] = '''#config-version=FGTTEST-7.2.13-FW-build1234-260101:opmode=0:vdom=0:user=synthetic
#conf_file_ver=123456789
#buildno=1234
#global_vdom=1
config system global
 set hostname synthetic
end
config system interface
 edit wan
  set type physical
 next
end
config firewall address
 edit sample
  set subnet 192.0.2.0 255.255.255.0
 next
end
config firewall policy
end
config vpn ipsec phase1-interface
 edit branch
  set interface wan
  set proposal aes256-sha256
 next
end
config vpn ipsec phase2-interface
 edit child
  set phase1name branch
  set proposal aes256-sha256
 next
end
'''
        elif name == 'r1-managed-switch-topology':
            result[name] = make_source(5)
        else:
            result[name] = (root / 'tests/fixtures/fortigate' / name).read_text(encoding='utf-8')
    return result


DEFAULT_CASES = (*DEFAULT_FIXTURES, 'validation-empty', 'validation-edge-unknown', 'validation-edge-746',
                 'validation-native-backup')


def capture(root: Path = ROOT, names: tuple[str, ...] = DEFAULT_CASES) -> dict[str, Any]:
    from fwmigrate.application.source.preview import DEFERRED_PREVIEW_SECTIONS_BY_VENDOR
    from fwmigrate.conversion.fortigate_to_palo_alto.planner import FortiGateToPaloAltoPlanner
    from fwmigrate.conversion.fortigate_to_palo_alto.rendering.renderer import PANSetRenderer
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    cases = {}
    for name, source in sources(root, names).items():
        analysis = reporter.analyze_source(source)
        validation = analysis.validation
        issues = [(i.severity.value, i.domain, i.vdom, i.object_name, i.field, i.message)
                  for i in validation.issues]
        preview = reporter.build_preview(analysis, defer_details=True)
        details = {section: _fingerprint(reporter.build_preview(analysis, detail_section=section))
                   for section in DEFERRED_PREVIEW_SECTIONS_BY_VENDOR.get('fortigate', ())}
        workbooks = {}
        for profile in ('fast', 'full'):
            output = io.BytesIO()
            reporter.export_excel(analysis, output, profile=profile, source_name=name)
            workbooks[profile] = _workbook_shape(output.getvalue())
        plan = FortiGateToPaloAltoPlanner().plan(analysis.extracted.config, analysis.derived)
        rendered = PANSetRenderer().render(plan)
        cases[name] = {
            'source_sha256': hashlib.sha256(source.encode()).hexdigest(),
            'issues': issues, 'errors': validation.error_count, 'warnings': validation.warning_count,
            'deferred_web': _fingerprint(preview), 'detail_web': details,
            'excel': workbooks, 'conversion': {
                'plan': _fingerprint(_plan_summary(plan)),
                'commands': _fingerprint(rendered.commands), 'report': _fingerprint(rendered.report),
            },
        }
    # Normalize tuples to the same representation read back from JSON.
    return json.loads(json.dumps({'schema_version': 1, 'cases': cases}, ensure_ascii=False))


def inventory(root: Path = ROOT) -> dict[str, Any]:
    sites = []
    evidence = {
        'network': ('interface config, derived interface topology and references', 'test_fortilink_topology.py'),
        'firewall': ('explicit policy match selectors', 'test_policies_and_profiles.py'),
        'vpn': ('VPN source and canonical topology/selector findings', 'test_vpn.py'),
        'source': ('typed inventory identity and raw_extra keys', 'test_source_pipeline_correctness.py'),
        'references': ('duplicate, administrator and broken-reference resolution', 'test_reference_semantics.py'),
        'switching': ('managed-switch topology findings', 'test_interface_topology.py'),
        'services': ('canonical service transformation issues', 'test_service_semantics.py'),
        'nat': ('canonical NAT issues or VIP backend presence', 'test_nat.py'),
        'objects': ('explicit CLI field values and release bounds', 'test_schedule_semantics.py'),
    }
    source_paths = {
        "'interface'": 'config.network.interfaces', "'policy'": 'config.firewall.firewall_policies',
        "'ipsec_phase1'": 'config.vpn.ipsec_phase1', "'source_identity'": 'typed_inventory.identity',
        "'source_value'": 'typed_inventory[identity.source_path].model.raw_extra',
        "'administrator'": 'config.system.administrators / derived.administrator_remote_groups',
        "'interface_topology'": 'derived.topology.interfaces / config.network.interfaces',
        "'managed_switch_topology'": 'derived.managed_switch_topology.findings',
        "'vpn_topology'": 'derived.topology.vpns', "'service'": 'derived.services.issues',
        "'nat'": 'derived.nat.issues', "'vip'": 'ipv4_vips(config).realservers',
        "'vpn_phase2'": 'derived.vpn.issues', "'schedule_recurring'": 'config.objects.recurring_schedules',
        'domain': 'ipv4_ip_pools(config) / config.objects.one_time_schedules',
        'duplicate.kind.value': 'derived.references.iter_duplicates()',
        'broken.source_kind': 'derived.broken_references',
    }
    owners = {
        'interface': 'network', 'interface_topology': 'network', 'policy': 'firewall',
        'ipsec_phase1': 'vpn', 'source_identity': 'source', 'source_value': 'source',
        'administrator': 'references', 'managed_switch_topology': 'switching',
        'vpn_topology': 'vpn', 'service': 'services', 'nat': 'nat', 'vip': 'nat',
        'vpn_phase2': 'vpn', 'ip_pool': 'objects', 'schedule_onetime': 'objects',
        'schedule_recurring': 'objects',
    }
    for path in sorted((root / BASE).rglob('*.py')):
        source = path.read_text(encoding='utf-8')
        tree = ast.parse(source)
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name) or call.func.id != 'ValidationIssue':
                continue
            chain = []
            child = call
            current = parents.get(child)
            function = None
            while current is not None:
                if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    function = current.name
                    break
                if isinstance(current, ast.If):
                    branch = 'else' if child in current.orelse else 'condition'
                    chain.append(f'{branch}: {ast.unparse(current.test)}')
                elif isinstance(current, ast.For):
                    chain.append(f'for: {ast.unparse(current.target)} in {ast.unparse(current.iter)}')
                child = current
                current = parents.get(current)
            keywords = {kw.arg: ast.unparse(kw.value) for kw in call.keywords}
            domain = keywords.get('domain', '')
            owner = owners.get(domain.strip("'\""))
            if owner is None and function == '_duplicate_object_issue':
                owner = 'references'
            if owner is None and function == '_broken_reference_issue':
                owner = 'references'
            if owner is None and path.name == 'cli_constraints.py' and domain == 'domain':
                owner = 'objects'
            if owner is None:
                raise ValueError(f'Unclassified validation site {path.name}:{call.lineno}')
            if not chain:
                chain.append('called by ' + (function or '<module>'))
            sites.append({'file': path.relative_to(root).as_posix(), 'line': call.lineno,
                          'function': function, 'owner': owner, 'conditions': list(reversed(chain)),
                          'arguments': keywords, 'evidence': evidence[owner][0],
                          'source_evidence_path': source_paths[domain],
                          'representative_test': 'tests/vendors/fortigate/' + evidence[owner][1],
                          'consumers': ['source_report.validation', 'web_report', 'excel', 'analysis']})
    return {'schema_version': 1, 'sites': sorted(sites, key=lambda site: (site['file'], site['line'])),
            'other_operations': ['validate_cli_constraints', '_duplicate_object_issue',
                '_broken_reference_issue', '_deduplicate_issues', 'ValidationIssueIndex.issues_for'],
            'public_entry': 'validate_config',
            'callers': ['src/fwmigrate/vendors/fortigate/source_report.py',
                        'tests/vendors/fortigate', 'src/fwmigrate/vendors/fortigate/web_report/builder.py',
                        'src/fwmigrate/vendors/fortigate/export/excel.py']}


def matches_reviewed_delta(baseline: dict, actual: dict, delta: dict) -> bool:
    if baseline['schema_version'] != actual['schema_version'] or baseline['cases'].keys() != actual['cases'].keys():
        return False
    for name, old in baseline['cases'].items():
        new = actual['cases'][name]
        if old.keys() != new.keys():
            return False
        changes = delta['cases'].get(name, {}).get('changed_fields', {})
        for key in old:
            if key in changes:
                if _fingerprint(old[key]) != changes[key]['before'] or _fingerprint(new[key]) != changes[key]['after']:
                    return False
            elif old[key] != new[key]:
                return False
        removed = delta['cases'].get(name, {}).get('removed_issues', [])
        added = delta['cases'].get(name, {}).get('added_issues', [])
        if removed or added:
            counts = lambda rows: Counter(json.dumps(row, sort_keys=True) for row in rows)
            if counts(old['issues']) - counts(removed) + counts(added) != counts(new['issues']):
                return False
    return True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--fixtures', nargs='+', default=list(DEFAULT_CASES))
    parser.add_argument('--inventory', action='store_true')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--compare', type=Path)
    parser.add_argument('--allow-delta', type=Path)
    args = parser.parse_args()
    data = inventory(args.root) if args.inventory else capture(args.root, tuple(args.fixtures))
    payload = json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + '\n'
    if args.compare:
        expected = json.loads(args.compare.read_text(encoding='utf-8'))
        matches = (matches_reviewed_delta(expected, data, json.loads(args.allow_delta.read_text(encoding='utf-8')))
                   if args.allow_delta else expected == data)
        if not matches:
            raise SystemExit('Validation baseline differs')
    if args.output:
        args.output.write_text(payload, encoding='utf-8')
    elif not args.compare:
        print(payload, end='')


if __name__ == '__main__':
    main()

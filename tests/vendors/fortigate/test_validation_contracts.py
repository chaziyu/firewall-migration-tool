from dataclasses import asdict
import ast
from copy import copy, deepcopy
from pathlib import Path
import pickle

from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope
from fwmigrate.vendors.fortigate.model.common.source_identity import FGSourceIdentity
from fwmigrate.vendors.fortigate.validation.models import (
    FindingCode, ValidationEvidence, ValidationIssue, ValidationSeverity, make_finding,
)
from fwmigrate.vendors.fortigate.validation.validator import _build_validation_result


def test_codes_are_unique_and_preserve_published_fortilink_codes():
    assert len(FindingCode.__members__) == len(FindingCode)
    assert FindingCode.FORTILINK_COUNT.value == 'FG-FORTILINK-SPLIT-MEMBER-COUNT'


def test_evidence_retains_scopes_parents_and_duplicate_occurrences():
    issue = ValidationIssue(ValidationSeverity.WARNING, 'source_value', 'root', 'child', 'field', 'message')
    root = FGSourceScope(kind='vdom', vdom='root')
    other = FGSourceScope(kind='vdom', vdom='other')
    identities = [FGSourceIdentity(root, 'config example', 'child', ('parent-a',)),
                  FGSourceIdentity(root, 'config example', 'child', ('parent-b',)),
                  FGSourceIdentity(other, 'config example', 'child', ('parent-a',))]
    findings = [make_finding(FindingCode.SOURCE_MALFORMED, issue,
                evidence=ValidationEvidence(source_identity=identity, source_scope=identity.scope, source_occurrence=n))
                for n, identity in enumerate(identities)]
    result = _build_validation_result([*findings, findings[0]])
    assert result.findings == tuple(findings)
    assert result.issues == [issue]
    assert list(asdict(result)) == ['issues']
    assert result.warning_count == 1
    assert copy(result).findings == result.findings
    assert deepcopy(result).findings == result.findings
    assert pickle.loads(pickle.dumps(result)).findings == result.findings


def test_unknown_scope_and_absent_evidence_are_distinct():
    issue = ValidationIssue(ValidationSeverity.WARNING, 'test', None)
    absent = make_finding(FindingCode.REF_UNVERIFIED, issue)
    unknown = make_finding(FindingCode.REF_UNVERIFIED, issue,
                           evidence=ValidationEvidence(source_scope=FGSourceScope(kind='unknown')))
    assert absent.evidence.source_scope is None
    assert unknown.evidence.source_scope.kind == 'unknown'


def test_every_rule_constructor_has_a_typed_code():
    root = Path(__file__).resolve().parents[3] / 'src/fwmigrate/vendors/fortigate/validation'
    used = set()
    for path in [root / 'cli_constraints.py', *(root / 'rules').glob('*.py')]:
        tree = ast.parse(path.read_text(encoding='utf-8'))
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'ValidationIssue':
                parent = parents[node]
                assert isinstance(parent, ast.Call) and isinstance(parent.func, ast.Name) and parent.func.id == 'make_finding'
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == 'FindingCode':
                used.add(node.attr)
    assert used == set(FindingCode.__members__)

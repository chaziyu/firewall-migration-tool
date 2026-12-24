from itertools import product

from fwmigrate.conversion.interval_partition import compare_ordered, subtract


def _points(box):
    return set(product(*(range(lo, hi + 1) for lo, hi in box)))


def test_subtraction_is_exact_and_disjoint():
    whole = ((0, 5), (0, 5), (0, 2))
    inner = ((1, 4), (2, 3), (1, 1))
    pieces = subtract(whole, inner)
    assert set.union(*map(_points, pieces)) == _points(whole) - _points(inner)
    assert sum(len(_points(piece)) for piece in pieces) == len(_points(whole) - _points(inner))


def test_split_and_reordered_disjoint_rules_are_equivalent():
    domain = ((0, 15), (0, 15))
    left = ((((0, 15), (4, 7)), "allow"),)
    right = ((((8, 15), (4, 7)), "allow"), (((0, 7), (4, 7)), "allow"))
    assert compare_ordered(domain, left, right, left_default="deny", right_default="deny", complete=True).status == "equivalent"


def test_precedence_change_returns_concrete_counterexample():
    domain = ((0, 15), (0, 15))
    exception = (((4, 5), (4, 5)), "deny")
    permit = (domain, "allow")
    result = compare_ordered(domain, (exception, permit), (permit, exception),
                             left_default="deny", right_default="deny", complete=True)
    assert result.status == "different"
    assert result.witness == (4, 4)
    assert (result.left_label, result.right_label) == ("deny", "allow")


def test_unknown_and_budget_do_not_prove_equivalence():
    domain = ((0, 15),)
    rules = ((((1, 2),), "allow"),)
    assert compare_ordered(domain, rules, rules, left_default="deny", right_default="deny", complete=False).status == "unknown"
    assert compare_ordered(domain, rules, rules, left_default="deny", right_default="deny",
                           complete=True, max_operations=1).status == "unknown"


def test_small_domain_against_exhaustive_first_match():
    domain = ((0, 3), (0, 3))
    rules = [((((a, b), (c, d))), label) for a,b in ((0,1),(1,2),(2,3))
             for c,d in ((0,1),(1,3)) for label in ("allow","deny")]
    def outcome(point, table):
        return next((label for box,label in table if all(lo <= value <= hi for value,(lo,hi) in zip(point,box))), "deny")
    for a in rules:
        for b in rules:
            left, right = (a,b), (b,a)
            expected = all(outcome(point,left) == outcome(point,right) for point in _points(domain))
            actual = compare_ordered(domain,left,right,left_default="deny",right_default="deny",complete=True)
            assert (actual.status == "equivalent") == expected
            if not expected:
                assert outcome(actual.witness,left) != outcome(actual.witness,right)

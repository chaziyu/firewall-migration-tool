"""Exact-commit CI reuse tests, with a fake GitHub Actions API."""

from urllib.parse import parse_qs, urlsplit

from scripts.release.wait_for_full_ci import find_full_ci, matching_runs


def make_run(run_id, sha="head", branch="fix", event="pull_request", conclusion="success"):
    return {
        "id": run_id, "head_sha": sha, "head_branch": branch, "event": event,
        "status": "completed", "conclusion": conclusion,
    }


def fake_api(runs, artifacts):
    def fetch(path):
        parsed = urlsplit(path)
        query = parse_qs(parsed.query)
        if parsed.path == "actions/workflows/ci.yml/runs":
            return {"workflow_runs": [r for r in runs if r["head_sha"] == query["head_sha"][0]]}
        run_id = int(parsed.path.split("/")[2])
        return {"artifacts": artifacts.get(run_id, [])}
    return fetch


def marker(sha, expired=False):
    return {"name": f"ci-full-scope-{sha}", "expired": expired}


def test_pr_requires_exact_merge_checkout_not_just_head():
    api = fake_api([make_run(1), make_run(2)], {1: [marker("merge")], 2: [marker("old-merge")]})
    assert find_full_ci(api, "head", "merge", "fix", "pull_request")["id"] == 1
    assert find_full_ci(api, "head", "different-merge", "fix", "pull_request") is None


def test_expired_or_missing_scope_is_not_full_ci():
    api = fake_api([make_run(1), make_run(2)], {1: [marker("merge", expired=True)]})
    assert find_full_ci(api, "head", "merge", "fix", "pull_request") is None


def test_newest_exact_match_is_returned_even_if_failed():
    api = fake_api(
        [make_run(1), make_run(2, conclusion="failure")],
        {1: [marker("merge")], 2: [marker("merge")]},
    )
    assert find_full_ci(api, "head", "merge", "fix", "pull_request")["conclusion"] == "failure"


def test_wrong_branch_event_or_commit_is_excluded():
    runs = [make_run(1, branch="other"), make_run(2, event="push"),
            make_run(3, sha="different"), make_run(4, sha="merge")]
    api = fake_api(runs, {r["id"]: [marker("merge")] for r in runs})
    assert [r["id"] for r in matching_runs(api, "head", "merge", "fix", "pull_request")] == [4]


def test_manual_build_reuses_push_or_manual_ci_only():
    runs = [make_run(1, sha="sha", branch="main", event="push"),
            make_run(2, sha="sha", branch="main", event="workflow_dispatch"),
            make_run(3, sha="sha", branch="main", event="pull_request")]
    api = fake_api(runs, {r["id"]: [marker("sha")] for r in runs})
    assert find_full_ci(api, "sha", "sha", "main", "workflow_dispatch")["id"] == 2

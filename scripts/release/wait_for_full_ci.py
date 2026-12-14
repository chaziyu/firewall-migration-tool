"""Require successful full CI for the exact checkout before desktop packaging."""

from __future__ import annotations

import json
import os
import sys
import time
from collections.abc import Callable
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def matching_runs(fetch: Callable, head_sha: str, checkout_sha: str, branch: str,
                  event: str) -> list[dict]:
    allowed = {event} if event != "workflow_dispatch" else {"workflow_dispatch", "push"}
    candidates = {}
    for sha in {head_sha, checkout_sha}:
        query = urlencode({"head_sha": sha, "per_page": 100})
        for run in fetch(f"actions/workflows/ci.yml/runs?{query}")["workflow_runs"]:
            if (run["event"] in allowed and run["head_branch"] == branch
                    and run["head_sha"] in {head_sha, checkout_sha}):
                candidates[run["id"]] = run
    return sorted(candidates.values(), key=lambda run: run["id"], reverse=True)


def find_full_ci(fetch: Callable, head_sha: str, checkout_sha: str, branch: str,
                 event: str) -> dict | None:
    marker = f"ci-full-scope-{checkout_sha}"
    for run in matching_runs(fetch, head_sha, checkout_sha, branch, event):
        query = urlencode({"name": marker, "per_page": 100})
        artifacts = fetch(f"actions/runs/{run['id']}/artifacts?{query}")["artifacts"]
        if any(a["name"] == marker and not a["expired"] for a in artifacts):
            return run
    return None


def main() -> int:
    repository = os.environ["GITHUB_REPOSITORY"]
    api = os.environ["GITHUB_API_URL"]
    token = os.environ["GH_TOKEN"]
    checkout_sha = os.environ["CI_CHECKOUT_SHA"]
    head_sha = os.environ["CI_RUN_HEAD_SHA"]
    branch = os.environ["CI_BRANCH"]
    event = os.environ["CI_EVENT"]

    def fetch(path: str) -> dict:
        request = Request(
            f"{api}/repos/{repository}/{path}",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28"},
        )
        with urlopen(request, timeout=30) as response:
            return json.load(response)

    deadline = time.monotonic() + 55 * 60
    while time.monotonic() < deadline:
        run = find_full_ci(fetch, head_sha, checkout_sha, branch, event)
        if run is not None and run["status"] == "completed":
            if run["conclusion"] != "success":
                print(f"Required full CI failed: {run['html_url']} ({run['conclusion']})", file=sys.stderr)
                return 1
            print(f"Verified successful full CI for {checkout_sha}: {run['html_url']}")
            return 0
        if run is None and event == "workflow_dispatch":
            # Manual desktop builds reuse a full CI run on the same ref.
            # Allow an already queued run time to upload its scope marker.
            if not any(r["status"] != "completed" for r in
                       matching_runs(fetch, head_sha, checkout_sha, branch, event)):
                print("No full CI evidence for this commit. Run CI manually on the same ref first.",
                      file=sys.stderr)
                return 1
        print(f"Waiting for full CI evidence for {checkout_sha}", flush=True)
        time.sleep(30)
    print("Timed out waiting for successful full CI on the exact commit.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Publish validated local desktop assets, optionally replacing a prototype tag."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
from uuid import uuid4

from scripts.release.validate_release import (
    ensure_clean_working_tree, sha256_file, validate_release_artifacts,
    verify_commit_matches_remote_main,
)


def run(*args: str, allow_missing: bool = False) -> str:
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    if allow_missing and result.returncode == 2:
        return ""
    if result.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def repository_name(url: str) -> str:
    match = re.fullmatch(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
                         r"([\w.-]+/[\w.-]+?)(?:\.git)?", url)
    if not match:
        raise RuntimeError("Local publishing requires a GitHub origin remote.")
    return match.group(1)


def remote_tag(tag: str) -> str:
    output = run("git", "ls-remote", "--exit-code", "--refs", "origin",
                 f"refs/tags/{tag}", allow_missing=True)
    if not output:
        return ""
    sha, ref = output.split()
    if ref != f"refs/tags/{tag}" or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise RuntimeError("Unexpected remote tag response.")
    return sha


def releases(repo: str) -> dict:
    pages = json.loads(run("gh", "api", "--hostname", "github.com", "--paginate", "--slurp",
                           f"repos/{repo}/releases?per_page=100"))
    return {release["tag_name"]: release for page in pages for release in page}


def verify_uploaded_assets(release: dict, assets: list[Path]) -> None:
    expected = {path.name: path for path in assets}
    actual = {asset["name"]: asset for asset in release["assets"]}
    if len(release["assets"]) != len(expected) or set(actual) != set(expected):
        raise RuntimeError("Draft release has missing, duplicate or unexpected assets.")
    for name, path in expected.items():
        asset = actual[name]
        if (asset.get("state") != "uploaded" or asset.get("size") != path.stat().st_size
                or asset.get("digest") != f"sha256:{sha256_file(path)}"):
            raise RuntimeError(f"Draft asset verification failed: {name}")


def publish(tag: str, commit: str, assets: list[Path], *, replace_existing: bool = False) -> None:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Invalid release tag or commit.")
    repo = repository_name(run("git", "remote", "get-url", "origin"))
    if repository_name(run("git", "remote", "get-url", "--push", "origin")) != repo:
        raise RuntimeError("Origin fetch and push repositories differ.")
    old_tag = remote_tag(tag)
    existing = releases(repo).get(tag)
    if (old_tag or existing) and not replace_existing:
        raise RuntimeError(f"{tag} already exists. Use --replace-existing for a disposable prototype.")
    if existing and (existing.get("immutable") or existing.get("draft")):
        raise RuntimeError("Cannot replace an immutable release or an existing draft.")
    stage = f"fwmigrate-staging-{uuid4().hex}"
    print(f"Staging signed desktop assets in draft {stage}...", flush=True)
    run("gh", "release", "create", stage, *(str(path) for path in assets),
        "--repo", repo, "--target", commit, "--title", stage, "--draft",
        "--notes", f"Desktop build from commit {commit}.")
    current = releases(repo)
    draft = current.get(stage)
    if not draft or not draft.get("draft"):
        raise RuntimeError(f"Could not inspect staging draft {stage}.")
    verify_uploaded_assets(draft, assets)
    ensure_clean_working_tree()
    if verify_commit_matches_remote_main() != commit:
        raise RuntimeError("Main changed during publication. The staging draft was retained.")
    if remote_tag(tag) != old_tag or current.get(tag) != existing:
        raise RuntimeError("Release changed during staging. The staging draft was retained.")
    # A guarded tag move is performed only after the replacement assets verify.
    # GitHub does not offer an atomic release/tag replacement transaction.
    ref = f"refs/tags/{tag}"
    run("git", "push", f"--force-with-lease={ref}:{old_tag}", "origin", f"{commit}:{ref}")
    if remote_tag(tag) != commit:
        raise RuntimeError("Could not verify the published tag. The staging draft was retained.")
    try:
        if existing:
            run("gh", "api", "--hostname", "github.com", "--method", "DELETE",
                f"repos/{repo}/releases/{existing['id']}")
        run("gh", "api", "--hostname", "github.com", "--method", "PATCH",
            f"repos/{repo}/releases/{draft['id']}", "-f", f"tag_name={tag}",
            "-f", f"target_commitish={commit}", "-f", f"name={tag}",
            "-F", "draft=false", "-f", "make_latest=true")
    except RuntimeError as exc:
        raise RuntimeError(f"Release replacement interrupted. Inspect draft {stage} and tag {tag} "
                           "before retrying; validated assets were retained.") from exc
    published = releases(repo).get(tag)
    if not published or published.get("draft") or published["id"] != draft["id"]:
        raise RuntimeError("Could not verify the published release.")
    verify_uploaded_assets(published, assets)
    if remote_tag(tag) != commit:
        raise RuntimeError("Published tag changed unexpectedly.")
    print(f"Published {tag} at {commit}.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--installer-dir", type=Path, required=True)
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--replace-existing", action="store_true")
    args = parser.parse_args()
    ensure_clean_working_tree()
    if verify_commit_matches_remote_main() != args.commit:
        raise RuntimeError("Build commit no longer matches remote main.")
    installer = validate_release_artifacts(args.installer_dir, expected_version=args.version,
                                          expected_commit=args.commit, metadata_path=args.metadata)
    publish(f"v{args.version}", args.commit,
            [installer, args.installer_dir / "SHA256SUMS.txt", args.installer_dir / "SHA256SUMS.txt.sig"],
            replace_existing=args.replace_existing)


if __name__ == "__main__":
    main()

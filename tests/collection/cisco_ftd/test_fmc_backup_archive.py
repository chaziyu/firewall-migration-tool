"""Synthetic FMC backup fixtures; no customer data."""
import gzip
import io
import json
import sqlite3
import tarfile

import pytest

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.cisco_ftd.fmc.backup.archive import BackupLimits, index_backup
from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import inspect_revision


ROOT = "var/opt/CSCOpx/files/vms/archive/devfiles"


def test_outer_index_retains_manager_reader_tables(tmp_path):
    from fwmigrate.collection.cisco_ftd.fmc.backup.archive import index_outer_backup
    from fwmigrate.collection.cisco_ftd.fmc.backup.sql import read_outer_sql_dumps

    tables = {"netmap_info", "classification_new", "ng_policy_ref", "de_policy_ref", "domain_control_info"}
    path = tmp_path / "manager.tar"
    path.write_bytes(_tar([(f"var/tmp/test/db.{table}.dump.gz", gzip.compress(b"synthetic"))
                           for table in sorted(tables)]))
    index = index_outer_backup(path, BackupLimits())
    assert set(read_outer_sql_dumps(path, tables, outer_index=index)) == tables
    assert read_outer_sql_dumps(path, tables, outer_index=index) == read_outer_sql_dumps(path, tables)


def _tar(entries):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def _backup(tmp_path, entries):
    path = tmp_path / "backup.tar"
    path.write_bytes(_tar([
        ("var/tmp/backupSynthetic/0/vms/filebackup.tar.gz", gzip.compress(_tar(entries))),
    ]))
    return path


def test_index_and_selected_database(tmp_path):
    database = tmp_path / "fixture.db"
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE objects(uuid BLOB, name TEXT, type TEXT, data TEXT)")
        connection.execute("CREATE TABLE policies(uuid BLOB, name TEXT, type TEXT, data TEXT)")
        connection.execute("INSERT INTO objects VALUES (?, ?, ?, ?)", (
            b"synthetic", "object", "NetworkObject", json.dumps({"ip": ["192.0.2.1"]}),
        ))
    package = gzip.compress(_tar([("deployment.db", database.read_bytes())]))
    path = _backup(tmp_path, [
        (f"{ROOT}/1/PRIMARY/RUNNING/2/assoc/policy_deployment.tgz", package),
        (f"{ROOT}/1/PRIMARY/RUNNING/3/assoc/policy_deployment.tgz", package),
        (f"{ROOT}/2/PRIMARY/RUNNING/1/config", b"hostname synthetic"),
    ])
    catalog = index_backup(path)
    assert catalog.archive_group_count == 2
    assert len(catalog.revisions) == 3
    result = inspect_revision(path, catalog, "1", "2")
    assert result["configuration_state"] == "ARCHIVED_UNVERIFIED"
    assert result["deployment"]["objects"]["type_counts"] == {"NetworkObject": 1}
    assert result["deployment"]["objects"]["valid_json"] == 1
    assert "192.0.2.1" not in json.dumps(result)
    assert result["companion"]["status"] == "UNAVAILABLE"
    with pytest.raises(CollectionError):
        inspect_revision(path, catalog, "1", "99")


@pytest.mark.parametrize("name", ["../bad", "/absolute", "C:/bad", "a/../b"])
def test_unsafe_nested_path(tmp_path, name):
    with pytest.raises(CollectionError):
        index_backup(_backup(tmp_path, [(name, b"x")]))


def test_duplicate_member_and_limits(tmp_path):
    member = (f"{ROOT}/1/PRIMARY/RUNNING/1/config", b"x")
    with pytest.raises(CollectionError):
        index_backup(_backup(tmp_path, [member, member]))
    path = _backup(tmp_path, [member])
    with pytest.raises(CollectionError):
        index_backup(path, BackupLimits(archive_bytes=1))


def test_changed_backup_rejected(tmp_path):
    path = _backup(tmp_path, [(f"{ROOT}/1/PRIMARY/RUNNING/1/config", b"x")])
    catalog = index_backup(path)
    with path.open("ab") as handle:
        handle.write(b"x")
    with pytest.raises(CollectionError):
        inspect_revision(path, catalog, "1", "1")



def test_manifest_selects_only_exact_same_revision_member(tmp_path):
    prefix = f"{ROOT}/1/PRIMARY/RUNNING/2/"
    manifest = b"""<com.cisco.nm.vms.provision.common.DeviceConfig><entry>
      <com.cisco.nm.vms.provision.common.ConfigurationKey><__command>show running-config</__command>
      </com.cisco.nm.vms.provision.common.ConfigurationKey>
      <com.cisco.nm.vms.provision.common.ArchiveFileEntry><fileName>config</fileName>
      </com.cisco.nm.vms.provision.common.ArchiveFileEntry>
    </entry></com.cisco.nm.vms.provision.common.DeviceConfig>"""
    path = _backup(tmp_path, [
        (prefix + "1__DEVICE_CONFIG__synthetic.xml", manifest),
        (prefix + "config", b"interface GigabitEthernet0/0"),
        (f"{ROOT}/1/PRIMARY/RUNNING/3/config", b"other revision"),
    ])
    result = index_backup(path)
    assert result.select("1", "2").manifest_cli_candidate == prefix + "config"
    assert result.select("1", "3").manifest_cli_candidate is None
    assert not result.select("1", "2").deployment_verified


def test_manifest_unsafe_xml_and_ambiguous_reference_are_not_used(tmp_path):
    from fwmigrate.collection.cisco_ftd.fmc.backup.manifest import (
        running_config_references, select_manifest_candidate,
    )
    from fwmigrate.collection.cisco_ftd.fmc.backup.archive import ArchiveMember

    assert running_config_references(b"<!DOCTYPE foo [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><foo>&x;</foo>") == ()
    members = [ArchiveMember("prefix/a", 1, "other"), ArchiveMember("prefix/b", 1, "other")]
    assert select_manifest_candidate(("a", "b"), "prefix/", members) is None
    assert select_manifest_candidate(("../a",), "prefix/", members) is None
    assert select_manifest_candidate(("missing",), "prefix/", members) is None



def test_acceptance_index_counts_without_source_names(tmp_path):
    from fwmigrate.application.source.cisco_ftd.fmc.backup.acceptance import check_backup

    path = _backup(tmp_path, [
        (f"{ROOT}/1/PRIMARY/RUNNING/2/config", b"hostname synthetic-secret\ninterface GigabitEthernet0/0\n"),
    ])
    result = check_backup(path, None, None, expected_groups=1, expected_revisions=1)
    assert result["status"] == "INDEX_CHECK_PASSED"
    assert result["revisions_with_cli_candidate"] == 1
    assert "synthetic-secret" not in json.dumps(result)
    assert check_backup(path, None, None, expected_groups=2)["status"] == "CHECK_FAILED"



def test_retained_artifacts_reuse_and_budget_fallback(tmp_path, monkeypatch):
    from contextlib import contextmanager

    from fwmigrate.collection.cisco_ftd.fmc.backup import archive as reader

    prefix = f"{ROOT}/1/PRIMARY/RUNNING/2/"
    cli = b"hostname synthetic\ninterface GigabitEthernet0/0\n"
    path = _backup(tmp_path, [
        (prefix + "assoc/policy_deployment.tgz", b"package"),
        (prefix + "assoc/policy.db", b"companion"),
        (prefix + "config", cli),
    ])
    directory = tmp_path / "retained"
    directory.mkdir()
    retained = reader.RetainedArtifacts(directory, 1024)
    catalog = index_backup(path, retained=retained)
    small = reader.RetainedArtifacts(directory, 0)
    fallback = tmp_path / "fallback"
    fallback.mkdir()
    with reader.selected_artifacts(path, catalog, "1", "2", fallback,
                                   cli_member=prefix + "config", retained=small) as artifacts:
        assert artifacts["lina_cli"].read_bytes() == cli
    assert retained.bytes == len(b"packagecompanion") + len(cli)
    # A cache belonging to a different archive must never supply matching names.
    other = tmp_path / "other.tar"
    other.write_bytes(path.read_bytes())
    other_catalog = index_backup(other)
    assert retained.lookup({prefix + "config": catalog.select("1", "2").members[-1]},
                           other_catalog.file_identity) is None
    with pytest.raises(CollectionError):
        index_backup(other, retained=retained)

    @contextmanager
    def unexpected_scan(*args, **kwargs):
        raise AssertionError("retained selection must not decompress again")
        yield

    monkeypatch.setattr(reader, "device_archive", unexpected_scan)
    with reader.selected_artifacts(path, catalog, "1", "2", tmp_path,
                                   cli_member=prefix + "config", retained=retained) as artifacts:
        assert artifacts["deployment"].read_bytes() == b"package"
        assert artifacts["companion_db"].read_bytes() == b"companion"
        assert artifacts["lina_cli"].read_bytes() == cli
    with path.open("ab") as handle:
        handle.write(b"x")
    with pytest.raises(CollectionError):
        with reader.selected_artifacts(path, catalog, "1", "2", tmp_path, retained=retained):
            pass



def test_interactive_discovery_does_not_unpack_any_deployment(tmp_path, monkeypatch):
    from fwmigrate.application.source.cisco_ftd.fmc.backup.profile import discover_backup
    from fwmigrate.collection.cisco_ftd.fmc.backup import deployment as backup_deployment

    def unexpected_unpack(*args, **kwargs):
        raise AssertionError("catalog discovery must not unpack deployment packages")

    monkeypatch.setattr(backup_deployment, "unpack_deployment", unexpected_unpack)
    path = _backup(tmp_path, [
        (f"{ROOT}/1/PRIMARY/RUNNING/2/assoc/policy_deployment.tgz", b"opaque package"),
        (f"{ROOT}/1/PRIMARY/RUNNING/2/config", b"hostname first\ninterface Ethernet1/1\n"),
        (f"{ROOT}/2/PRIMARY/RUNNING/3/assoc/policy_deployment.tgz", b"opaque package"),
        (f"{ROOT}/2/PRIMARY/RUNNING/3/config", b"hostname second\ninterface Ethernet1/1\n"),
    ])
    catalog, rows = discover_backup(path)
    assert catalog.archive_group_count == 2
    assert [row["hostname_candidate"] for row in rows] == ["first", "second"]
    assert all(row["has_deployment"] and row["profile_scope"] == "CATALOG_ONLY" for row in rows)
    assert all("source_rules" not in row for row in rows)

    from fwmigrate.collection.cisco_ftd.fmc.backup import archive as backup_archive

    def unexpected_outer_scan(*args, **kwargs):
        raise AssertionError("selection must reuse validated outer TAR locations")

    monkeypatch.setattr(backup_archive, "index_outer_backup", unexpected_outer_scan)
    scratch = tmp_path / "selected"
    scratch.mkdir()
    with backup_archive.selected_artifacts(path, catalog, "2", "3", scratch,
                                           cli_member=f"{ROOT}/2/PRIMARY/RUNNING/3/config") as artifacts:
        assert set(artifacts) == {"deployment", "lina_cli"}
        assert artifacts["lina_cli"].read_bytes().startswith(b"hostname second")


def test_cancelled_mount_cleans_private_artifacts_but_not_original(tmp_path):
    from fwmigrate.application.source.cisco_ftd.fmc.backup.operation import BackupOperation
    from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import BackupWorkspace

    path = _backup(tmp_path, [(f"{ROOT}/1/PRIMARY/RUNNING/2/config", b"hostname synthetic")])
    content = path.read_bytes()
    workspace = BackupWorkspace(ttl_seconds=None)
    operation = BackupOperation("owner")
    operation.cancelled.set()
    with pytest.raises(CollectionError, match="cancelled"):
        workspace.stage_mounted("owner", path, max_bytes=BackupLimits().archive_bytes,
                                operation=operation)
    assert workspace._directory is None
    assert workspace._path is None
    assert path.read_bytes() == content


def test_auxiliary_reader_restricts_payloads_and_schema():
    from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import auxiliary_records

    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE VIEW raw_data AS SELECT 'ntp' AS type, '[]' AS data")
        assert not list(auxiliary_records(db))
        db.execute("DROP VIEW raw_data")
        db.execute("CREATE TABLE raw_data(type, data)")
        db.executemany("INSERT INTO raw_data VALUES (?,?)", [
            ("ntp", "{"), ("device_info", "x" * (2 * 1024**2 + 1)),
            ("ApplicationDetectors", '{"code":"opaque"}'), ("unknown", "[]"),
            ("ntp", '["192.0.2.1"]')])
        assert list(auxiliary_records(db)) == [
            ("ntp", None), ("device_info", None), ("ApplicationDetectors", None),
            ("Other", None), ("ntp", ["192.0.2.1"])]


def test_auxiliary_reader_handles_explicit_plain_names_and_numeric_ids():
    import sqlite3

    from fwmigrate.collection.cisco_ftd.fmc.backup.deployment import auxiliary_records

    with sqlite3.connect(":memory:") as db:
        db.execute("CREATE TABLE raw_data(type, data)")
        db.executemany("INSERT INTO raw_data VALUES (?,?)", [
            ("device_name", "Example device"), ("domain_name", '"Example domain"'),
            ("device_name", "123"), ("netmap_num", "7"),
        ])
        assert list(auxiliary_records(db)) == [
            ("device_name", "Example device"), ("domain_name", "Example domain"),
            ("device_name", "123"), ("netmap_num", 7),
        ]


def test_cleanup_stale_upload_dirs_removes_only_expired_matching_dirs(tmp_path):
    import os
    import time

    from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import (
        cleanup_stale_upload_dirs,
    )

    old_ts = time.time() - 3600
    stale = tmp_path / "fwmigrate-fmc-upload-stale"
    stale.mkdir()
    (stale / "source.tar").write_bytes(b"old")
    os.utime(stale, (old_ts, old_ts))

    excluded = tmp_path / "fwmigrate-fmc-upload-excluded"
    excluded.mkdir()
    os.utime(excluded, (old_ts, old_ts))

    fresh = tmp_path / "fwmigrate-fmc-upload-fresh"
    fresh.mkdir()

    unrelated = tmp_path / "other-dir"
    unrelated.mkdir()
    os.utime(unrelated, (old_ts, old_ts))

    removed = cleanup_stale_upload_dirs(900, temp_dir=tmp_path, exclude=excluded)

    assert removed == 1
    assert not stale.exists()
    assert excluded.exists()
    assert fresh.exists()
    assert unrelated.exists()


def test_fmc_backup_registers_atexit_cleanup(monkeypatch):
    import atexit
    from flask import Flask

    from fwmigrate.web_api.fmc_backup import register_fmc_backup_routes

    registered = []
    monkeypatch.setattr(atexit, "register", lambda fn, *a, **kw: registered.append((fn, a, kw)))

    app = Flask(__name__)
    app.config["WEB_MODE"] = "local"
    app.config["BROWSER_RUNTIME"] = False
    register_fmc_backup_routes(app)

    workspace = app.extensions["fmc_backup_workspace"]
    assert any(fn == workspace.clear for fn, _a, _kw in registered)

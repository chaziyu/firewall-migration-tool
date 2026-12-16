import pytest

from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBudget,
    ArtifactStorageBusyError,
    BoundedArtifactFile,
)


def test_bounded_artifact_spools_and_releases_its_reservation_on_close():
    budget = ArtifactStorageBudget(max_artifact_bytes=32, max_total_bytes=64)
    artifact = BoundedArtifactFile(budget, spool_threshold_bytes=4)

    artifact.write(b"0123456789")

    assert artifact._spool._rolled
    assert budget.reserved_bytes == 32
    artifact.seek(0)
    assert artifact.read() == b"0123456789"
    artifact.close()
    artifact.close()
    assert budget.reserved_bytes == 0


def test_bounded_artifact_enforces_per_file_and_aggregate_limits():
    budget = ArtifactStorageBudget(max_artifact_bytes=8, max_total_bytes=8)
    artifact = BoundedArtifactFile(budget, spool_threshold_bytes=4)
    with pytest.raises(ArtifactSizeLimitError):
        artifact.write(b"012345678")
    with pytest.raises(ArtifactSizeLimitError):
        artifact.truncate(9)
    with pytest.raises(ArtifactStorageBusyError):
        BoundedArtifactFile(budget, spool_threshold_bytes=4)

    artifact.close()
    assert budget.reserved_bytes == 0
    next_artifact = BoundedArtifactFile(budget, spool_threshold_bytes=4)
    next_artifact.close()

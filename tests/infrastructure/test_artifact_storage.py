"""Runtime contracts for bounded temporary artifact storage."""

import pytest

from fwmigrate.infrastructure.artifact_storage import (
    ArtifactSizeLimitError,
    ArtifactStorageBudget,
    ArtifactStorageBusyError,
    BoundedArtifactFile,
)


def test_artifact_lifecycle():
    budget = ArtifactStorageBudget(max_artifact_bytes=32, max_total_bytes=32)
    with BoundedArtifactFile(budget, spool_threshold_bytes=4) as artifact:
        artifact.write(b"0123456789")
        assert artifact.seal_for_transfer() == 10
        assert artifact.read() == b"0123456789"
    assert budget.reserved_bytes == 0


def test_artifact_storage_limits():
    budget = ArtifactStorageBudget(max_artifact_bytes=8, max_total_bytes=8)
    with BoundedArtifactFile(budget, spool_threshold_bytes=4) as artifact:
        with pytest.raises(ArtifactSizeLimitError):
            artifact.write(b"012345678")
        with pytest.raises(ArtifactSizeLimitError):
            artifact.truncate(9)
        with pytest.raises(ArtifactStorageBusyError):
            BoundedArtifactFile(budget, spool_threshold_bytes=4)

    with BoundedArtifactFile(budget, spool_threshold_bytes=4):
        pass
    assert budget.reserved_bytes == 0

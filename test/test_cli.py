from unittest.mock import patch

import pytest
from packaging import pylock
from packaging.version import Version

from pylock_attestations import _cli


@pytest.mark.parametrize(
    ("artifact", "expected"),
    [
        (
            pylock.PackageSdist(name="demo-1.0.tar.gz", url="https://example.org/file", hashes={}),
            "demo-1.0.tar.gz",
        ),
        (
            pylock.PackageWheel(url="https://example.org/demo-1.0-py3-none-any.whl?q=1", hashes={}),
            "demo-1.0-py3-none-any.whl",
        ),
    ],
)
def test_provenance_uses_artifact_filename(
    artifact: pylock.PackageSdist | pylock.PackageWheel, expected: str
) -> None:
    package = pylock.Package(
        name="demo",
        sdist=artifact if isinstance(artifact, pylock.PackageSdist) else None,
        wheels=[artifact] if isinstance(artifact, pylock.PackageWheel) else None,
    )
    with patch.object(_cli, "_download_provenance", return_value=None) as download:
        _cli._get_attestation_identities(package)  # noqa: SLF001
    download.assert_called_once_with(name="demo", version=Version("1.0"), filename=expected)

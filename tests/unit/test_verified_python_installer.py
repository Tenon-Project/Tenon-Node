import stat
import zipfile

import pytest

from node_agent.plugins.verified_python_installer import validate_wheel_dependencies
from utils.security import SecurityError


NAME = "sample_project-1.2.3-py3-none-any.whl"
DIST = "sample_project-1.2.3.dist-info"
MAIN = "Metadata-Version: 2.1\nName: sample-project\nVersion: 1.2.3\n"


def _wheel(tmp_path, *entries):
    path = tmp_path / NAME
    with zipfile.ZipFile(path, "w") as archive:
        for name, contents in entries:
            archive.writestr(name, contents)
    return path


def test_top_level_dist_info_is_authoritative_with_vendored_metadata(tmp_path):
    wheel = _wheel(tmp_path,
        (f"{DIST}/METADATA", MAIN + "Requires-Dist: safe-package>=1\n"),
        ("sample_project/_vendor/aux-2.0.dist-info/METADATA", "Name: aux\nVersion: 2.0\n"),
    )
    validate_wheel_dependencies(wheel)


@pytest.mark.parametrize("entries", [
    [("sample_project/_vendor/aux-2.0.dist-info/METADATA", MAIN)],
    [("different_project-1.2.3.dist-info/METADATA", MAIN)],
    [("sample_project-9.0.dist-info/METADATA", MAIN)],
    [(f"{DIST}/METADATA", MAIN), ("other-1.0.dist-info/WHEEL", "Wheel-Version: 1.0\n")],
    [(f"{DIST}/METADATA", MAIN), ("other-1.0.dist-info/METADATA", MAIN)],
    [(f"{DIST}/METADATA", MAIN), ("../other-1.0.dist-info/METADATA", MAIN)],
    [(f"{DIST}/METADATA", MAIN), ("package/../other-1.0.dist-info/METADATA", MAIN)],
    [(f"{DIST}/METADATA", MAIN), ("sample_project-1.2.3.data/purelib/other-1.0.dist-info/METADATA", MAIN)],
    [(f"{DIST}/METADATA", MAIN), ("sample_project-1.2.3.data/platlib/other-1.0.dist-info/METADATA", MAIN)],
    [(f"{DIST}/METADATA", MAIN.replace("sample-project", "different-project"))],
    [(f"{DIST}/METADATA", MAIN.replace("1.2.3", "9.0"))],
    [(f"{DIST}/METADATA", MAIN + "Name: second\n")],
    [(f"{DIST}/METADATA", MAIN + "Requires-Dist: dependency @ https://invalid.example/package.whl\n")],
    [(f"{DIST}/METADATA", MAIN), ("sample_project/_vendor/aux-2.0.dist-info/METADATA", "Name: aux\nVersion: 2.0\nRequires-Dist: dependency @ https://invalid.example/package.whl\n")],
    [(f"{DIST}/METADATA", MAIN + "X-Huge: " + "a" * (4 * 1024 * 1024))],
])
def test_invalid_or_untrusted_primary_metadata_is_rejected(tmp_path, entries):
    with pytest.raises(SecurityError):
        validate_wheel_dependencies(_wheel(tmp_path, *entries))


def test_duplicate_primary_metadata_fails(tmp_path):
    path = tmp_path / NAME
    with pytest.warns(UserWarning, match="Duplicate name"):
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(f"{DIST}/METADATA", MAIN)
            archive.writestr(f"{DIST}/METADATA", MAIN + "Requires-Dist: dependency @ https://invalid.example/a.whl\n")
    with pytest.raises(SecurityError):
        validate_wheel_dependencies(path)


def test_symlink_primary_metadata_is_rejected(tmp_path):
    meta = zipfile.ZipInfo(f"{DIST}/METADATA")
    meta.create_system = 3
    meta.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(SecurityError):
        validate_wheel_dependencies(_wheel(tmp_path, (meta, MAIN)))

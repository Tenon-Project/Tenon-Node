"""Generic verified offline Python package installer policy."""
from __future__ import annotations
import hashlib
import os
import re
import stat
import subprocess
import zipfile
from email.parser import BytesParser
from email.policy import default as email_policy
from pathlib import Path
from collections.abc import Mapping
from utils.security import SecurityError

def installer_config(settings: Mapping[str, object]) -> tuple[str, str]:
    mode = settings.get("python_package_installer", "auto")
    sha = settings.get("python_uv_sha256", "")
    if mode not in {"auto", "pip"} or not isinstance(sha, str) or (sha and not re.fullmatch(r"[a-fA-F0-9]{64}", sha)):
        raise ValueError("invalid offline Python installer configuration")
    return str(mode), sha.lower()

def validate_requirements(path: Path) -> None:
    try:
        from packaging.requirements import Requirement, InvalidRequirement
    except ImportError as exc:
        raise SecurityError("PEP508 validator unavailable") from exc
    if path.stat().st_size > 4 * 1024 * 1024:
        raise SecurityError("requirements file exceeds bounded installer input")
    try:
        # Comments may follow whitespace. No requirements-file options, paths,
        # URLs, editable, nested files, hashes/continuations or remote indexes.
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = re.split(r"\s+#", raw.strip(), maxsplit=1)[0].strip()
            if not line or line.startswith("#"):
                continue
            if "\\" in line or line.startswith("-"):
                raise SecurityError("requirements must contain only PEP508 package specifiers")
            parsed = Requirement(line)
            if parsed.url is not None:
                raise SecurityError("requirements must not reference direct URLs or local paths")
    except (UnicodeError, InvalidRequirement) as exc:
        raise SecurityError("requirements must contain only PEP508 package specifiers") from exc

def validate_wheel_dependencies(wheel: Path) -> None:
    """A verified archive may still request unverified direct transitive sources."""
    from packaging.requirements import Requirement, InvalidRequirement
    from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
    from packaging.version import InvalidVersion, Version

    limit = 4 * 1024 * 1024
    try:
        distribution, version, _, _ = parse_wheel_filename(wheel.name)
        with zipfile.ZipFile(wheel) as archive:
            roots = set()
            primary = []
            nested = []
            metadata_paths = set()
            for item in archive.infolist():
                raw = item.orig_filename
                parts = raw.removesuffix("/").split("/")
                if (raw != item.filename or "\\" in raw or ":" in parts[0]
                        or any(part in {"", ".", ".."} for part in parts)):
                    raise SecurityError("wheel archive member path invalid")
                if parts[0].endswith(".dist-info"):
                    roots.add(parts[0])
                if (len(parts) >= 3 and parts[0].endswith(".data")
                        and parts[1] in {"purelib", "platlib"} and parts[2].endswith(".dist-info")):
                    raise SecurityError("wheel metadata cannot relocate into the installation root")
                if len(parts) < 2 or parts[-1] != "METADATA" or not parts[-2].endswith(".dist-info"):
                    continue
                mode = stat.S_IFMT(item.external_attr >> 16)
                if item.is_dir() or mode not in (0, stat.S_IFREG) or raw in metadata_paths or item.file_size > limit:
                    raise SecurityError("wheel metadata missing, ambiguous or oversized")
                metadata_paths.add(raw)
                (primary if len(parts) == 2 else nested).append(item)
            if len(roots) != 1 or len(primary) != 1:
                raise SecurityError("wheel metadata missing, ambiguous or oversized")
            root = next(iter(roots)).removesuffix(".dist-info")
            name, separator, root_version = root.rpartition("-")
            if not separator or canonicalize_name(name) != distribution or Version(root_version) != version:
                raise SecurityError("wheel metadata identity does not match filename")

            # Only the archive-root distribution is installed by pip; vendored
            # metadata is package data. Inspect it separately for direct-input
            # references without treating those files as competing distributions.
            if sum(item.file_size for item in nested) > 8 * limit:
                raise SecurityError("wheel metadata exceeds installer bound")
            for item in (*primary, *nested):
                with archive.open(item) as stream:
                    payload = stream.read(limit + 1)
                if len(payload) > limit:
                    raise SecurityError("wheel metadata exceeds installer bound")
                metadata = BytesParser(policy=email_policy).parsebytes(payload, headersonly=True)
                if item is primary[0]:
                    names, versions = metadata.get_all("Name", ()), metadata.get_all("Version", ())
                    if (metadata.defects or len(names) != 1 or len(versions) != 1
                            or canonicalize_name(str(names[0])) != distribution or Version(str(versions[0])) != version):
                        raise SecurityError("wheel metadata identity does not match filename")
                for dependency in metadata.get_all("Requires-Dist", ()):
                    if Requirement(str(dependency)).url is not None:
                        raise SecurityError("wheel dependency references unverified direct input")
    except (OSError, zipfile.BadZipFile, InvalidRequirement, InvalidWheelFilename, InvalidVersion) as exc:
        raise SecurityError("wheel dependency metadata invalid") from exc

def uv_executable(sha256: str, mode: str) -> str:
    """Only local administrator-approved immutable binaries, never PATH or an auto-install."""
    if mode != "auto" or not sha256 or os.name != "posix":
        return ""
    try:
        from packaging.requirements import Requirement  # compatibility check before install
    except ImportError:
        return ""
    for candidate in (Path("/usr/bin/uv"), Path("/usr/local/bin/uv")):
        try:
            target = candidate.resolve(strict=True)
            if not target.is_file() or not os.access(target, os.X_OK):
                continue
            for item in {target, *target.parents, candidate.parent, *candidate.parent.parents}:
                info = item.stat()
                if info.st_uid != 0 or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    raise SecurityError("uv executable path is not administrator controlled")
            if target.stat().st_mode & (stat.S_ISUID | stat.S_ISGID):
                raise SecurityError("uv executable must not have elevated permission bits")
            digest = hashlib.sha256()
            with target.open("rb") as stream:
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
            if digest.hexdigest() != sha256:
                continue
            # Compatibility probe is help-only, offline, and uses the pinned
            # executable. Failure means native pip is selected before install.
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith(("UV_", "PIP_"))}
            version = subprocess.run(
                (str(candidate), "--version"), env=env,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=False,
            )
            match = re.match(rb"uv ([0-9]+)\.([0-9]+)\.([0-9]+)(?:\s|$)", version.stdout)
            if version.returncode or not match or tuple(int(item) for item in match.groups()) < (0, 13, 17):
                continue
            probe = subprocess.run(
                (str(candidate), "--offline", "--no-config", "--no-python-downloads", "pip", "install", "--help"),
                env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=5, check=False,
            )
            if probe.returncode or not all(flag in probe.stdout for flag in (b"--link-mode", b"--only-binary", b"--python", b"--no-index", b"--find-links")):
                continue
            return str(candidate)
        except (OSError, SecurityError, subprocess.TimeoutExpired):
            continue
    return ""

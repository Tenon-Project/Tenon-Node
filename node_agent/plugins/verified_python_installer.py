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
    try:
        with zipfile.ZipFile(wheel) as archive:
            matches = [item for item in archive.infolist() if item.filename.endswith(".dist-info/METADATA")]
            if len(matches) != 1 or matches[0].file_size > 4 * 1024 * 1024:
                raise SecurityError("wheel metadata missing, ambiguous or oversized")
            with archive.open(matches[0]) as stream:
                payload = stream.read(4 * 1024 * 1024 + 1)
            if len(payload) > 4 * 1024 * 1024:
                raise SecurityError("wheel metadata exceeds installer bound")
            metadata = BytesParser(policy=email_policy).parsebytes(payload, headersonly=True)
            for dependency in metadata.get_all("Requires-Dist", ()):
                if Requirement(str(dependency)).url is not None:
                    raise SecurityError("wheel dependency references unverified direct input")
    except (OSError, zipfile.BadZipFile, InvalidRequirement) as exc:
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

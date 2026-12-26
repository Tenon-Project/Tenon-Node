"""Bounded formal Docker logging policy and local Engine metadata inspection.

Never read the Docker log file contents. The bytes come exclusively from the
authenticated local Engine logs API; metadata establishes no retained rotation.
"""
from __future__ import annotations
from pathlib import Path
import os
import re
import stat

DEFAULT_LOG_MIB=32
MAX_LOG_MIB=64
MAX_LOG_FILES=2
MAX_MANAGED_CONTAINERS=16
OWNER="training-runner-docker"
OWNER_LABEL="sm.training.plugin"
EXEC_LABEL="sm.training.exec_handle_id"
JOB_LABEL="sm.training.job_id"
PROJECT_LABEL="sm.training.project_id"

def formal_labels(labels):
    return isinstance(labels,dict) and labels.get(OWNER_LABEL)==OWNER and bool(labels.get(EXEC_LABEL))

def bounded_log_options(config):
    mib=config.get("training_docker_log_max_size_mib",DEFAULT_LOG_MIB)
    if type(mib) is not int or not 1<=mib<=MAX_LOG_MIB:
        raise ValueError("invalid managed Docker log capacity")
    return {"max-size":f"{mib}m","max-file":str(MAX_LOG_FILES),"compress":"false"}

def parse_bounded_driver(attrs):
    log=attrs["HostConfig"].get("LogConfig")
    if not isinstance(log,dict) or log.get("Type")!="json-file":
        raise ValueError("formal Docker json-file driver required")
    options=log.get("Config")
    if not isinstance(options,dict) or options.get("max-file")!=str(MAX_LOG_FILES) or options.get("compress")!="false":
        raise ValueError("formal Docker rotation bounds absent")
    match=re.fullmatch(r"([1-9][0-9]?)m",options.get("max-size",""))
    if match is None or not 1<=int(match[1])<=MAX_LOG_MIB:
        raise ValueError("formal Docker rotation size outside host policy")

def verify_unrotated_metadata(api,attrs,binding):
    """Return whether local metadata proves retained history is unrotated.

    Unavailable VM/non-root metadata does not authorize reading another path.
    The exact bound Engine stream may still be captured but is incomplete.
    Never read log contents or accept unsafe metadata paths.
    """
    parse_bounded_driver(attrs)
    root_text=api.info().get("DockerRootDir")
    if not isinstance(root_text,str) or not root_text.startswith("/") or len(root_text)>512:
        raise ValueError("unavailable trusted Docker root metadata")
    root=Path(root_text)
    path=root/"containers"/binding.container_id/(binding.container_id+"-json.log")
    if attrs.get("LogPath")!=str(path):
        raise ValueError("unexpected Docker logger metadata path")
    try:
        resolved_root=root.resolve(strict=True)
    except (FileNotFoundError, PermissionError):
        return False
    if resolved_root!=root:
        raise ValueError("unexpected Docker logger metadata path")
    allowed_uids={0, os.geteuid()}
    for directory in (root,root/"containers",path.parent):
        try:
            info=directory.lstat()
        except (FileNotFoundError, PermissionError):
            return False
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in allowed_uids or info.st_mode&0o022:
            raise ValueError("unsafe Docker logger metadata directory")
    try:
        info=path.lstat()
    except (FileNotFoundError, PermissionError):
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_uid not in allowed_uids or info.st_nlink!=1 or info.st_mode&0o022:
        raise ValueError("unsafe Docker logger metadata file")
    for suffix in (".1", ".1.gz"):
        try:
            rotated = (path.parent/(path.name+suffix)).lstat()
        except FileNotFoundError:
            continue
        except PermissionError:
            return False
        if (not stat.S_ISREG(rotated.st_mode) or rotated.st_uid not in allowed_uids
                or rotated.st_nlink != 1 or rotated.st_mode & 0o022):
            raise ValueError("unsafe rotated Docker logger metadata file")
        return False
    return True

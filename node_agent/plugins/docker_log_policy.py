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
    """Local Linux Engine only; verified canonical path, no symlinks or reads."""
    parse_bounded_driver(attrs)
    root_text=api.info().get("DockerRootDir")
    if not isinstance(root_text,str) or not root_text.startswith("/") or len(root_text)>512:
        raise ValueError("unavailable trusted Docker root metadata")
    root=Path(root_text)
    path=root/"containers"/binding.container_id/(binding.container_id+"-json.log")
    if attrs.get("LogPath")!=str(path) or root.resolve(strict=True)!=root:
        raise ValueError("unexpected Docker logger metadata path")
    for directory in (root,root/"containers",path.parent):
        info=directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o022:
            raise ValueError("unsafe Docker logger metadata directory")
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_nlink!=1 or info.st_mode&0o022:
        raise ValueError("unsafe Docker logger metadata file")
    # max-file=2, compress=false; any rotated generation means initial
    # untruncated history can no longer be independently established.
    for suffix in (".1",".1.gz"):
        try:
            (path.parent/(path.name+suffix)).lstat()
        except FileNotFoundError:
            continue
        raise ValueError("Docker log rotation observed; capture completeness unproven")

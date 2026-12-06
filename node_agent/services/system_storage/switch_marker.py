"""切换标记文件：跨进程告知"当前正在切根"。

与 ``gate`` 的所有权令牌互补——令牌负责**发布/接管/删除的互斥**（谁有权写
标记），标记负责**非阻塞可见性**：写入方不必尝试拿锁就能知道"现在不该写"。
排空锁（flock）没有发布互斥力：发布方在拿到它之前就已经写完了标记。
"""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path


_LOGGER = logging.getLogger(__name__)

_MARKER_FILENAME = ".storage_switching"


def marker_path(install_root: Path) -> Path:
    """标记文件路径（安装目录下，与数据根解耦）。"""
    return Path(install_root) / "data" / _MARKER_FILENAME


def write_switch_marker(install_root: Path, *, request_id: str) -> None:
    """原子发布切换标记（临时文件 + ``os.replace``）。

    使用独立的标记文件而不是锁文件本身的内容：锁文件的字节被 ``flock``
    使用，写内容会与锁语义混淆。

    **原子性不可省**：``os.replace`` 是原子的"替换或失败"。若换成先删后写，
    观察者会在瞬间看到"无标记"而误放行新写入。
    """
    path = marker_path(install_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = f"request_id={request_id}\nowner_pid={os.getpid()}\nstarted_at={int(time.time())}\n"
    temporary = path.with_name(path.name + f".tmp.{os.getpid()}.{time.time_ns()}")
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def read_switch_marker(install_root: Path) -> dict[str, str]:
    """读取切换标记；不存在返回空字典。"""
    try:
        raw = marker_path(install_root).read_text(encoding="utf-8")
    except OSError:
        return {}
    result: dict[str, str] = {}
    for line in raw.splitlines():
        key, _, value = line.partition("=")
        if key and value:
            result[key.strip()] = value.strip()
    return result


def clear_switch_marker(install_root: Path, *, request_id: str | None) -> bool:
    """清除切换标记；返回是否**确实删除了该请求自己的标记**。

    ``request_id`` 非空时只有持有者能清除；``None`` 表示强制清理（接管）。

    返回值必须被调用方检查：旧实现把权限错误、只读、瞬时 IO 故障与"标记已
    换人"全吞成静默，调用方分不清"删掉了"与"没删掉"，会拿失败当成功继续
    后续步骤。删除失败留错误日志（可诊断，不假装成功）。
    """
    path = marker_path(install_root)
    if request_id is not None:
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            # 标记已不存在：阻塞写入的条件本就消失了（或已被持有者清走）。
            return True
        except OSError as exc:
            _LOGGER.error("读取切换标记失败，无法确认清理身份: %s", exc)
            return False
        holder = ""
        for line in raw.splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "request_id":
                holder = value.strip()
        if holder and holder != request_id:
            return False
    try:
        path.unlink()
    except FileNotFoundError:
        # 标记已不存在：阻塞写入的条件本就消失了（或已被持有者清走）。
        return True
    except OSError as exc:
        _LOGGER.error("清除切换标记失败: %s", exc)
        return False
    return True


_DEGRADED_FILENAME = ".storage_degraded"


def degraded_path(install_root: Path) -> Path:
    """degraded 标记路径（安装目录下，与数据根解耦）。"""
    return Path(install_root) / "data" / _DEGRADED_FILENAME


def write_degraded_marker(install_root: Path, *, reason: str, detail: str = "") -> None:
    """写入持久 degraded 标记：暂停写入但保留读与诊断。

    只在"配置、运行时、目标目录三方无法达成一致"这类不可自动恢复的情况下
    写。运维核对后通过 ``clear_degraded_marker`` 恢复写入。
    """
    path = degraded_path(install_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = f"reason={reason}\ndetail={detail}\nsince={int(time.time())}\n"
    temporary = path.with_name(path.name + f".tmp.{os.getpid()}")
    with open(temporary, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def read_degraded_marker(install_root: Path) -> dict[str, str]:
    """读取 degraded 标记；不存在返回空字典。"""
    try:
        raw = degraded_path(install_root).read_text(encoding="utf-8")
    except OSError:
        return {}
    result: dict[str, str] = {}
    for line in raw.splitlines():
        key, _, value = line.partition("=")
        if key and value:
            result[key.strip()] = value.strip()
    return result


def clear_degraded_marker(install_root: Path) -> None:
    """清除 degraded 标记（运维核对一致后调用）。"""
    try:
        degraded_path(install_root).unlink()
    except OSError:
        pass

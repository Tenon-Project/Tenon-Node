"""以有界磁盘镜像为目录提供跨平台容量上限。"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from .contracts import SystemUserError


class BoundedVolumeManager:
    """管理仅属于数据根的镜像、挂载点和中断恢复记录。"""

    def __init__(self, data_root: Path, platform: str) -> None:
        """绑定宿主数据根和明确的平台族。"""
        self.root = data_root.resolve()
        self.platform = platform
        self.state_root = self.root / ".quota_volumes"

    def _state(self, path: Path) -> Path:
        """由目录绝对路径派生唯一的宿主状态目录。"""
        resolved = path.absolute()
        if self.root not in resolved.parents or any(part.is_symlink() for part in (resolved, *resolved.parents)):
            raise SystemUserError("permission_denied", "配额目录必须位于受管根内且不能包含链接")
        digest = hashlib.sha256(str(resolved).encode()).hexdigest()
        state = self.state_root / digest
        if self.state_root.is_symlink() or state.is_symlink():
            raise SystemUserError("permission_denied", "配额恢复目录不能是链接")
        return state

    def mount_warning(self) -> str:
        if self.platform != "linux":
            return ""
        try:
            status = Path("/proc/self/status").read_text(encoding="ascii", errors="replace")
            for line in status.splitlines():
                if line.startswith("CapEff:"):
                    if not int(line.partition(":")[2].strip(), 16) & (1 << 21):
                        return "节点缺少 CAP_SYS_ADMIN，无法挂载磁盘配额卷，请配置文件系统项目配额或改选节点"
                    break
        except (OSError, ValueError):
            pass
        return ""

    def available(self) -> bool:
        """检查平台原生镜像工具是否已安装。"""
        commands = {"macos": ("hdiutil",), "windows": ("diskpart.exe",), "linux": ("truncate", "mkfs.ext4", "mount", "umount")}
        required = commands.get(self.platform, ())
        return bool(required) and not self.mount_warning() and all(shutil.which(command) for command in required)

    @staticmethod
    def _run(argv: tuple[str, ...], *, input_text: str | None = None) -> bytes:
        """执行固定命令；失败时保留可恢复状态并返回安全错误。"""
        try:
            result = subprocess.run(argv, input=input_text.encode() if input_text is not None else None, capture_output=True, timeout=180)
        except (OSError, subprocess.SubprocessError) as exc:
            raise SystemUserError("operation_failed", "配置磁盘配额卷失败", raw_summary=str(exc)) from exc
        if result.returncode:
            raise SystemUserError("operation_failed", "配置磁盘配额卷失败", raw_summary=result.stderr.decode(errors="replace")[:1024])
        return result.stdout

    @staticmethod
    def _write(state: Path, data: dict[str, object]) -> None:
        """原子保存宿主恢复记录。"""
        temporary = state / "state.tmp"
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(data, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(state / "state.json")

    def _read(self, state: Path, path: Path) -> dict[str, object]:
        """读取并校验目录归属，拒绝替换恢复路径。"""
        data = json.loads((state / "state.json").read_text())
        if not isinstance(data, dict) or data.get("path") != str(path.absolute()):
            raise SystemUserError("permission_denied", "配额卷恢复记录不匹配")
        return data

    def _image(self, state: Path) -> Path:
        """返回固定镜像路径。"""
        suffix = {"macos": "sparseimage", "windows": "vhdx", "linux": "ext4"}[self.platform]
        return state / ("volume." + suffix)

    def _diskpart(self, commands: tuple[str, ...]) -> None:
        """通过只读脚本参数调用 DiskPart，不使用交互会话或 noerr。"""
        with tempfile.TemporaryDirectory(prefix="sm-quota-") as temporary:
            script = Path(temporary) / "volume.txt"
            script.write_text("\n".join((*commands, "exit")) + "\n", encoding="utf-8")
            self._run(("diskpart.exe", "/s", str(script)))

    @staticmethod
    def _quoted(path: Path) -> str:
        """校验 DiskPart 路径，禁止脚本注入。"""
        text = str(path)
        if any(character in text for character in ('"', '\r', '\n', '\0')):
            raise SystemUserError("invalid_parameter", "配额卷路径含非法字符")
        return '"' + text + '"'

    def _create(self, state: Path, quota_bytes: int) -> None:
        """仅创建宿主派生路径上的新镜像。"""
        image = self._image(state)
        if image.exists():
            raise SystemUserError("conflict", "配额镜像已存在但尚未确认创建完成")
        megabytes = max(16, quota_bytes // (1024 * 1024))
        if self.platform == "macos":
            self._run(("/usr/bin/hdiutil", "create", "-size", f"{megabytes}m", "-type", "SPARSE", "-fs", "HFS+", "-volname", "ManagedWorkspace", str(image)))
        elif self.platform == "windows":
            self._diskpart((f"create vdisk file={self._quoted(image)} maximum={megabytes} type=expandable",))
        elif self.platform == "linux":
            self._run(("truncate", "--size", str(megabytes * 1024 * 1024), str(image)))
            self._run(("mkfs.ext4", "-q", "-F", str(image)))
        else:
            raise SystemUserError("quota_unsupported", "当前平台没有有界镜像后端")

    def _attach(self, state: Path, path: Path, *, initialize: bool) -> None:
        """挂载指定镜像；已有镜像绝不重新格式化。"""
        image = self._image(state)
        if self.platform == "macos":
            output = self._run(("/usr/bin/hdiutil", "attach", "-plist", "-nobrowse", "-owners", "on", "-mountpoint", str(path), str(image)))
            entities = plistlib.loads(output).get("system-entities", ())
            if not any(entity.get("mount-point") == str(path) for entity in entities):
                raise SystemUserError("operation_failed", "配额卷没有挂载到指定目录")
        elif self.platform == "windows":
            commands = [f"select vdisk file={self._quoted(image)}", "attach vdisk"]
            if initialize:
                commands.extend(("create partition primary", "format fs=ntfs quick label=ManagedWorkspace"))
            else:
                commands.append("select partition 1")
            commands.append(f"assign mount={self._quoted(path)}")
            self._diskpart(tuple(commands))
        else:
            self._run(("mount", "-o", "loop,nosuid,nodev", "--", str(image), str(path)))
        if not os.path.ismount(path):
            raise SystemUserError("operation_failed", "配额卷挂载验证失败")

    def _detach(self, state: Path, path: Path) -> None:
        """卸载宿主记录的镜像，不触及其他设备。"""
        if not os.path.ismount(path):
            return
        if self.platform == "macos":
            self._run(("/usr/bin/hdiutil", "detach", str(path)))
        elif self.platform == "windows":
            self._diskpart((f"select vdisk file={self._quoted(self._image(state))}", "detach vdisk"))
        else:
            self._run(("umount", "--", str(path)))
        if os.path.ismount(path):
            raise SystemUserError("operation_failed", "配额卷仍被占用，稍后重试清理")

    def _grow(self, state: Path, path: Path, data: dict[str, object], target: int) -> None:
        """在卸载后的受管 ext4 镜像上扩容；失败后按记录继续，绝不缩小镜像。"""
        previous = int(data["quota_bytes"])
        if target <= previous:
            raise SystemUserError("conflict", f"配额卷不支持自动缩容，请使用至少 {previous // 1024**2} MiB 或迁移到新目录")
        if self.platform != "linux" or data["stage"] != "ready":
            raise SystemUserError("conflict", "当前配额卷不支持自动扩容，请保留原配额或迁移到新目录")
        if not all(shutil.which(command) for command in ("resize2fs", "e2fsck")):
            raise SystemUserError("quota_unsupported", "扩容需要节点安装 e2fsprogs")
        image = self._image(state)
        unit = 1024**2
        initial_size = max(16, previous // unit) * unit
        target_size = max(16, target // unit) * unit
        metadata = image.lstat()
        expected = {initial_size, target_size} if data.get("grow_to") == target else {initial_size}
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or metadata.st_size not in expected:
            raise SystemUserError("conflict", "配额镜像与恢复记录不一致，请检查后重试")
        self._detach(state, path)
        data["grow_to"] = target
        self._write(state, data)
        self._run(("e2fsck", "-fp", str(image)))
        with image.open("r+b") as stream:
            current = os.fstat(stream.fileno())
            if not os.path.samestat(current, metadata) or current.st_size not in expected:
                raise SystemUserError("conflict", "配额镜像在扩容期间发生变化")
            if current.st_size < target_size:
                stream.truncate(target_size)
                os.fsync(stream.fileno())
        self._run(("resize2fs", str(image)))
        data["quota_bytes"] = target
        data.pop("grow_to")
        self._write(state, data)

    def apply(self, path: Path, quota_bytes: int) -> None:
        """保留现有内容并迁入有容量上限的卷；中断后按日志继续。"""
        state = self._state(path)
        self.state_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.state_root, 0o700)
        if self.platform == "windows":
            self._run(("icacls", str(self.state_root), "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/grant:r", "*S-1-5-18:(OI)(CI)F"))
        state.mkdir(mode=0o700, exist_ok=True)
        manifest = state / "state.json"
        backup = state / "source"
        if manifest.exists():
            data = self._read(state, path)
            if "grow_to" in data:
                self._grow(state, path, data, int(data["grow_to"]))
            if data.get("quota_bytes") != quota_bytes:
                self._grow(state, path, data, quota_bytes)
        else:
            metadata = path.stat()
            data = {"path": str(path.absolute()), "quota_bytes": quota_bytes, "stage": "new", "uid": metadata.st_uid, "gid": metadata.st_gid, "mode": metadata.st_mode & 0o777}
            self._write(state, data)
        if data["stage"] == "new":
            self._create(state, quota_bytes)
            data["stage"] = "created"
            self._write(state, data)
        if data["stage"] == "created":
            if not backup.exists():
                path.replace(backup)
            path.mkdir(parents=True, exist_ok=True)
            data["stage"] = "copying"
            self._write(state, data)
        if not os.path.ismount(path):
            if any(path.iterdir()):
                raise SystemUserError("conflict", "配额卷挂载点包含未迁移的数据，拒绝覆盖")
            self._attach(state, path, initialize=self.platform == "windows" and data["stage"] == "copying" and not data.get("formatted"))
            data["formatted"] = True
            self._write(state, data)
        if data["stage"] == "copying":
            shutil.copytree(backup, path, dirs_exist_ok=True, symlinks=True)
            if self.platform != "windows" and os.name != "nt":
                for parent, directories, files in os.walk(backup, followlinks=False):
                    for name in (*directories, *files):
                        source = Path(parent) / name
                        target = path / source.relative_to(backup)
                        metadata = source.lstat()
                        os.chown(target, metadata.st_uid, metadata.st_gid, follow_symlinks=False)
                        if not stat.S_ISLNK(metadata.st_mode):
                            os.chmod(target, metadata.st_mode & (0o2777 if stat.S_ISDIR(metadata.st_mode) else 0o777))
                os.chown(path, int(data["uid"]), int(data["gid"]))
                os.chmod(path, int(data["mode"]))
            data["stage"] = "ready"
            self._write(state, data)
        if backup.exists():
            shutil.rmtree(backup)

    def restore_all(self) -> None:
        """在开放工作区写入前恢复已登记的磁盘卷。"""
        from node_agent.services.system_storage.data_root import resource_lock

        if not self.state_root.exists():
            return
        with resource_lock(self.state_root / "restore"):
            for manifest in self.state_root.glob("*/state.json"):
                data = json.loads(manifest.read_text())
                path = Path(str(data["path"]))
                state = self._state(path)
                if manifest.parent != state:
                    raise SystemUserError("permission_denied", "配额卷恢复记录不匹配")
                self.apply(path, int(data.get("grow_to", data["quota_bytes"])))

    def release(self, root: Path) -> None:
        """删除范围内的受管卷；未完成迁移的原数据先恢复。"""
        if not self.state_root.exists():
            return
        for manifest in self.state_root.glob("*/state.json"):
            raw = json.loads(manifest.read_text())
            path = Path(str(raw["path"]))
            if path != root.absolute() and root.absolute() not in path.parents:
                continue
            state = self._state(path)
            if manifest.parent != state:
                raise SystemUserError("permission_denied", "配额卷路径与恢复记录不匹配")
            self._read(state, path)
            self._detach(state, path)
            backup = state / "source"
            if backup.exists():
                if path.exists():
                    if any(path.iterdir()):
                        raise SystemUserError("conflict", "配额卷恢复目录存在冲突，保留原数据")
                    path.rmdir()
                backup.replace(path)
            shutil.rmtree(state)

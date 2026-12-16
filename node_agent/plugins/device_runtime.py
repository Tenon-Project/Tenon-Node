"""节点插件中性设备枚举与受限 udev 授权运行时模块。"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

try:
    import grp
except ImportError:  # Windows 没有 POSIX 组数据库
    grp = None
try:
    import pwd
except ImportError:  # Windows 没有 POSIX 账户数据库
    pwd = None

from node_agent.plugins.platform_utils import current_euid

from node_agent.plugins.runtime_contracts import (
    DeviceEnumerationResult,
    SerialDeviceInfo,
    UsbDeviceInfo,
)
from utils.security import SecurityError


_SERIAL_NAME_RE = re.compile(r"^(ttyS|ttyUSB|ttyACM)\d+$")
_HEX4_RE = re.compile(r"^[0-9a-f]{4}$")
_SERIAL_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_ACCOUNT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,31}$")
_ALLOWED_MODES = frozenset({"0660", "0600"})
_FORBIDDEN_ACCOUNTS = frozenset({"root", "0", "wheel", "sudo", "admin", "nobody"})
_DEFAULT_ALLOWED_ACCOUNTS = ("nut",)


def _read_sysfs_text(path: Path) -> str:
    """安全读取单行 sysfs 属性文本。"""
    try:
        raw = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    return "".join(ch for ch in raw if ch >= " " and ch != "\x7f")


def _read_sysfs_int(path: Path) -> int | None:
    """安全读取 sysfs 整数属性。"""
    text = _read_sysfs_text(path)
    if not text:
        return None
    try:
        return int(text, 10)
    except ValueError:
        return None


def _normalize_hex4(value: object) -> str:
    """规范化 4 位十六进制 USB VID/PID。"""
    text = str(value or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not _HEX4_RE.fullmatch(text):
        return ""
    return text


def _find_usb_ancestor(start_dir: Path, sysfs_root: Path) -> Path | None:
    """从 tty 设备 sysfs 节点向上查找关联的 USB 设备目录。"""
    current = start_dir
    resolved_sysfs = sysfs_root.resolve()
    for _ in range(8):
        if (current / "idVendor").is_file() and (current / "idProduct").is_file():
            return current
        parent = current.parent
        if parent == current or parent == resolved_sysfs:
            break
        current = parent
    return None


def _scan_usb_devices(dev_root: Path, sysfs_root: Path) -> tuple[UsbDeviceInfo, ...]:
    """扫描 /sys/bus/usb/devices 下的 USB 设备。"""
    usb_dir = sysfs_root / "bus" / "usb" / "devices"
    if not usb_dir.is_dir():
        return ()
    devices: list[UsbDeviceInfo] = []
    try:
        entries = sorted(usb_dir.iterdir(), key=lambda item: item.name)
    except OSError:
        return ()
    for entry in entries:
        if not entry.is_dir():
            continue
        vendor_id = _normalize_hex4(_read_sysfs_text(entry / "idVendor"))
        product_id = _normalize_hex4(_read_sysfs_text(entry / "idProduct"))
        if not vendor_id or not product_id:
            continue
        busnum = _read_sysfs_int(entry / "busnum")
        devnum = _read_sysfs_int(entry / "devnum")
        dev_path = (
            str(dev_root / "bus" / "usb" / f"{busnum:03d}" / f"{devnum:03d}")
            if busnum is not None and devnum is not None and busnum >= 0 and devnum >= 0
            else ""
        )
        devices.append(UsbDeviceInfo(
            vendor_id=vendor_id,
            product_id=product_id,
            serial=_read_sysfs_text(entry / "serial"),
            manufacturer=_read_sysfs_text(entry / "manufacturer"),
            product=_read_sysfs_text(entry / "product"),
            busnum=busnum,
            devnum=devnum,
            path=dev_path,
            sysfs_path=str(entry.resolve()),
        ))
    return tuple(devices)


def _scan_by_id_mapping(dev_root: Path) -> dict[str, tuple[str, ...]]:
    """收集 /dev/serial/by-id 到规范设备节点路径的映射。"""
    by_id_dir = dev_root / "serial" / "by-id"
    if not by_id_dir.is_dir():
        return {}
    mapping: dict[str, list[str]] = {}
    try:
        entries = sorted(by_id_dir.iterdir(), key=lambda item: item.name)
    except OSError:
        return {}
    for entry in entries:
        if entry.is_dir():
            continue
        try:
            resolved = str(entry.resolve())
        except OSError:
            continue
        mapping.setdefault(resolved, []).append(str(entry))
    return {key: tuple(values) for key, values in mapping.items()}


def _scan_serial_devices(
    dev_root: Path,
    sysfs_root: Path,
    by_id_map: Mapping[str, tuple[str, ...]],
) -> tuple[SerialDeviceInfo, ...]:
    """扫描 /dev/ttyS*, ttyUSB*, ttyACM* 串口设备。"""
    if not dev_root.is_dir():
        return ()
    serial_devices: list[SerialDeviceInfo] = []
    try:
        entries = sorted(dev_root.iterdir(), key=lambda item: item.name)
    except OSError:
        return ()
    for entry in entries:
        match = _SERIAL_NAME_RE.fullmatch(entry.name)
        if not match or entry.is_dir():
            continue
        kind = match.group(1)
        try:
            resolved_node = str(entry.resolve())
        except OSError:
            resolved_node = str(entry)
        by_id_paths = tuple(dict.fromkeys((
            *by_id_map.get(resolved_node, ()),
            *by_id_map.get(str(entry), ()),
        )))
        tty_sysfs = sysfs_root / "class" / "tty" / entry.name
        sysfs_path = ""
        vendor_id = ""
        product_id = ""
        serial = ""
        manufacturer = ""
        product = ""
        busnum: int | None = None
        devnum: int | None = None
        if tty_sysfs.exists():
            try:
                sysfs_path = str(tty_sysfs.resolve())
            except OSError:
                sysfs_path = str(tty_sysfs)
            device_link = tty_sysfs / "device"
            if device_link.exists():
                try:
                    usb_dir = _find_usb_ancestor(device_link.resolve(), sysfs_root)
                except OSError:
                    usb_dir = None
                if usb_dir is not None:
                    vendor_id = _normalize_hex4(_read_sysfs_text(usb_dir / "idVendor"))
                    product_id = _normalize_hex4(_read_sysfs_text(usb_dir / "idProduct"))
                    serial = _read_sysfs_text(usb_dir / "serial")
                    manufacturer = _read_sysfs_text(usb_dir / "manufacturer")
                    product = _read_sysfs_text(usb_dir / "product")
                    busnum = _read_sysfs_int(usb_dir / "busnum")
                    devnum = _read_sysfs_int(usb_dir / "devnum")
        serial_devices.append(SerialDeviceInfo(
            device_node=str(entry),
            name=entry.name,
            kind=kind,
            by_id_paths=by_id_paths,
            sysfs_path=sysfs_path,
            vendor_id=vendor_id,
            product_id=product_id,
            serial=serial,
            manufacturer=manufacturer,
            product=product,
            busnum=busnum,
            devnum=devnum,
        ))
    return tuple(serial_devices)


def enumerate_host_devices(
    *,
    dev_root: Path = Path("/dev"),
    sysfs_root: Path = Path("/sys"),
    platform_name: str | None = None,
) -> DeviceEnumerationResult:
    """只读枚举串口与 USB 设备；非 Linux 平台返回明确不支持与空列表。"""
    import sys

    active_platform = str(platform_name if platform_name is not None else sys.platform)
    if not active_platform.lower().startswith("linux"):
        return DeviceEnumerationResult(
            supported=False,
            platform=active_platform,
            serial_devices=(),
            usb_devices=(),
            reason=f"当前平台 {active_platform} 不支持 Linux 设备枚举",
        )
    by_id_map = _scan_by_id_mapping(dev_root)
    serial_devices = _scan_serial_devices(dev_root, sysfs_root, by_id_map)
    usb_devices = _scan_usb_devices(dev_root, sysfs_root)
    return DeviceEnumerationResult(
        supported=True,
        platform=active_platform,
        serial_devices=serial_devices,
        usb_devices=usb_devices,
    )


@dataclass(frozen=True)
class CommandOutcome:
    """特权子进程执行结果。"""

    returncode: int
    stdout: str
    stderr: str


PrivilegedRunner = Callable[[tuple[str, ...]], object]
AccountResolver = Callable[[str, str], tuple[bool, bool]]


def _default_account_resolver(user: str, group: str) -> tuple[bool, bool]:
    """检查系统用户与组是否存在。"""
    if pwd is None or grp is None:
        return False, False
    try:
        pwd.getpwnam(user)
        user_exists = True
    except KeyError:
        user_exists = False
    try:
        grp.getgrnam(group)
        group_exists = True
    except KeyError:
        group_exists = False
    return user_exists, group_exists


async def _default_privileged_runner(argv: tuple[str, ...]) -> CommandOutcome:
    """无 shell 执行特权或系统工具命令。"""
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        return CommandOutcome(returncode=127, stdout="", stderr=str(exc))
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=15)
    except asyncio.TimeoutError:
        process.kill()
        with contextlib.suppress(Exception):
            await process.communicate()
        return CommandOutcome(returncode=124, stdout="", stderr="command timeout")
    return CommandOutcome(
        returncode=int(process.returncode if process.returncode is not None else 1),
        stdout=(stdout or b"").decode("utf-8", errors="replace").strip(),
        stderr=(stderr or b"").decode("utf-8", errors="replace").strip(),
    )


class DeviceAccessManager:
    """为指定已枚举设备生成 owner 前缀 udev 规则、登记状态与回收。"""

    def __init__(
        self,
        *,
        plugin_id: str,
        host_state_dir: Path,
        config_getter: Callable[[], dict[str, object]] | None,
        dev_root: Path = Path("/dev"),
        sysfs_root: Path = Path("/sys"),
        udev_rules_dir: Path = Path("/etc/udev/rules.d"),
        platform_name: str | None = None,
        euid_getter: Callable[[], int] | None = None,
        privileged_runner: PrivilegedRunner | None = None,
        account_resolver: AccountResolver | None = None,
    ) -> None:
        self._plugin_id = plugin_id
        self._host_state_dir = host_state_dir
        self._config_getter = config_getter
        self._dev_root = dev_root
        self._sysfs_root = sysfs_root
        self._udev_rules_dir = udev_rules_dir
        self._platform_name = platform_name
        self._euid_getter = euid_getter or current_euid
        self._runner = privileged_runner or _default_privileged_runner
        self._account_resolver = account_resolver or _default_account_resolver

    def update_host_state_dir(self, host_state_dir: Path) -> None:
        """data_root 切换时同步刷新宿主状态目录。"""
        self._host_state_dir = host_state_dir

    def _ledger_path(self) -> Path:
        return self._host_state_dir / "device_access.json"

    def _read_ledger(self) -> dict[str, dict[str, object]]:
        path = self._ledger_path()
        if not path.is_file():
            return {}
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return {}
        if not isinstance(raw, dict):
            return {}
        records: dict[str, dict[str, object]] = {}
        for key, value in raw.items():
            if isinstance(value, dict):
                records[str(key)] = {str(k): v for k, v in value.items()}
        return records

    def _write_ledger(self, records: Mapping[str, Mapping[str, object]]) -> None:
        self._host_state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self._ledger_path()
        temporary = path.with_name(f".{path.name}.tmp")
        temporary.write_text(
            json.dumps({key: dict(val) for key, val in records.items()}, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)

    def _runtime_config(self) -> dict[str, object]:
        if self._config_getter is None:
            return {}
        try:
            raw = self._config_getter() or {}
        except Exception:
            return {}
        runtime = raw.get("plugin_runtime") if isinstance(raw, dict) else None
        return dict(runtime) if isinstance(runtime, Mapping) else {}

    def _allowed_accounts(self) -> tuple[str, ...]:
        runtime = self._runtime_config()
        raw_users = runtime.get("device_access_users")
        if isinstance(raw_users, (list, tuple)):
            candidates = tuple(
                str(item).strip()
                for item in raw_users
                if str(item).strip()
                and str(item).strip() not in _FORBIDDEN_ACCOUNTS
                and _ACCOUNT_NAME_RE.fullmatch(str(item).strip())
            )
            if candidates:
                return candidates
        return _DEFAULT_ALLOWED_ACCOUNTS

    def _require_linux(self) -> None:
        import sys

        active = str(self._platform_name if self._platform_name is not None else sys.platform)
        if not active.lower().startswith("linux"):
            raise RuntimeError(f"当前平台 {active} 不支持 udev 设备授权")

    async def _run_command(self, argv: tuple[str, ...]) -> CommandOutcome:
        result = self._runner(argv)
        if hasattr(result, "__await__"):
            result = await result
        if isinstance(result, CommandOutcome):
            return result
        if isinstance(result, Mapping):
            return CommandOutcome(
                returncode=int(result.get("returncode", 1)),
                stdout=str(result.get("stdout") or ""),
                stderr=str(result.get("stderr") or ""),
            )
        raise TypeError("privileged_runner 返回值非法")

    async def _run_privileged(self, argv: tuple[str, ...]) -> CommandOutcome:
        if self._euid_getter() == 0:
            return await self._run_command(argv)
        return await self._run_command(("sudo", "-n", *argv))

    async def _ensure_system_account(self, user: str, group: str) -> None:
        user_exists, group_exists = self._account_resolver(user, group)
        if user_exists and group_exists:
            return
        auto_create = bool(self._runtime_config().get("device_access_auto_create_user", False))
        if not auto_create:
            raise RuntimeError(
                f"系统用户或组 {user}:{group} 不存在，且未启用自动创建 (plugin_runtime.device_access_auto_create_user)"
            )
        if not group_exists:
            groupadd = shutil.which("groupadd") or "/usr/sbin/groupadd"
            outcome = await self._run_privileged((groupadd, "--system", group))
            if outcome.returncode != 0:
                raise PermissionError(f"创建系统组 {group} 失败: {outcome.stderr or outcome.stdout}")
        if not user_exists:
            useradd = shutil.which("useradd") or "/usr/sbin/useradd"
            outcome = await self._run_privileged((
                useradd,
                "--system",
                "--no-create-home",
                "--shell", "/usr/sbin/nologin",
                "--gid", group,
                user,
            ))
            if outcome.returncode != 0:
                raise PermissionError(f"创建系统用户 {user} 失败: {outcome.stderr or outcome.stdout}")

    def _match_enumerated_device(
        self,
        *,
        vendor_id: str,
        product_id: str,
        serial: str,
        by_id_path: str,
    ) -> tuple[dict[str, object], tuple[str, ...]]:
        """校验设备选择器必须来自当前枚举结果，禁止任意路径。"""
        inventory = enumerate_host_devices(
            dev_root=self._dev_root,
            sysfs_root=self._sysfs_root,
            platform_name=self._platform_name,
        )
        if not inventory.supported:
            raise RuntimeError(inventory.reason or "当前平台不支持设备枚举")

        by_id_clean = str(by_id_path or "").strip()
        vid_clean = str(vendor_id or "").strip().lower()
        pid_clean = str(product_id or "").strip().lower()
        serial_clean = str(serial or "").strip()

        if by_id_clean and (vid_clean or pid_clean):
            raise ValueError("by_id_path 与 vendor_id/product_id 不能同时指定")
        if not by_id_clean and not (vid_clean and pid_clean):
            raise ValueError("必须提供有效的 by_id_path 或 vendor_id + product_id")

        if by_id_clean:
            if (
                "\x00" in by_id_clean
                or "\\" in by_id_clean
                or ".." in Path(by_id_clean).parts
            ):
                raise SecurityError(f"非法的设备 by-id 路径: {by_id_path!r}")
            expected_prefix = self._dev_root / "serial" / "by-id"
            candidate = Path(by_id_clean)
            if not candidate.is_absolute() or candidate.parent != expected_prefix:
                raise SecurityError(f"设备路径必须位于 {expected_prefix} 下: {by_id_path!r}")
            matched_serial: SerialDeviceInfo | None = None
            for dev in inventory.serial_devices:
                if by_id_clean in dev.by_id_paths:
                    matched_serial = dev
                    break
            if matched_serial is None:
                raise LookupError(f"by-id 设备不在当前枚举结果中: {by_id_clean}")
            if serial_clean and matched_serial.serial != serial_clean:
                raise LookupError("设备序列号与枚举结果不匹配")
            matched_vid = matched_serial.vendor_id
            matched_pid = matched_serial.product_id
            matched_ser = serial_clean or matched_serial.serial
            if matched_ser and not _SERIAL_TOKEN_RE.fullmatch(matched_ser):
                raise SecurityError("设备序列号包含非法字符")
            selector = {
                "kind": "by_id",
                "by_id_path": by_id_clean,
                "device_node": matched_serial.device_node,
                "vendor_id": matched_vid,
                "product_id": matched_pid,
                "serial": matched_ser,
            }
            if matched_vid and matched_pid:
                return selector, self._build_usb_and_tty_rules(
                    matched_vid, matched_pid, matched_ser, include_tty=True, include_usb=True,
                )
            return selector, (
                f'SUBSYSTEM=="tty", KERNEL=="{matched_serial.name}"',
            )

        vid_norm = _normalize_hex4(vid_clean)
        pid_norm = _normalize_hex4(pid_clean)
        if not vid_norm or not pid_norm:
            raise ValueError("vendor_id 和 product_id 必须是 4 位十六进制")
        if serial_clean and not _SERIAL_TOKEN_RE.fullmatch(serial_clean):
            raise SecurityError("serial 包含非法字符")

        matched_usb = [
            dev for dev in inventory.usb_devices
            if dev.vendor_id == vid_norm
            and dev.product_id == pid_norm
            and (not serial_clean or dev.serial == serial_clean)
        ]
        matched_tty = [
            dev for dev in inventory.serial_devices
            if dev.vendor_id == vid_norm
            and dev.product_id == pid_norm
            and (not serial_clean or dev.serial == serial_clean)
        ]
        if not matched_usb and not matched_tty:
            raise LookupError(
                f"设备 {vid_norm}:{pid_norm} (serial={serial_clean or '*'}) 不在当前枚举结果中"
            )
        selector = {
            "kind": "usb_id",
            "vendor_id": vid_norm,
            "product_id": pid_norm,
            "serial": serial_clean,
        }
        return selector, self._build_usb_and_tty_rules(
            vid_norm,
            pid_norm,
            serial_clean,
            include_tty=bool(matched_tty),
            include_usb=bool(matched_usb),
        )

    @staticmethod
    def _build_usb_and_tty_rules(
        vendor_id: str,
        product_id: str,
        serial: str,
        *,
        include_tty: bool,
        include_usb: bool,
    ) -> tuple[str, ...]:
        clauses: list[str] = []
        serial_attr_usb = f', ATTR{{serial}}=="{serial}"' if serial else ""
        serial_attrs_sub = f', ATTRS{{serial}}=="{serial}"' if serial else ""
        if include_usb:
            clauses.append(
                f'SUBSYSTEM=="usb", ATTR{{idVendor}}=="{vendor_id}", ATTR{{idProduct}}=="{product_id}"{serial_attr_usb}'
            )
            clauses.append(
                f'SUBSYSTEM=="hidraw", ATTRS{{idVendor}}=="{vendor_id}", ATTRS{{idProduct}}=="{product_id}"{serial_attrs_sub}'
            )
        if include_tty:
            clauses.append(
                f'SUBSYSTEM=="tty", ATTRS{{idVendor}}=="{vendor_id}", ATTRS{{idProduct}}=="{product_id}"{serial_attrs_sub}'
            )
        return tuple(clauses)

    def _validate_udev_target(self, filename: str) -> Path:
        if "/" in filename or "\\" in filename or ".." in filename:
            raise SecurityError(f"非法 udev 规则文件名: {filename!r}")
        expected_prefix = f"90-sm-{self._plugin_id}-"
        if not filename.startswith(expected_prefix) or not filename.endswith(".rules"):
            raise SecurityError("udev 规则文件名必须携带当前插件 owner 前缀")
        rules_dir = self._udev_rules_dir
        if rules_dir.is_symlink():
            raise SecurityError("udev 规则目录不得为符号链接")
        resolved_dir = rules_dir.resolve()
        target = resolved_dir / filename
        if target.is_symlink():
            raise SecurityError("udev 规则目标文件不得为符号链接")
        if target.parent != resolved_dir:
            raise SecurityError("udev 规则路径越界")
        return target

    async def _atomic_write_rule(self, target: Path, content: str) -> None:
        if self._euid_getter() == 0:
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as stream:
                    stream.write(content)
                os.chmod(tmp_path, 0o644)
                os.replace(tmp_path, target)
            except BaseException:
                with contextlib.suppress(OSError):
                    tmp_path.unlink()
                raise
            return

        self._host_state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, staging_name = tempfile.mkstemp(prefix=".udev-stage-", dir=str(self._host_state_dir))
        staging_path = Path(staging_name)
        remote_tmp = target.with_name(f".{target.name}.tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)
            os.chmod(staging_path, 0o644)
            install_bin = shutil.which("install") or "/usr/bin/install"
            mv_bin = shutil.which("mv") or "/bin/mv"
            mkdir_bin = shutil.which("mkdir") or "/bin/mkdir"
            mkdir_res = await self._run_privileged((mkdir_bin, "-p", str(target.parent)))
            if mkdir_res.returncode != 0:
                raise PermissionError(f"准备 udev 规则目录失败: {mkdir_res.stderr or mkdir_res.stdout}")
            install_res = await self._run_privileged((
                install_bin, "-o", "root", "-g", "root", "-m", "0644",
                str(staging_path), str(remote_tmp),
            ))
            if install_res.returncode != 0:
                raise PermissionError(f"写入 udev 临时规则失败: {install_res.stderr or install_res.stdout}")
            mv_res = await self._run_privileged((mv_bin, "-f", str(remote_tmp), str(target)))
            if mv_res.returncode != 0:
                await self._run_privileged((shutil.which("rm") or "/bin/rm", "-f", str(remote_tmp)))
                raise PermissionError(f"原子替换 udev 规则失败: {mv_res.stderr or mv_res.stdout}")
        finally:
            with contextlib.suppress(OSError):
                staging_path.unlink()

    async def _remove_rule_file(self, target: Path) -> None:
        if self._euid_getter() == 0:
            with contextlib.suppress(FileNotFoundError):
                target.unlink()
            return
        rm_bin = shutil.which("rm") or "/bin/rm"
        outcome = await self._run_privileged((rm_bin, "-f", str(target)))
        if outcome.returncode != 0:
            raise PermissionError(f"删除 udev 规则失败: {outcome.stderr or outcome.stdout}")

    async def _reload_udev(self) -> None:
        udevadm = shutil.which("udevadm") or "/sbin/udevadm"
        reload_res = await self._run_privileged((udevadm, "control", "--reload-rules"))
        if reload_res.returncode != 0:
            raise RuntimeError(f"udevadm reload 失败: {reload_res.stderr or reload_res.stdout}")
        trigger_res = await self._run_privileged((
            udevadm, "trigger", "--subsystem-match=usb", "--subsystem-match=tty", "--subsystem-match=hidraw",
        ))
        if trigger_res.returncode != 0:
            raise RuntimeError(f"udevadm trigger 失败: {trigger_res.stderr or trigger_res.stdout}")

    async def grant(
        self,
        *,
        vendor_id: str = "",
        product_id: str = "",
        serial: str = "",
        by_id_path: str = "",
        user: str = "nut",
        group: str = "nut",
        mode: str = "0660",
    ) -> dict[str, object]:
        """为已枚举设备原子生成 owner 前缀 udev 规则并 reload。"""
        self._require_linux()
        normalized_user = str(user or "").strip()
        normalized_group = str(group or "").strip()
        normalized_mode = str(mode or "0660").strip()
        allowed_accounts = self._allowed_accounts()
        if (
            normalized_user in _FORBIDDEN_ACCOUNTS
            or normalized_group in _FORBIDDEN_ACCOUNTS
            or normalized_user not in allowed_accounts
            or normalized_group not in allowed_accounts
        ):
            raise PermissionError(
                f"device.access 只允许授权给受限账号 {list(allowed_accounts)}，拒绝 {normalized_user}:{normalized_group}"
            )
        if normalized_mode not in _ALLOWED_MODES:
            raise ValueError(f"device.access mode 仅支持 {sorted(_ALLOWED_MODES)}")

        selector, match_clauses = self._match_enumerated_device(
            vendor_id=vendor_id,
            product_id=product_id,
            serial=serial,
            by_id_path=by_id_path,
        )
        await self._ensure_system_account(normalized_user, normalized_group)

        canonical_key = json.dumps({
            "owner": self._plugin_id,
            "selector": selector,
            "user": normalized_user,
            "group": normalized_group,
            "mode": normalized_mode,
        }, sort_keys=True, separators=(",", ":"))
        rule_id = hashlib.sha256(canonical_key.encode("utf-8")).hexdigest()[:16]
        filename = f"90-sm-{self._plugin_id}-{rule_id}.rules"
        target = self._validate_udev_target(filename)

        lines = [f"# Managed by Tenon plugin owner={self._plugin_id} rule_id={rule_id}"]
        for clause in match_clauses:
            lines.append(
                f'{clause}, OWNER="{normalized_user}", GROUP="{normalized_group}", MODE="{normalized_mode}"'
            )
        content = "\n".join(lines) + "\n"
        content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()

        records = self._read_ledger()
        existing = records.get(rule_id)
        if (
            existing is not None
            and existing.get("status") == "active"
            and existing.get("rule_content_sha256") == content_sha256
            and target.is_file()
        ):
            return dict(existing)

        record: dict[str, object] = {
            "rule_id": rule_id,
            "owner_plugin_id": self._plugin_id,
            "rule_filename": filename,
            "rule_path": str(target),
            "selector": selector,
            "user": normalized_user,
            "group": normalized_group,
            "mode": normalized_mode,
            "rule_content_sha256": content_sha256,
            "status": "pending",
            "updated_at": time.time(),
        }
        records[rule_id] = record
        self._write_ledger(records)

        try:
            await self._atomic_write_rule(target, content)
            await self._reload_udev()
        except Exception:
            with contextlib.suppress(Exception):
                await self._remove_rule_file(target)
            records.pop(rule_id, None)
            self._write_ledger(records)
            raise

        record["status"] = "active"
        record["updated_at"] = time.time()
        records[rule_id] = record
        self._write_ledger(records)
        return dict(record)

    async def revoke(self, rule_id: str) -> dict[str, object]:
        """回收当前 owner 登记的 udev 规则并 reload；拒绝跨 owner 回收。"""
        self._require_linux()
        normalized_id = str(rule_id or "").strip()
        if not _RULE_ID_RE.fullmatch(normalized_id):
            raise ValueError(f"非法 rule_id: {rule_id!r}")
        records = self._read_ledger()
        record = records.get(normalized_id)
        if record is None or record.get("owner_plugin_id") != self._plugin_id:
            raise PermissionError(f"当前插件无权回收或未登记规则: {normalized_id}")
        filename = str(record.get("rule_filename") or "")
        target = self._validate_udev_target(filename)
        await self._remove_rule_file(target)
        await self._reload_udev()
        records.pop(normalized_id, None)
        self._write_ledger(records)
        return {
            "rule_id": normalized_id,
            "owner_plugin_id": self._plugin_id,
            "rule_filename": filename,
            "revoked": True,
        }

    def list_rules(self) -> list[dict[str, object]]:
        """列出当前 owner 登记的设备授权规则。"""
        records = self._read_ledger()
        return [
            dict(entry)
            for entry in records.values()
            if entry.get("owner_plugin_id") == self._plugin_id
        ]


__all__ = [
    "AccountResolver",
    "CommandOutcome",
    "DeviceAccessManager",
    "PrivilegedRunner",
    "enumerate_host_devices",
]

"""节点插件中性运行时强类型契约（跨宿主与隔离工作进程共享）。"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class SerialDeviceInfo:
    """只读串口设备描述（含 /dev/serial/by-id 映射与可选关联 USB 信息）。"""

    device_node: str
    name: str
    kind: str
    by_id_paths: tuple[str, ...] = ()
    sysfs_path: str = ""
    vendor_id: str = ""
    product_id: str = ""
    serial: str = ""
    manufacturer: str = ""
    product: str = ""
    busnum: int | None = None
    devnum: int | None = None

    def to_dict(self) -> dict[str, object]:
        """转换为纯 JSON 对象。"""
        return {
            "device_node": self.device_node,
            "name": self.name,
            "kind": self.kind,
            "by_id_paths": list(self.by_id_paths),
            "sysfs_path": self.sysfs_path,
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "serial": self.serial,
            "manufacturer": self.manufacturer,
            "product": self.product,
            "busnum": self.busnum,
            "devnum": self.devnum,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> "SerialDeviceInfo":
        """从宿主 RPC JSON 对象显式反序列化。"""
        raw_by_id = payload.get("by_id_paths")
        by_id_paths = (
            tuple(str(item) for item in raw_by_id if str(item))
            if isinstance(raw_by_id, (list, tuple))
            else ()
        )
        raw_busnum = payload.get("busnum")
        raw_devnum = payload.get("devnum")
        return cls(
            device_node=str(payload.get("device_node") or ""),
            name=str(payload.get("name") or ""),
            kind=str(payload.get("kind") or ""),
            by_id_paths=by_id_paths,
            sysfs_path=str(payload.get("sysfs_path") or ""),
            vendor_id=str(payload.get("vendor_id") or ""),
            product_id=str(payload.get("product_id") or ""),
            serial=str(payload.get("serial") or ""),
            manufacturer=str(payload.get("manufacturer") or ""),
            product=str(payload.get("product") or ""),
            busnum=int(raw_busnum) if isinstance(raw_busnum, int) and not isinstance(raw_busnum, bool) else None,
            devnum=int(raw_devnum) if isinstance(raw_devnum, int) and not isinstance(raw_devnum, bool) else None,
        )


@dataclass(frozen=True)
class UsbDeviceInfo:
    """只读 USB 设备 sysfs 描述。"""

    vendor_id: str
    product_id: str
    serial: str = ""
    manufacturer: str = ""
    product: str = ""
    busnum: int | None = None
    devnum: int | None = None
    path: str = ""
    sysfs_path: str = ""

    def to_dict(self) -> dict[str, object]:
        """转换为纯 JSON 对象。"""
        return {
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "serial": self.serial,
            "manufacturer": self.manufacturer,
            "product": self.product,
            "busnum": self.busnum,
            "devnum": self.devnum,
            "path": self.path,
            "sysfs_path": self.sysfs_path,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> "UsbDeviceInfo":
        """从宿主 RPC JSON 对象显式反序列化。"""
        raw_busnum = payload.get("busnum")
        raw_devnum = payload.get("devnum")
        return cls(
            vendor_id=str(payload.get("vendor_id") or ""),
            product_id=str(payload.get("product_id") or ""),
            serial=str(payload.get("serial") or ""),
            manufacturer=str(payload.get("manufacturer") or ""),
            product=str(payload.get("product") or ""),
            busnum=int(raw_busnum) if isinstance(raw_busnum, int) and not isinstance(raw_busnum, bool) else None,
            devnum=int(raw_devnum) if isinstance(raw_devnum, int) and not isinstance(raw_devnum, bool) else None,
            path=str(payload.get("path") or ""),
            sysfs_path=str(payload.get("sysfs_path") or ""),
        )


@dataclass(frozen=True)
class DeviceEnumerationResult:
    """节点串口与 USB 设备枚举结果。"""

    supported: bool
    platform: str
    serial_devices: tuple[SerialDeviceInfo, ...] = ()
    usb_devices: tuple[UsbDeviceInfo, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        """转换为纯 JSON 对象。"""
        return {
            "supported": self.supported,
            "platform": self.platform,
            "serial_devices": [item.to_dict() for item in self.serial_devices],
            "usb_devices": [item.to_dict() for item in self.usb_devices],
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, object]) -> "DeviceEnumerationResult":
        """从宿主 RPC JSON 对象显式反序列化。"""
        raw_serial = payload.get("serial_devices")
        raw_usb = payload.get("usb_devices")
        serial_devices = (
            tuple(
                SerialDeviceInfo.from_dict(item)
                for item in raw_serial
                if isinstance(item, Mapping)
            )
            if isinstance(raw_serial, (list, tuple))
            else ()
        )
        usb_devices = (
            tuple(
                UsbDeviceInfo.from_dict(item)
                for item in raw_usb
                if isinstance(item, Mapping)
            )
            if isinstance(raw_usb, (list, tuple))
            else ()
        )
        return cls(
            supported=bool(payload.get("supported", False)),
            platform=str(payload.get("platform") or ""),
            serial_devices=serial_devices,
            usb_devices=usb_devices,
            reason=str(payload.get("reason") or ""),
        )


__all__ = [
    "DeviceEnumerationResult",
    "SerialDeviceInfo",
    "UsbDeviceInfo",
]

"""防火墙后端：保守写入、先预览、带本地回滚确认。"""
from __future__ import annotations

import base64
import asyncio
import ipaddress
import json
import os
import secrets
import time
from dataclasses import dataclass
from pathlib import Path

from .contracts import FirewallRule, FirewallRuleDraft, ManagementError
from .runner import POWERSHELL_UTF8_PREFIX, CommandRunner


@dataclass(frozen=True)
class FirewallPreview:
    backend: str
    changes: dict[str, object]
    connection_risk: bool
    requires_confirmation: bool
    capability_limits: tuple[str, ...] = ()

    def to_data(self) -> dict[str, object]:
        return {
            "backend": self.backend, "changes": self.changes, "connection_risk": self.connection_risk,
            "requires_confirmation": self.requires_confirmation, "capability_limits": list(self.capability_limits),
        }


class RollbackStore:
    """本地受限权限快照；Panel 断联时仍可由 Agent 恢复。"""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def save(self, request_id: str, backend: str, snapshot: str) -> str:
        token = secrets.token_urlsafe(24)
        path = self.root / f"{request_id}.json"
        path.write_text(json.dumps({"backend": backend, "snapshot": snapshot, "token": token, "expires_at": int(time.time()) + 60}), encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return token

    def consume(self, request_id: str, token: str) -> dict[str, object] | None:
        path = self.root / f"{request_id}.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not secrets.compare_digest(str(data.get("token") or ""), token) or int(data.get("expires_at") or 0) < int(time.time()):
            return None
        path.unlink(missing_ok=True)
        return data

    def expired(self, request_id: str) -> dict[str, object] | None:
        """取出尚未确认的快照，供 Agent 本地超时回滚使用。"""
        path = self.root / f"{request_id}.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if int(data.get("expires_at") or 0) > int(time.time()):
            return None
        return data

    def remove(self, request_id: str) -> None:
        (self.root / f"{request_id}.json").unlink(missing_ok=True)

    def expired_entries(self) -> tuple[tuple[str, dict[str, object]], ...]:
        entries: list[tuple[str, dict[str, object]]] = []
        for path in self.root.glob("*.json"):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if int(data.get("expires_at") or 0) <= int(time.time()):
                entries.append((path.stem, data))
        return tuple(entries)

    def entries(self) -> tuple[tuple[str, dict[str, object]], ...]:
        entries: list[tuple[str, dict[str, object]]] = []
        for path in self.root.glob("*.json"):
            try:
                entries.append((path.stem, json.loads(path.read_text(encoding="utf-8"))))
            except (OSError, json.JSONDecodeError):
                continue
        return tuple(entries)


class FirewallManager:
    WINDOWS_RULE_PREFIX = "sm-fw-"
    NFT_RULE_PREFIX = "sm-nft-"
    def __init__(self, backend: str, *, runner: CommandRunner | None = None, rollback_root: Path | None = None, protected_ports: tuple[int, ...] = (22,)) -> None:
        self.backend = backend
        self.runner = runner or CommandRunner()
        self.rollback_store = RollbackStore(rollback_root or Path("data/system-management/firewall-rollback"))
        self.protected_ports = frozenset(str(port) for port in protected_ports)
        self._rollback_tasks: set[asyncio.Task[None]] = set()

    async def status(self) -> dict[str, object]:
        if self.backend == "firewalld":
            state = await self.runner.run(("firewall-cmd", "--state"))
            defaults = await self.runner.run(("firewall-cmd", "--get-default-zone"))
            return {"enabled": state.returncode == 0 and state.stdout.strip() == "running", "backend": self.backend, "default_zone": defaults.stdout.strip()}
        if self.backend == "ufw":
            result = await self.runner.run(("ufw", "status"))
            return {"enabled": result.returncode == 0 and "status: active" in result.stdout.lower(), "backend": self.backend}
        if self.backend in {"nftables", "iptables"}:
            result = await self.runner.run(("nft", "list", "ruleset") if self.backend == "nftables" else ("iptables", "-S"))
            return {"enabled": result.returncode == 0 and bool(result.stdout.strip()), "backend": self.backend}
        if self.backend == "windows_defender":
            return await self._windows_status()
        if self.backend == "pf":
            result = await self.runner.run(("pfctl", "-s", "info"))
            return {"enabled": result.returncode == 0 and "enabled" in result.stdout.lower(), "backend": self.backend}
        if self.backend == "macos_application":
            result = await self.runner.run(("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"))
            return {"enabled": result.returncode == 0 and "enabled" in result.stdout.lower(), "backend": self.backend, "resource_type": "application"}
        raise ManagementError("unsupported_backend", "当前节点没有受支持的防火墙后端")

    async def list_rules(self) -> list[FirewallRule]:
        if self.backend == "firewalld":
            result = await self.runner.checked(("firewall-cmd", "--list-all", "--zone=public"))
            return [FirewallRule("firewalld:public", "public", "firewalld", True, "in", "allow", "any", persistent=True, raw_rule=result.stdout)]
        if self.backend == "ufw":
            result = await self.runner.checked(("ufw", "status", "numbered"))
            return self._ufw_rules(result.stdout)
        if self.backend == "nftables":
            result = await self.runner.checked(("nft", "-a", "-j", "list", "ruleset"))
            rules = [FirewallRule("nftables:ruleset", "nftables ruleset", "nftables", True, "in", "allow", "any", scope="system", raw_rule=result.stdout)]
            for item in self._nft_managed_rules(result.stdout):
                rules.append(item)
            return rules
        if self.backend == "iptables":
            result = await self.runner.checked(("iptables", "-S"))
            return [FirewallRule(f"iptables:{index}", f"iptables-{index}", "iptables", True, "in", "allow", "any", raw_rule=line) for index, line in enumerate(result.stdout.splitlines(), 1)]
        if self.backend == "pf":
            result = await self.runner.checked(("pfctl", "-sr"))
            return [FirewallRule(f"pf:{index}", f"pf-{index}", "pf", True, "in", "allow", "any", raw_rule=line) for index, line in enumerate(result.stdout.splitlines(), 1)]
        if self.backend == "windows_defender":
            return await self._windows_rules()
        raise ManagementError("unsupported_backend", "该防火墙后端不支持网络规则列表")

    @staticmethod
    def _powershell_command(script: str) -> tuple[str, ...]:
        import shutil
        executable = shutil.which("powershell") or shutil.which("pwsh")
        if not executable:
            raise ManagementError("unsupported_backend", "PowerShell NetSecurity 模块不可用")
        prefixed = POWERSHELL_UTF8_PREFIX + script
        return (executable, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.b64encode(prefixed.encode("utf-16le")).decode("ascii"))

    @staticmethod
    def _windows_rule_enabled(value: object) -> bool:
        """解析 PowerShell 5.1 的 Enabled 枚举（True=1、False=2，部分对象为 1/0）。"""
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            return value == 1
        return str(value).strip().lower() in {"true", "1"}

    @staticmethod
    def _powershell_json_script(payload: dict[str, object], body: str) -> str:
        encoded = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
        return "$ErrorActionPreference='Stop';$request=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + encoded + "'))|ConvertFrom-Json;" + body

    async def _windows_rules(self) -> list[FirewallRule]:
        # 逐条 `Get-NetFirewallPortFilter -AssociatedNetFirewallRule` 在整机
        # 规模下需 30s+；改为一次性取全部 port filter 并按 InstanceID 关联。
        script = (
            "$filters=@{};"
            "Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction Stop|ForEach-Object {"
            "if($_.InstanceID){$filters[[string]$_.InstanceID]=$_}};"
            "$rows=Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop|ForEach-Object {"
            "$port=$filters[[string]$_.InstanceID];"
            "[PSCustomObject]@{Name=$_.Name;DisplayName=$_.DisplayName;Enabled=$_.Enabled;Direction=$_.Direction;Action=$_.Action;Protocol=$port.Protocol;LocalPort=$port.LocalPort;Profile=$_.Profile}};"
            "$rows|ConvertTo-Json -Compress"
        )
        result = await self.runner.checked(self._powershell_command(script), timeout=90)
        try:
            rows = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise ManagementError("operation_failed", "Windows 防火墙返回了无效的结构化数据") from exc
        if isinstance(rows, dict):
            rows = [rows]
        if not isinstance(rows, list):
            raise ManagementError("operation_failed", "Windows 防火墙规则数据格式无效")
        mapped: list[FirewallRule] = []
        for row in rows:
            if not isinstance(row, dict) or not row.get("Name"):
                continue
            protocol = self._windows_protocol(row.get("Protocol"))
            direction = self._windows_direction(row.get("Direction"))
            action = self._windows_action(row.get("Action"))
            local_port = str(row.get("LocalPort") or "")
            ports = () if local_port in {"", "Any"} else (local_port,)
            rule_id = str(row["Name"])
            mapped.append(FirewallRule(rule_id, str(row.get("DisplayName") or rule_id), "windows_defender", self._windows_rule_enabled(row.get("Enabled")), direction, action, protocol, destination_ports=ports, scope="managed" if rule_id.startswith(self.WINDOWS_RULE_PREFIX) else "system", persistent=True, raw_rule=json.dumps(row, ensure_ascii=True)))
        return mapped

    @staticmethod
    def _windows_direction(value: object) -> str:
        """解析 Direction 枚举（PS 5.1：Inbound=1/Outbound=2）。"""
        if isinstance(value, int):
            return "in" if value == 1 else "out"
        return "in" if str(value or "").strip().lower() in {"inbound", "1"} else "out"

    @staticmethod
    def _windows_action(value: object) -> str:
        """解析 Action 枚举（PS 5.1：Allow=2/Block=4）。"""
        if isinstance(value, int):
            return "allow" if value == 2 else "deny"
        return "allow" if str(value or "").strip().lower() in {"allow", "2"} else "deny"

    @staticmethod
    def _windows_protocol(value: object) -> str:
        normalized = str(value or "any").lower()
        return {"6": "tcp", "tcp": "tcp", "17": "udp", "udp": "udp", "1": "icmp", "icmpv4": "icmp", "icmp": "icmp", "256": "any", "any": "any"}.get(normalized, "any")

    def preview(self, operation: str, rule: FirewallRuleDraft | None) -> FirewallPreview:
        if operation in {"delete", "set_default_policy"}:
            return FirewallPreview(self.backend, {"operation": operation}, True, True)
        if rule is None:
            raise ManagementError("invalid_parameter", "规则预览缺少规则内容")
        touches_protected = bool(set(rule.destination_ports) & self.protected_ports) or not rule.destination_ports
        connection_risk = rule.direction == "in" and rule.action in {"deny", "reject"} and touches_protected
        limits: tuple[str, ...] = ()
        if self.backend in {"nftables", "iptables"} and rule.persistent:
            limits = ("persistent_rule_not_detected",)
        if self.backend == "macos_application":
            limits = ("network_rule_unsupported_for_application_firewall",)
        return FirewallPreview(self.backend, {"operation": operation, "rule": rule.to_data()}, connection_risk, connection_risk, limits)

    async def snapshot(self) -> str:
        if self.backend == "windows_defender":
            command = self._powershell_command(
                "$rows=Get-NetFirewallRule -Name 'sm-fw-*' -ErrorAction SilentlyContinue|ForEach-Object {$port=Get-NetFirewallPortFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue|Select-Object -First 1;$address=Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue|Select-Object -First 1;[PSCustomObject]@{Name=$_.Name;DisplayName=$_.DisplayName;Direction=$_.Direction;Action=$_.Action;Enabled=$_.Enabled;Protocol=$port.Protocol;LocalPort=$port.LocalPort;RemoteAddress=$address.RemoteAddress}};$rows|ConvertTo-Json -Compress"
            )
        else:
            command = {
            "firewalld": ("firewall-cmd", "--list-all", "--zone=public"), "ufw": ("ufw", "status", "numbered"),
            "nftables": ("nft", "list", "ruleset"), "iptables": ("iptables-save",), "pf": ("pfctl", "-sr"),
            }.get(self.backend)
        if not command:
            raise ManagementError("unsupported_backend", "该防火墙后端不支持快照回滚")
        return (await self.runner.checked(command)).stdout

    async def apply(
        self,
        request_id: str,
        operation: str,
        rule: FirewallRuleDraft,
        *,
        risk_confirmed: bool,
        resource_id: str = "",
    ) -> tuple[FirewallPreview, str]:
        preview = self.preview(operation, rule)
        if preview.connection_risk and not risk_confirmed:
            raise ManagementError("connection_risk", "规则可能阻断当前管理连接，需要审批和确认")
        if preview.connection_risk and self.backend not in {"iptables", "nftables", "windows_defender"}:
            # 未证明可无交互恢复的后端，绝不在可能断联时尝试写入。
            raise ManagementError("connection_risk", "当前防火墙后端无法可靠自动回滚可能断联的变更")
        snapshot = await self.snapshot()
        token = ""
        if preview.connection_risk:
            token = self.rollback_store.save(request_id, self.backend, snapshot)
        try:
            rule_id = self._managed_rule_id(request_id) if operation == "create" else resource_id
            await self._apply_rule(operation, rule, rule_id=rule_id)
        except ManagementError:
            # 即使不是断连风险，更新的“删除旧规则后创建新规则”也必须原子恢复。
            await self._restore(snapshot)
            raise
        if token:
            task = asyncio.create_task(self._rollback_after_timeout(request_id, snapshot))
            self._rollback_tasks.add(task)
            task.add_done_callback(self._rollback_tasks.discard)
        if self.backend in {"windows_defender", "nftables"} and operation == "create":
            preview = FirewallPreview(preview.backend, {**preview.changes, "managed_rule_id": self._managed_rule_id(request_id)}, preview.connection_risk, preview.requires_confirmation, preview.capability_limits)
        return preview, token

    async def confirm(self, request_id: str, token: str) -> None:
        if not token or self.rollback_store.consume(request_id, token) is None:
            raise ManagementError("invalid_parameter", "回滚确认令牌无效或已过期")

    async def recover_expired_rollbacks(self) -> tuple[tuple[str, str], ...]:
        """在 Agent 重启后恢复过期但未确认的本地快照。"""
        outcomes: list[tuple[str, str]] = []
        for request_id, data in self.rollback_store.expired_entries():
            if str(data.get("backend") or "") != self.backend:
                continue
            try:
                await self._restore(str(data.get("snapshot") or ""))
            except ManagementError:
                outcomes.append((request_id, "rollback_failed"))
                continue
            self.rollback_store.remove(request_id)
            outcomes.append((request_id, "restored"))
        return tuple(outcomes)

    async def resume_rollbacks_after_restart(self) -> tuple[tuple[str, str], ...]:
        """重启后恢复已过期快照，并重新安排尚未到期的自动回滚。"""
        outcomes: list[tuple[str, str]] = []
        now = int(time.time())
        for request_id, data in self.rollback_store.entries():
            if str(data.get("backend") or "") != self.backend:
                continue
            snapshot = str(data.get("snapshot") or "")
            if int(data.get("expires_at") or 0) > now:
                remaining_seconds = max(1, int(data.get("expires_at") or now) - now)
                task = asyncio.create_task(self._rollback_after_timeout(request_id, snapshot, remaining_seconds=remaining_seconds))
                self._rollback_tasks.add(task)
                task.add_done_callback(self._rollback_tasks.discard)
                outcomes.append((request_id, "resumed"))
                continue
            try:
                await self._restore(snapshot)
            except ManagementError:
                outcomes.append((request_id, "rollback_failed"))
                continue
            self.rollback_store.remove(request_id)
            outcomes.append((request_id, "restored"))
        return tuple(outcomes)

    async def _rollback_after_timeout(self, request_id: str, snapshot: str, *, remaining_seconds: int = 60) -> None:
        await asyncio.sleep(max(1, remaining_seconds))
        data = self.rollback_store.expired(request_id)
        if data is None:
            return
        try:
            await self._restore(snapshot)
        except ManagementError:
            # 保留快照，允许重启恢复路径继续尝试并记录 rollback_failed。
            return
        self.rollback_store.remove(request_id)

    @classmethod
    def _windows_rule_id(cls, request_id: str) -> str:
        return f"{cls.WINDOWS_RULE_PREFIX}{request_id.replace('-', '')}"

    def _managed_rule_id(self, request_id: str) -> str:
        if self.backend == "windows_defender":
            return self._windows_rule_id(request_id)
        if self.backend == "nftables":
            return f"{self.NFT_RULE_PREFIX}{request_id.replace('-', '')}"
        return ""

    @staticmethod
    def _reject_windows_unsupported_fields(rule: FirewallRuleDraft) -> None:
        if rule.destination_addresses or rule.source_ports or rule.interfaces or rule.address_family != "any" or rule.priority is not None or rule.description:
            raise ManagementError("unsupported_backend", "Windows Defender 当前规则模型不支持目标地址、源端口、网卡、地址族、优先级或描述字段")

    async def _apply_rule(self, operation: str, rule: FirewallRuleDraft, *, rule_id: str = "") -> None:
        if operation not in {"create", "update"}:
            raise ManagementError("unsupported_backend", "当前后端仅支持新增或更新规则")
        if self.backend == "ufw":
            argv: list[str] = ["ufw", "allow" if rule.action == "allow" else "deny"]
            if rule.source_addresses: argv.extend(["from", rule.source_addresses[0]])
            else: argv.extend(["from", "any"])
            argv.extend(["to", "any"])
            if rule.destination_ports: argv.extend(["port", rule.destination_ports[0]])
            if rule.protocol != "any": argv.extend(["proto", rule.protocol])
            await self.runner.checked(tuple(argv), timeout=30)
            return
        if self.backend == "firewalld":
            if rule.protocol not in {"tcp", "udp"} or not rule.destination_ports:
                raise ManagementError("unsupported_backend", "firewalld 当前仅支持 TCP/UDP 目标端口规则")
            args = ("firewall-cmd", "--permanent" if rule.persistent else "", "--add-port", f"{rule.destination_ports[0]}/{rule.protocol}")
            await self.runner.checked(tuple(item for item in args if item), timeout=30)
            if rule.persistent:
                await self.runner.checked(("firewall-cmd", "--reload"), timeout=30)
            return
        if self.backend == "iptables":
            if rule.protocol not in {"tcp", "udp"} or not rule.destination_ports:
                raise ManagementError("unsupported_backend", "iptables 当前仅支持 TCP/UDP 目标端口规则")
            argv = ["iptables", "-A", "INPUT" if rule.direction == "in" else "OUTPUT", "-p", rule.protocol]
            if rule.source_addresses:
                argv.extend(["-s", rule.source_addresses[0]])
            if rule.destination_addresses:
                argv.extend(["-d", rule.destination_addresses[0]])
            if rule.interfaces:
                argv.extend(["-i" if rule.direction == "in" else "-o", rule.interfaces[0]])
            argv.extend(["--dport", rule.destination_ports[0], "-j", "ACCEPT" if rule.action == "allow" else "DROP"])
            await self.runner.checked(tuple(argv), timeout=30)
            return
        if self.backend == "nftables":
            await self._apply_nft_rule(operation, rule, rule_id)
            return
        if self.backend == "windows_defender":
            self._reject_windows_unsupported_fields(rule)
            if rule.action == "reject":
                raise ManagementError("unsupported_backend", "Windows Defender 不支持 reject 动作")
            if rule.protocol not in {"tcp", "udp", "icmp", "any"}:
                raise ManagementError("unsupported_backend", "Windows Defender 不支持该协议")
            if operation == "update" and (not rule_id or not rule_id.startswith(self.WINDOWS_RULE_PREFIX)):
                raise ManagementError("invalid_parameter", "Windows Defender 更新必须指定受控 rule_id")
            if operation == "create" and not rule_id:
                raise ManagementError("operation_failed", "Windows Defender 未生成受控规则 ID")
            payload = {"id": rule_id, "display_name": rule.name, "direction": rule.direction, "action": rule.action, "protocol": rule.protocol, "ports": list(rule.destination_ports), "remote": list(rule.source_addresses), "enabled": True}
            precondition = (
                "if(-not $existing){throw 'SM_FIREWALL_RULE_NOT_FOUND'};"
                if operation == "update"
                else "if($existing){throw 'SM_FIREWALL_RULE_EXISTS'};"
            )
            body = (
                "$existing=Get-NetFirewallRule -Name $request.id -ErrorAction SilentlyContinue;"
                + precondition
                + "if($existing){Remove-NetFirewallRule -Name $request.id -ErrorAction Stop};"
                "$params=@{Name=$request.id;DisplayName=$request.display_name;Direction=($(if($request.direction -eq 'in'){'Inbound'}else{'Outbound'}));Action=($(if($request.action -eq 'allow'){'Allow'}else{'Block'}));Enabled='True';Profile='Any'};"
                "if($request.protocol -ne 'any'){$params.Protocol=$request.protocol};"
                "if($request.ports.Count -gt 0){$params.LocalPort=($request.ports -join ',')};"
                "if($request.remote.Count -gt 0){$params.RemoteAddress=($request.remote -join ',')};"
                "New-NetFirewallRule @params|Out-Null"
            )
            try:
                await self.runner.checked(self._powershell_command(self._powershell_json_script(payload, body)), timeout=30)
            except ManagementError as exc:
                if "SM_FIREWALL_RULE_NOT_FOUND" in exc.raw_summary:
                    raise ManagementError("firewall_rule_not_found", "Windows Defender 受控规则不存在") from exc
                if "SM_FIREWALL_RULE_EXISTS" in exc.raw_summary:
                    raise ManagementError("conflict_detected", "Windows Defender 受控规则已存在") from exc
                raise
            return
        raise ManagementError("unsupported_backend", "该防火墙后端当前不支持安全写入")

    async def delete(self, request_id: str, rule_id: str, *, risk_confirmed: bool) -> tuple[FirewallPreview, str]:
        if self.backend not in {"windows_defender", "nftables"}:
            raise ManagementError("unsupported_backend", "当前后端尚不支持安全删除规则")
        if self.backend == "windows_defender" and not rule_id.startswith(self.WINDOWS_RULE_PREFIX):
            raise ManagementError("invalid_parameter", "只能删除受控 Windows Defender 规则")
        if self.backend == "nftables" and not rule_id.startswith(self.NFT_RULE_PREFIX):
            raise ManagementError("invalid_parameter", "只能删除受控 nftables 规则")
        preview = self.preview("delete", None)
        if not risk_confirmed:
            raise ManagementError("connection_risk", "删除防火墙规则需要审批和确认")
        snapshot = await self.snapshot()
        token = self.rollback_store.save(request_id, self.backend, snapshot)
        try:
            if self.backend == "windows_defender":
                body = "$existing=Get-NetFirewallRule -Name $request.name -ErrorAction SilentlyContinue;if(-not $existing){throw 'rule not found'};Remove-NetFirewallRule -Name $request.name -ErrorAction Stop|Out-Null"
                await self.runner.checked(self._powershell_command(self._powershell_json_script({"name": rule_id}, body)), timeout=30)
            else:
                await self._delete_nft_rule(rule_id)
        except ManagementError:
            await self._restore(snapshot)
            self.rollback_store.remove(request_id)
            raise
        task = asyncio.create_task(self._rollback_after_timeout(request_id, snapshot))
        self._rollback_tasks.add(task)
        task.add_done_callback(self._rollback_tasks.discard)
        return preview, token

    @staticmethod
    def _nft_payload(output: str) -> list[dict[str, object]]:
        try:
            data = json.loads(output)
        except json.JSONDecodeError as exc:
            raise ManagementError("operation_failed", "nftables 返回了无效的 JSON 规则集") from exc
        values = data.get("nftables") if isinstance(data, dict) else None
        if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
            raise ManagementError("operation_failed", "nftables JSON 规则集格式无效")
        return values

    async def _nft_json_ruleset(self) -> list[dict[str, object]]:
        result = await self.runner.checked(("nft", "-a", "-j", "list", "ruleset"), timeout=30)
        return self._nft_payload(result.stdout)

    async def _nft_base_chain(self, direction: str, address_family: str) -> tuple[str, str, str]:
        candidates: list[tuple[str, str, str]] = []
        for entry in await self._nft_json_ruleset():
            chain = entry.get("chain")
            if not isinstance(chain, dict) or chain.get("type") != "filter" or chain.get("hook") != ("input" if direction == "in" else "output"):
                continue
            family, table, name = str(chain.get("family") or ""), str(chain.get("table") or ""), str(chain.get("name") or "")
            if family not in {"inet", "ip", "ip6"} or not table or not name:
                continue
            if address_family == "ipv4" and family not in {"inet", "ip"}:
                continue
            if address_family == "ipv6" and family not in {"inet", "ip6"}:
                continue
            candidates.append((family, table, name))
        if address_family == "any":
            candidates = [candidate for candidate in candidates if candidate[0] == "inet"]
        if len(candidates) != 1:
            raise ManagementError("backend_not_detected", "nftables 无法唯一确定当前生效的目标链，拒绝写入")
        return candidates[0]

    @staticmethod
    def _nft_managed_rules(output: str) -> list[FirewallRule]:
        rules: list[FirewallRule] = []
        try:
            entries = FirewallManager._nft_payload(output)
        except ManagementError:
            return rules
        hooks: dict[tuple[str, str, str], str] = {}
        for entry in entries:
            chain = entry.get("chain")
            if not isinstance(chain, dict):
                continue
            hook = str(chain.get("hook") or "")
            if hook in {"input", "output"}:
                hooks[(str(chain.get("family") or ""), str(chain.get("table") or ""), str(chain.get("name") or ""))] = hook
        for entry in entries:
            rule = entry.get("rule")
            if not isinstance(rule, dict):
                continue
            comment = str(rule.get("comment") or "")
            if not comment.startswith(FirewallManager.NFT_RULE_PREFIX):
                continue
            chain_key = (str(rule.get("family") or ""), str(rule.get("table") or ""), str(rule.get("chain") or ""))
            direction = "in" if hooks.get(chain_key) == "input" else "out"
            rules.append(FirewallRule(comment, comment, "nftables", True, direction, "allow", "any", scope="managed", raw_rule=json.dumps(rule, ensure_ascii=True)))
        return rules

    async def _find_nft_rule(self, rule_id: str) -> tuple[str, str, str, int]:
        for entry in await self._nft_json_ruleset():
            rule = entry.get("rule")
            if not isinstance(rule, dict) or str(rule.get("comment") or "") != rule_id:
                continue
            family, table, chain, handle = str(rule.get("family") or ""), str(rule.get("table") or ""), str(rule.get("chain") or ""), rule.get("handle")
            if family in {"inet", "ip", "ip6"} and table and chain and isinstance(handle, int):
                return family, table, chain, handle
        raise ManagementError("firewall_rule_not_found", "受控 nftables 规则不存在")

    async def _delete_nft_rule(self, rule_id: str) -> None:
        family, table, chain, handle = await self._find_nft_rule(rule_id)
        await self.runner.checked(("nft", "delete", "rule", family, table, chain, "handle", str(handle)), timeout=30)

    async def _apply_nft_rule(self, operation: str, rule: FirewallRuleDraft, rule_id: str) -> None:
        if operation == "update":
            if not rule_id.startswith(self.NFT_RULE_PREFIX):
                raise ManagementError("invalid_parameter", "nftables 更新必须指定受控 rule_id")
            await self._delete_nft_rule(rule_id)
        elif operation == "create":
            if not rule_id.startswith(self.NFT_RULE_PREFIX):
                raise ManagementError("operation_failed", "nftables 未生成受控规则 ID")
        else:
            raise ManagementError("unsupported_backend", "nftables 当前仅支持新增或更新规则")
        if len(rule.source_addresses) > 1 or len(rule.destination_addresses) > 1 or len(rule.source_ports) > 1 or len(rule.destination_ports) > 1 or len(rule.interfaces) > 1:
            raise ManagementError("unsupported_backend", "nftables 当前每条规则仅支持一个地址、端口和网卡条件")
        if rule.persistent:
            raise ManagementError("unsupported_backend", "当前节点未检测到 nftables 持久化恢复机制；请提交临时规则")
        family, table, chain = await self._nft_base_chain(rule.direction, rule.address_family)
        argv: list[str] = ["nft", "add", "rule", family, table, chain]
        if rule.interfaces:
            argv.extend(["iifname" if rule.direction == "in" else "oifname", rule.interfaces[0]])
        address_values = rule.source_addresses + rule.destination_addresses
        address_versions = {ipaddress.ip_network(value.split("-", 1)[0].strip(), strict=False).version for value in address_values}
        if len(address_versions) > 1:
            raise ManagementError("invalid_parameter", "nftables 单条规则不能混用 IPv4 与 IPv6 地址")
        address_version = next(iter(address_versions), 6 if rule.address_family == "ipv6" else 4)
        if family == "ip" and address_version != 4 or family == "ip6" and address_version != 6:
            raise ManagementError("unsupported_backend", "nftables 目标链与地址族不匹配")
        address_prefix = "ip6" if address_version == 6 else "ip"
        if rule.source_addresses:
            argv.extend([address_prefix, "saddr", rule.source_addresses[0]])
        if rule.destination_addresses:
            argv.extend([address_prefix, "daddr", rule.destination_addresses[0]])
        if rule.protocol in {"tcp", "udp"}:
            argv.append(rule.protocol)
            if rule.source_ports:
                argv.extend(["sport", rule.source_ports[0]])
            if rule.destination_ports:
                argv.extend(["dport", rule.destination_ports[0]])
        elif rule.protocol == "icmp":
            if family == "ip6" or rule.address_family == "ipv6":
                argv.extend(["meta", "l4proto", "ipv6-icmp"])
            else:
                argv.extend(["ip", "protocol", "icmp"])
        elif rule.protocol != "any":
            raise ManagementError("unsupported_backend", "nftables 不支持该协议")
        argv.extend([{"allow": "accept", "deny": "drop", "reject": "reject"}[rule.action], "comment", rule_id])
        await self.runner.checked(tuple(argv), timeout=30)

    async def _restore(self, snapshot: str) -> None:
        if self.backend == "iptables":
            await self.runner.checked(("iptables-restore",), timeout=30, error_code="rollback_failed", stdin=snapshot.encode("utf-8"))
            return
        if self.backend == "nftables":
            await self.runner.checked(("nft", "-f", "-"), timeout=30, error_code="rollback_failed", stdin=snapshot.encode("utf-8"))
            return
        if self.backend == "windows_defender":
            try:
                rows = json.loads(snapshot or "[]")
            except json.JSONDecodeError as exc:
                raise ManagementError("rollback_failed", "Windows Defender 快照格式无效") from exc
            if rows is None:
                rows = []
            if isinstance(rows, dict):
                rows = [rows]
            if not isinstance(rows, list) or any(not isinstance(row, dict) or not str(row.get("Name") or "").startswith(self.WINDOWS_RULE_PREFIX) for row in rows):
                raise ManagementError("rollback_failed", "Windows Defender 快照包含非受控规则")
            body = (
                "$desired=@($request.rules|ForEach-Object {[string]$_.Name});"
                "foreach($row in @($request.rules)){"
                "$params=@{Name=[string]$row.Name;DisplayName=[string]$row.DisplayName;Direction=[string]$row.Direction;Action=[string]$row.Action;Enabled=(([string]$row.Enabled).ToLower() -eq 'true' -or [string]$row.Enabled -eq '1');Profile='Any'};"
                "$protocol=([string]$row.Protocol).ToLower();if($protocol -eq '6'){$protocol='tcp'}elseif($protocol -eq '17'){$protocol='udp'}elseif($protocol -eq '1'){$protocol='icmp'}elseif($protocol -eq '256'){$protocol='any'};"
                "if($protocol -ne 'any' -and $protocol){$params.Protocol=$protocol};"
                "if($null -ne $row.LocalPort -and [string]$row.LocalPort -ne '' -and [string]$row.LocalPort -ne 'Any'){$params.LocalPort=[string]$row.LocalPort};"
                "if($null -ne $row.RemoteAddress -and [string]$row.RemoteAddress -ne '' -and [string]$row.RemoteAddress -ne 'Any'){$params.RemoteAddress=[string]$row.RemoteAddress};"
                "$existing=Get-NetFirewallRule -Name $params.Name -ErrorAction SilentlyContinue;"
                "if($existing){$protocolValue=if($params.ContainsKey('Protocol')){$params.Protocol}else{'Any'};$portValue=if($params.ContainsKey('LocalPort')){$params.LocalPort}else{'Any'};$remoteValue=if($params.ContainsKey('RemoteAddress')){$params.RemoteAddress}else{'Any'};Set-NetFirewallRule -Name $params.Name -DisplayName $params.DisplayName -Direction $params.Direction -Action $params.Action -Enabled $params.Enabled -Profile $params.Profile|Out-Null;Set-NetFirewallPortFilter -AssociatedNetFirewallRule $existing -Protocol $protocolValue -LocalPort $portValue|Out-Null;Set-NetFirewallAddressFilter -AssociatedNetFirewallRule $existing -RemoteAddress $remoteValue|Out-Null}else{New-NetFirewallRule @params|Out-Null}};"
                "Get-NetFirewallRule -Name 'sm-fw-*' -ErrorAction SilentlyContinue|Where-Object {$desired -notcontains $_.Name}|Remove-NetFirewallRule -ErrorAction Stop"
            )
            await self.runner.checked(self._powershell_command(self._powershell_json_script({"rules": rows}, body)), timeout=30, error_code="rollback_failed")
            return
        raise ManagementError("rollback_failed", "当前后端不能安全自动恢复快照")

    async def _windows_status(self) -> dict[str, object]:
        import shutil
        powershell = shutil.which("powershell") or shutil.which("pwsh")
        if not powershell:
            raise ManagementError("unsupported_backend", "PowerShell NetSecurity 模块不可用")
        script = "Get-NetFirewallProfile|Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction|ConvertTo-Json -Compress"
        result = await self.runner.checked(self._powershell_command(script), timeout=20)
        try:
            profiles = json.loads(result.stdout or "[]")
        except json.JSONDecodeError as exc:
            raise ManagementError("operation_failed", "Windows 防火墙状态格式无效") from exc
        if isinstance(profiles, dict):
            profiles = [profiles]
        if not isinstance(profiles, list):
            raise ManagementError("operation_failed", "Windows 防火墙状态格式无效")
        return {"enabled": any(bool(profile.get("Enabled")) for profile in profiles if isinstance(profile, dict)), "backend": "windows_defender", "profiles": profiles}

    @staticmethod
    def _ufw_rules(output: str) -> list[FirewallRule]:
        rules: list[FirewallRule] = []
        for index, line in enumerate(output.splitlines(), 1):
            if not line.lstrip().startswith("["):
                continue
            rules.append(FirewallRule(f"ufw:{index}", f"ufw-{index}", "ufw", True, "in", "allow" if "ALLOW" in line.upper() else "deny", "any", raw_rule=line))
        return rules

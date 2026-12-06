"""受管用户契约与保护规则的单元测试（不触碰真实系统账户）。"""
from __future__ import annotations

from pathlib import Path

import pytest

from node_agent.services.system_users import contracts as C
from node_agent.services.system_users import guards as G
from node_agent.services.system_users import quota as Q


class TestContracts:
    """冻结 DTO 的校验行为。"""

    def test_user_query_defaults(self) -> None:
        """缺省字段应落到安全默认值。"""
        query = C.UserQuery.from_data({"request_id": "req-1"})
        assert query.source == "all"
        assert query.page == 1
        assert query.page_size == 100
        assert query.include_usage is False

    def test_user_query_rejects_unknown_field(self) -> None:
        """未知字段必须拒绝，避免自由字典穿过协议层。"""
        with pytest.raises(C.SystemUserError) as excinfo:
            C.UserQuery.from_data({"request_id": "req-1", "evil": 1})
        assert excinfo.value.code == "invalid_parameter"

    def test_user_query_rejects_bad_source(self) -> None:
        """来源枚举之外的取值必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            C.UserQuery.from_data({"request_id": "req-1", "source": "root"})

    def test_user_query_page_bounds(self) -> None:
        """分页参数越界必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            C.UserQuery.from_data({"request_id": "req-1", "page_size": 501})
        with pytest.raises(C.SystemUserError):
            C.UserQuery.from_data({"request_id": "req-1", "page": 0})

    def test_create_spec_requires_username(self) -> None:
        """用户名为必填项。"""
        with pytest.raises(C.SystemUserError):
            C.UserCreateSpec.from_data({})

    def test_create_spec_default_shell(self) -> None:
        """缺省 shell 必须是不可登录的 nologin。"""
        spec = C.UserCreateSpec.from_data({"username": "alice"})
        assert spec.shell == "/usr/sbin/nologin"
        assert spec.create_home is True

    def test_update_spec_requires_change(self) -> None:
        """没有任何可改字段的修改请求必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            C.UserUpdateSpec.from_data({"username": "alice"})

    def test_update_spec_allows_explicit_false_lock(self) -> None:
        """显式 unlocked=False 是合法修改，不能被当成"未提供"。"""
        spec = C.UserUpdateSpec.from_data({"username": "alice", "locked": False})
        assert spec.locked is False

    def test_cleanup_spec_requires_usernames(self) -> None:
        """批量清理必须给出目标。"""
        with pytest.raises(C.SystemUserError):
            C.UserCleanupSpec.from_data({"usernames": []})

    def test_manage_request_operation_spec_pairing(self) -> None:
        """operation 与参数对象必须一一对应。"""
        with pytest.raises(C.SystemUserError):
            C.UserManageRequest.from_data({"request_id": "r1", "operation": "create"})
        with pytest.raises(C.SystemUserError):
            C.UserManageRequest.from_data({
                "request_id": "r1", "operation": "create",
                "delete": {"username": "alice"},
            })

    def test_manage_request_binds_create(self) -> None:
        """合法 create 请求应解析出对应 spec。"""
        request = C.UserManageRequest.from_data({
            "request_id": "r1",
            "operation": "create",
            "create": {"username": "alice", "tags": ["service"]},
        })
        assert request.create is not None
        assert request.create.tags == ("service",)

    def test_record_serializes_tags_as_list(self) -> None:
        """协议载荷中集合字段必须是数组。"""
        record = C.SystemUserRecord(
            username="alice", uid=1500, gid=1500, group_name="alice",
            shell="/bin/bash", home="/home/alice", tags=("service",),
        )
        data = record.to_data()
        assert data["tags"] == ["service"]
        assert data["extra_groups"] == []


class TestGuards:
    """写操作保护规则。"""

    def setup_method(self) -> None:
        """每个用例使用默认策略。"""
        self.policy = G.GuardPolicy()

    def test_username_rejects_uppercase(self) -> None:
        """大写用户名会与大小写不敏感后端冲突。"""
        with pytest.raises(C.SystemUserError):
            G.validate_username("Alice", self.policy)

    def test_username_rejects_reserved_prefix(self) -> None:
        """sm-/smu- 只能由系统创建流程使用。"""
        for name in ("sm-work-abc", "smu-abc"):
            with pytest.raises(C.SystemUserError):
                G.validate_username(name, self.policy)

    def test_username_rejects_builtin(self) -> None:
        """内置账户一律拒绝。"""
        with pytest.raises(C.SystemUserError):
            G.validate_username("root", self.policy)
        with pytest.raises(C.SystemUserError):
            G.validate_username("nobody", self.policy)

    def test_username_accepts_valid(self) -> None:
        """合法用户名通过并返回原值。"""
        assert G.validate_username("train_user-01", self.policy) == "train_user-01"

    def test_shell_must_be_allowlisted(self) -> None:
        """任意绝对路径的 shell 必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            G.validate_shell("/tmp/evil", self.policy)
        assert G.validate_shell("/bin/bash", self.policy) == "/bin/bash"

    def test_shell_rejects_relative(self) -> None:
        """相对路径不是合法 shell。"""
        with pytest.raises(C.SystemUserError):
            G.validate_shell("bin/bash", self.policy)

    def test_extra_groups_reject_privileged(self) -> None:
        """提权组必须拒绝。"""
        for group in ("sudo", "wheel", "docker", "root"):
            with pytest.raises(C.SystemUserError):
                G.validate_extra_groups(
                    (group,), self.policy, group_exists=lambda _name: True,
                )

    def test_extra_groups_require_existence(self) -> None:
        """不存在的组必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            G.validate_extra_groups(
                ("video",), self.policy, group_exists=lambda _name: False,
            )
        assert G.validate_extra_groups(
            ("video",), self.policy, group_exists=lambda _name: True,
        ) == ("video",)

    def test_extra_groups_optional_allowlist(self) -> None:
        """配置了正向白名单时白名单外一律拒绝。"""
        policy = G.GuardPolicy(allowed_extra_groups=("video",))
        with pytest.raises(C.SystemUserError):
            G.validate_extra_groups(("audio",), policy, group_exists=lambda _name: True)

    def test_tags_reject_free_text(self) -> None:
        """标签只能是受控枚举或 custom: 前缀。"""
        with pytest.raises(C.SystemUserError):
            G.validate_tags(("please-delete-me",))
        assert G.validate_tags(("temp:platform", "custom:team-a")) == (
            "temp:platform", "custom:team-a",
        )

    def test_require_managed_blocks_system_user(self) -> None:
        """未入注册表的用户必须拒绝写操作。"""
        with pytest.raises(C.SystemUserError) as excinfo:
            G.require_managed("daemon", is_managed=lambda _n: False, action="修改")
        assert excinfo.value.code == "permission_denied"

    def test_require_protected_uid(self) -> None:
        """UID 低于边界的账户必须拒绝。"""
        with pytest.raises(C.SystemUserError):
            G.require_protected_uid(999, self.policy)
        G.require_protected_uid(1000, self.policy)

    def test_policy_from_config_keeps_defaults_on_bad_input(self) -> None:
        """非法配置回落默认，不污染启动。"""
        policy = G.GuardPolicy.from_config({"reserved_uid_min": "abc"})
        assert policy.reserved_uid_min == 1000
        policy = G.GuardPolicy.from_config({"allowed_shells": ["/bin/bash"]})
        assert policy.allowed_shells == ("/bin/bash",)


class TestQuotaParsing:
    """配额探测与计量的纯函数部分。"""

    def test_tree_size_counts_nested_bytes(self, tmp_path: Path) -> None:
        """目录用量应累加所有子文件字节。"""
        (tmp_path / "a").mkdir()
        (tmp_path / "a" / "one.bin").write_bytes(b"x" * 100)
        (tmp_path / "two.bin").write_bytes(b"y" * 50)
        assert Q.tree_size(tmp_path) == 150

    def test_tree_size_missing_path_is_zero(self, tmp_path: Path) -> None:
        """不存在的目录用量为 0 而不是异常。"""
        assert Q.tree_size(tmp_path / "missing") == 0

    def test_tree_size_skips_symlinks(self, tmp_path: Path) -> None:
        """符号链接不计入，避免把外部数据算成自身用量。"""
        target = tmp_path / "target.bin"
        target.write_bytes(b"z" * 500)
        link_root = tmp_path / "root"
        link_root.mkdir()
        (link_root / "link").symlink_to(target)
        assert Q.tree_size(link_root) == 0

    def test_decide_auto_degrades_with_reason(self) -> None:
        """auto 模式不支持时降级为巡检并给出原因。"""
        decision = Q.decide(
            mode=Q.QUOTA_MODE_AUTO,
            quota_bytes=1024,
            capability=Q.QuotaCapability("none", False, "无 prjquota"),
            usage_bytes=10,
            action="创建",
        )
        assert decision.enforced is False
        assert decision.reason == "无 prjquota"

    def test_decide_on_mode_fails_closed(self) -> None:
        """on 模式不支持必须报错，绝不静默降级。"""
        with pytest.raises(C.SystemUserError) as excinfo:
            Q.decide(
                mode=Q.QUOTA_MODE_ON,
                quota_bytes=1024,
                capability=Q.QuotaCapability("none", False, "无 prjquota"),
                usage_bytes=None,
                action="创建",
            )
        assert excinfo.value.code == "quota_unsupported"

    def test_decide_off_mode_only_counts(self) -> None:
        """off 模式只统计。"""
        decision = Q.decide(
            mode=Q.QUOTA_MODE_OFF,
            quota_bytes=1024,
            capability=Q.QuotaCapability("xfs", True),
            usage_bytes=1,
            action="创建",
        )
        assert decision.enforced is False

    def test_decide_zero_quota_is_unlimited(self) -> None:
        """配额为 0 表示不限。"""
        decision = Q.decide(
            mode=Q.QUOTA_MODE_ON,
            quota_bytes=0,
            capability=Q.QuotaCapability("none", False, ""),
            usage_bytes=None,
            action="创建",
        )
        assert decision.enforced is False

    def test_parse_xfs_report(self) -> None:
        """xfs 报表的块数换算为字节。"""
        line = "10001  2048  0  4096  0  0"
        assert Q._parse_xfs_report(line) == 2048 * 1024

    def test_parse_repquota(self) -> None:
        """repquota 输出按 project id 取行。"""
        stdout = "#10001  4096  0  8192  10  0  0\n#10002  1024  0  0  1  0  0\n"
        assert Q._parse_repquota(stdout, 10001) == 4096 * 1024
        assert Q._parse_repquota(stdout, 10002) == 1024 * 1024
        assert Q._parse_repquota(stdout, 1) is None

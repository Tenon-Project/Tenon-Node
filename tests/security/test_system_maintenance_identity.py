from types import SimpleNamespace

import pytest

from node_agent.services.system_maintenance import service

pytestmark = pytest.mark.skipif(service.os.name == "nt", reason="POSIX effective UID")


@pytest.mark.parametrize("uid,username,elevated", [(0, "root", True), (1501, "runner", False)])
def test_execution_identity_uses_effective_account_instead_of_environment(monkeypatch, uid, username, elevated):
    import pwd

    monkeypatch.setattr(service.os, "geteuid", lambda: uid)
    monkeypatch.setenv("USER", "root" if uid else "runner")
    monkeypatch.setenv("USERNAME", "Administrator")
    monkeypatch.setattr(pwd, "getpwuid", lambda value: SimpleNamespace(pw_name=username) if value == uid else None)
    monkeypatch.setattr(service.shutil, "which", lambda command: None)
    assert service._identity() == (username, elevated, False)


def test_unresolved_effective_account_does_not_claim_an_environment_identity(monkeypatch):
    import pwd

    monkeypatch.setattr(service.os, "geteuid", lambda: 1501)
    monkeypatch.setenv("USER", "root")

    def missing(uid):
        raise KeyError(uid)

    monkeypatch.setattr(pwd, "getpwuid", missing)
    monkeypatch.setattr(service.shutil, "which", lambda command: None)
    assert service._identity() == ("UID 1501", False, False)

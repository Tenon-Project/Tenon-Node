"""只在 pytest 独立根目录验证接管、回滚、换密与任务文件生命周期。"""
from types import SimpleNamespace as NS
from uuid import uuid4
from pathlib import Path
import stat
import pytest
from node_agent.services.managed_repos import Manager,ephemeral

ORIGIN="https://panel.example.test:18443"
def bundle(format="apt",mode="node"):
    return NS(origin=ORIGIN,format=format,username="tenon-session" if mode=="task" else "tenon-node",password=mode+"_"+"a"*43,arch="amd64" if format=="apt" else "x86_64",
        entries=[NS(slug="private",suites=["stable"],components=["main"],releasever="",basearch="",package_signature_required=True,
            public_key="-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nfixture\n-----END PGP PUBLIC KEY BLOCK-----")])

@pytest.mark.parametrize("fmt,rel",[("apt","etc/apt/sources.list.d/original.sources"),("yum","etc/yum.repos.d/vendor.repo")])
def test_restore_source_and_protect_local_changes(tmp_path,fmt,rel):
    node=tmp_path.resolve();p=node/rel;p.parent.mkdir(parents=True);p.write_bytes(b"original\r\n");p.chmod(0o640)
    m=Manager(node);req=str(uuid4());cfg=bundle(fmt)
    state=m.apply(cfg,ORIGIN,req,1);assert p.read_bytes()!=b"original\r\n"
    credential=node/("etc/apt/auth.conf.d/tenon-managed.conf" if fmt=="apt" else "etc/yum.repos.d/tenon-managed.repo")
    assert stat.S_IMODE(credential.stat().st_mode)==0o600 and cfg.password in credential.read_text()
    assert cfg.password not in (m.state/"journal.json").read_text()
    changed=bundle(fmt);changed.password="node_"+"b"*43
    assert m.apply(changed,ORIGIN,str(uuid4()),2)["snapshot_id"]==state["snapshot_id"]
    assert changed.password in credential.read_text() and cfg.password not in credential.read_text()
    p.write_text("admin changed this")
    with pytest.raises(ValueError):m.restore(state["snapshot_id"])
    assert p.read_text()=="admin changed this"
    p.write_text("# Managed by Tenon; previous source saved.\n")
    assert m.restore(state["snapshot_id"])["state"]=="unmanaged"
    assert p.read_bytes()==b"original\r\n" and stat.S_IMODE(p.stat().st_mode)==0o640
    assert not credential.exists()

@pytest.mark.parametrize("fmt",["apt","yum"])
def test_task_cleanup_after_error(tmp_path,fmt):
    node=tmp_path.resolve();cfg=bundle(fmt,"task");uid=str(uuid4());path=node/"run/tenon-node/ephemeral-repos"/uid
    with pytest.raises(RuntimeError):
        with ephemeral(cfg,ORIGIN,uid,root=node) as args:
            assert path.is_dir() and stat.S_IMODE(path.stat().st_mode)==0o700
            assert cfg.password not in repr(args)
            raise RuntimeError("fixture task ended")
    assert not path.exists()
    with pytest.raises(ValueError):
        with ephemeral(cfg,"https://another.example.test",uid,root=node):pass
    assert not path.exists()

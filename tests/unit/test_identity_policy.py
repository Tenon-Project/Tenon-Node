"""Generic Node operator policy validation; domain-specific wire fixtures belong to plugins."""
import copy,hashlib,json
import pytest
from node_agent.plugins import identity_policy as module
from utils.security import SecurityError

RELEASE="a"*64
ROW={"owner":"fixture-owner","owner_label":"example.owner","job_label":"example.job","project_label":"example.project","execution_label":"example.execution","generation_label":"example.generation","container_name_prefix":"example-","log_capacity_config_key":"example_max"}
def payload():
    return {"schema":1,"release_sha256":RELEASE,"docker_profiles":[ROW.copy()],"protected_workload_owners":["fixture-venv"]}
def checked(doc):
    raw=json.dumps(doc).encode()
    return raw,{"expected_policy_sha256":hashlib.sha256(raw).hexdigest(),"expected_release_sha256":RELEASE}
def parse(doc):
    raw,kw=checked(doc);return module.parse_identity_policy(raw,**kw)

def test_exact_profile_and_workload_protection():
    policy=parse(payload())
    p=policy.profile_for_owner(ROW["owner"])
    labels=p.execution_labels(job_id="job",project_id="project",exec_handle_id="execution",generation=3)
    assert policy.classify_for_operation(labels)==p and policy.recognizes(labels)==p
    assert policy.classify_for_operation({"unrelated.label":"ok"}) is None
    assert policy.protected_workload_owners=={"fixture-venv"}
    with pytest.raises(SecurityError):
        policy.profile_for_owner("other")
    for changed in ({p.owner_label:"wrong"},{p.execution_label:""}):
        with pytest.raises(SecurityError):
            policy.classify_for_operation(labels|changed)

@pytest.mark.parametrize("change",[
    lambda d:d.update(schema=True),
    lambda d:d["docker_profiles"][0].update(owner="*"),
    lambda d:d["docker_profiles"][0].update(job_label=d["docker_profiles"][0]["owner_label"]),
    lambda d:d["docker_profiles"].append(d["docker_profiles"][0].copy()),
    lambda d:d["protected_workload_owners"].append("fixture-venv"),
    lambda d:d["docker_profiles"][0].update(extra=True),
])
def test_invalid_policy_rejected(change):
    d=payload();change(d)
    with pytest.raises(SecurityError):parse(d)

def test_reviewed_file_and_missing_policy(tmp_path,monkeypatch):
    monkeypatch.setattr(module,"_policy",None)
    with pytest.raises(SecurityError):module.current_identity_policy()
    doc=payload();raw,kw=checked(doc)
    path=tmp_path/"policy.json";path.write_bytes(raw);path.chmod(0o600)
    p=module.read_reviewed_identity_policy(str(path),**kw)
    path.chmod(0o666)
    with pytest.raises(SecurityError):module.read_reviewed_identity_policy(str(path),**kw)
    path.chmod(0o600); alias=tmp_path/"aliased.json";alias.symlink_to(path)
    with pytest.raises(SecurityError):module.read_reviewed_identity_policy(str(alias),**kw)
    module.install_reviewed_identity_policy(p);module.install_reviewed_identity_policy(p)
    assert module.current_identity_policy()==p
    with pytest.raises(SecurityError):
        module.install_reviewed_identity_policy(parse({"schema":1,"release_sha256":RELEASE,"docker_profiles":[],"protected_workload_owners":[]}))

def test_host_startup_requires_protected_policy_for_managed_runtime(tmp_path,monkeypatch):
    monkeypatch.setattr(module,"_policy",None)
    with pytest.raises(SecurityError,match="required before"):
        module.initialize_from_host_config({"safe":{"load_plugins":True}},config_path=str(tmp_path/"missing"))
    module.initialize_from_host_config({"safe":{}},config_path=str(tmp_path/"missing"))
    with pytest.raises(SecurityError,match="not initialized"):
        module.current_identity_policy()
    raw,kw=checked(payload())
    policy_file=tmp_path/"reviewed.json";policy_file.write_bytes(raw);policy_file.chmod(0o600)
    config_file=tmp_path/"config.toml"
    sec={"policy_file":str(policy_file),"policy_sha256":kw["expected_policy_sha256"],"release_sha256":RELEASE}
    config_file.write_text("[managed_identity_policy]\n"+"".join(f'{k} = "{v}"\n' for k,v in sec.items()))
    config_file.chmod(0o600)
    config={"safe":{"load_plugins":True},"managed_identity_policy":sec}
    module.initialize_from_host_config(config,config_path=str(config_file))
    assert module.current_identity_policy().profile_for_owner(ROW["owner"]).owner==ROW["owner"]
    bad={**config,"managed_identity_policy":{**sec,"policy_sha256":"b"*64}}
    with pytest.raises(SecurityError,match="changed during"):
        module.initialize_from_host_config(bad,config_path=str(config_file))
    config_file.chmod(0o666)
    with pytest.raises(SecurityError,match="unsafe"):
        module.initialize_from_host_config(config,config_path=str(config_file))

def test_reserved_docker_operation_cannot_fall_back_on_missing_policy_or_spoof(monkeypatch):
    from node_agent.plugins.managed_docker_identity import profile_for_operation
    monkeypatch.setattr(module,"_policy",None)
    with pytest.raises(SecurityError,match="not initialized"):
        profile_for_operation({})
    policy=parse(payload()); module.install_reviewed_identity_policy(policy)
    with pytest.raises(SecurityError,match="reserved managed Docker name"):
        profile_for_operation({},name=ROW["container_name_prefix"]+"spoof")
    with pytest.raises(SecurityError,match="reserved managed Docker identity"):
        profile_for_operation({ROW["owner_label"]:"wrong"})
    assert profile_for_operation({"other.label":"value"},name="ordinary-container") is None

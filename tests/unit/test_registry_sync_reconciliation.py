import builtins
import json
from pathlib import Path

from node_agent.services import docker as docker_module
from node_agent.services.docker import DockerService


def test_registry_sync_reconciles_previously_managed_entries_without_touching_manual_entries(tmp_path, monkeypatch):
    daemon_path = tmp_path / 'daemon.json'
    auth_path = tmp_path / 'config.json'
    state_dir = tmp_path / 'state'
    state_dir.mkdir()
    daemon_path.write_text(json.dumps({'insecure-registries': ['manual.local', 'old.local']}), encoding='utf-8')
    auth_path.write_text(json.dumps({'auths': {'manual.local': {'auth': 'manual'}, 'old.local': {'auth': 'old'}}}), encoding='utf-8')
    (state_dir / 'registry_sync_state.json').write_text(json.dumps({
        'managed_insecure_registries': ['old.local'],
        'managed_auth_keys': ['old.local'],
    }), encoding='utf-8')

    monkeypatch.setattr(docker_module, '_DAEMON_CONFIG_PATH', daemon_path, raising=False)
    monkeypatch.setattr(docker_module, '_DOCKER_AUTH_CONFIG_PATH', auth_path, raising=False)
    monkeypatch.setattr(docker_module, 'safe_data_dir', lambda *_args, **_kwargs: state_dir)
    monkeypatch.setattr(docker_module.os.path, 'expanduser', lambda _path: str(auth_path))

    # Current and future implementations must never let this regression test
    # write the developer machine's Docker daemon configuration.
    original_open = builtins.open

    def guarded_open(path, *args, **kwargs):
        if str(path) == '/etc/docker/daemon.json':
            path = daemon_path
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, 'open', guarded_open)

    service = DockerService(ws=None)
    service._safe_enabled = lambda *_args, **_kwargs: True
    service.registry_sync({
        'accounts': [{
            'registry_url': 'new.local',
            'is_insecure': True,
            'username': 'new-user',
            'password': 'new-password',
        }],
    })

    assert json.loads(daemon_path.read_text(encoding='utf-8'))['insecure-registries'] == ['manual.local', 'new.local']
    assert set(json.loads(auth_path.read_text(encoding='utf-8'))['auths']) == {'manual.local', 'new.local'}
    state = json.loads((state_dir / 'registry_sync_state.json').read_text(encoding='utf-8'))
    assert state['managed_insecure_registries'] == ['new.local']
    assert state['managed_auth_keys'] == ['new.local']

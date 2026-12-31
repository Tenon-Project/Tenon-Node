from types import SimpleNamespace
from node_agent.rpc import client_tunnel as tunnel


def test_storage(monkeypatch):
    disk = tunnel.common_pb2.DiskPartition
    disks = [disk(device=d, fs_type=f, total=10, free=4) for d, f in
             [('a', 'ext4'), ('a', 'ext4'), ('b', 'tmpfs'), ('/dev/loop0', 'ext4')]]
    assert tunnel.aggregate_physical_storage(disks) == (10, 4)
    monkeypatch.setattr(tunnel.psutil, 'disk_usage', lambda path: SimpleNamespace(total=8, free=2))
    assert tunnel.aggregate_physical_storage(disks, '/data') == (8, 2)
    monkeypatch.setattr('node_agent.services.inventory._cpu_model', lambda: 'Xeon')
    monkeypatch.setattr(tunnel, '_collect_disk_partitions_sync', lambda: disks)
    monkeypatch.setattr(tunnel, 'data_root', lambda: SimpleNamespace(is_dir=lambda: False))
    monkeypatch.setattr(tunnel, '_cached_static_mig_inventory', lambda uuid: {})
    monkeypatch.setattr(tunnel, '_cached_system_profile_data', lambda: {})
    info = tunnel._collect_node_inventory_proto('test').refresh_info
    assert (info.cpu.model, info.storage_free_bytes) == ('Xeon', 4)

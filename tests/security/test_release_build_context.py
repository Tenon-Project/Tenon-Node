from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def test_build_context_excludes_private_runtime_configuration_and_keys():
    patterns = set((ROOT / '.dockerignore').read_text(encoding='utf-8').splitlines())
    assert {'.git', 'config.toml', 'config.toml.e2e', '*.pem', '*.key', '*.p12', '.env', '.env.*'} <= patterns


def test_packaged_node_uses_the_same_entrypoint_as_python_module_startup():
    """打包镜像必须与 ``python -m node_agent`` 使用同一入口。

    构建脚本（``build.sh``）按架构选择 ``Dockerfile.x86`` / ``Dockerfile.loongarch``，
    没有未分层级的 ``Dockerfile``；测试应校验实际被构建引用的这两个文件。
    """
    build_script = (ROOT / 'build.sh').read_text(encoding='utf-8')
    for name in ('Dockerfile.x86', 'Dockerfile.loongarch'):
        assert f'-f {name}' in build_script, f'build.sh 未引用 {name}'
        content = (ROOT / name).read_text(encoding='utf-8')
        assert 'pyinstaller --onefile node_agent/__main__.py' in content
        assert 'pip install' in content and '-r requirements.txt' in content

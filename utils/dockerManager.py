import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

from utils.logger import logger
from utils.security import (
    SecurityError,
    docker_registry_allowed,
    validate_docker_bind_mounts,
    validate_docker_privileged,
)

try:
    import yaml
except Exception:
    yaml = None

try:
    import docker
    from docker.errors import APIError, DockerException, ImageNotFound, NotFound
except Exception:
    docker = None
    APIError = DockerException = ImageNotFound = NotFound = Exception


READ_OPERATIONS = {"list", "inspect", "history", "stats", "logs", "info", "df", "version", "events", "get", "validate"}
RESOURCE_FLAGS = {
    "image": "docker_image_manage",
    "container": "docker_container_manage",
    "network": "docker_network_manage",
    "volume": "docker_volume_manage",
    "config": "docker_config_manage",
    "compose": "docker_compose_manage",
}
DAEMON_CONFIG_PATH = Path("/etc/docker/daemon.json")
COMPOSE_BASE_DIR = Path("data/docker_compose")
COMPOSE_READ_OPERATIONS = {"list", "ps", "logs", "config"}


class DockerManager:
    __websocket: object
    __safe_config_getter: Callable[[], dict] | None
    __client: Any

    def __init__(self, ws, safe_config_getter: Callable[[], dict] | None = None):
        self.__websocket = ws
        self.__safe_config_getter = safe_config_getter
        self.__client = None

    async def handle(self, resource: str, operation: str, payload: dict):
        payload = payload if isinstance(payload, dict) else {}
        resource = str(resource or payload.get("resource") or "").strip().lower()
        operation = str(operation or payload.get("operation") or "").strip().lower()
        try:
            if not self.__safe_enabled("docker_manager", False):
                return await self.__send_error(payload, resource, operation, "Docker管理未启用")
            read_operation = operation in READ_OPERATIONS or (
                resource == "compose" and operation in COMPOSE_READ_OPERATIONS
            )
            if not read_operation:
                required_flag = RESOURCE_FLAGS.get(resource)
                if required_flag and not self.__safe_enabled(required_flag, False):
                    return await self.__send_error(payload, resource, operation, "该Docker写操作未启用")
            result = await asyncio.to_thread(self.__execute, resource, operation, payload)
            await self.__send_success(payload, resource, operation, result)
        except Exception as e:
            logger.error(f"Docker管理操作失败: {resource}.{operation}: {e}")
            await self.__send_error(payload, resource, operation, str(e))

    def __execute(self, resource: str, operation: str, payload: dict):
        if resource == "system":
            return self.__system(operation, payload)
        if resource == "image":
            return self.__image(operation, payload)
        if resource == "container":
            return self.__container(operation, payload)
        if resource == "network":
            return self.__network(operation, payload)
        if resource == "volume":
            return self.__volume(operation, payload)
        if resource == "config":
            return self.__config(operation, payload)
        if resource == "compose":
            return self.__compose(operation, payload)
        raise ValueError("不支持的Docker资源")

    def __docker_client(self):
        if docker is None:
            raise RuntimeError("未安装docker Python SDK，请执行 pip install docker")
        if self.__client is None:
            self.__client = docker.from_env()
            self.__client.ping()
        return self.__client

    def __api(self):
        return self.__docker_client().api

    def __system(self, operation: str, payload: dict):
        client = self.__docker_client()
        if operation == "info":
            return self.__json_safe(client.info())
        if operation == "df":
            return self.__json_safe(self.__api().df())
        if operation == "version":
            return self.__json_safe(client.version())
        if operation == "events":
            since = payload.get("since") or int(time.time()) - self.__coerce_int(payload.get("window"), 300, 1, 86400)
            until = payload.get("until") or int(time.time())
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            events = self.__api().events(since=since, until=until, filters=filters, decode=True)
            limit = self.__coerce_int(payload.get("limit"), 100, 1, 500)
            return [event for _, event in zip(range(limit), events)]
        raise ValueError("不支持的Docker系统操作")

    def __image(self, operation: str, payload: dict):
        client = self.__docker_client()
        if operation == "list":
            return [self.__image_summary(image) for image in client.images.list(all=self.__coerce_bool(payload.get("all"), False))]
        if operation == "inspect":
            image = client.images.get(self.__required(payload, "image", "image_id", "id"))
            return self.__json_safe(image.attrs)
        if operation == "history":
            return self.__json_safe(self.__api().history(self.__required(payload, "image", "image_id", "id")))
        if operation == "pull":
            repository = self.__required(payload, "repository", "image")
            self.__validate_image_registry(repository)
            tag = payload.get("tag") or "latest"
            image = client.images.pull(repository, tag=tag)
            return self.__image_summary(image)
        if operation == "remove":
            result = client.images.remove(
                image=self.__required(payload, "image", "image_id", "id"),
                force=self.__coerce_bool(payload.get("force"), False),
                noprune=self.__coerce_bool(payload.get("noprune"), False),
            )
            return self.__json_safe(result)
        if operation == "tag":
            image = client.images.get(self.__required(payload, "image", "image_id", "id"))
            repository = self.__required(payload, "repository")
            tag = payload.get("tag") or "latest"
            return {"tagged": bool(image.tag(repository, tag=tag, force=self.__coerce_bool(payload.get("force"), False)))}
        if operation == "prune":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return self.__json_safe(client.images.prune(filters=filters))
        raise ValueError("不支持的Docker镜像操作")

    def __container(self, operation: str, payload: dict):
        client = self.__docker_client()
        if operation == "list":
            containers = client.containers.list(
                all=self.__coerce_bool(payload.get("all"), True),
                filters=payload.get("filters") if isinstance(payload.get("filters"), dict) else None,
            )
            return [self.__container_summary(container) for container in containers]
        if operation == "inspect":
            return self.__json_safe(self.__get_container(payload).attrs)
        if operation == "stats":
            return self.__json_safe(self.__get_container(payload).stats(stream=False))
        if operation == "logs":
            return self.__get_container(payload).logs(
                stdout=self.__coerce_bool(payload.get("stdout"), True),
                stderr=self.__coerce_bool(payload.get("stderr"), True),
                tail=self.__coerce_int(payload.get("tail"), 200, 1, 5000),
                timestamps=self.__coerce_bool(payload.get("timestamps"), False),
            ).decode("utf-8", errors="replace")
        if operation == "create":
            kwargs = self.__container_create_kwargs(payload)
            self.__validate_container_safety(kwargs)
            self.__ensure_container_image(client, kwargs["image"], payload)
            container = client.containers.create(**kwargs)
            return self.__container_summary(container)
        if operation == "start":
            container = self.__get_container(payload)
            container.start()
            container.reload()
            return self.__container_summary(container)
        if operation == "stop":
            container = self.__get_container(payload)
            container.stop(timeout=self.__coerce_int(payload.get("timeout"), 10, 0, 300))
            container.reload()
            return self.__container_summary(container)
        if operation == "restart":
            container = self.__get_container(payload)
            container.restart(timeout=self.__coerce_int(payload.get("timeout"), 10, 0, 300))
            container.reload()
            return self.__container_summary(container)
        if operation == "kill":
            container = self.__get_container(payload)
            container.kill(signal=payload.get("signal"))
            container.reload()
            return self.__container_summary(container)
        if operation == "pause":
            container = self.__get_container(payload)
            container.pause()
            container.reload()
            return self.__container_summary(container)
        if operation == "unpause":
            container = self.__get_container(payload)
            container.unpause()
            container.reload()
            return self.__container_summary(container)
        if operation == "remove":
            container = self.__get_container(payload)
            container_id = container.id
            container.remove(
                force=self.__coerce_bool(payload.get("force"), False),
                v=self.__coerce_bool(payload.get("volumes"), False),
            )
            return {"container": container_id, "removed": True}
        if operation == "rename":
            container = self.__get_container(payload)
            container.rename(self.__required(payload, "name", "new_name"))
            container.reload()
            return self.__container_summary(container)
        if operation == "update":
            container = self.__get_container(payload)
            update_payload = payload.get("update") if isinstance(payload.get("update"), dict) else {}
            result = container.update(**update_payload)
            container.reload()
            return {"result": self.__json_safe(result), "container": self.__container_summary(container)}
        if operation == "exec":
            validate_docker_privileged(
                payload.get("privileged"),
                allow_privileged=self.__safe_enabled("allow_docker_privileged", False),
            )
            return self.__container_exec(payload)
        raise ValueError("不支持的Docker容器操作")

    def __network(self, operation: str, payload: dict):
        client = self.__docker_client()
        if operation == "list":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return [self.__network_summary(network) for network in client.networks.list(filters=filters)]
        if operation == "inspect":
            return self.__json_safe(self.__get_network(payload).attrs)
        if operation == "create":
            kwargs = payload.get("options") if isinstance(payload.get("options"), dict) else {}
            name = self.__required(payload, "name", "network")
            network = client.networks.create(name, **kwargs)
            return self.__network_summary(network)
        if operation == "remove":
            network = self.__get_network(payload)
            network_id = network.id
            network.remove()
            return {"network": network_id, "removed": True}
        if operation == "connect":
            network = self.__get_network(payload)
            network.connect(self.__required(payload, "container", "container_id"), **self.__dict_or_empty(payload.get("options")))
            return {"network": network.id, "connected": True}
        if operation == "disconnect":
            network = self.__get_network(payload)
            network.disconnect(
                self.__required(payload, "container", "container_id"),
                force=self.__coerce_bool(payload.get("force"), False),
            )
            return {"network": network.id, "disconnected": True}
        if operation == "prune":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return self.__json_safe(client.networks.prune(filters=filters))
        raise ValueError("不支持的Docker网络操作")

    def __volume(self, operation: str, payload: dict):
        client = self.__docker_client()
        if operation == "list":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return [self.__volume_summary(volume) for volume in client.volumes.list(filters=filters)]
        if operation == "inspect":
            return self.__json_safe(self.__get_volume(payload).attrs)
        if operation == "create":
            name = payload.get("name") or payload.get("volume")
            volume = client.volumes.create(
                name=name,
                driver=payload.get("driver") or "local",
                driver_opts=payload.get("driver_opts") if isinstance(payload.get("driver_opts"), dict) else None,
                labels=payload.get("labels") if isinstance(payload.get("labels"), dict) else None,
            )
            return self.__volume_summary(volume)
        if operation == "remove":
            volume = self.__get_volume(payload)
            volume_name = volume.name
            volume.remove(force=self.__coerce_bool(payload.get("force"), False))
            return {"volume": volume_name, "removed": True}
        if operation == "prune":
            filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else None
            return self.__json_safe(client.volumes.prune(filters=filters))
        raise ValueError("不支持的Docker存储卷操作")

    def __config(self, operation: str, payload: dict):
        if operation == "get":
            if not DAEMON_CONFIG_PATH.exists():
                return {"path": str(DAEMON_CONFIG_PATH), "exists": False, "content": "{}"}
            return {
                "path": str(DAEMON_CONFIG_PATH),
                "exists": True,
                "content": DAEMON_CONFIG_PATH.read_text(encoding="utf-8"),
            }
        if operation == "validate":
            data = self.__daemon_config_data(payload)
            return {"valid": True, "config": data}
        if operation == "update":
            if os.name == "nt":
                raise RuntimeError("Windows节点暂不支持修改daemon.json")
            data = self.__daemon_config_data(payload)
            DAEMON_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
            if DAEMON_CONFIG_PATH.exists():
                backup = DAEMON_CONFIG_PATH.with_suffix(f".json.bak")
                shutil.copy2(DAEMON_CONFIG_PATH, backup)
            DAEMON_CONFIG_PATH.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            return {"path": str(DAEMON_CONFIG_PATH), "updated": True, "config": data}
        if operation == "reload":
            return self.__run_service_command(["systemctl", "reload", "docker"], "Docker配置重载")
        if operation == "restart_service":
            return self.__run_service_command(["systemctl", "restart", "docker"], "Docker服务重启")
        raise ValueError("不支持的Docker配置操作")

    def __compose(self, operation: str, payload: dict):
        if operation == "list":
            return self.__compose_list()
        if operation == "save":
            return self.__compose_save(payload)

        project_dir = self.__compose_project_dir(self.__required(payload, "project", "project_name", "name"), create=False)
        compose_file = project_dir / "compose.yml"
        if not compose_file.exists():
            raise ValueError("Compose项目不存在")

        if operation == "ps":
            return self.__compose_command(project_dir, ["ps", "--format", "json"], json_lines=True)
        if operation == "logs":
            command = ["logs", "--no-color", "--tail", str(self.__coerce_int(payload.get("tail"), 200, 1, 5000))]
            service = payload.get("service")
            if service:
                command.append(str(service))
            return self.__compose_command(project_dir, command)
        if operation == "config":
            return {
                "project": project_dir.name,
                "content": compose_file.read_text(encoding="utf-8"),
                "rendered": self.__compose_command(project_dir, ["config"]).get("stdout", ""),
            }
        if operation == "up":
            command = ["up", "-d"]
            if self.__coerce_bool(payload.get("build"), False):
                command.append("--build")
            return self.__compose_command(project_dir, command)
        if operation == "down":
            command = ["down"]
            if self.__coerce_bool(payload.get("volumes"), False):
                command.append("--volumes")
            return self.__compose_command(project_dir, command)
        if operation in {"start", "stop", "restart", "pull", "build", "rm"}:
            command = [operation]
            if operation == "rm":
                command.extend(["-f", "-s"])
            service = payload.get("service")
            if service:
                command.append(str(service))
            return self.__compose_command(project_dir, command)
        if operation == "delete":
            if self.__coerce_bool(payload.get("down"), False):
                self.__compose_command(project_dir, ["down", "--remove-orphans"])
            shutil.rmtree(project_dir)
            return {"project": project_dir.name, "deleted": True}
        raise ValueError("不支持的Docker Compose操作")

    def __compose_list(self):
        COMPOSE_BASE_DIR.mkdir(parents=True, exist_ok=True)
        projects = []
        for compose_file in COMPOSE_BASE_DIR.glob("*/compose.yml"):
            project_dir = compose_file.parent
            item = {
                "project": project_dir.name,
                "path": str(compose_file),
                "updated_at": int(compose_file.stat().st_mtime),
                "content": compose_file.read_text(encoding="utf-8"),
            }
            ps_result = self.__compose_command(project_dir, ["ps", "--format", "json"], json_lines=True, check=False)
            item["containers"] = ps_result.get("data") or []
            item["container_count"] = len(item["containers"])
            item["running_count"] = len([container for container in item["containers"] if str(container.get("State", "")).lower() == "running"])
            projects.append(item)
        return projects

    def __compose_save(self, payload: dict):
        if yaml is None:
            raise RuntimeError("未安装PyYAML，无法校验Docker Compose配置，请执行 pip install PyYAML")
        project = self.__required(payload, "project", "project_name", "name")
        content = payload.get("content") or payload.get("compose") or payload.get("compose_yaml")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Compose配置不能为空")
        parsed = yaml.safe_load(content)
        if not isinstance(parsed, dict) or "services" not in parsed:
            raise ValueError("Compose配置必须包含services")
        self.__validate_compose_safety(parsed)
        project_dir = self.__compose_project_dir(project, create=True)
        compose_file = project_dir / "compose.yml"
        compose_file.write_text(content, encoding="utf-8")
        return {"project": project_dir.name, "path": str(compose_file), "saved": True}

    def __validate_compose_safety(self, compose: dict) -> None:
        services = compose.get("services")
        if not isinstance(services, dict):
            raise ValueError("Compose配置services格式非法")
        allow_privileged = self.__safe_enabled("allow_docker_privileged", False)
        allow_host_mounts = self.__safe_enabled("allow_docker_host_mounts", False)
        for name, service in services.items():
            if not isinstance(service, dict):
                raise ValueError(f"Compose服务配置非法: {name}")
            validate_docker_privileged(service.get("privileged"), allow_privileged=allow_privileged)
            validate_docker_bind_mounts(service.get("volumes"), allow_host_mounts=allow_host_mounts)
            image = service.get("image")
            if image:
                self.__validate_image_registry(str(image))

    def __compose_project_dir(self, project: str, create: bool = False) -> Path:
        project = str(project or "").strip()
        if not project.replace("-", "").replace("_", "").isalnum():
            raise ValueError("Compose项目名只能包含字母、数字、下划线和短横线")
        base = COMPOSE_BASE_DIR.resolve()
        project_dir = (base / project).resolve()
        if base != project_dir and base not in project_dir.parents:
            raise ValueError("Compose项目路径非法")
        if create:
            project_dir.mkdir(parents=True, exist_ok=True)
        return project_dir

    def __compose_command(self, project_dir: Path, command: list[str], json_lines: bool = False, check: bool = True):
        if not shutil.which("docker"):
            raise RuntimeError("当前系统未安装docker命令")
        result = subprocess.run(
            ["docker", "compose", *command],
            cwd=str(project_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=300,
        )
        data = None
        if json_lines and result.stdout.strip():
            data = self.__parse_json_lines(result.stdout)
        output = {
            "command": ["docker", "compose", *command],
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "ok": result.returncode == 0,
        }
        if data is not None:
            output["data"] = data
        if check and result.returncode != 0:
            raise RuntimeError(result.stderr or result.stdout or "docker compose执行失败")
        return output

    def __ensure_container_image(self, client, image: str, payload: dict):
        self.__validate_image_registry(image)
        image_missing = False
        try:
            client.images.get(image)
            return None
        except (ImageNotFound, NotFound):
            image_missing = True
        if not image_missing:
            return None

        if not self.__coerce_bool(payload.get("pull_missing"), True):
            raise RuntimeError(f"节点本机缺少镜像 {image}，请先拉取镜像或启用自动拉取")
        if not self.__safe_enabled("docker_image_manage", False):
            raise RuntimeError("节点本机缺少镜像，自动拉取需要启用 docker_image_manage")
        return self.__pull_image_reference(client, image, payload)

    def __pull_image_reference(self, client, image: str, payload: dict):
        repository, tag = self.__split_image_reference(image)
        if not repository:
            raise ValueError("镜像名称不能为空")
        self.__validate_image_registry(repository)
        registry_auth = payload.get("registry_auth") if isinstance(payload.get("registry_auth"), dict) else None
        if tag:
            pulled = client.images.pull(repository, tag=tag, auth_config=registry_auth)
        else:
            pulled = client.images.pull(repository, auth_config=registry_auth)
        try:
            return self.__image_summary(client.images.get(image))
        except Exception:
            if isinstance(pulled, list) and pulled:
                pulled = pulled[-1]
            return self.__image_summary(pulled)

    @staticmethod
    def __split_image_reference(image: str) -> tuple[str, str | None]:
        image = str(image or "").strip()
        if not image:
            return "", None
        repository, separator, digest = image.partition("@")
        if separator:
            return image, None
        last_part = repository.rsplit("/", 1)[-1]
        if ":" in last_part:
            repository, tag = repository.rsplit(":", 1)
            return repository, tag
        return repository, None

    @staticmethod
    def __parse_json_lines(output: str) -> list:
        stripped = output.strip()
        if not stripped:
            return []
        if stripped.startswith("["):
            parsed = json.loads(stripped)
            return parsed if isinstance(parsed, list) else [parsed]
        return [json.loads(line) for line in output.splitlines() if line.strip()]

    def __container_exec(self, payload: dict):
        command = payload.get("command") or payload.get("cmd")
        if isinstance(command, str):
            command = command.strip()
        if not command:
            raise ValueError("容器执行命令不能为空")
        result = self.__get_container(payload).exec_run(
            command,
            stdout=True,
            stderr=True,
            tty=self.__coerce_bool(payload.get("tty"), False),
            privileged=self.__coerce_bool(payload.get("privileged"), False),
            user=payload.get("user") or "",
            workdir=payload.get("workdir") or None,
            environment=payload.get("environment") if isinstance(payload.get("environment"), dict) else None,
        )
        output = result.output.decode("utf-8", errors="replace") if isinstance(result.output, bytes) else result.output
        return {"exit_code": result.exit_code, "output": output}

    def __container_create_kwargs(self, payload: dict):
        image = self.__required(payload, "image")
        self.__validate_image_registry(image)
        allowed_keys = {
            "name", "command", "hostname", "user", "detach", "environment", "env",
            "ports", "volumes", "mounts", "network", "working_dir", "entrypoint",
            "labels", "restart_policy", "mem_limit", "memory", "cpu_shares",
            "cpu_limit", "nano_cpus", "gpus", "device_requests", "privileged", "tty",
            "stdin_open", "auto_remove", "cap_drop", "security_opt", "read_only",
            "pids_limit",
        }
        kwargs = {"image": image}
        options = payload.get("options") if isinstance(payload.get("options"), dict) else {}
        merged: dict[str, Any] = {}
        for key in allowed_keys:
            if key in payload:
                merged[key] = payload[key]
            if key in options:
                merged[key] = options[key]
        for key, value in merged.items():
            if value is None:
                continue
            if key == "env":
                kwargs.setdefault("environment", self.__normalize_environment(value))
            elif key == "environment":
                kwargs[key] = self.__normalize_environment(value)
            elif key == "memory":
                kwargs.setdefault("mem_limit", value)
            elif key == "cpu_limit":
                nano_cpus = self.__cpu_limit_to_nano_cpus(value)
                if nano_cpus is not None:
                    kwargs.setdefault("nano_cpus", nano_cpus)
            elif key == "gpus":
                device_requests = self.__device_requests_from_gpus(value)
                if device_requests:
                    kwargs.setdefault("device_requests", device_requests)
            elif key == "mounts":
                volumes = self.__mounts_to_volumes(value)
                if volumes:
                    kwargs["volumes"] = self.__merge_volumes(kwargs.get("volumes"), volumes)
            else:
                kwargs[key] = value
        kwargs.setdefault("detach", True)
        return kwargs

    def __validate_container_safety(self, kwargs: dict) -> None:
        validate_docker_privileged(
            kwargs.get("privileged"),
            allow_privileged=self.__safe_enabled("allow_docker_privileged", False),
        )
        validate_docker_bind_mounts(
            kwargs.get("volumes"),
            allow_host_mounts=self.__safe_enabled("allow_docker_host_mounts", False),
        )

    @staticmethod
    def __normalize_environment(value: Any) -> Any:
        if isinstance(value, list):
            env: dict[str, str] = {}
            for item in value:
                if not isinstance(item, dict):
                    continue
                key = str(item.get("key") or item.get("name") or "").strip()
                if not key:
                    continue
                env[key] = str(item.get("value") or "")
            return env
        return value

    @staticmethod
    def __cpu_limit_to_nano_cpus(value: Any) -> int | None:
        try:
            cpus = float(value)
        except (TypeError, ValueError):
            return None
        if cpus <= 0:
            return None
        return int(cpus * 1_000_000_000)

    @staticmethod
    def __device_requests_from_gpus(value: Any) -> list[Any] | None:
        text = str(value or "").strip()
        if not text:
            return None
        device_ids: list[str] | None = None
        if text.lower() != "all":
            if text.startswith("device="):
                text = text[len("device="):]
            device_ids = [part.strip() for part in text.split(",") if part.strip()]
            if not device_ids:
                return None
        if docker is not None:
            return [docker.types.DeviceRequest(
                device_ids=device_ids,
                capabilities=[["gpu"]],
            )]
        request: dict[str, Any] = {"Capabilities": [["gpu"]]}
        if device_ids is not None:
            request["DeviceIDs"] = device_ids
        return [request]

    @staticmethod
    def __mounts_to_volumes(value: Any) -> dict:
        if not isinstance(value, (list, tuple)):
            return {}
        volumes: dict[str, dict[str, str]] = {}
        for item in value:
            if not isinstance(item, dict):
                continue
            source = item.get("source") or item.get("src") or item.get("host")
            target = item.get("target") or item.get("destination") or item.get("dst")
            if not source or not target:
                continue
            mount_type = str(item.get("type") or "bind").strip().lower()
            if mount_type not in {"bind", "volume"}:
                raise ValueError(f"不支持的Docker挂载类型: {mount_type}")
            volumes[str(source)] = {
                "bind": str(target),
                "mode": str(item.get("mode") or "rw"),
            }
        return volumes

    @staticmethod
    def __merge_volumes(current: Any, extra: dict) -> Any:
        if not current:
            return extra
        if isinstance(current, dict):
            merged = dict(current)
            merged.update(extra)
            return merged
        return current

    def __validate_image_registry(self, image: str) -> None:
        ok, reason = docker_registry_allowed(
            image,
            self.__safe_config().get("docker_allowed_registries"),
            unrestricted=self.__safe_enabled("allow_unrestricted_docker_registries", False),
        )
        if not ok:
            raise SecurityError(reason)

    def __daemon_config_data(self, payload: dict):
        raw = payload.get("daemon_json")
        if raw is None:
            raw = payload.get("content")
        if raw is None and isinstance(payload.get("config"), dict):
            return payload.get("config")
        if isinstance(raw, dict):
            return raw
        if not isinstance(raw, str):
            raise ValueError("daemon配置不能为空")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("daemon配置必须为JSON对象")
        return data

    def __run_service_command(self, command: list[str], label: str):
        if os.name == "nt":
            raise RuntimeError(f"Windows节点暂不支持{label}")
        if not shutil.which(command[0]):
            raise RuntimeError("当前系统未安装systemctl")
        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )
        return {
            "command": command,
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "ok": result.returncode == 0,
        }

    def __get_container(self, payload: dict):
        return self.__docker_client().containers.get(self.__required(payload, "container", "container_id", "id"))

    def __get_network(self, payload: dict):
        return self.__docker_client().networks.get(self.__required(payload, "network", "network_id", "id", "name"))

    def __get_volume(self, payload: dict):
        return self.__docker_client().volumes.get(self.__required(payload, "volume", "volume_name", "name"))

    def __image_summary(self, image):
        return {
            "id": image.id,
            "short_id": image.short_id,
            "tags": image.tags,
            "labels": image.labels,
            "created": image.attrs.get("Created"),
            "size": image.attrs.get("Size"),
            "virtual_size": image.attrs.get("VirtualSize"),
            "architecture": image.attrs.get("Architecture"),
            "os": image.attrs.get("Os"),
        }

    def __container_summary(self, container):
        attrs = container.attrs or {}
        return {
            "id": container.id,
            "short_id": container.short_id,
            "name": container.name,
            "image": attrs.get("Config", {}).get("Image"),
            "status": container.status,
            "labels": container.labels,
            "created": attrs.get("Created"),
            "ports": attrs.get("NetworkSettings", {}).get("Ports"),
            "networks": attrs.get("NetworkSettings", {}).get("Networks"),
        }

    def __network_summary(self, network):
        attrs = network.attrs or {}
        return {
            "id": network.id,
            "short_id": network.short_id,
            "name": network.name,
            "driver": attrs.get("Driver"),
            "scope": attrs.get("Scope"),
            "containers": attrs.get("Containers") or {},
            "labels": attrs.get("Labels") or {},
        }

    def __volume_summary(self, volume):
        attrs = volume.attrs or {}
        return {
            "name": volume.name,
            "driver": attrs.get("Driver"),
            "mountpoint": attrs.get("Mountpoint"),
            "labels": attrs.get("Labels") or {},
            "scope": attrs.get("Scope"),
            "created_at": attrs.get("CreatedAt"),
        }

    async def __send_success(self, source_payload: dict, resource: str, operation: str, data: Any):
        await self.__websocket.websocket_send_json({
            "action": "docker:result",
            "data": {
                "request_id": source_payload.get("request_id"),
                "resource": resource,
                "operation": operation,
                "ok": True,
                "data": self.__json_safe(data),
            }
        })

    async def __send_error(self, source_payload: dict, resource: str, operation: str, message: str):
        await self.__websocket.websocket_send_json({
            "action": "docker:result",
            "data": {
                "request_id": source_payload.get("request_id"),
                "resource": resource,
                "operation": operation,
                "ok": False,
                "error": message,
            }
        })

    def __safe_config(self) -> dict:
        if not self.__safe_config_getter:
            return {}
        try:
            return self.__safe_config_getter() or {}
        except Exception:
            return {}

    def __safe_enabled(self, key: str, default: bool = False) -> bool:
        return bool(self.__safe_config().get(key, default))

    @staticmethod
    def __required(payload: dict, *keys: str) -> Any:
        for key in keys:
            value = payload.get(key)
            if value not in (None, ""):
                return value
        raise ValueError(f"缺少参数: {'/'.join(keys)}")

    @staticmethod
    def __coerce_int(value: Any, default: int, minimum: int | None = None, maximum: int | None = None) -> int:
        try:
            result = int(value)
        except (TypeError, ValueError):
            result = default
        if minimum is not None:
            result = max(minimum, result)
        if maximum is not None:
            result = min(maximum, result)
        return result

    @staticmethod
    def __coerce_bool(value: Any, default: bool = False) -> bool:
        if value is None:
            return default
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return value != 0
        text = str(value).strip().lower()
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off"}:
            return False
        return default

    @staticmethod
    def __dict_or_empty(value: Any) -> dict:
        return value if isinstance(value, dict) else {}

    @staticmethod
    def __json_safe(value: Any):
        try:
            return json.loads(json.dumps(value, default=str))
        except Exception:
            return str(value)

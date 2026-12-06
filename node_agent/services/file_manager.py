"""FileManagerService — 文件管理操作"""
from __future__ import annotations

import os
import shutil
from util.logger import Log
from node_agent.security.paths import safe_join, validate_filename


class FileManagerService:
    def __init__(self, root_dir: str = "/"):
        self._root = root_dir

    async def handle_request(self, payload: dict) -> dict:
        """处理文件管理请求"""
        action = payload.get("action", "")
        path = payload.get("path", "")

        try:
            safe_path = safe_join(self._root, path)
        except ValueError as e:
            return {"success": False, "error": str(e)}

        handlers = {
            "list": self._list,
            "read": self._read,
            "mkdir": self._mkdir,
            "delete": self._delete,
            "rename": self._rename,
            "chmod": self._chmod,
        }
        handler = handlers.get(action)
        if not handler:
            return {"success": False, "error": f"Unknown action: {action}"}
        return await handler(safe_path, payload)

    async def _list(self, path: str, payload: dict) -> dict:
        show_hidden = payload.get("show_hidden", False)
        try:
            entries = []
            for name in os.listdir(path):
                if not show_hidden and name.startswith("."):
                    continue
                full = os.path.join(path, name)
                stat = os.stat(full)
                entries.append({
                    "name": name,
                    "path": os.path.relpath(full, self._root),
                    "type": "dir" if os.path.isdir(full) else "file",
                    "size": stat.st_size,
                    "mode": oct(stat.st_mode)[-3:],
                })
            return {"success": True, "entries": entries}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _read(self, path: str, payload: dict) -> dict:
        max_size = 10 * 1024 * 1024
        try:
            size = os.path.getsize(path)
            if size > max_size:
                return {"success": False, "error": f"File too large: {size} bytes"}
            with open(path, "r", errors="replace") as f:
                content = f.read()
            return {"success": True, "content": content, "size": size}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _mkdir(self, path: str, payload: dict) -> dict:
        try:
            os.makedirs(path, exist_ok=True)
            return {"success": True}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _delete(self, path: str, payload: dict) -> dict:
        recursive = payload.get("recursive", False)
        try:
            if os.path.isdir(path):
                if recursive:
                    shutil.rmtree(path)
                else:
                    os.rmdir(path)
            else:
                os.remove(path)
            return {"success": True}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _rename(self, path: str, payload: dict) -> dict:
        target = payload.get("target_path", "")
        try:
            target_path = safe_join(self._root, target)
            os.rename(path, target_path)
            return {"success": True}
        except Exception as e:
            return {"success": False, "error": str(e)}

    async def _chmod(self, path: str, payload: dict) -> dict:
        mode = payload.get("mode", "")
        try:
            os.chmod(path, int(mode, 8))
            return {"success": True}
        except Exception as e:
            return {"success": False, "error": str(e)}

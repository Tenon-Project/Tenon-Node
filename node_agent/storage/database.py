from __future__ import annotations

import os

from utils.model import ManagedUserRecord, Task, database


def initialize_storage(data_dir: str = "data") -> None:
    """建库并幂等建表。

    ``data_dir`` 只用于确保目录存在；数据库文件路径由 ``utils.model`` 的
    ``SqliteDatabase(os.getcwd()/data/database.db)`` 单一决定，不在此二次
    拼装，避免两处路径漂移。
    """
    os.makedirs(data_dir, exist_ok=True)
    database.create_tables([Task, ManagedUserRecord], safe=True)

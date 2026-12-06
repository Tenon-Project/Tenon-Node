import os.path

from peewee import (
    BigIntegerField,
    BooleanField,
    CharField,
    DoubleField,
    IntegerField,
    Model,
    SqliteDatabase,
    UUIDField,
)
from uuid import uuid4

database = SqliteDatabase(os.path.join(os.getcwd(), "data", 'database.db'))

class Task(Model):
    name = CharField(null=False)
    uuid = CharField(40, primary_key=True, unique=True)
    count = IntegerField(null=False, default=0)
    max_count = IntegerField(null=True, default=0)

    class Meta:
        database = database


class ManagedUserRecord(Model):
    """节点侧受管用户注册表。

    只有本系统创建的账户才会出现在这里；``/etc/passwd`` 中存在但无记录的
    用户属于节点本地用户，只读可见、禁止任何写操作。``username`` 与
    ``(owner_plugin_id, external_key)`` 两条唯一约束共同保证 ``ensure`` 幂等。
    """

    username = CharField(32, unique=True, index=True)
    uid = IntegerField(index=True)
    gid = IntegerField(default=0)
    group_name = CharField(32, default="")
    #: 逗号分隔的受控标签，参与生命周期决策。
    tags = CharField(512, default="")
    owner_plugin_id = CharField(64, null=True, index=True)
    external_key = CharField(160, null=True, index=True)
    kind = CharField(16, default="general")
    home_path = CharField(512, null=True)
    extra_groups = CharField(512, default="")
    shell = CharField(64, default="/usr/sbin/nologin")
    quota_bytes = BigIntegerField(default=0)
    quota_enforced = BooleanField(default=False)
    #: 当前持有的引用去重键（逗号分隔，如 job_id）。``active_refs`` 是它的
    #: 计数镜像；两者一起保证重复 release 不重复递减。
    refs = CharField(1024, default="")
    active_refs = IntegerField(default=0)
    locked = BooleanField(default=False)
    status = CharField(16, default="active", index=True)
    note = CharField(256, default="")
    last_active_at = DoubleField(null=True, index=True)
    created_at = DoubleField(default=0.0)
    created_by = CharField(64, default="")

    class Meta:
        database = database
        table_name = "managed_user"
        # 同一 owner 下的外部标识唯一：重复 ensure 必须命中同一条记录，
        # 否则会在系统里堆出多个同义用户。
        indexes = (
            (("owner_plugin_id", "external_key"), True),
        )


if __name__ == '__main__':
    database.create_tables([Task, ManagedUserRecord])

    task1 = Task.create(name='Task 1', uuid=uuid4())

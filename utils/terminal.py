import paramiko
from utils.logger import logger
from utils.security import DISABLED_SSH_ALGORITHMS, safe_join, safe_data_dir


class Terminal():
    def __init__(self, allow_unknown_host: bool = False):
        self.channel = None
        self.client= paramiko.SSHClient()
        known_hosts = safe_join(safe_data_dir("ssh", create=True), "known_hosts")
        open(known_hosts, "a", encoding="utf-8").close()
        self.client.load_host_keys(str(known_hosts))
        self.client.set_missing_host_key_policy(
            paramiko.AutoAddPolicy() if allow_unknown_host else paramiko.RejectPolicy()
        )
        self.__known_hosts = str(known_hosts)

    def start(self, hostname, port, username, password):
        try:
            self.client.connect(
                hostname,
                port,
                username,
                password,
                disabled_algorithms=DISABLED_SSH_ALGORITHMS,
            )
            self.client.save_host_keys(self.__known_hosts)
            self.channel = self.client.invoke_shell()
            return self.channel
        except Exception as e:
            logger.error(f"SSH连接失败: {e}")
            try:
                self.client.close()
            except Exception:
                pass
            return False


    def terminal_close(self):
        self.client.close()

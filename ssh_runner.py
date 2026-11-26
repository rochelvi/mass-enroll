"""SSH-слой на paramiko.

Пароль передаётся только в connect() и в sudo через stdin канала (sudo -S).
Нигде не попадает в аргументы команд, в лог или в консоль.
"""
from __future__ import annotations

import shlex
import socket
import threading
import time
from pathlib import Path
from typing import Optional, Tuple

import paramiko

SCRIPT_DIR = Path(__file__).resolve().parent
KNOWN_HOSTS = SCRIPT_DIR / "known_hosts"

# сериализует запись в общий known_hosts при параллельных подключениях
_KNOWN_HOSTS_LOCK = threading.Lock()


class AuthError(Exception):
    """Неверные учётные данные (определяется на первом хосте)."""


class HostKeyError(Exception):
    """Ключ хоста не совпал с сохранённым в known_hosts."""


class Unreachable(Exception):
    """Хост недоступен / таймаут / сетевая ошибка."""


class _SaveNewHostKey(paramiko.MissingHostKeyPolicy):
    """Первое подключение: принять ключ и сохранить в свой known_hosts.

    Несовпадение с уже сохранённым ключом paramiko отлавливает сам
    (BadHostKeyException) ещё до вызова этой политики — её мы не трогаем,
    так несовпадение становится ошибкой хоста.
    """

    def missing_host_key(self, client, hostname, key):
        with _KNOWN_HOSTS_LOCK:
            # перечитать актуальный файл, чтобы не затереть ключи других потоков
            if KNOWN_HOSTS.exists():
                client.load_host_keys(str(KNOWN_HOSTS))
            client.get_host_keys().add(hostname, key.get_name(), key)
            KNOWN_HOSTS.parent.mkdir(parents=True, exist_ok=True)
            client.get_host_keys().save(str(KNOWN_HOSTS))


class CommandResult:
    __slots__ = ("command", "rc", "stdout", "stderr", "duration")

    def __init__(self, command: str, rc: int, stdout: str, stderr: str, duration: float):
        self.command = command
        self.rc = rc
        self.stdout = stdout
        self.stderr = stderr
        self.duration = duration

    @property
    def ok(self) -> bool:
        return self.rc == 0


class SSHRunner:
    """Одно SSH-подключение к станции."""

    def __init__(self, host: str, user: str, password: str, *,
                 connect_timeout: int = 15, command_timeout: int = 120,
                 dry_run: bool = False, logger=None):
        self.host = host
        self._user = user
        self._password = password
        self.connect_timeout = connect_timeout
        self.command_timeout = command_timeout
        self.dry_run = dry_run
        self.logger = logger
        self._client: Optional[paramiko.SSHClient] = None

    # --- lifecycle -----------------------------------------------------
    def connect(self) -> None:
        client = paramiko.SSHClient()
        if KNOWN_HOSTS.exists():
            client.load_host_keys(str(KNOWN_HOSTS))
        client.set_missing_host_key_policy(_SaveNewHostKey())
        try:
            client.connect(
                self.host,
                username=self._user,
                password=self._password,
                timeout=self.connect_timeout,
                banner_timeout=self.connect_timeout,
                auth_timeout=self.connect_timeout,
                allow_agent=False,
                look_for_keys=False,
            )
        except paramiko.BadHostKeyException as e:
            raise HostKeyError(f"ключ хоста {self.host} не совпал с known_hosts") from e
        except paramiko.AuthenticationException as e:
            raise AuthError(str(e)) from e
        except (socket.timeout, socket.error, paramiko.SSHException, OSError) as e:
            raise Unreachable(f"{self.host}: {e}") from e
        self._client = client

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *exc):
        self.close()

    # --- exec ----------------------------------------------------------
    def _exec(self, command: str, stdin_data: Optional[str], timeout: int,
              log_label: Optional[str]) -> CommandResult:
        label = log_label if log_label is not None else command
        if self.dry_run:
            if self.logger:
                self.logger.command(label, 0, "", "[dry-run: не выполнялось]", 0.0)
            return CommandResult(label, 0, "", "", 0.0)

        assert self._client is not None, "connect() не вызван"
        t0 = time.monotonic()
        chan = self._client.get_transport().open_session(timeout=timeout)
        chan.settimeout(timeout)
        chan.exec_command(command)
        if stdin_data:
            try:
                chan.sendall(stdin_data)
            except OSError:
                pass
        try:
            chan.shutdown_write()
        except OSError:
            pass

        out_parts, err_parts = [], []
        try:
            while True:
                got = False
                if chan.recv_ready():
                    out_parts.append(chan.recv(65536).decode("utf-8", "replace"))
                    got = True
                if chan.recv_stderr_ready():
                    err_parts.append(chan.recv_stderr(65536).decode("utf-8", "replace"))
                    got = True
                if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                    break
                if not got:
                    time.sleep(0.02)
        except socket.timeout:
            chan.close()
            raise Unreachable(f"{self.host}: таймаут команды")
        rc = chan.recv_exit_status()
        dur = time.monotonic() - t0
        res = CommandResult(label, rc, "".join(out_parts), "".join(err_parts), dur)
        if self.logger:
            self.logger.command(label, rc, res.stdout, res.stderr, dur)
        return res

    def run(self, bash: str, *, timeout: Optional[int] = None) -> CommandResult:
        """Выполнить bash от текущего пользователя (без sudo)."""
        cmd = "bash -c " + shlex.quote(bash)
        return self._exec(cmd, None, timeout or self.command_timeout, bash)

    def sudo(self, bash: str, *, timeout: Optional[int] = None) -> CommandResult:
        """Выполнить bash под root через sudo -S (пароль по stdin)."""
        cmd = "sudo -S -p '' -- bash -c " + shlex.quote(bash)
        return self._exec(cmd, self._password + "\n", timeout or self.command_timeout,
                          f"sudo: {bash}")

    def sudo_as_ctf(self, bash: str, *, timeout: Optional[int] = None) -> CommandResult:
        """Выполнить bash от имени ctf (sudo -u ctf -H), пароль sudo по stdin."""
        cmd = "sudo -S -p '' -u ctf -H -- bash -lc " + shlex.quote(bash)
        return self._exec(cmd, self._password + "\n", timeout or self.command_timeout,
                          f"sudo -u ctf: {bash}")

    # --- helpers -------------------------------------------------------
    def validate_credentials(self) -> None:
        """Проверить, что sudo реально работает с этим паролем.

        AuthError → неверный пароль/учётка (вызывающий останавливает прогон).
        """
        res = self.sudo("id -u")
        if self.dry_run:
            return
        if res.rc != 0 or res.stdout.strip() != "0":
            low = (res.stderr or "").lower()
            if ("incorrect password" in low or "sorry, try again" in low
                    or "authentication failure" in low or "a password is required" in low):
                raise AuthError("sudo отклонил пароль")
            raise AuthError(f"sudo не сработал (rc={res.rc}): {res.stderr.strip()[:200]}")

    def pull_file(self, remote_path: str, local_path: Path) -> bool:
        """Забрать файл со станции на управляющую машину по SFTP."""
        if self.dry_run:
            if self.logger:
                self.logger.note(f"[dry-run] pull {remote_path} -> {local_path}")
            return True
        assert self._client is not None
        local_path.parent.mkdir(parents=True, exist_ok=True)
        sftp = self._client.open_sftp()
        try:
            sftp.get(remote_path, str(local_path))
            return True
        except FileNotFoundError:
            return False
        finally:
            sftp.close()

    def reboot_and_wait(self, *, down_grace: int = 8, up_timeout: int = 300) -> None:
        """Перезагрузить станцию и дождаться возврата SSH."""
        if self.dry_run:
            if self.logger:
                self.logger.note("[dry-run] reboot + ожидание возврата SSH")
            return
        # 'sleep 1' в фоне, чтобы sudo успел вернуть управление до reboot.
        self.sudo("(sleep 1 && reboot) >/dev/null 2>&1 &", timeout=20)
        self.close()
        time.sleep(down_grace)
        deadline = time.monotonic() + up_timeout
        last = None
        while time.monotonic() < deadline:
            try:
                self.connect()
                # контрольная команда
                r = self.run("echo up", timeout=10)
                if r.ok and "up" in r.stdout:
                    if self.logger:
                        self.logger.note("станция вернулась после перезагрузки")
                    return
            except (Unreachable, HostKeyError) as e:
                last = e
                self.close()
                time.sleep(5)
            except AuthError:
                raise
        raise Unreachable(f"{self.host}: не поднялся после перезагрузки за {up_timeout}s ({last})")

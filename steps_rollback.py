"""Шаги rollback: возврат сохранённого состояния. Идемпотентно.

Два режима:
- по умолчанию (ТЗ): пользователь ctf удаляется вместе с домашним каталогом,
  ВМ и ярлыком; золотой шаблон и файл состояния тоже удаляются;
- --keep-user: ctf не удаляется, а «выключается» — ВМ откатывается к снапшоту
  ctf-clean, домашняя папка заменяется золотым шаблоном, вход блокируется.
  Следующий apply включает пользователя обратно без повторной загрузки образа.

В обоих режимах трогается только ctf, созданный apply (флаг в бэкапе),
и снимается блокировка bridged.
"""
from __future__ import annotations

import json
import shlex

from ssh_runner import SSHRunner
from steps_apply import (STATE_FILE, MODPROBE_FILE, GOLDEN_ROOT, StepFailed,
                         reset_ctf_to_golden)


def _read_backup(r: SSHRunner) -> dict:
    res = r.sudo(f"cat {shlex.quote(STATE_FILE)} 2>/dev/null || echo '{{}}'")
    try:
        return json.loads(res.stdout.strip() or "{}")
    except json.JSONDecodeError:
        return {}


def _restore_bridged(r: SSHRunner) -> None:
    script = f"""
set -o pipefail
rm -f {shlex.quote(MODPROBE_FILE)}
# вернуть модуль (как было до apply — он загружался сервисом VirtualBox)
modprobe vboxnetflt 2>/dev/null || true
lsmod | grep -q '^vboxnetflt' && echo LOADED || echo NOT_LOADED
"""
    res = r.sudo(script, timeout=60)
    if not r.dry_run:
        r.logger.note(f"bridged восстановлен: блокировка снята, модуль {res.stdout.strip()}")


def _delete_user(r: SSHRunner) -> None:
    remove = f"""
set -o pipefail
if id ctf >/dev/null 2>&1; then
  for v in $(sudo -u ctf -H VBoxManage list runningvms 2>/dev/null | sed -E 's/.*\\{{(.*)\\}}/\\1/'); do
    sudo -u ctf -H VBoxManage controlvm "$v" poweroff 2>/dev/null || true
  done
  loginctl terminate-user ctf 2>/dev/null || true
  pkill -KILL -u ctf 2>/dev/null || true
  sleep 1
  deluser --remove-home ctf 2>/dev/null || userdel -r ctf 2>/dev/null || true
fi
# эталон больше не нужен — пользователя нет
rm -rf {shlex.quote(GOLDEN_ROOT)}
if id ctf >/dev/null 2>&1; then echo STILL_EXISTS; else echo REMOVED; fi
"""
    res = r.sudo(remove, timeout=300)
    if not r.dry_run and "REMOVED" not in res.stdout:
        raise StepFailed("rollback", f"не удалось удалить пользователя ctf: {res.stdout.strip()[:200]}")
    r.logger.note("пользователь ctf удалён вместе с домашним каталогом, ВМ, ярлыком и золотым шаблоном")


def _disable_user(r: SSHRunner) -> None:
    """Запретить любой вход ctf: блок пароля + истёкший аккаунт + nologin."""
    script = """
set -o pipefail
usermod -L ctf
chage -E 0 ctf
usermod -s /usr/sbin/nologin ctf
pkill -KILL -u ctf >/dev/null 2>&1 || true
echo "STATUS=$(passwd -S ctf | awk '{print $2}')"
echo "EXPIRE=$(getent shadow ctf | cut -d: -f8)"
echo "SHELL=$(getent passwd ctf | cut -d: -f7)"
"""
    res = r.sudo(script)
    if r.dry_run:
        return
    vals = dict(l.split("=", 1) for l in res.stdout.splitlines() if "=" in l)
    ok = (vals.get("STATUS") == "L" and vals.get("EXPIRE") == "0"
          and vals.get("SHELL", "").endswith("nologin"))
    if not ok:
        raise StepFailed("rollback", f"не удалось заблокировать вход ctf: {vals}")
    r.logger.note("вход ctf заблокирован (пароль L, аккаунт истёк, shell nologin)")


def rollback_host(r: SSHRunner, *, keep_user: bool = False, vm_name: str = "ctf-kali") -> None:
    backup = _read_backup(r) if not r.dry_run else {"ctf_created_by_apply": True}
    created = bool(backup.get("ctf_created_by_apply"))

    # 1) bridged обратно
    _restore_bridged(r)

    # 2) пользователь ctf
    if not created:
        r.logger.note("пользователь ctf не трогается: в бэкапе не отмечен как созданный apply")
    elif keep_user:
        try:
            reset_ctf_to_golden(r, vm_name, step="rollback")
        except StepFailed:
            # ВМ не очистилась — вход всё равно закрыть, потом сообщить об ошибке
            _disable_user(r)
            raise
        _disable_user(r)
    else:
        _delete_user(r)

    # 3) файл состояния: при --keep-user он нужен следующему apply (флаг ctf_created_by_apply)
    if keep_user:
        r.logger.note("rollback --keep-user завершён; файл состояния сохранён для следующего apply")
    else:
        r.sudo(f"rm -f {shlex.quote(STATE_FILE)}")
        r.logger.note("rollback завершён, файл состояния удалён")

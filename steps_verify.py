"""Шаги verify: проверяют действие настроек, ничего не меняя.

Каждая проверка -> (name, PASS/FAIL, фактическое значение).
"""
from __future__ import annotations

import shlex
from typing import List, Tuple

from ssh_runner import SSHRunner
from steps_apply import MODPROBE_FILE, MODPROBE_LINE, DESKTOP_FILE

CheckResult = Tuple[str, bool, str]


def verify_host(r: SSHRunner, vm_name: str, expect_vm: bool) -> List[CheckResult]:
    results: List[CheckResult] = []

    # 1) bridged-драйвер отключён на всех адаптерах (модуль не загружен + блок)
    m = r.sudo(
        f"loaded=$(lsmod | grep -c '^vboxnetflt'); "
        f"blocked=no; grep -qxF {shlex.quote(MODPROBE_LINE)} {shlex.quote(MODPROBE_FILE)} 2>/dev/null && blocked=yes; "
        f"echo \"loaded=$loaded blocked=$blocked\"")
    val = m.stdout.strip()
    ok = ("loaded=0" in val) and ("blocked=yes" in val)
    results.append(("bridged_driver_off", ok, val or "(нет данных)"))

    if not expect_vm:
        results.append(("ctf_user_exists_no_sudo", *_check_ctf(r)))
        results.append(("vm_registered", False, "ВМ не проверяется: не заданы --image-url/--image-sha256"))
        return results

    vm = shlex.quote(vm_name)

    # 2) ВМ зарегистрирована у ctf, ровно один адаптер, NAT
    info = r.sudo_as_ctf(
        f"if VBoxManage list vms | grep -q '\"{vm_name}\"'; then "
        f"VBoxManage showvminfo {vm} --machinereadable | grep -E '^nic[0-9]='; "
        f"else echo NO_VM; fi")
    out = info.stdout.strip()
    if "NO_VM" in out or not out:
        results.append(("vm_registered_nat", False, "ВМ не зарегистрирована у ctf"))
    else:
        nics = {l.split("=")[0]: l.split("=", 1)[1].strip().strip('"')
                for l in out.splitlines() if "=" in l}
        nic1 = nics.get("nic1", "").lower()
        others = [n for n in ("nic2", "nic3", "nic4") if nics.get(n, "none").lower() not in ("none", "")]
        ok = (nic1 == "nat") and not others
        results.append(("vm_registered_nat", ok,
                        f"nic1={nic1 or '?'}, лишние={others or 'нет'}"))

    # 3) ctf существует, не в sudo
    results.append(("ctf_user_exists_no_sudo", *_check_ctf(r)))

    # 4) GUI/Fullscreen true
    fs = r.sudo_as_ctf(f"VBoxManage getextradata {vm} GUI/Fullscreen 2>/dev/null || echo none")
    fsval = fs.stdout.strip()
    results.append(("vm_fullscreen", "true" in fsval.lower(), fsval or "(пусто)"))

    # 5) ярлык есть, исполняемый, владелец ctf
    sc = r.sudo_as_ctf(
        f"if [ -e {shlex.quote(DESKTOP_FILE)} ]; then "
        f"stat -c 'owner=%U exec=%A' {shlex.quote(DESKTOP_FILE)}; else echo MISSING; fi")
    scval = sc.stdout.strip()
    ok = ("owner=ctf" in scval) and ("x" in scval.split("exec=")[-1] if "exec=" in scval else False)
    results.append(("desktop_shortcut", ok, scval))

    return results


def _check_ctf(r: SSHRunner) -> Tuple[bool, str]:
    g = r.sudo(
        "if id ctf >/dev/null 2>&1; then "
        "echo \"GROUPS=$(id -nG ctf)\"; "
        "echo \"STATUS=$(passwd -S ctf | awk '{print $2}')\"; "
        "echo \"EXPIRE=$(getent shadow ctf | cut -d: -f8)\"; "
        "else echo NO_CTF; fi")
    out = g.stdout.strip()
    if "NO_CTF" in out or not out:
        return False, "пользователь ctf отсутствует"
    vals = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    groups = set(vals.get("GROUPS", "").split())
    bad = groups & {"sudo", "admin", "wheel", "root"}
    locked = vals.get("STATUS") != "P" or vals.get("EXPIRE", "") != ""
    ok = not bad and not locked
    actual = f"группы: {vals.get('GROUPS', '')}"
    if bad:
        actual += f"; НАРУШЕНИЕ: {sorted(bad)}"
    if locked:
        actual += f"; ВХОД ЗАБЛОКИРОВАН (passwd={vals.get('STATUS')}, expire={vals.get('EXPIRE')!r})"
    return ok, actual

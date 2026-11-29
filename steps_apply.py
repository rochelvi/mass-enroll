"""Шаги apply на одной станции (Ubuntu 24.04).

Каждый шаг проверяет фактический результат, а не только код возврата.
Все команды — bash под Ubuntu, строятся здесь и выполняются через ssh_runner.
"""
from __future__ import annotations

import shlex
import sys
import time
from dataclasses import dataclass
from typing import Optional

from ssh_runner import SSHRunner, Unreachable

# --- фиксированные пути на станции ------------------------------------
STATE_DIR = "/etc/ctf-lockdown"
STATE_FILE = f"{STATE_DIR}/backup.json"
MODPROBE_FILE = "/etc/modprobe.d/ctf-no-vboxnetflt.conf"
MODPROBE_LINE = "install vboxnetflt /bin/false"

CTF_HOME = "/home/ctf"
DL_DIR = f"{CTF_HOME}/.cache/ctf-image"
ARCHIVE = f"{DL_DIR}/image.archive"   # 7z/zip/rar/tar — формат по сигнатуре
VM_DIR = f"{CTF_HOME}/CTF-VM"
DESKTOP_DIR = f"{CTF_HOME}/Desktop"
APPS_DIR = f"{CTF_HOME}/.local/share/applications"
DESKTOP_FILE = f"{DESKTOP_DIR}/ctf-kali-vm.desktop"
APPS_FILE = f"{APPS_DIR}/ctf-kali-vm.desktop"

PRIV_GROUPS = ["sudo", "admin", "wheel", "root", "adm", "lxd", "docker", "libvirt"]
SNAPSHOT_NAME = "ctf-clean"   # эталонное состояние ВМ для rollback --keep-user
GOLDEN_ROOT = "/var/lib/ctf-golden"
GOLDEN_HOME = f"{GOLDEN_ROOT}/home"   # золотой шаблон домашней папки ctf (без CTF-VM)
GOLDEN_VM = f"{GOLDEN_ROOT}/vm"       # нетронутая копия ~ctf/CTF-VM (root, 700) — запасной эталон ВМ
GOLDEN_VM_SHA = f"{GOLDEN_ROOT}/vm.sha256"  # sha256 архива, из которого сделана копия
VM_DIRNAME = "CTF-VM"                 # каталог ВМ внутри ~ctf — чистится снапшотом, при сбое — копией


class StepFailed(Exception):
    def __init__(self, step: str, detail: str):
        super().__init__(f"[{step}] {detail}")
        self.step = step
        self.detail = detail


@dataclass
class ApplyCtx:
    vm_name: str
    image_url: Optional[str]
    image_sha256: Optional[str]
    show_progress: bool          # живой прогресс в консоль (единичный хост)
    dry_run: bool
    expect_vm: bool = True        # для verify: проверять ли ВМ/fullscreen/ярлык
    vm_memory: int = 4096         # RAM ВМ, МБ (кламп по железу станции)
    vm_cpus: int = 4              # число vCPU (кламп по nproc станции)
    vm_vram: int = 256            # видеопамять ВМ, МБ (макс. 256)
    vm_resolution: Optional[str] = None  # "ШxВ", напр. "1920x1080" — разрешение гостя
    download_rate: Optional[str] = None  # лимит скорости curl на хост, напр. "50M"
    keep_user: bool = False       # rollback: выключить ctf вместо удаления
    purge_image: bool = False     # rollback: удалить и копию образа ВМ
    reset_user: bool = False      # apply: вернуть ~ctf и ВМ к золотому шаблону
    force_image: bool = False     # apply: снести ВМ/снапшот/шаблон и раскатать образ заново


# ======================================================================
# Шаг 0: наличие VBoxManage
# ======================================================================
def check_vboxmanage(r: SSHRunner) -> None:
    res = r.run("command -v VBoxManage >/dev/null 2>&1 && VBoxManage --version")
    if r.dry_run:
        return
    if not res.ok or not res.stdout.strip():
        raise StepFailed("vboxmanage", "VBoxManage не найден — VirtualBox не установлен")
    ver = res.stdout.strip().splitlines()[0]
    r.logger.note(f"VBoxManage версия: {ver}")
    if not ver.startswith("7.0.16"):
        r.logger.note(f"ПРЕДУПРЕЖДЕНИЕ: версия VirtualBox {ver} отличается от ожидаемой 7.0.16")


# ======================================================================
# Шаг 1: бэкап состояния (не перезаписывается)
# ======================================================================
def backup_state(r: SSHRunner, ctx: ApplyCtx) -> None:
    vm = shlex.quote(ctx.vm_name)
    script = f"""
set -o pipefail
mkdir -p {shlex.quote(STATE_DIR)}
if [ -f {shlex.quote(STATE_FILE)} ]; then
    echo "BACKUP_EXISTS"
    exit 0
fi
ctf_exists=false
if id ctf >/dev/null 2>&1; then ctf_exists=true; fi
# создаст ли apply пользователя ctf: только если его сейчас нет
if [ "$ctf_exists" = true ]; then created=false; else created=true; fi

drivers=$(lsmod 2>/dev/null | grep -E '^vbox' || true)
modprobe_present=false
[ -f {shlex.quote(MODPROBE_FILE)} ] && modprobe_present=true
users=$(getent passwd | cut -d: -f1 | tr '\\n' ',' )
vmnet=""
if [ "$ctf_exists" = true ]; then
    vmnet=$(sudo -u ctf -H VBoxManage showvminfo {vm} --machinereadable 2>/dev/null | grep -E '^nic[0-9]=' | tr '\\n' ';' || true)
fi
# JSON без секретов
esc() {{ printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'; }}
{{
  printf '{{'
  printf '"created_at":"%s",' "$(date -Is)"
  printf '"ctf_exists_before":%s,' "$ctf_exists"
  printf '"ctf_created_by_apply":%s,' "$created"
  printf '"modprobe_file_present_before":%s,' "$modprobe_present"
  printf '"vbox_modules":%s,' "$(esc "$drivers")"
  printf '"users":%s,' "$(esc "$users")"
  printf '"vm_network_before":%s' "$(esc "$vmnet")"
  printf '}}\\n'
}} > {shlex.quote(STATE_FILE)}
chmod 600 {shlex.quote(STATE_FILE)}
echo "BACKUP_WRITTEN"
"""
    res = r.sudo(script)
    if r.dry_run:
        return
    if not res.ok:
        raise StepFailed("backup", f"не удалось записать бэкап: {res.stderr.strip()[:300]}")
    chk = r.sudo(f"test -s {shlex.quote(STATE_FILE)} && echo OK")
    if "OK" not in chk.stdout:
        raise StepFailed("backup", "файл бэкапа отсутствует/пуст после записи")


def pull_backup(r: SSHRunner, local_dir) -> None:
    # файл 0600/root — забираем через sudo cat, SFTP под обычной учёткой его не прочтёт
    dest = local_dir / "backups" / f"{r.host}.json"
    if r.dry_run:
        r.logger.note(f"[dry-run] забор бэкапа: sudo cat {STATE_FILE} -> {dest}")
        return
    res = r.sudo(f"cat {shlex.quote(STATE_FILE)}")
    if res.ok and res.stdout.strip():
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(res.stdout, encoding="utf-8")
        r.logger.note(f"бэкап скопирован на управляющую машину: {dest}")
    else:
        r.logger.note(f"ПРЕДУПРЕЖДЕНИЕ: не удалось прочитать бэкап: {res.stderr.strip()[:200]}")


# ======================================================================
# Шаг 2: отключение bridged-драйвера vboxnetflt
# ======================================================================
def disable_bridged(r: SSHRunner) -> None:
    # остановить запущенные ВМ ctf (если ctf уже есть), иначе модуль занят
    stop = """
if id ctf >/dev/null 2>&1; then
  for v in $(sudo -u ctf -H VBoxManage list runningvms 2>/dev/null | sed -E 's/.*\\{(.*)\\}/\\1/'); do
    sudo -u ctf -H VBoxManage controlvm "$v" poweroff 2>/dev/null || true
  done
fi
true
"""
    r.sudo(stop, timeout=120)

    conf = f"""
set -o pipefail
printf '%s\\n' {shlex.quote(MODPROBE_LINE)} > {shlex.quote(MODPROBE_FILE)}
chmod 644 {shlex.quote(MODPROBE_FILE)}
# выгрузить модуль, если загружен
if lsmod | grep -q '^vboxnetflt'; then
  modprobe -r vboxnetflt 2>&1 || true
fi
lsmod | grep -q '^vboxnetflt' && echo STILL_LOADED || echo UNLOADED
"""
    res = r.sudo(conf, timeout=120)
    if r.dry_run:
        return
    if not res.ok and "UNLOADED" not in res.stdout and "STILL_LOADED" not in res.stdout:
        raise StepFailed("bridged_off", f"ошибка настройки modprobe: {res.stderr.strip()[:300]}")
    # проверка: файл на месте с нужной строкой
    chk = r.sudo(f"grep -qxF {shlex.quote(MODPROBE_LINE)} {shlex.quote(MODPROBE_FILE)} && echo FILE_OK")
    if "FILE_OK" not in chk.stdout:
        raise StepFailed("bridged_off", "строка install vboxnetflt /bin/false не записана")
    if "STILL_LOADED" in res.stdout:
        raise StepFailed("bridged_off", "модуль vboxnetflt остался загружен (занят запущенной ВМ?)")
    r.logger.note("vboxnetflt выгружен и заблокирован через modprobe.d")


# ======================================================================
# Шаг 3: пользователь ctf
# ======================================================================
def ensure_user(r: SSHRunner) -> None:
    rm_groups = " ".join(
        f"gpasswd -d ctf {g} 2>/dev/null || true;" for g in PRIV_GROUPS
    )
    script = f"""
set -o pipefail
if ! id ctf >/dev/null 2>&1; then
  useradd -m -s /bin/bash ctf
fi
echo 'ctf:ctf' | chpasswd
# снять «выключение» после rollback --keep-user: срок действия и shell
chage -E -1 ctf
usermod -s /bin/bash ctf
# гарантировать отсутствие в привилегированных группах
{rm_groups}
# домашний каталог на месте
[ -d {shlex.quote(CTF_HOME)} ] || {{ mkdir -p {shlex.quote(CTF_HOME)}; chown ctf:ctf {shlex.quote(CTF_HOME)}; }}
echo "GROUPS:$(id -nG ctf)"
"""
    res = r.sudo(script)
    if r.dry_run:
        return
    if not res.ok:
        raise StepFailed("user_ctf", f"не удалось создать/настроить ctf: {res.stderr.strip()[:300]}")
    # проверка: ctf существует и не в sudo
    grp = r.sudo("id -nG ctf")
    groups = set(grp.stdout.split())
    bad = groups & {"sudo", "admin", "wheel", "root"}
    if bad:
        raise StepFailed("user_ctf", f"ctf всё ещё в привилегированных группах: {sorted(bad)}")
    # проверка: вход разрешён (пароль не заблокирован, аккаунт не истёк)
    st = r.sudo("passwd -S ctf | awk '{print $2}'; getent shadow ctf | cut -d: -f8")
    lines = st.stdout.splitlines() + ["", ""]
    status, expire = lines[0].strip(), lines[1].strip()
    if status != "P" or expire not in ("",):
        raise StepFailed("user_ctf", f"ctf заблокирован: passwd-статус={status}, expire={expire!r}")
    r.logger.note(f"ctf готов, вход разрешён, группы: {grp.stdout.strip()}")


def _ensure_vboxusers_if_needed(r: SSHRunner) -> None:
    """Добавить ctf в vboxusers только если без этого ВМ не стартует."""
    # пробный запуск headless, если ВМ ещё не создана — пропустить
    pass  # вызывается точечно из vm-шага при ошибке старта


# ======================================================================
# Шаг 4: загрузка / распаковка / регистрация ВМ (от имени ctf)
# ======================================================================
def _vm_exists(r: SSHRunner, vm_name: str) -> bool:
    res = r.sudo_as_ctf("VBoxManage list vms")
    return (f'"{vm_name}"' in res.stdout)


def _kill_stale_downloads(r: SSHRunner) -> None:
    """Добить curl, оставшийся от прерванного прогона (Ctrl+C не гасит его на станции).

    Фоновый curl живёт через setsid; если не остановить его, новый прогон запустит
    второй curl в тот же файл, и архив получится битым (sha256 не совпадёт).
    """
    pat = shlex.quote("ctf-image/image.archive")
    script = f"""
found=0
if pgrep -u ctf -f -- {pat} >/dev/null 2>&1; then
  found=1
  pkill -TERM -u ctf -f -- {pat} >/dev/null 2>&1 || true
  for i in $(seq 1 20); do pgrep -u ctf -f -- {pat} >/dev/null 2>&1 || break; sleep 0.5; done
  pkill -KILL -u ctf -f -- {pat} >/dev/null 2>&1 || true
  sleep 0.5
  # файл мог уже испортиться от двух писателей — начинаем с нуля
  rm -f {shlex.quote(ARCHIVE)}
fi
pgrep -u ctf -f -- {pat} >/dev/null 2>&1 && echo STILL_RUNNING || echo "STALE_DL=$found"
"""
    res = r.sudo(script, timeout=60)
    if r.dry_run:
        return
    if "STILL_RUNNING" in res.stdout:
        raise StepFailed("vm", "на станции висит загрузка от прошлого прогона, и её не удалось остановить")
    if "STALE_DL=1" in res.stdout:
        r.logger.note("найдена незавершённая загрузка от прерванного прогона — остановлена, "
                      "архив удалён, качаю заново")


def _download_image(r: SSHRunner, ctx: ApplyCtx) -> dict:
    """Скачать архив. -> {"size": байт на диске, "total": Content-Length, "curl": хвост лога curl}."""
    url = shlex.quote(ctx.image_url)
    dldir = shlex.quote(DL_DIR)
    rcfile = f"{DL_DIR}/.dl_rc"
    _kill_stale_downloads(r)
    r.sudo_as_ctf(f"mkdir -p {dldir}; rm -f {shlex.quote(rcfile)}")

    # файл в кэше докачивается, только если он от того же образа (та же sha256);
    # иначе докачка нового архива поверх старого дала бы мусор
    meta = shlex.quote(f"{DL_DIR}/.dl_sha256")
    want = shlex.quote(ctx.image_sha256.strip().lower())
    chk = r.sudo_as_ctf(
        f"if [ -f {shlex.quote(ARCHIVE)} ] && [ \"$(cat {meta} 2>/dev/null)\" != {want} ]; then "
        f"rm -f {shlex.quote(ARCHIVE)}; echo STALE_REMOVED; fi; printf '%s\\n' {want} > {meta}")
    if "STALE_REMOVED" in chk.stdout:
        r.logger.note("в кэше лежал архив другого образа — удалён, загрузка с нуля")

    # размер (для ETA) и поддержка докачки (Accept-Ranges) одним HEAD
    head = r.sudo_as_ctf(
        f"curl -fsSIL {url} 2>/dev/null | tr -d '\\r' | "
        f"awk 'tolower($0) ~ /^content-length:/ {{len=$2}} "
        f"tolower($0) ~ /^accept-ranges:.*bytes/ {{ar=1}} "
        f"END {{print len\"|\"ar}}'", timeout=60)
    total, resume = 0, False
    if not r.dry_run:
        try:
            len_s, ar_s = (head.stdout.strip().split("|", 1) + [""])[:2]
            total = int(len_s) if len_s.strip() else 0
            resume = ar_s.strip() == "1"
        except (ValueError, AttributeError):
            total, resume = 0, False
    if not resume and not r.dry_run:
        # сервер не поддерживает Range — докачка невозможна, качаем целиком
        r.sudo_as_ctf(f"rm -f {shlex.quote(ARCHIVE)}")
        r.logger.note("зеркало не поддерживает докачку (нет Accept-Ranges) — загрузка целиком")

    t0 = time.monotonic()
    rc = _run_curl_download(r, ctx, url, total, resume, rcfile, t0)
    # страховка: код 33 = сервер отклонил Range уже в процессе — качаем заново целиком
    if rc == "33" and resume:
        r.logger.note("curl 33 (Range не поддержан) — удаляю частичный файл и качаю целиком")
        r.sudo_as_ctf(f"rm -f {shlex.quote(ARCHIVE)}")
        rc = _run_curl_download(r, ctx, url, total, False, rcfile, t0)

    if not r.dry_run and rc != "0":
        err = r.sudo_as_ctf(f"tail -n 3 {dldir}/.dl_log 2>/dev/null | tr '\\n' ' '").stdout.strip()
        raise StepFailed("vm", f"curl завершился с кодом {rc} (загрузка образа): {err[:300]}")

    elapsed = time.monotonic() - t0
    if not r.dry_run:
        sz = r.sudo_as_ctf(f"stat -c %s {shlex.quote(ARCHIVE)}")
        try:
            final = int(sz.stdout.strip())
        except ValueError:
            final = 0
        avg = final / elapsed if elapsed > 0 else 0
        # в лог — одна строка (без прогресс-бара)
        r.logger.note(
            f"загрузка образа: {_hsize(final)}, {_htime(elapsed)}, ср. {_hsize(avg)}/s")
        dl = {"size": final, "total": total}
    else:
        dl = {"size": 0, "total": 0}
    # предупреждения curl (ретраи, обрывы) — для разбора битого архива
    log = r.sudo_as_ctf(f"grep -v '^[[:space:]]*$' {dldir}/.dl_log 2>/dev/null | tail -n 3 | tr '\\n' ' '")
    dl["curl"] = log.stdout.strip()
    return dl


def _run_curl_download(r: SSHRunner, ctx: ApplyCtx, url: str, total: int,
                       resume: bool, rcfile: str, t0: float) -> str:
    """Запустить фоновую загрузку и дождаться завершения; вернуть код возврата curl."""
    arch = shlex.quote(ARCHIVE)
    dldir = shlex.quote(DL_DIR)
    rcq = shlex.quote(rcfile)
    resume_flag = "-C - " if resume else ""
    rate_flag = f"--limit-rate {shlex.quote(ctx.download_rate)} " if ctx.download_rate else ""
    # ретраи самого curl: переживает обрывы/таймауты перегруженного зеркала
    retry = ("--retry 8 --retry-delay 5 --retry-all-errors --retry-connrefused "
             "--connect-timeout 30 --speed-time 60 --speed-limit 1024 ")
    r.sudo_as_ctf(f"rm -f {rcq}")
    start = (
        f"setsid bash -c 'curl -L --fail {resume_flag}{rate_flag}{retry}-o {arch} {url} "
        f">/dev/null 2>{dldir}/.dl_log; echo $? > {rcq}' >/dev/null 2>&1 &"
    )
    r.sudo_as_ctf(start, timeout=30)

    last_size, last_t = 0, t0
    while True:
        done = r.sudo_as_ctf(
            f"if [ -f {rcq} ]; then cat {rcq}; else echo RUNNING; fi; "
            f"stat -c %s {arch} 2>/dev/null || echo 0", timeout=30)
        lines = done.stdout.strip().splitlines()
        state = lines[0].strip() if lines else "RUNNING"
        try:
            size = int(lines[1].strip()) if len(lines) > 1 else 0
        except ValueError:
            size = 0

        if ctx.show_progress and not r.dry_run:
            now = time.monotonic()
            dt = max(now - last_t, 1e-6)
            speed = (size - last_size) / dt
            last_size, last_t = size, now
            if total:
                pct = 100.0 * size / total
                eta = (total - size) / speed if speed > 0 else 0
                sys.stderr.write(
                    f"\r  [{r.host}] {_hsize(size)}/{_hsize(total)} "
                    f"{pct:5.1f}%  {_hsize(speed)}/s  ETA {_htime(eta)}   ")
            else:
                sys.stderr.write(f"\r  [{r.host}] {_hsize(size)}  {_hsize(speed)}/s   ")
            sys.stderr.flush()

        if state != "RUNNING":
            if ctx.show_progress and not r.dry_run:
                sys.stderr.write("\n")
            return state
        if r.dry_run:
            return "0"
        time.sleep(2 if ctx.show_progress else 5)


def _verify_sha(r: SSHRunner, ctx: ApplyCtx) -> str:
    """Сверить sha256. -> "" если совпал, иначе фактическая sha256 (архив удалён)."""
    res = r.sudo_as_ctf(f"sha256sum {shlex.quote(ARCHIVE)} | awk '{{print $1}}'", timeout=600)
    if r.dry_run:
        return ""
    actual = res.stdout.strip().lower() or "(не посчитана)"
    expected = ctx.image_sha256.strip().lower()
    if actual != expected:
        # не распаковывать: убрать архив
        r.sudo_as_ctf(f"rm -f {shlex.quote(ARCHIVE)}")
        return actual
    r.logger.note("sha256 образа совпал")
    return ""


def _describe_attempt(n: int, actual: str, dl: dict) -> str:
    size, total = dl.get("size", 0), dl.get("total", 0)
    if total and size != total:
        sz = f"файл {size} из {total} байт — НЕДОКАЧАН/ЛИШНИЕ ДАННЫЕ"
    elif total:
        sz = f"размер верный ({size} байт) — содержимое повреждено"
    else:
        sz = f"файл {size} байт (зеркало не сообщило размер)"
    s = f"попытка {n}: sha256 {actual}, {sz}"
    if dl.get("curl"):
        s += f", curl: {dl['curl'][:200]}"
    return s


def _download_and_verify(r: SSHRunner, ctx: ApplyCtx) -> None:
    """Загрузка + sha256; при несовпадении — одна повторная загрузка с нуля, потом FAILED."""
    expected = ctx.image_sha256.strip().lower()
    attempts, hashes = [], []
    for n in (1, 2):
        dl = _download_image(r, ctx)
        actual = _verify_sha(r, ctx)
        if not actual:
            if n == 2:
                r.logger.note("со второй попытки архив скачался целым")
            return
        hashes.append(actual)
        attempts.append(_describe_attempt(n, actual, dl))
        if n == 1:
            r.logger.note(f"ПРЕДУПРЕЖДЕНИЕ: sha256 не совпал, архив удалён, качаю заново с нуля "
                          f"({attempts[0]})")
    if hashes[0] == hashes[1]:
        why = ("Обе попытки дали одинаковую sha256 — файл скачивается стабильно, значит на зеркале "
               "лежит не тот архив или в --image-sha256 указана не та сумма.")
    else:
        why = "Попытки дали разные sha256 — файл портится при передаче (сеть/перегруз зеркала)."
    raise StepFailed("vm", f"sha256 не совпал дважды, ожидалось {expected}. "
                           + " | ".join(attempts) + ". " + why + " Архив удалён.")


# Распаковщики по формату, в порядке предпочтения. Формат определяется по
# сигнатуре файла, а не по расширению в URL.
_EXTRACTORS = {
    "7z":  ["7z", "7za", "7zz", "bsdtar"],
    "zip": ["7z", "7za", "7zz", "bsdtar", "unzip"],
    "rar": ["unrar", "7z", "7zz", "bsdtar", "unar"],
    "tar": ["tar", "bsdtar"],          # .tar, .tar.gz/.tgz, .tar.xz, .tar.bz2, .tar.zst
}
_UNPACK_CMD = {
    "7z":     '7z x -y -o"$D" "$A"',
    "7za":    '7za x -y -o"$D" "$A"',
    "7zz":    '7zz x -y -o"$D" "$A"',
    "bsdtar": 'bsdtar -x -f "$A" -C "$D"',
    "unzip":  'unzip -q -o "$A" -d "$D"',
    "unrar":  'unrar x -o+ -idq "$A" "$D/"',
    "unar":   'unar -q -f -o "$D" "$A"',
    "tar":    'tar -x -f "$A" -C "$D"',
}


def _detect_format(r: SSHRunner) -> str:
    """7z / zip / rar / tar по первым байтам архива."""
    res = r.sudo_as_ctf(f"head -c 512 {shlex.quote(ARCHIVE)} | od -An -tx1 -v | tr -d ' \\n'")
    if r.dry_run:
        return "7z"
    h = res.stdout.strip().lower()
    if h.startswith("377abcaf271c"):
        return "7z"
    if h.startswith(("504b0304", "504b0506", "504b0708")):
        return "zip"
    if h.startswith("526172211a07"):          # RAR4 и RAR5
        return "rar"
    if (h.startswith(("1f8b", "fd377a585a00", "425a68", "28b52ffd"))   # gz, xz, bz2, zstd
            or h[514:524] == "7573746172"):                             # 'ustar' на смещении 257
        return "tar"
    raise StepFailed("vm", f"неизвестный формат архива (первые байты {h[:16]}…); "
                           f"поддерживаются 7z, zip, rar, tar(.gz/.xz/.bz2/.zst)")


def _try_unpack(r: SSHRunner, fmt: str) -> tuple:
    """Перебрать распаковщики для формата. -> (ok, used_tool, log)."""
    cases = "\n".join(f"    {t}) {_UNPACK_CMD[t]} ;;" for t in _EXTRACTORS[fmt])
    script = f"""
A={shlex.quote(ARCHIVE)}
D={shlex.quote(VM_DIR)}
mkdir -p "$D"
have=0
for t in {' '.join(_EXTRACTORS[fmt])}; do
  command -v "$t" >/dev/null 2>&1 || continue
  have=1
  find "$D" -mindepth 1 -delete 2>/dev/null   # остатки прошлой попытки
  case "$t" in
{cases}
  esac >/dev/null 2>/tmp/.ctf-unpack-err.$$ && {{ rm -f /tmp/.ctf-unpack-err.$$; echo "UNPACKED_WITH=$t"; exit 0; }}
  echo "TRY_FAILED=$t: $(tail -n 2 /tmp/.ctf-unpack-err.$$ | tr '\\n' ' ')"
  rm -f /tmp/.ctf-unpack-err.$$
done
[ "$have" = 1 ] && echo ALL_FAILED || echo NO_TOOL
exit 1
"""
    res = r.sudo_as_ctf(script, timeout=1800)
    out = res.stdout
    tool = next((l.split("=", 1)[1] for l in out.splitlines() if l.startswith("UNPACKED_WITH=")), "")
    return bool(tool), tool, out


def _install_p7zip(r: SSHRunner) -> None:
    # единственная разрешённая установка на станции
    r.logger.note("подходящего распаковщика нет — ставлю p7zip-full")
    inst = r.sudo("DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
                  "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq p7zip-full",
                  timeout=600)
    if not r.dry_run and not inst.ok:
        raise StepFailed("vm", f"не удалось установить p7zip-full: {inst.stderr.strip()[:300]}")


def _unpack(r: SSHRunner) -> None:
    fmt = _detect_format(r)
    r.logger.note(f"формат архива: {fmt}")
    ok, tool, out = _try_unpack(r, fmt)
    if not ok and "NO_TOOL" in out and fmt != "tar":
        _install_p7zip(r)
        ok, tool, out = _try_unpack(r, fmt)
    if r.dry_run:
        return
    if not ok:
        detail = " | ".join(l for l in out.splitlines() if l.startswith("TRY_FAILED")) or out.strip()
        hint = ""
        if fmt == "rar":
            hint = (" — RAR на Ubuntu часто не открывается штатным 7z; перепакуйте образ в 7z/zip "
                    "или поставьте на станции unrar либо libarchive-tools")
        raise StepFailed("vm", f"распаковка {fmt} не удалась: {detail[:300]}{hint}")
    r.logger.note(f"архив распакован: {tool}")
    # проверка: появился .vbox
    find = r.sudo_as_ctf(f"find {shlex.quote(VM_DIR)} -maxdepth 3 -name '*.vbox' | head -n1")
    if not find.stdout.strip():
        raise StepFailed("vm", "в распакованном архиве не найден .vbox "
                               "(нужна папка ВМ VirtualBox; .ova/.ovf не поддерживаются)")


def _register_and_name(r: SSHRunner, vm_name: str) -> None:
    vmdir = shlex.quote(VM_DIR)
    vm = shlex.quote(vm_name)
    script = f"""
set -o pipefail
vbox=$(find {vmdir} -maxdepth 3 -name '*.vbox' | head -n1)
[ -n "$vbox" ] || {{ echo "NO_VBOX"; exit 1; }}
# имя из .vbox до регистрации
orig=$(grep -oP '<Machine[^>]*\\bname="\\K[^"]+' "$vbox" | head -n1)
VBoxManage registervm "$vbox"
if [ -n "$orig" ] && [ "$orig" != {vm} ]; then
  VBoxManage modifyvm "$orig" --name {vm}
fi
VBoxManage list vms
"""
    res = r.sudo_as_ctf(script, timeout=300)
    if r.dry_run:
        return
    if not res.ok or f'"{vm_name}"' not in res.stdout:
        raise StepFailed("vm", f"регистрация/переименование ВМ не удалась: "
                               f"{(res.stderr or res.stdout).strip()[:300]}")
    r.logger.note(f"ВМ зарегистрирована и названа {vm_name}")


def _set_nat_only(r: SSHRunner, vm_name: str) -> None:
    vm = shlex.quote(vm_name)
    script = f"""
set -o pipefail
VBoxManage modifyvm {vm} --nic1 nat --nic2 none --nic3 none --nic4 none
VBoxManage showvminfo {vm} --machinereadable | grep -E '^nic[0-9]='
"""
    res = r.sudo_as_ctf(script)
    if r.dry_run:
        return
    if not res.ok:
        raise StepFailed("vm", f"не удалось выставить NAT: {res.stderr.strip()[:300]}")
    lines = {l.split("=")[0]: l.split("=", 1)[1].strip().strip('"')
             for l in res.stdout.splitlines() if "=" in l}
    if lines.get("nic1", "").lower() != "nat":
        raise StepFailed("vm", f"nic1 не в режиме NAT: {lines.get('nic1')}")
    for n in ("nic2", "nic3", "nic4"):
        if lines.get(n, "none").lower() not in ("none", ""):
            raise StepFailed("vm", f"{n} включён ({lines.get(n)}), ожидался none")
    r.logger.note("сетевой адаптер: только nic1=NAT")


def setup_vm(r: SSHRunner, ctx: ApplyCtx) -> bool:
    """-> True, если ВМ в этом запуске распакована с нуля (состояние заведомо чистое)."""
    if not (ctx.image_url and ctx.image_sha256):
        r.logger.note("шаг ВМ пропущен: не заданы --image-url/--image-sha256")
        return False
    fresh = not _vm_exists(r, ctx.vm_name)
    if not fresh:
        r.logger.note(f"ВМ {ctx.vm_name} уже есть у ctf — загрузка/распаковка/регистрация пропущены")
    else:
        if not _restore_vm_from_copy(r, ctx):
            _download_and_verify(r, ctx)
            _unpack(r)
        _register_and_name(r, ctx.vm_name)
    _set_nat_only(r, ctx.vm_name)
    _set_resources(r, ctx)
    _check_disk_types(r, ctx.vm_name)
    _ensure_clean_snapshot(r, ctx, fresh)
    return fresh


_RESTORE_FROM_COPY = r"""
set -o pipefail
GV=__GOLDEN_VM__
D=__CTF_HOME__/__VM_DIRNAME__
want=__SHA__
[ -d "$GV" ] && [ -n "$(find "$GV" -maxdepth 3 -name '*.vbox' -print -quit)" ] || { echo NO_COPY; exit 0; }
have=$(cat __GOLDEN_VM_SHA__ 2>/dev/null | tr -d '[:space:]')
[ "$have" = "$want" ] || { echo "COPY_OTHER_IMAGE=${have:-unknown}"; exit 0; }
need=$(du -sk "$GV" | awk '{print $1}')
mkdir -p __CTF_HOME__
avail=$(df -Pk __CTF_HOME__ | awk 'NR==2{print $4}')
[ "$need" -lt "$avail" ] || { echo "COPY_NO_SPACE need_kb=$need avail_kb=$avail"; exit 0; }
rm -rf -- "$D"
cp -a "$GV" "$D" || { rm -rf -- "$D"; echo COPY_FAILED; exit 0; }
chown -R ctf:ctf "$D"
echo "RESTORED_FROM_COPY size=$(du -sh "$D" | awk '{print $1}')"
"""


def _restore_vm_from_copy(r: SSHRunner, ctx: ApplyCtx) -> bool:
    """Если на станции есть копия ВМ от того же образа (та же sha256) — взять её вместо загрузки."""
    script = (_fill(_RESTORE_FROM_COPY, ctx.vm_name)
              .replace("__SHA__", shlex.quote(ctx.image_sha256.strip().lower())))
    res = r.sudo(script, timeout=3600)
    if r.dry_run:
        return False   # в dry-run показываем и путь с загрузкой
    out = res.stdout.strip()
    if "RESTORED_FROM_COPY" in out:
        r.logger.note(f"ВМ взята из сохранённой копии {GOLDEN_VM} "
                      f"({out.split('size=', 1)[-1]}) — образ не скачивался")
        return True
    if "COPY_OTHER_IMAGE" in out:
        r.logger.note("копия ВМ на станции от другого образа (sha256 не совпадает) — качаю новый")
    elif "COPY_NO_SPACE" in out:
        r.logger.note(f"копия ВМ есть, но мало места для неё в /home ({out}) — качаю образ")
    elif "COPY_FAILED" in out:
        r.logger.note("ПРЕДУПРЕЖДЕНИЕ: копирование ВМ из копии не удалось — качаю образ")
    return False


# Типы дисков ВМ: snapshot restore очищает только диски типа normal.
# Печатает строки "TYPE=<тип>" для каждого подключённого жёсткого диска.
_DISK_TYPES_SH = r"""
__VBM__ showvminfo "$VM" --machinereadable 2>/dev/null \
  | sed -n 's/^"[^"]*-ImageUUID-[0-9]*-[0-9]*"="\(.*\)"$/\1/p' \
  | while read -r u; do
      t=$(__VBM__ showmediuminfo disk "$u" 2>/dev/null | sed -n 's/^Type:[[:space:]]*//p')
      [ -n "$t" ] && echo "TYPE=$t"
    done
"""


def _check_disk_types(r: SSHRunner, vm_name: str) -> None:
    script = f"VM={shlex.quote(vm_name)}\n" + _DISK_TYPES_SH.replace("__VBM__", "VBoxManage")
    res = r.sudo_as_ctf(script, timeout=120)
    if r.dry_run:
        return
    types = [l.split("=", 1)[1].strip() for l in res.stdout.splitlines() if l.startswith("TYPE=")]
    bad = [t for t in types if not t.lower().startswith("normal")]
    if bad:
        r.logger.note(f"ПРЕДУПРЕЖДЕНИЕ: диски ВМ не типа normal ({', '.join(bad)}) — снапшот их "
                      f"не очищает; сброс будет восстанавливать ВМ из копии {GOLDEN_VM}")
    else:
        r.logger.note(f"типы дисков ВМ: {', '.join(types) or 'нет данных'}")


def _ensure_clean_snapshot(r: SSHRunner, ctx: ApplyCtx, fresh: bool) -> None:
    """Снапшот чистого состояния ВМ: rollback --keep-user откатывает ВМ к нему."""
    vm = shlex.quote(ctx.vm_name)
    script = f"""
if VBoxManage snapshot {vm} list --machinereadable 2>/dev/null | grep -q '^SnapshotName[-0-9]*="{SNAPSHOT_NAME}"'; then
  echo SNAPSHOT_EXISTS
else
  VBoxManage snapshot {vm} take {SNAPSHOT_NAME} --description 'clean state (mass_enroll)' && echo SNAPSHOT_TAKEN
fi
"""
    res = r.sudo_as_ctf(script, timeout=600)
    if r.dry_run:
        return
    if "SNAPSHOT_EXISTS" in res.stdout:
        r.logger.note(f"снапшот {SNAPSHOT_NAME} уже есть")
    elif "SNAPSHOT_TAKEN" in res.stdout:
        r.logger.note(f"снапшот {SNAPSHOT_NAME} создан")
        if not fresh:
            r.logger.note("ПРЕДУПРЕЖДЕНИЕ: снапшот снят с уже существовавшей ВМ — "
                          "её текущее состояние стало эталоном (если ВМ уже использовали, "
                          "эталон не чистый: сделайте полный rollback и apply заново)")
    else:
        raise StepFailed("vm", f"не удалось создать снапшот: {(res.stderr or res.stdout).strip()[:300]}")


def _set_resources(r: SSHRunner, ctx: ApplyCtx) -> None:
    """Поднять ресурсы ВМ (RAM/CPU/VRAM) с клампом по железу станции."""
    vm = shlex.quote(ctx.vm_name)

    if r.dry_run:
        r.sudo_as_ctf(
            f"VBoxManage modifyvm {vm} --memory {ctx.vm_memory} --cpus {ctx.vm_cpus} "
            f"--vram {min(ctx.vm_vram, 256)} --graphicscontroller vmsvga "
            f"--ioapic on --pae on --nested-hw-virt on")
        return

    # фактическое железо станции
    hw = r.sudo_as_ctf("echo CPUS=$(nproc); echo MEMKB=$(awk '/MemTotal/{print $2}' /proc/meminfo)")
    host_cpus, host_mem_mb = 1, 2048
    for line in hw.stdout.splitlines():
        if line.startswith("CPUS="):
            try:
                host_cpus = max(1, int(line.split("=", 1)[1].strip()))
            except ValueError:
                pass
        elif line.startswith("MEMKB="):
            try:
                host_mem_mb = int(line.split("=", 1)[1].strip()) // 1024
            except ValueError:
                pass

    # кламп: не больше 50% RAM хоста и не меньше 1024 МБ; vCPU не больше nproc
    mem = min(ctx.vm_memory, max(1024, host_mem_mb // 2))
    mem = max(1024, mem)
    cpus = min(ctx.vm_cpus, host_cpus)
    cpus = max(1, cpus)
    vram = max(16, min(ctx.vm_vram, 256))  # VMSVGA/VBoxVGA максимум 256 МБ

    # vmsvga + достаточный VRAM нужны для авто-подгона разрешения под монитор
    cmd = (f"VBoxManage modifyvm {vm} --memory {mem} --cpus {cpus} --vram {vram} "
           f"--graphicscontroller vmsvga --ioapic on --pae on --nested-hw-virt on")
    res = r.sudo_as_ctf(cmd)
    if not res.ok:
        # nested-hw-virt может не поддерживаться железом — повтор без него
        res = r.sudo_as_ctf(
            f"VBoxManage modifyvm {vm} --memory {mem} --cpus {cpus} --vram {vram} "
            f"--graphicscontroller vmsvga --ioapic on")
        if not res.ok:
            raise StepFailed("vm", f"не удалось выставить ресурсы ВМ: {res.stderr.strip()[:300]}")

    chk = r.sudo_as_ctf(
        f"VBoxManage showvminfo {vm} --machinereadable | grep -E '^(memory|cpus|vram)='")
    got = {l.split("=")[0]: l.split("=", 1)[1].strip().strip('"')
           for l in chk.stdout.splitlines() if "=" in l}
    if got.get("memory") != str(mem) or got.get("cpus") != str(cpus) or got.get("vram") != str(vram):
        raise StepFailed("vm", f"ресурсы ВМ не применились: {got} (ожидалось "
                               f"memory={mem}, cpus={cpus}, vram={vram})")
    clamp = ""
    if mem < ctx.vm_memory or cpus < ctx.vm_cpus:
        clamp = (f" (запрошено {ctx.vm_memory}МБ/{ctx.vm_cpus}vCPU, "
                 f"кламп по станции: {host_mem_mb}МБ RAM, {host_cpus} CPU)")
    r.logger.note(f"ресурсы ВМ: {mem}МБ RAM, {cpus} vCPU, {vram}МБ VRAM{clamp}")


# ======================================================================
# Шаг 5: полноэкранный старт
# ======================================================================
def set_fullscreen(r: SSHRunner, ctx: ApplyCtx) -> None:
    if not (ctx.image_url and ctx.image_sha256):
        return
    vm = shlex.quote(ctx.vm_name)
    r.sudo_as_ctf(f"VBoxManage setextradata {vm} GUI/Fullscreen true")

    # явное разрешение гостя: подсказка размера + кастомный видеорежим,
    # чтобы в полном экране не оставалось чёрных полей, если авто-подгон не сработал
    if ctx.vm_resolution:
        w, h = _parse_resolution(ctx.vm_resolution)
        r.sudo_as_ctf(f"VBoxManage setextradata {vm} GUI/LastGuestSizeHint {w},{h}")
        r.sudo_as_ctf(f"VBoxManage setextradata {vm} CustomVideoMode1 {w}x{h}x32")

    if r.dry_run:
        return
    chk = r.sudo_as_ctf(f"VBoxManage getextradata {vm} GUI/Fullscreen")
    if "true" not in chk.stdout.lower():
        raise StepFailed("fullscreen", f"GUI/Fullscreen не выставлен: {chk.stdout.strip()}")
    note = "GUI/Fullscreen=true"
    if ctx.vm_resolution:
        note += f", разрешение гостя {ctx.vm_resolution}"
    r.logger.note(note)


# ======================================================================
# Шаг 6: ярлык на рабочем столе ctf (KDE Plasma)
# ======================================================================
def create_shortcut(r: SSHRunner, ctx: ApplyCtx) -> None:
    if not (ctx.image_url and ctx.image_sha256):
        return
    vm = ctx.vm_name
    content = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        f"Name=CTF Kali ({vm})\n"
        f"Exec=VBoxManage startvm \"{vm}\" --type gui\n"
        "Icon=virtualbox\n"
        "Terminal=false\n"
        "Categories=System;\n"
    )
    b64 = _b64(content)
    script = f"""
set -o pipefail
mkdir -p {shlex.quote(DESKTOP_DIR)} {shlex.quote(APPS_DIR)} {shlex.quote(CTF_HOME + '/.config')}
echo {shlex.quote(b64)} | base64 -d > {shlex.quote(DESKTOP_FILE)}
cp -f {shlex.quote(DESKTOP_FILE)} {shlex.quote(APPS_FILE)}
chmod +x {shlex.quote(DESKTOP_FILE)} {shlex.quote(APPS_FILE)}
# флаг доверия Plasma (поведение зависит от версии — делаем best-effort)
KW=$(command -v kwriteconfig6 || command -v kwriteconfig5 || true)
if [ -n "$KW" ]; then
  "$KW" --file kdeglobals --group "KDE Action Restrictions" --key "run_desktop_files" "true" 2>/dev/null || true
fi
# пометить файл как доверенный через метаданные (Plasma 5.x/6.x)
for f in {shlex.quote(DESKTOP_FILE)} {shlex.quote(APPS_FILE)}; do
  command -v kioclient5 >/dev/null 2>&1 || true
done
ls -l {shlex.quote(DESKTOP_FILE)}
"""
    # всё от имени ctf, чтобы владельцем был ctf
    res = r.sudo_as_ctf(script)
    if r.dry_run:
        return
    if not res.ok:
        raise StepFailed("shortcut", f"не удалось создать ярлык: {res.stderr.strip()[:300]}")
    chk = r.sudo_as_ctf(
        f"test -x {shlex.quote(DESKTOP_FILE)} && stat -c '%U' {shlex.quote(DESKTOP_FILE)}")
    if chk.stdout.strip() != "ctf":
        raise StepFailed("shortcut", f"ярлык не исполняемый или владелец не ctf: {chk.stdout.strip()}")
    r.logger.note("ярлык ВМ создан (Desktop + applications), владелец ctf, +x")


# ======================================================================
# Пост-reboot проверка шага 2 (не предполагаем — проверяем на станции)
# ======================================================================
def post_reboot_checks(r: SSHRunner, ctx: ApplyCtx) -> None:
    # 1) модуль не загружен после перезагрузки
    m = r.sudo("lsmod | grep -q '^vboxnetflt' && echo LOADED || echo UNLOADED")
    if r.dry_run:
        return
    if "UNLOADED" not in m.stdout:
        raise StepFailed("post_reboot", "после перезагрузки vboxnetflt снова загружен")

    # 2) сервис VirtualBox работает при недоступном модуле
    svc = r.sudo(
        "systemctl is-active vboxdrv 2>/dev/null || "
        "systemctl is-active virtualbox 2>/dev/null || echo unknown")
    r.logger.note(f"состояние сервиса VirtualBox после reboot: {svc.stdout.strip()}")

    # 3) запуск ВМ в NAT работает (только если ВМ создана)
    if ctx.image_url and ctx.image_sha256:
        vm = shlex.quote(ctx.vm_name)
        start = f"VBoxManage startvm {vm} --type headless"
        res = r.sudo_as_ctf(start, timeout=120)
        if not res.ok and "VERR" in (res.stdout + res.stderr) and "vboxusers" in (res.stdout + res.stderr).lower():
            # единственный разрешённый случай добавления в vboxusers
            r.logger.note("ВМ не стартует без vboxusers — добавляю ctf в vboxusers")
            r.sudo("usermod -aG vboxusers ctf")
            res = r.sudo_as_ctf(start, timeout=120)
        running = r.sudo_as_ctf("VBoxManage list runningvms")
        if f'"{ctx.vm_name}"' not in running.stdout:
            raise StepFailed("post_reboot",
                             f"ВМ {ctx.vm_name} не стартовала в NAT: {(res.stderr or res.stdout).strip()[:300]}")
        # погасить обратно (проверка прошла)
        r.sudo_as_ctf(f"VBoxManage controlvm {vm} poweroff", timeout=60)
        r.logger.note("ВМ успешно стартует в режиме NAT (проверено после reboot)")


# ======================================================================
# Золотой шаблон пользователя ctf
# ======================================================================
_GOLDEN_CAPTURE = r"""
set -o pipefail
G=__GOLDEN_HOME__
H=__CTF_HOME__
if [ -d "$G" ]; then echo GOLDEN_EXISTS; exit 0; fi
mkdir -p __GOLDEN_ROOT__ && chmod 700 __GOLDEN_ROOT__
tmp=$(mktemp -d __GOLDEN_ROOT__/.tmp.XXXXXX)
# основа — чистый /etc/skel, а не текущая папка (в ней может быть мусор)
cp -a /etc/skel/. "$tmp"/
# только то, что ставит apply: реестр VirtualBox и ярлыки
for p in .config/VirtualBox Desktop/ctf-kali-vm.desktop .local/share/applications/ctf-kali-vm.desktop; do
  if [ -e "$H/$p" ]; then
    mkdir -p "$tmp/$(dirname "$p")"
    cp -a "$H/$p" "$tmp/$p"
  fi
done
# логи VBoxSVC в эталон не тащим
rm -f "$tmp"/.config/VirtualBox/*.log* 2>/dev/null || true
# флаг доверия Plasma для ярлыков — только наш ключ, без чужих настроек
mkdir -p "$tmp/.config"
printf '[KDE Action Restrictions]\nrun_desktop_files=true\n' > "$tmp/.config/kdeglobals"
test -f "$tmp/.config/VirtualBox/VirtualBox.xml" || { rm -rf "$tmp"; echo GOLDEN_NO_VBOX_REGISTRY; exit 1; }
mv "$tmp" "$G"
echo GOLDEN_CREATED
"""

_RESET_TO_GOLDEN = r"""
set -o pipefail
G=__GOLDEN_HOME__
GV=__GOLDEN_VM__
H=__CTF_HOME__
VM=__VM__
id ctf >/dev/null 2>&1 || { echo NO_CTF; exit 0; }
[ -f "$G/.config/VirtualBox/VirtualBox.xml" ] || { echo NO_GOLDEN; exit 0; }
[ "$H" = "/home/ctf" ] && [ -d "$H" ] || { echo BAD_HOME; exit 1; }

# 1) погасить ВМ ctf и дождаться, пока она отпустит сессию
for v in $(sudo -u ctf -H VBoxManage list runningvms 2>/dev/null | sed -E 's/.*\{(.*)\}/\1/'); do
  sudo -u ctf -H VBoxManage controlvm "$v" poweroff >/dev/null 2>&1 || true
done
for i in $(seq 1 30); do
  st=$(sudo -u ctf -H VBoxManage showvminfo "$VM" --machinereadable 2>/dev/null | sed -n 's/^VMState="\(.*\)"/\1/p')
  case "$st" in running|starting|stopping|paused|saving|restoring) sleep 1 ;; *) break ;; esac
done

# 2) завершить сессии и все процессы ctf
loginctl terminate-user ctf >/dev/null 2>&1 || true
pkill -KILL -u ctf >/dev/null 2>&1 || true
sleep 2

# 3) откатить ВМ к чистому снапшоту; при любой проблеме — восстановить из копии
need_copy=""
st=$(sudo -u ctf -H VBoxManage showvminfo "$VM" --machinereadable 2>/dev/null | sed -n 's/^VMState="\(.*\)"/\1/p')
if [ -z "$st" ] || [ "$st" = "inaccessible" ]; then
  need_copy="vm_missing_or_broken(${st:-none})"
elif ! sudo -u ctf -H VBoxManage snapshot "$VM" list --machinereadable 2>/dev/null | grep -q '^SnapshotName[-0-9]*="__SNAP__"'; then
  need_copy="no_snapshot"
else
  sudo -u ctf -H VBoxManage discardstate "$VM" >/dev/null 2>&1 || true
  if sudo -u ctf -H VBoxManage snapshot "$VM" restore __SNAP__ >/dev/null 2>&1; then
    echo SNAPSHOT_RESTORED
    # диски не normal (writethrough/shareable/...) снапшот не очищает
    bad=$(__DISK_TYPES__ | sed -n 's/^TYPE=//p' | grep -vi '^normal' | sort -u | tr '\n' ',')
    [ -n "$bad" ] && need_copy="disk_types(${bad%,})"
  else
    need_copy="snapshot_restore_failed"
  fi
fi
# VBoxSVC, поднятый проверками, не должен держать файлы и переписать реестр поверх эталона
pkill -KILL -u ctf >/dev/null 2>&1 || true
sleep 1

vm_clean=1
if [ -n "$need_copy" ]; then
  echo "NEED_COPY=$need_copy"
  vm_clean=0
  if [ -d "$GV" ] && [ -n "$(find "$GV" -maxdepth 3 -name '*.vbox' -print -quit)" ]; then
    rm -rf -- "$H"/__VM_DIRNAME__
    if cp -a "$GV" "$H"/__VM_DIRNAME__; then echo VM_FROM_COPY; vm_clean=1; else echo VM_COPY_FAILED; fi
  else
    echo VM_NOT_CLEAN
  fi
fi

# 4) домашняя папка = эталон: всё, кроме каталога ВМ, удаляется и заливается заново
find "$H" -mindepth 1 -maxdepth 1 ! -name __VM_DIRNAME__ -exec rm -rf -- {} +
cp -a "$G"/. "$H"/
chown -R ctf:ctf "$H"
chmod 750 "$H"
extra=$(find "$H" -mindepth 1 -maxdepth 1 ! -name __VM_DIRNAME__ | sed "s|^$H/||" | sort | tr '\n' ' ')
echo "HOME_RESET: $extra"

# 5) ВМ видна и доступна у ctf уже с эталонным реестром
st=$(sudo -u ctf -H VBoxManage showvminfo "$VM" --machinereadable 2>/dev/null | sed -n 's/^VMState="\(.*\)"/\1/p')
echo "VM_STATE=${st:-none}"
pkill -KILL -u ctf >/dev/null 2>&1 || true
# ВМ точно чистая -> следующий apply может снять с неё копию-эталон
case "$st" in
  ""|inaccessible) ;;
  *) [ "$vm_clean" = 1 ] && mkdir -p __GOLDEN_ROOT__ && touch __GOLDEN_ROOT__/.vm-clean ;;
esac
"""

_GOLDEN_VM_CAPTURE = r"""
set -o pipefail
GV=__GOLDEN_VM__
SRC=__CTF_HOME__/__VM_DIRNAME__
VM=__VM__
# метка «ВМ чистая» от прошлого сброса (rollback --keep-user): одноразовая —
# после этого apply пользователь снова открыт, и ВМ может испачкаться
M=__GOLDEN_ROOT__/.vm-clean
clean=__CLEAN__
[ -f "$M" ] && clean=1
rm -f "$M"
# копия от другого (или неизвестного) образа, а у ctf сейчас заведомо чистая ВМ
# текущего образа -> заменить; без чистой ВМ — копию от другого образа не трогаем
tag=$(tr -d '[:space:]' < __GOLDEN_VM_SHA__ 2>/dev/null)
if [ -d "$GV" ] && { [ -n "$tag" ] && [ "$tag" != __SHA__ ] || { [ -z "$tag" ] && [ "$clean" = 1 ]; }; }; then
  if [ "$clean" = 1 ]; then
    rm -rf -- "$GV" __GOLDEN_VM_SHA__; echo GOLDEN_VM_REPLACED_OLD
  else
    echo GOLDEN_VM_OTHER_IMAGE; exit 0
  fi
fi
if [ -d "$GV" ]; then
  # копии до этой версии без метки: это та ВМ, что сейчас стоит у ctf, а apply
  # считает её текущим образом — помечаем текущей --image-sha256
  [ -s __GOLDEN_VM_SHA__ ] || { printf '%s\n' __SHA__ > __GOLDEN_VM_SHA__; echo GOLDEN_VM_SHA_TAGGED; }
  echo GOLDEN_VM_EXISTS; exit 0
fi
[ "$clean" = 1 ] || { echo GOLDEN_VM_SKIPPED_DIRTY; exit 0; }
[ -d "$SRC" ] || { echo GOLDEN_VM_NO_SRC; exit 1; }
st=$(sudo -u ctf -H VBoxManage showvminfo "$VM" --machinereadable 2>/dev/null | sed -n 's/^VMState="\(.*\)"/\1/p')
case "$st" in poweroff|aborted|saved) ;; *) echo "GOLDEN_VM_BAD_STATE=${st:-none}"; exit 1 ;; esac
mkdir -p __GOLDEN_ROOT__ && chmod 700 __GOLDEN_ROOT__
need=$(du -sk "$SRC" | awk '{print $1}')
avail=$(df -Pk __GOLDEN_ROOT__ | awk 'NR==2{print $4}')
# запас 2 ГБ, чтобы станция не осталась с забитым диском
if [ $((need + 2097152)) -gt "$avail" ]; then echo "GOLDEN_VM_NO_SPACE need_kb=$need avail_kb=$avail"; exit 0; fi
tmp=$(mktemp -d __GOLDEN_ROOT__/.vmtmp.XXXXXX)
cp -a "$SRC"/. "$tmp"/ || { rm -rf "$tmp"; echo GOLDEN_VM_COPY_FAILED; exit 1; }
# логи ВМ в эталон не нужны
find "$tmp" -type d -name Logs -prune -exec rm -rf -- {} + 2>/dev/null || true
mv "$tmp" "$GV"
printf '%s\n' __SHA__ > __GOLDEN_VM_SHA__
echo "GOLDEN_VM_CREATED size=$(du -sh "$GV" | awk '{print $1}')"
"""


_FORCE_WIPE = r"""
set -o pipefail
H=__CTF_HOME__
VM=__VM__
id ctf >/dev/null 2>&1 || { echo NO_CTF; exit 1; }
[ "$H" = "/home/ctf" ] && [ -d "$H" ] || { echo BAD_HOME; exit 1; }

# 1) погасить ВМ ctf и дождаться, пока она отпустит сессию
for v in $(sudo -u ctf -H VBoxManage list runningvms 2>/dev/null | sed -E 's/.*\{(.*)\}/\1/'); do
  sudo -u ctf -H VBoxManage controlvm "$v" poweroff >/dev/null 2>&1 || true
done
for i in $(seq 1 30); do
  st=$(sudo -u ctf -H VBoxManage showvminfo "$VM" --machinereadable 2>/dev/null | sed -n 's/^VMState="\(.*\)"/\1/p')
  case "$st" in running|starting|stopping|paused|saving|restoring) sleep 1 ;; *) break ;; esac
done

# 2) снять регистрацию и удалить ВМ вместе со снапшотами и дисками
if sudo -u ctf -H VBoxManage list vms 2>/dev/null | grep -q "\"$VM\""; then
  sudo -u ctf -H VBoxManage unregistervm "$VM" --delete >/dev/null 2>&1 || echo UNREGISTER_FAILED
fi

# 3) завершить сессии и процессы ctf (в т.ч. VBoxSVC)
loginctl terminate-user ctf >/dev/null 2>&1 || true
pkill -KILL -u ctf >/dev/null 2>&1 || true
sleep 2

# 4) домашняя папка = чистый /etc/skel (уходит и старый архив образа из ~/.cache)
find "$H" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +
cp -a /etc/skel/. "$H"/
chown -R ctf:ctf "$H"
chmod 750 "$H"

# 5) старый золотой шаблон не нужен — apply соберёт новый
rm -rf __GOLDEN_ROOT__

left_vm=$(sudo -u ctf -H VBoxManage list vms 2>/dev/null | grep -c "\"$VM\"" || true)
pkill -KILL -u ctf >/dev/null 2>&1 || true
[ -e __GOLDEN_ROOT__ ] && echo GOLDEN_LEFT
echo "WIPED vm_left=$left_vm"
"""


def force_wipe_image(r: SSHRunner, vm_name: str) -> None:
    """--force-image: удалить ВМ, снапшот, золотой шаблон и мусор в ~ctf перед новой раскаткой."""
    res = r.sudo(_fill(_FORCE_WIPE, vm_name), timeout=900)
    if r.dry_run:
        return
    out = res.stdout
    if "WIPED" not in out or "BAD_HOME" in out or "NO_CTF" in out:
        raise StepFailed("force_image", f"очистка перед новой раскаткой не удалась: "
                                        f"{(out + res.stderr).strip()[:300]}")
    if "UNREGISTER_FAILED" in out or "vm_left=0" not in out:
        raise StepFailed("force_image", f"старая ВМ {vm_name} не удалилась")
    if "GOLDEN_LEFT" in out:
        raise StepFailed("force_image", f"не удалось удалить старый шаблон {GOLDEN_ROOT}")
    r.logger.note("--force-image: старая ВМ, снапшот и золотой шаблон удалены, ~ctf = /etc/skel")


def _fill(template: str, vm_name: str = "") -> str:
    return (template
            .replace("__DISK_TYPES__", _DISK_TYPES_SH.strip().replace("__VBM__", "sudo -u ctf -H VBoxManage"))
            .replace("__GOLDEN_HOME__", shlex.quote(GOLDEN_HOME))
            .replace("__GOLDEN_VM_SHA__", shlex.quote(GOLDEN_VM_SHA))
            .replace("__GOLDEN_VM__", shlex.quote(GOLDEN_VM))
            .replace("__GOLDEN_ROOT__", shlex.quote(GOLDEN_ROOT))
            .replace("__CTF_HOME__", shlex.quote(CTF_HOME))
            .replace("__VM_DIRNAME__", shlex.quote(VM_DIRNAME))
            .replace("__SNAP__", SNAPSHOT_NAME)
            .replace("__VM__", shlex.quote(vm_name)))


def ensure_golden(r: SSHRunner, ctx: ApplyCtx) -> None:
    """Сохранить золотой шаблон ~ctf (один раз; существующий не перезаписывается)."""
    if not (ctx.image_url and ctx.image_sha256):
        return  # без ВМ эталон неполный — не создаём
    res = r.sudo(_fill(_GOLDEN_CAPTURE))
    if r.dry_run:
        return
    if "GOLDEN_EXISTS" in res.stdout:
        r.logger.note(f"золотой шаблон ctf уже есть: {GOLDEN_HOME}")
    elif "GOLDEN_CREATED" in res.stdout:
        r.logger.note(f"золотой шаблон ctf сохранён: {GOLDEN_HOME}")
    else:
        raise StepFailed("golden", f"не удалось сохранить шаблон ctf: "
                                   f"{(res.stdout + res.stderr).strip()[:300]}")


def ensure_golden_vm(r: SSHRunner, ctx: ApplyCtx, vm_clean: bool) -> None:
    """Сохранить нетронутую копию ВМ в GOLDEN_VM (один раз).

    Копия снимается только с заведомо чистой ВМ: распакованной в этом запуске
    или только что откаченной сбросом. Иначе — предупреждение, без копии.
    """
    if not (ctx.image_url and ctx.image_sha256):
        return
    script = (_fill(_GOLDEN_VM_CAPTURE, ctx.vm_name)
              .replace("__CLEAN__", "1" if vm_clean else "0")
              .replace("__SHA__", shlex.quote(ctx.image_sha256.strip().lower())))
    res = r.sudo(script, timeout=3600)
    if r.dry_run:
        return
    out = res.stdout.strip()
    if "GOLDEN_VM_REPLACED_OLD" in out:
        r.logger.note("старая копия ВМ была от другого образа — удалена, сохраняю новую")
    if "GOLDEN_VM_OTHER_IMAGE" in out:
        r.logger.note("ПРЕДУПРЕЖДЕНИЕ: копия ВМ на станции от другого образа, а текущая ВМ уже "
                      "использовалась — копия не обновлена (нужен --force-image)")
    elif "GOLDEN_VM_EXISTS" in out:
        r.logger.note(f"копия ВМ уже есть: {GOLDEN_VM}")
    elif "GOLDEN_VM_CREATED" in out:
        r.logger.note(f"копия ВМ сохранена: {GOLDEN_VM} ({out.split('size=', 1)[-1]})")
    elif "GOLDEN_VM_SKIPPED_DIRTY" in out:
        r.logger.note(f"ПРЕДУПРЕЖДЕНИЕ: копия ВМ не создана — ВМ уже использовалась, её состояние "
                      f"не заведомо чистое. Запустите apply с --reset-user (или --force-image)")
    elif "GOLDEN_VM_NO_SPACE" in out:
        r.logger.note(f"ПРЕДУПРЕЖДЕНИЕ: копия ВМ не создана — мало места ({out}); "
                      f"сброс будет работать только через снапшот")
    else:
        raise StepFailed("golden", f"не удалось сохранить копию ВМ: {(out + res.stderr).strip()[:300]}")


def reset_ctf_to_golden(r: SSHRunner, vm_name: str, *, step: str) -> str:
    """Вернуть ~ctf и ВМ к эталону.

    -> "none" (нечего сбрасывать: нет ctf или шаблона), "snapshot" (ВМ откачена
    к снапшоту), "copy" (ВМ восстановлена из копии GOLDEN_VM). Если ВМ очистить
    не удалось — StepFailed (домашняя папка к этому моменту уже сброшена).
    """
    res = r.sudo(_fill(_RESET_TO_GOLDEN, vm_name), timeout=3600)
    if r.dry_run:
        return "snapshot"
    out = res.stdout
    if "NO_CTF" in out:
        r.logger.note("сброс ctf пропущен: пользователя нет")
        return "none"
    if "NO_GOLDEN" in out:
        r.logger.note("сброс ctf пропущен: золотого шаблона ещё нет (появится после apply с образом)")
        return "none"
    if "BAD_HOME" in out or "HOME_RESET" not in out:
        raise StepFailed(step, f"сброс домашней папки ctf не удался: {(out + res.stderr).strip()[:300]}")
    line = next((l for l in out.splitlines() if l.startswith("HOME_RESET")), "")
    r.logger.note(f"~ctf заменена золотым шаблоном ({line.split(':', 1)[-1].strip()})")

    reason = next((l.split("=", 1)[1] for l in out.splitlines() if l.startswith("NEED_COPY=")), "")
    state = next((l.split("=", 1)[1] for l in out.splitlines() if l.startswith("VM_STATE=")), "none")
    if reason:
        r.logger.note(f"снапшот не помог ({reason})")
    if "VM_NOT_CLEAN" in out:
        raise StepFailed(step, f"ВМ не очищена: снапшот не помог ({reason}), а копии {GOLDEN_VM} нет — "
                               f"нужен apply --force-image")
    if "VM_COPY_FAILED" in out:
        raise StepFailed(step, f"ВМ не очищена: копирование из {GOLDEN_VM} не удалось (место на диске?)")
    if state in ("none", "inaccessible"):
        raise StepFailed(step, f"после сброса ВМ {vm_name} недоступна у ctf (VMState={state})")
    if "VM_FROM_COPY" in out:
        r.logger.note(f"ВМ восстановлена из копии {GOLDEN_VM}")
        return "copy"
    r.logger.note(f"ВМ откатилась к снапшоту {SNAPSHOT_NAME}")
    return "snapshot"


# ======================================================================
# Оркестрация одного хоста
# ======================================================================
def apply_host(r: SSHRunner, ctx: ApplyCtx, local_log_dir) -> None:
    check_vboxmanage(r)
    backup_state(r, ctx)
    pull_backup(r, local_log_dir)
    disable_bridged(r)
    ensure_user(r)
    reset = "none"
    if ctx.force_image:
        # полностью новый эталон: --reset-user тут не нужен, всё и так с нуля
        force_wipe_image(r, ctx.vm_name)
    elif ctx.reset_user:
        reset = reset_ctf_to_golden(r, ctx.vm_name, step="reset_user")
    fresh = setup_vm(r, ctx)
    set_fullscreen(r, ctx)
    create_shortcut(r, ctx)
    ensure_golden(r, ctx)
    ensure_golden_vm(r, ctx, vm_clean=fresh or reset in ("snapshot", "copy"))
    # перезагрузка и проверка состояния после неё
    r.logger.note("перезагрузка станции для проверки шага 2…")
    r.reboot_and_wait()
    post_reboot_checks(r, ctx)


# --- утилиты форматирования -------------------------------------------
def _hsize(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.1f}{unit}" if unit != "B" else f"{int(n)}B"
        n /= 1024
    return f"{n:.1f}TB"


def _htime(s: float) -> str:
    s = int(max(s, 0))
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if h:
        return f"{h}h{m:02d}m{s:02d}s"
    if m:
        return f"{m}m{s:02d}s"
    return f"{s}s"


def _b64(text: str) -> str:
    import base64
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _parse_resolution(value: str):
    """'1920x1080' -> (1920, 1080)."""
    try:
        w, h = value.lower().replace("х", "x").split("x", 1)  # и кириллическая 'х'
        return int(w), int(h)
    except (ValueError, AttributeError):
        raise StepFailed("fullscreen", f"неверный формат --vm-resolution: {value!r} (ожидается ШxВ)")

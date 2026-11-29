#!/usr/bin/env python3
"""Массовая подготовка рабочих станций к CTF через SSH.

Запускается на Windows (Python 3 + paramiko). Станции — Ubuntu 24.04.
Подкоманды: apply / verify / rollback. Все идемпотентны.

Учётные данные читаются только из stdin и нигде не логируются.
"""
from __future__ import annotations

import argparse
import csv
import getpass
import ipaddress
import logging
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import List, Optional, Tuple

from ssh_runner import SSHRunner, AuthError, HostKeyError, Unreachable
from steps_apply import ApplyCtx, apply_host, StepFailed
from steps_verify import verify_host
from steps_rollback import rollback_host

SCRIPT_DIR = Path(__file__).resolve().parent


# ======================================================================
# Логирование по хосту
# ======================================================================
class HostLogger:
    def __init__(self, log_dir: Path, host: str):
        self.path = log_dir / f"{host}.log"
        self.host = host
        self._lock = threading.Lock()
        self._fh = self.path.open("w", encoding="utf-8")
        self.note(f"=== {host} === {datetime.now().isoformat(timespec='seconds')}")

    def command(self, label: str, rc: int, stdout: str, stderr: str, duration: float):
        with self._lock:
            self._fh.write(f"\n$ {label}\n")
            self._fh.write(f"[rc={rc} time={duration:.2f}s]\n")
            if stdout.strip():
                self._fh.write("--- stdout ---\n" + stdout.rstrip() + "\n")
            if stderr.strip():
                self._fh.write("--- stderr ---\n" + stderr.rstrip() + "\n")
            self._fh.flush()

    def note(self, msg: str):
        with self._lock:
            self._fh.write(f"# {msg}\n")
            self._fh.flush()

    def close(self):
        with self._lock:
            self._fh.close()


# ======================================================================
# Разбор списка хостов
# ======================================================================
def parse_hosts_file(path: Path) -> List[str]:
    if not path.exists():
        sys.exit(f"ОШИБКА: файл хостов не найден: {path}")
    raw = path.read_text(encoding="utf-8", errors="replace")
    hosts: List[str] = []
    seen = set()
    for lineno, line in enumerate(raw.splitlines(), start=1):  # splitlines() ест и \r\n
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            ipaddress.IPv4Address(s)
        except ipaddress.AddressValueError:
            sys.exit(f"ОШИБКА: невалидный IPv4 в {path}, строка {lineno}: {line!r}")
        if s not in seen:
            seen.add(s)
            hosts.append(s)
    if not hosts:
        sys.exit(f"ОШИБКА: список хостов пуст после разбора: {path}")
    return hosts


def apply_limit(hosts: List[str], limit: Optional[str]) -> List[str]:
    if not limit:
        return hosts
    wanted = [x for x in limit.replace(",", " ").split() if x]
    for ip in wanted:
        try:
            ipaddress.IPv4Address(ip)
        except ipaddress.AddressValueError:
            sys.exit(f"ОШИБКА: --limit содержит невалидный IPv4: {ip!r}")
        if ip not in hosts:
            sys.exit(f"ОШИБКА: --limit адрес {ip} отсутствует в файле хостов")
    # сохранить порядок исходного файла
    wset = set(wanted)
    return [h for h in hosts if h in wset]


# ======================================================================
# Чтение учётных данных из stdin
# ======================================================================
def read_credentials() -> Tuple[str, str]:
    if sys.stdin.isatty():
        user = input("Юзернейм sudo-учётки: ").strip()
        password = getpass.getpass("Пароль (ввод скрыт): ")
    else:
        data = sys.stdin.read().splitlines()
        if len(data) < 2:
            sys.exit("ОШИБКА: ожидались две строки в stdin — юзернейм и пароль")
        user, password = data[0].strip(), data[1]
    if not user or not password:
        sys.exit("ОШИБКА: пустой юзернейм или пароль")
    return user, password


# ======================================================================
# Проверка пароля на первом доступном хосте
# ======================================================================
def validate_on_first(hosts: List[str], user: str, password: str,
                      connect_timeout: int, command_timeout: int) -> None:
    for host in hosts:
        r = SSHRunner(host, user, password,
                      connect_timeout=connect_timeout, command_timeout=command_timeout)
        try:
            r.connect()
        except AuthError:
            sys.exit(f"ОШИБКА: неверный пароль/учётка (проверено на {host}). "
                     f"Прогон остановлен, чтобы не заблокировать учётку на 73 станциях.")
        except (Unreachable, HostKeyError) as e:
            print(f"[{host}] недоступен для проверки учётки ({e}), пробую следующий…")
            continue
        try:
            r.validate_credentials()
        except AuthError:
            sys.exit(f"ОШИБКА: sudo отклонил пароль (проверено на {host}). Прогон остановлен.")
        finally:
            r.close()
        print(f"Учётные данные подтверждены на {host}.")
        return
    sys.exit("ОШИБКА: ни один хост недоступен — не на чем проверить учётные данные.")


# ======================================================================
# Обработка одного хоста
# ======================================================================
def process_host(host: str, mode: str, user: str, password: str,
                 ctx: ApplyCtx, log_dir: Path,
                 connect_timeout: int, command_timeout: int) -> Tuple[str, str, str, float]:
    t0 = time.monotonic()
    logger = HostLogger(log_dir, host)
    r = SSHRunner(host, user, password, connect_timeout=connect_timeout,
                  command_timeout=command_timeout, dry_run=ctx.dry_run, logger=logger)
    status, failed_step = "OK", ""
    try:
        if not ctx.dry_run:
            r.connect()
        else:
            logger.note("[dry-run] подключение не выполняется")
        if mode == "apply":
            apply_host(r, ctx, log_dir)
        elif mode == "verify":
            results = verify_host(r, ctx.vm_name, ctx.expect_vm)
            all_ok = True
            for name, ok, actual in results:
                logger.note(f"CHECK {name}: {'PASS' if ok else 'FAIL'} — {actual}")
                if not ok and not failed_step:
                    failed_step = name
                all_ok = all_ok and ok
            if not all_ok:
                status = "FAILED"
        elif mode == "rollback":
            rollback_host(r, keep_user=ctx.keep_user, vm_name=ctx.vm_name,
                          purge_image=ctx.purge_image)
    except StepFailed as e:
        status, failed_step = "FAILED", e.step
        logger.note(f"FAILED на шаге {e.step}: {e.detail}")
    except (Unreachable, HostKeyError) as e:
        status, failed_step = "UNREACHABLE", "connect"
        logger.note(f"UNREACHABLE: {e}")
    except AuthError as e:
        status, failed_step = "FAILED", "auth"
        logger.note(f"AUTH: {e}")
    except Exception as e:  # noqa: BLE001 — не ронять весь прогон из-за одного хоста
        status, failed_step = "FAILED", "internal"
        logger.note(f"ВНУТРЕННЯЯ ОШИБКА: {type(e).__name__}: {e}")
    finally:
        r.close()
        dur = time.monotonic() - t0
        logger.note(f"ИТОГ: {status}" + (f" (шаг: {failed_step})" if failed_step else "")
                    + f", {dur:.1f}s")
        logger.close()
    return host, status, failed_step, time.monotonic() - t0


# ======================================================================
# main
# ======================================================================
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Массовая подготовка станций к CTF (apply/verify/rollback).")
    sub = p.add_subparsers(dest="mode", required=True)
    for name, help_ in (("apply", "применить настройки"),
                        ("verify", "проверить настройки, ничего не меняя"),
                        ("rollback", "вернуть сохранённое состояние")):
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("--hosts", required=True, help="txt-файл со списком IP (по одному на строку)")
        sp.add_argument("--limit", help="подмножество IP из того же файла (через запятую/пробел)")
        sp.add_argument("--parallel", type=int, default=10, help="число параллельных хостов (деф. 10)")
        sp.add_argument("--vm-name", default="ctf-kali", help="имя ВМ (деф. ctf-kali)")
        sp.add_argument("--admin-ip", help="IP управляющей машины (для записи в бэкап)")
        sp.add_argument("--connect-timeout", type=int, default=15, help="таймаут подключения, с")
        sp.add_argument("--command-timeout", type=int, default=180, help="таймаут команды, с")
        sp.add_argument("--dry-run", action="store_true", help="показать команды, ничего не выполняя")
        if name == "apply":
            sp.add_argument("--image-url", help="URL LAN-зеркала архива с ВМ Kali (7z/zip/rar/tar — формат по содержимому)")
            sp.add_argument("--image-sha256", help="ожидаемая sha256 образа")
            sp.add_argument("--vm-memory", type=int, default=4096,
                            help="RAM ВМ, МБ (деф. 4096; кламп ≤50%% RAM станции)")
            sp.add_argument("--vm-cpus", type=int, default=4,
                            help="число vCPU (деф. 4; кламп ≤ nproc станции)")
            sp.add_argument("--vm-vram", type=int, default=256,
                            help="видеопамять ВМ, МБ (деф. 256; максимум 256)")
            sp.add_argument("--vm-resolution",
                            help="разрешение гостя ШxВ, напр. 1920x1080 (чтобы полный экран без чёрных полей)")
            sp.add_argument("--download-rate",
                            help="лимит скорости загрузки на хост для curl, напр. 50M (щадит зеркало)")
        if name == "verify":
            sp.add_argument("--no-vm", action="store_true",
                            help="не проверять ВМ/fullscreen/ярлык (apply запускался без образа)")
        if name == "rollback":
            sp.add_argument("--keep-user", action="store_true",
                            help="не удалять ctf: откатить ВМ к снапшоту, ~ctf к золотому шаблону, "
                                 "заблокировать вход (следующий apply без загрузки образа)")
            sp.add_argument("--purge-image", action="store_true",
                            help="удалить и сохранённую копию образа ВМ (/var/lib/ctf-golden целиком); "
                                 "без флага копия остаётся, и следующий apply не качает образ")
        if name == "apply":
            sp.add_argument("--reset-user", action="store_true",
                            help="перед раскаткой вернуть ~ctf и ВМ к золотому шаблону "
                                 "(удаляет всё, что оставили прошлые участники)")
            sp.add_argument("--force-image", action="store_true",
                            help="удалить старую ВМ, снапшот и золотой шаблон и раскатать образ "
                                 "из --image-url заново (пользователь ctf сохраняется)")
    return p


def _quiet_paramiko() -> None:
    # paramiko шумит трейсбеками в stderr, пока станция ещё перезагружается
    # ("Error reading SSH protocol banner"). Наш код эти ошибки ловит и
    # переподключается, поэтому глушим внутренний лог транспорта.
    log = logging.getLogger("paramiko")
    log.setLevel(logging.CRITICAL)
    log.addHandler(logging.NullHandler())
    logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)


def main(argv=None) -> int:
    _quiet_paramiko()
    args = build_parser().parse_args(argv)

    hosts_path = Path(args.hosts)
    hosts = parse_hosts_file(hosts_path)
    hosts = apply_limit(hosts, args.limit)
    print(f"Прочитано хостов: {len(hosts)}")

    image_url = getattr(args, "image_url", None)
    image_sha = getattr(args, "image_sha256", None)
    if args.mode == "apply" and bool(image_url) != bool(image_sha):
        sys.exit("ОШИБКА: --image-url и --image-sha256 задаются вместе.")
    if getattr(args, "force_image", False) and not image_url:
        sys.exit("ОШИБКА: --force-image требует --image-url и --image-sha256 (новый образ).")
    if getattr(args, "purge_image", False) and getattr(args, "keep_user", False):
        sys.exit("ОШИБКА: --purge-image и --keep-user несовместимы (--keep-user сохраняет ВМ у ctf).")

    parallel = max(1, min(args.parallel, len(hosts)))
    show_progress = (parallel == 1)
    expect_vm = (not getattr(args, "no_vm", False)) if args.mode == "verify" else bool(image_url and image_sha)
    ctx = ApplyCtx(vm_name=args.vm_name, image_url=image_url, image_sha256=image_sha,
                   show_progress=show_progress, dry_run=args.dry_run, expect_vm=expect_vm,
                   vm_memory=getattr(args, "vm_memory", 4096),
                   vm_cpus=getattr(args, "vm_cpus", 4),
                   vm_vram=getattr(args, "vm_vram", 256),
                   vm_resolution=getattr(args, "vm_resolution", None),
                   download_rate=getattr(args, "download_rate", None),
                   keep_user=getattr(args, "keep_user", False),
                   purge_image=getattr(args, "purge_image", False),
                   reset_user=getattr(args, "reset_user", False),
                   force_image=getattr(args, "force_image", False))

    # учётные данные из stdin
    user, password = read_credentials()

    # неверный пароль определяем на первом доступном хосте
    if not args.dry_run:
        validate_on_first(hosts, user, password, args.connect_timeout, args.command_timeout)

    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    log_dir = SCRIPT_DIR / "logs" / ts
    log_dir.mkdir(parents=True, exist_ok=True)
    print(f"Логи: {log_dir}")
    if args.admin_ip:
        (log_dir / "admin_ip.txt").write_text(args.admin_ip + "\n", encoding="utf-8")

    print(f"Режим: {args.mode} | хостов: {len(hosts)} | параллельно: {parallel}"
          + (" | DRY-RUN" if args.dry_run else ""))

    results: List[Tuple[str, str, str, float]] = []
    with ThreadPoolExecutor(max_workers=parallel) as ex:
        futs = {ex.submit(process_host, h, args.mode, user, password, ctx, log_dir,
                          args.connect_timeout, args.command_timeout): h for h in hosts}
        for fut in as_completed(futs):
            host, status, step, dur = fut.result()
            results.append((host, status, step, dur))
            tag = status + (f"({step})" if step else "")
            print(f"  [{host}] {tag}  {dur:.1f}s")

    # summary.csv
    results.sort(key=lambda x: _ip_key(x[0]))
    summary = log_dir / "summary.csv"
    with summary.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["host", "mode", "status", "failed_step", "duration_s"])
        for host, status, step, dur in results:
            w.writerow([host, args.mode, status, step, f"{dur:.1f}"])

    # сводка в консоль
    ok = [r for r in results if r[1] == "OK"]
    failed = [r for r in results if r[1] == "FAILED"]
    unreach = [r for r in results if r[1] == "UNREACHABLE"]
    print("\n==== СВОДКА ====")
    print(f"OK: {len(ok)} | FAILED: {len(failed)} | UNREACHABLE: {len(unreach)} | всего: {len(results)}")
    print(f"summary.csv: {summary}")

    retry = [r[0] for r in results if r[1] in ("FAILED", "UNREACHABLE")]
    if retry:
        print("\nУпавшие/недоступные хосты (строка для повтора через --limit):")
        for host, status, step, _ in results:
            if status in ("FAILED", "UNREACHABLE"):
                print(f"  {host}  [{status}{'/' + step if step else ''}]")
        print("\n--limit " + ",".join(retry))
        return 1
    print("Все хосты обработаны успешно.")
    return 0


def _ip_key(ip: str):
    try:
        return int(ipaddress.IPv4Address(ip))
    except ipaddress.AddressValueError:
        return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)

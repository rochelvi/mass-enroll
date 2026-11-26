#!/usr/bin/env python3
"""Массовая перезагрузка станций по SSH.

Отдельная утилита рядом с mass_enroll.py: тот же разбор --hosts, та же
аутентификация из stdin, тот же paramiko. Пароль нигде не логируется.

Примеры:
    python reboot_all.py --hosts ips.txt
    python reboot_all.py --hosts ips.txt --limit 10.201.171.1 --wait
    python reboot_all.py --hosts ips.txt --parallel 20 --dry-run
"""
from __future__ import annotations

import argparse
import csv
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import List, Tuple

from ssh_runner import SSHRunner, AuthError, HostKeyError, Unreachable
# переиспользуем готовое из основной утилиты
from mass_enroll import (parse_hosts_file, apply_limit, read_credentials,
                         validate_on_first, _quiet_paramiko, _ip_key, SCRIPT_DIR)


def reboot_host(host: str, user: str, password: str, *, wait: bool, dry_run: bool,
                connect_timeout: int, command_timeout: int,
                wait_timeout: int) -> Tuple[str, str, float]:
    t0 = time.monotonic()
    r = SSHRunner(host, user, password, connect_timeout=connect_timeout,
                  command_timeout=command_timeout, dry_run=dry_run)
    status = "REBOOTED"
    try:
        if dry_run:
            print(f"  [{host}] DRY-RUN: sudo reboot" + (" + ожидание возврата" if wait else ""))
            return host, "DRY-RUN", 0.0
        r.connect()
        if wait:
            # reboot + дождаться, пока SSH снова ответит
            r.reboot_and_wait(up_timeout=wait_timeout)
            status = "BACK"
        else:
            # послать reboot и не ждать (sleep 1 — чтобы sudo успел вернуть управление)
            r.sudo("(sleep 1 && reboot) >/dev/null 2>&1 &", timeout=20)
    except AuthError as e:
        status = f"FAILED(auth: {e})"
    except (Unreachable, HostKeyError) as e:
        status = f"UNREACHABLE({e})"
    except Exception as e:  # noqa: BLE001 — один хост не должен ронять остальные
        status = f"FAILED({type(e).__name__}: {e})"
    finally:
        r.close()
    return host, status, time.monotonic() - t0


def main(argv=None) -> int:
    _quiet_paramiko()
    p = argparse.ArgumentParser(description="Массовая перезагрузка станций по SSH.")
    p.add_argument("--hosts", required=True, help="txt-файл со списком IP (по одному на строку)")
    p.add_argument("--limit", help="подмножество IP из того же файла (через запятую/пробел)")
    p.add_argument("--parallel", type=int, default=10, help="число параллельных хостов (деф. 10)")
    p.add_argument("--wait", action="store_true",
                   help="ждать, пока каждая станция вернётся по SSH после перезагрузки")
    p.add_argument("--wait-timeout", type=int, default=300, help="сколько ждать возврата, с (деф. 300)")
    p.add_argument("--connect-timeout", type=int, default=15, help="таймаут подключения, с")
    p.add_argument("--command-timeout", type=int, default=60, help="таймаут команды, с")
    p.add_argument("--dry-run", action="store_true", help="показать, что будет сделано, не выполняя")
    args = p.parse_args(argv)

    hosts = apply_limit(parse_hosts_file(Path(args.hosts)), args.limit)
    print(f"Прочитано хостов: {len(hosts)}")

    parallel = max(1, min(args.parallel, len(hosts)))
    user, password = read_credentials()
    if not args.dry_run:
        validate_on_first(hosts, user, password, args.connect_timeout, args.command_timeout)

    print(f"Перезагрузка: хостов {len(hosts)} | параллельно {parallel}"
          + (" | с ожиданием возврата" if args.wait else "")
          + (" | DRY-RUN" if args.dry_run else ""))

    results: List[Tuple[str, str, float]] = []
    with ThreadPoolExecutor(max_workers=parallel) as ex:
        futs = {ex.submit(reboot_host, h, user, password, wait=args.wait,
                          dry_run=args.dry_run, connect_timeout=args.connect_timeout,
                          command_timeout=args.command_timeout,
                          wait_timeout=args.wait_timeout): h for h in hosts}
        for fut in as_completed(futs):
            host, status, dur = fut.result()
            results.append((host, status, dur))
            print(f"  [{host}] {status}  {dur:.1f}s")

    results.sort(key=lambda x: _ip_key(x[0]))
    # лог-файл с результатами
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    log_dir = SCRIPT_DIR / "logs" / f"reboot_{ts}"
    log_dir.mkdir(parents=True, exist_ok=True)
    with (log_dir / "reboot.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["host", "status", "duration_s"])
        for host, status, dur in results:
            w.writerow([host, status, f"{dur:.1f}"])

    bad = [h for h, s, _ in results if s.startswith(("UNREACHABLE", "FAILED"))]
    print("\n==== СВОДКА ====")
    print(f"Успешно: {len(results) - len(bad)} | проблемных: {len(bad)} | всего: {len(results)}")
    print(f"Лог: {log_dir / 'reboot.csv'}")
    if bad:
        print("\nПроблемные хосты (строка для повтора через --limit):")
        print("--limit " + ",".join(bad))
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)

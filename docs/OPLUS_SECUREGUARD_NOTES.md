# Заметки по OPLUS secureguard (Find X8, MT6991)

Источник: официальный репозиторий OPPO
`oppo-source/android_kernel_modules_and_devicetree_oppo_mt6991`,
каталог `vendor/oplus/kernel/secureguard` (sparse clone, ветка базы
Android 15; исходников ColorOS 17 вендор пока не выложил).

## Два независимых LKM

| Модуль | Сборка | Механизм |
| --- | --- | --- |
| `oplus_secure_guard` | `gki2.0/rootguard` | tracepoints `sys_enter`/`sys_exit`, поиск tracepoint сканом от `__tracepoint_dma_fence_emit` |
| `oplus_secure_guard_new` | `gki2.0/rootguard_new` | kprobe/kretprobe, без tracepoints |

Оба строятся как `CONFIG_OPLUS_KERNEL_SECURE_GUARD=m` и являются
загружаемыми `.ko`.

## Что детектируют

- Повышение uid/euid/gid/egid после syscall; `SIGKILL` у старого guard.
- Исполнение из `/data` под root-uid; отчёт и блокировка.
- Установку id 0 при `CAP_SETUID`/`CAP_SETGID` (set*id, capset).
- Перезагрузку sepolicy (`sel_write_load`).
- Heap-spray по `ip_setsockopt`/`do_ipv6_setsockopt`, `setxattr`,
  `cpuinfo_open` (счётчики 10 с / 200 вызовов).
- В новом guard: kretprobes на `do_execveat_common`, `futex`, `ppoll`,
  `epoll_pwait`, `ioctl`, `rt_tgsigqueueinfo`, `nanosleep`,
  `rt_sigtimedwait`.

## Ключевые точки bypass

- `g_boot_state` (`__ro_after_init`, выставляется из `verified_bootstate`)
  управляет большинством проверок старого guard, но не всех новых.
- Зарегистрированные tracepoint-хэндлеры (старый) и kprobe-имена (новый).
- `oplus_task_struct`: `sg_scno/sg_uid/sg_euid/sg_gid/sg_egid/sg_flag`.
- Genl-семейство `secure_guard` и `kevent_pid` для отчётов.
- Наш SDK (`module_bypass_oplus_secure_guard.cpp`) уже патчит
  `handler_pre`/`uid_ret_handler`/`g_boot_state` для имён
  `oplus_secure_guard`, `oplus_secure_guard_new`, `oplus_security_guard`.

## `oplus_secure_common` - это не guard

Отдельный вендорный драйвер AVB/secure-информации, отдаёт
`/proc/oplus_secure_common/{avbKeySha256,secureType,secureSNBound,CryptoKeyUnsupport}`.
Ни Shark-en 2.6.4, ни FinaSU его не выгружают. Удаление узлов - тоже
несоответствие; для скрытности лучше подменять значения, а не убирать модуль.

## Факты с устройства (PKB110, 2026-12-19)

- `/vendor_dlkm/lib/modules/oplus_secure_guard_new.ko` существует, но не загружен.
- `riskdetect` остановлен, guard-модулей в `/proc/modules` нет.
- Загружен только `oplus_secure_common` (refcount 0, holders 0 - от него
  никто не зависит, каскада при выгрузке не будет).

## Что остаётся после нашего bypass

Наш SDK патчит `handler_pre`/`uid_ret_handler`/`g_boot_state` и терминальные
функции отчётов и убийств. Не покрыто:

- счётчики heap-spray (`oplus_heapspray_check`) и их kretprobe-обработчики;
- проверка перезагрузки sepolicy (`oplus_sepolicy_reload`) без unlock-гейта в
  `rootguard_new`;
- entry-обработчики uid-kretprobe и сами регистрации kprobe/kretprobe;
- учёт uid в `oplus_task_struct`;
- genl-канал `secure_guard`, в который демон может отправить pid.

Важный нюанс: обнуление `g_boot_state` выставляет GREEN («locked»), а не
ORANGE. Это убирает все ветки «unlocked ⇒ пропустить», поэтому на
разлоченном устройстве остаточные непропатченные проверки становятся
**активнее** после патча. Полагаться только на обнуление нельзя; это стоит
учесть при следующей правке bypass.


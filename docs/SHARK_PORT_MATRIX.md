# Матрица переноса Shark-en 2.6.4 → JellySU

Источник: неизменённый снимок `jailbreak-providers/shark/upstream-2.6.4/`
(commit `18f974c9`), инвентарь ELF `jailbreak-providers/shark/native-inventory.json`
(сверяется с APK через `python build_runners.py --apk <APK>`), карта
`PROFILE_BY_RELEASE` и launcher-таблица из `MainActivity.kt` 2.6.4.

Статусы: **проверено** — есть успешный лог устройства; **не проверено** —
код/бинарь есть, устройство не подтверждало; **не портировано** — ещё нет
JellySU-обвязки.

## Волна 1. OPLUS / OnePlus 6.6.118 и 6.6.127

| Цепочка | ELF | `uname -r` | Engine / feature | Launcher | Исходник | Handover JellySU | Hardening | Статус |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| k66118 | `libk66118.so` | `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k` (PKB110 / Find X8), `g9bc34d5b0c79-abogki537459655`, `gf72a02f47f4b-abogki551678766`, `ge56cf6b09cca-ab15511674`, `gb1422e39c313-abogki552867473`, `gb9cc6ec16bc8-abogki536571621`, `gc901ea41aa32-ab15981388`, `6.6.127-abA566BXXSFDZK1`, `6.6.127-g94150e51ff28-ab16242081` | rust-kplant `k66118` | `run` | да | `bs --handover`, direct-child `__plant --auto` | `oplus-v1` | **проверено** (успешный лог 2.6.4); JellySU-обвязка есть, derived-сборка нет |
| k66118 HyperOS 4 | `libk66118.so` | `6.6.118-android15-8-g0908354dac1b-ab16143355` | rust-kplant `k66118` | `run` | да | как k66118 | `oplus-v1` | не проверено |
| k66118 варианты X8PROMAX / X7PRO / F7 / PADMINI / ANNIBALE | `libk66118.so` | выбор варианта динамический (`resolveOnePlus13Variant`) | rust-kplant `k66118` | `run` | да | как k66118 | `oplus-v1` | не проверено |

## Волна 2. Остальные OPLUS / OnePlus / Qualcomm

| Цепочка | ELF | `uname -r` | Engine / feature | Launcher | Исходник | Статус |
| --- | --- | --- | --- | --- | --- | --- |
| k61821 | `libk61821.so` | `6.18.21-...-gf957accaf563-ab15926176-4k`, `g7fcbffcad3e1-ab16353812`, `g1d099fcb35e0-abogki540753930`, `g73d8f0bd19e0-ab16191870`, `gedb80646c73d-ab16663371` | rust-k61821 | `run` | да | не портировано |
| k61821p | `libk61821p.so` | `6.18.21-...-g284297031c53-abogki555938958-4k` | C-plant `K61821P_plant.c` | `run` | исходник есть, но `build-all.sh` 2.6.4 этот `.so` не собирает | не проверено |
| k61821p553 | `libk61821p553.so` | `6.18.21-...-g284297031c53-abogki553682993-4k` | C-plant `K61821P553_plant.c` | `run` | то же | не проверено |
| k61821g805 | `libk61821g805.so` | `6.18.21-...-g805aa6adea19-abogki576585092-4k` | C-plant `K61821G805_plant.c` | `run` | то же | не проверено |
| k61821g805b | `libk61821g805b.so` | `6.18.21-...-g805aa6adea19-abogki565292102-4k` | C-plant `K61821G805B_plant.c` | `run` | то же | не проверено |
| k61821r (Wacom) | `libk61821r.so` | `6.18.21-...-g5489049a8442-ab16881216-4k` | pinned-native | `--mode=real_cred` | **нет** — только ELF | не портировано |
| k61238 | `libk61238.so` | `6.12.38-android16-5-g844001fb8721-ab14552068-4k` | rust-kplant `k61238` | `run` | да | не портировано |
| k61258 | `libk61258.so` | `6.12.58-android16-6-g7704a1ae279b-ab15213644-4k`, `g925a103d123c-ab15898589-4k` (Find X9 / OPG07) | rust-kplant `k61258` | `run` | да | не портировано |
| k61269 | `libk61269.so` | `6.12.69-...-g242e1a07f878-ab15865446`, `g5fd39602326e-ab16372235`, `g586bfab1b9c5-abogki536749445`, `6.12.30-g6e872b4863d6-ab13847919` | rust-kplant-legacy `k61269` | `run` | да (замороженная обёртка 2.6.1) | не портировано |
| k61269 Note15 | `libk61269.so` | `6.12.69-...-g014ca48a80ee-ab15889839`, `g0a1dc0413ec7-ab16271006` | rust-kplant-legacy `k61269` | `run` | да | не портировано |

## Волна 3. vivo / Xiaomi / MediaTek и прочие

| Цепочка | ELF | `uname -r` | Engine / feature | Launcher | Исходник | Статус |
| --- | --- | --- | --- | --- | --- | --- |
| v2502 (X300PRO 6.12.58) | `libv2502.so` | `6.12.58-android16-6-g7dd0640b94c9-abogki583693127-4k` | rust-kplant `v2502` | `run` | да | не портировано |
| v2502w (X300PRO 6.12.81) | `libv2502w.so` | `6.12.81-android16-6-g653286294e02-abogki584972954-4k` | rust-kplant `v2502w` | `run` | да | не портировано |
| v2562 | `libv2562.so` | `6.12.58-android16-6-g09eda8c8505a-ab15950084-4k`, `ga0924fec0959-ab16880834-4k` | rust-kplant `v2562` | `run` | да | не портировано |
| cph2841 | `libcph2841.so` | `6.12.69-android16-6-gb1d12d482d76-ab16966461-4k` | rust-kplant `cph2841` | `run` | да | не портировано |

## Pinned ELF без исходников (волна 2/3)

Только готовые бинари из APK 2.6.4; лицензия/источник требуют подтверждения у
upstream, временно упаковываются как pinned с provenance-записью.

| ELF | `uname -r` | Launcher | ExploitKind |
| --- | --- | --- | --- |
| `libk61157.so` | `6.1.157-android14-11-o-g3d5d51510424`, `ge6e1b4945763` | `ksu` | CVE61157 |
| `libk61157k80.so` | `6.1.157-android14-11-g2de7246565ac-mi` | `ksu` | CVE61157_K80 |
| `libkace5.so` | `6.1.157-android14-11-o-g7cdd565ce1ed`, `gaf313efe1149` | `ksu` | CVE61157_ACE5 |
| `libflourite.so` | `6.1.157-android14-11-g14047afecd8b-ab16012876` | `ksu` | CVE61157_FLOURITE |
| `libflourite308.so` | `6.1.157-android14-11-g78a0a76cd7b7-ab15497637` | `ksu` | CVE61157_FLOURITE_308 |
| `libnote14pro.so` | `6.1.157-android14-11-g22bc711aead3-ab15897457` | `ksu` | CVE61157_NOTE14PRO |
| `liblapis.so` | `6.1.157-android14-11-gb3d4cdadf339-ab16160610` | `ksu` | CVE61157_LAPIS |
| `libpadgo2.so` | `6.1.157-android14-11-o-g0d62917f9b14` | `ksu` | CVE61157_PADGO2 |
| `libxiaomi14tpro.so` | `6.1.157-android14-11-g0baf70f2581d-ab15659624` | `ksu` | CVE61157_XIAOMI14TPRO |
| `libop12g00d.so` | нет записи в `PROFILE_BY_RELEASE` 2.6.4 | `ksu` | CVE61157_OP12G00D |
| `libk61821r.so` | `6.18.21-android17-5-g5489049a8442-ab16881216-4k` | `--mode=real_cred` | WACOM61821R |

## Pinned ELF contract

Проверено на ELF из APK 2.6.4. Десять ELF семейства 61157 запускаются с
argv `[<dir>/<ELF>, ksu]`, выбираются по точному `uname -r` и получают
полный env-блок `runStreaming`. Управление идёт через
`PAYLOAD_CMD=sh <script> <pkg>`: ELF сами перезаписывают
`/data/local/tmp/ksu_stage.sh`. Варианты V2h игнорируют `$1` и целятся в
`me.weishu.kernelsu`, если менеджер не переопределён. `libk61821r.so`
принимает `--mode=real_cred` и вместо этого использует
`PYB110_MANAGER`/`--no-ksu`. У `libop12g00d.so` нет записи в
`PROFILE_BY_RELEASE` 2.6.4.

Риски при переносе:

- `__INIT_DONE__` feedback loop — маркер завершения влияет на следующий
  запуск; устаревший маркер надо сбрасывать перед стартом.
- Module-name coupling — поведение завязано на имя модуля; переименование
  при переносе ломает запуск.
- Env replacement — ELF получают полный env-блок вместо унаследованного
  окружения; переменные вне блока не пробрасываются.

## Служебные библиотеки

| ELF | Назначение | Решение |
| --- | --- | --- |
| `libsusfs_guard_lkm.so` | опциональный SUSFS guard для k61821 | только при `PYB110_SUSFS=1`, иначе `SUSFS_SKIP` |
| `libsusfs_guard_lkm_612.so` | опциональный SUSFS guard для остальных | то же |
| `libhybridmount.so` | VFS/KO монтирование (`PYB110_VFS_KO`) | переносить при поддержке VFS |
| `libstarter.so`, `libadb.so`, `libandroidx.graphics.path.so` | инфраструктура запуска | не цепочки эксплуатации |
| `libksud_universal.so` | универсальный `ksud` чужого менеджера | **исключено**, никогда не поставлять |

## Примечания

- `libv2502.so` соответствует CVE61258_X300PRO, а `libv2502w.so` — CVE99491_X300PRO:
  имена не совпадают с CVE, не переименовывать при переносе.
- `libk66118.so` уже используется JellySU как `plant-26618`
  (SHA-256 `85cd138691604557096ceb0217efbbb69e78a8c11d98a03698bdb1205140a37b`).
- Записи `PROFILE_BY_RELEASE` без строки в launcher-таблице (например
  `CVE61157_OP12G00D`) надо перепроверить по 2.6.4 перед переносом.
- Ни одно устройство не рекламируется, пока для его точного `uname -r` нет
  профиля и хотя бы одной подтверждённой загрузки цепочки.

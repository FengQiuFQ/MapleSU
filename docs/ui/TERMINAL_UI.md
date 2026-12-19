# JellySU Terminal UI

The manager is a terminal, not a terminal-themed app: a monospace grid,
box-drawing structure, keyboard first. This file is the design contract for the
terminal interface language. It is not a widget spec for the Android Compose UI.

Bilingual document: English first, then [Русский](#русский) mirroring the rules.

---

## English

### 1. Rules

1. **Monochrome first.** The UI must read with color off. Color is a hint,
   never the carrier of meaning.
2. **Two accents, both semantic.** Slime (turquoise) = active / OK. Jelly
   (pink-red) = deny / fail / destructive. Everything else is default ink or
   dim. No third accent.
3. **The gradient is mascot and icon only.** Pink-red → turquoise appears on
   the slime mascot and the app icon; chrome, panels and bars stay flat.
4. **Box hierarchy carries structure.** Thin `┌─┐` = shell and panels; heavy
   `┏━┓` = focus; double `╔═╗` = modal; dotted `╌` = quiet divider.
5. **Every state has a word.** Glyph + word + optional color. Never color alone.
6. **Decoration earns its row.** Drips are one row, the meter is one row, the
   mascot is four. Nothing decorative may push content off an 80×24 screen.

### 2. Glyphs and fallback

Single-width characters only: no emoji, no combining marks, no tabs.

| Role | Unicode | ASCII fallback |
| --- | --- | --- |
| Frame | `┌ ┐ └ ┘ ─ │ ├ ┤` | `+ + + + - \| + +` |
| Modal | `╔ ╗ ╚ ╝ ═ ║` | `+ + + + = \|` |
| Focus | `┏ ┓ ┗ ┛ ━ ┃` | reverse video + `>` |
| Selected | `▸` | `>` |
| Item | `▪` | `*` |
| Meta | `·` | `.` |
| Cursor | `▮` | `_` |
| Meter | `▰ ▱` | `# .` |
| Unknown | `┄` | `?` |
| Drip | `▀ ▄` | `~` |
| Mascot | `▄ █ ▀ ●` | `_ # - o` |
| Radio | `(•) ( )` | `(*) ( )` |
| Spinner | `⠋⠙⠹⠸` | `\|/-\` |

`--ascii` (or a non-UTF-8 locale) swaps the table in one place; layouts keep
the same cell widths.

### 3. Color, accent, glow

| Token | ANSI 256 | Truecolor | Use |
| --- | --- | --- | --- |
| ink | terminal default | fg | body text |
| dim | 240 | `#585858` | meta, hints, secondary borders |
| line | 238 | `#444444` | panel borders (optional) |
| slime | 86 | `#42F0D9` | active tab, focus marker, OK |
| jelly | 203 | `#F0426E` | deny, fail, destructive |
| band | reverse / 236 | `#303030` | selection |

- **Glow** = bold + accent on one glyph run (marker, active tab name, meter
  head), dim around it. Never color a whole row or fill a background to fake
  glow.
- 16-color fallback: bold cyan (36) and bold magenta (35).
- On light terminal backgrounds, turquoise 86 fails contrast: use dark cyan
  (30) and dark red (31) instead.
- `NO_COLOR` or `TERM=dumb` → pure monochrome; layout does not change.
- **Mascot only:** a per-glyph ramp over the seven brand stops. 256-color
  approximation, top to bottom: `86 → 63 → 203` (turquoise specular top-left,
  pink-red underside). 16-color: `96 → 95 → 95`.

### 4. Components

**Frame hierarchy.** Shell = thin; section panel = thin with a title notch;
focus = heavy; modal = double on top of a dimmed body.

```text
╔═ CONFIRM ════════════════════════╗
║ Reboot now? 2 modules staged.    ║
║ ▸ Reboot        ▪ Later          ║
╚══════════════════════════════════╝
```

**Drip rail.** One row under the wordmark, dim: a `▀` run under the title and
two to four `▄` drops at irregular gaps. It never runs under content and never
wraps.

```text
▀▀▀▀▀▀▀▀▀▀▀▀      ▄        ▄▄     ▄
```

**Segmented status bar.** Four groups × four cells, groups separated by `│`.
`▰` ready, `▱` absent, `┄` unknown. Labels sit under the groups. Unknown is
never rendered as absent.

```text
STATUS   ▰▰▰▰│▰▰▰▰│▰▰▱▱│▰▱▱▱   11/16
          SU   MOD  KERN  JB
```

**Badges.** Fixed-width state words: `[ OK ]` `[WARN]` `[FAIL]` `[ -- ]`
`[BUSY]`. Values may vary in width (`[full]`, `[ EN ]`, `[ON ]`, `[off]`).

**Row grammar.** One marker column, one name, dim meta, right-aligned value:

```text
▸ maple-onepiece       v1.2.3    [ON ]   update
```

**Focus.** Heavy border or `▏label▕`, plus the single `▸` marker. Reverse band
is optional; color alone is not enough.

**Mascot.** The `tui` variant (`MASCOT.md`): four rows, gradient allowed here
only. Eyes blink `●` → `–` if motion is on.

### 5. Layout, navigation, keys

- Minimum 80×24; target 100×30; a context rail appears at ≥120 columns.
- Fixed chrome: header (2 rows), tab bar (1), footer keys (1). Only the body
  scrolls; borders never scroll off.
- 1 cell inner padding, 2 column gutters, panels inset 2 cells.
- Fixed tab order: Home, Jailbreak, Modules, Superuser, Logs, Settings.
- Truncate paths in the middle with `…`; truncate names at the end.
- Long text wraps inside a panel; a frame line never wraps.
- Keep decorative glyphs out of text users copy (paths, ids, codes).

| Key | Action |
| --- | --- |
| `↑↓` / `jk` | move |
| `←→` / `hl` | section or tab |
| `Enter` | open / toggle / confirm |
| `Tab` | next pane |
| `/` | filter |
| `?` | keys |
| `q` / `Esc` | back |
| `Ctrl+K` | command palette |

Localization: English and Russian share one layout. Labels stay ≤14 cells;
Russian gets 20–30% width slack. Command names, module ids, error codes and
numbers are never translated and always render LTR.

### 6. Screens

Sample values (versions, uids, times) are illustrative.

#### Home

Identity, environment health, and the few actions that matter.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ JELLYSU · Manager                                            ultra · SDK 1.4 │
│ ▀▀▀▀▀▀▀▀▀▀▀▀               ▄              ▄▄             ▄                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ ▏HOME▕   Jailbreak   Modules   Superuser   Logs   Settings                   │
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│    ▄▄▄▄▄                                                                     │
│   █ ● ● █            JellySU Ultra · 0.9.1                      [ OK ]       │
│   █▄▄▄▄▄█            root manager · Android 17 · arm64-v8a                   │
│     ▀ ▀              SDK 1.4 · KernelSU-compatible                           │
│                                                                              │
│  STATUS   ▰▰▰▰│▰▰▰▰│▰▰▱▱│▰▱▱▱   11/16                                        │
│            SU  MOD  KERN  JB                                                 │
│                                                                              │
│  ┌─ ENVIRONMENT ──────────────────────────────────────────────────────────┐  │
│  │ work mode    Ultra (A)                                          [ OK ] │  │
│  │ sdk          1.4 · current                                      [ OK ] │  │
│  │ jailbreak    idle · no lease                                    [ -- ] │  │
│  │ reboot       not required                                       [ OK ] │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ┌─ ACTIONS ──────────────────────────────────────────────────────────────┐  │
│  │ ▸ Install / update SDK…                                                │  │
│  │ ▪ Patch a boot image…                                                  │  │
│  │ ▪ Check for manager update                                             │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
├──────────────────────────────────────────────────────────────────────────────┤
│ <tab> focus  <enter> open  / filter  ? keys  q back                          │
└──────────────────────────────────────────────────────────────────────────────┘
```

Meter groups are SU · modules · kernel · jailbreak. Unknown is `┄`, never
`▱`. The mascot is the only gradient on the screen.

#### Jailbreak

Method choice, real target facts, stage progress and lease.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ JELLYSU · Manager                                              target PKB110 │
│ ▀▀▀▀▀▀▀▀▀▀▀▀               ▄              ▄▄             ▄                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ HOME   ▏Jailbreak▕   Modules   Superuser   Logs   Settings                   │
├──────────────────────────────────────────────────────────────────────────────┤
│  target   PKB110 · Android 17 · KMI 6.6.118               [ OK ]             │
│                                                                              │
│  ┌─ METHOD ───────────────────────────────────────────────────────────────┐  │
│  │ ▸ (•) dirtyfrag       verified provider · ccd61e7                      │  │
│  │   ( ) ghostlock       exact profile required                           │  │
│  │   ( ) maplesu_93260   scans full plant log                             │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ┌─ RUN ──────────────────────────────────────────────────────────────────┐  │
│  │ stage                                                     daemon ready │  │
│  │ progress                                           ▰▰▰▰▰▰▱▱▱▱▱▱   6/12 │  │
│  │ lease                                      jb-7f3a · live · 04:12 left │  │
│  │ backend                                                            KSU │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ▸ Run    ▪ Cancel    ▪ Details                                              │
├──────────────────────────────────────────────────────────────────────────────┤
│ <enter> run  <esc> cancel  l log  ? keys                                     │
└──────────────────────────────────────────────────────────────────────────────┘
```

The stage word is always present; the bar never carries the state alone.
Method names and provider facts are real, not translated.

#### Modules

Installed set, toggles, updates, batch target.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ JELLYSU · Manager                                   11 installed · 2 updates │
│ ▀▀▀▀▀▀▀▀▀▀▀▀               ▄              ▄▄             ▄                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ HOME   Jailbreak   ▏Modules▕   Superuser   Logs   Settings                   │
├──────────────────────────────────────────────────────────────────────────────┤
│  / filter…                                                                   │
│                                                                              │
│  ┌─ INSTALLED ────────────────────────────────────────────────────────────┐  │
│  │ ▸ maple-onepiece       v1.2.3    [ON ]   update                        │  │
│  │   zygisk-next          v3.0.1    [ON ]                                 │  │
│  │   slimbox              v1.9.0    [off]                                 │  │
│  │   systemless-hosts     v4.2.0    [ON ]   update                        │  │
│  │   busybox-ndk          v1.36.1   [ON ]                                 │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ▸ Install from file    ▪ Repositories    ▪ Batch                            │
│                                                                              │
│  reboot required: no · modules dir  /data/adb/modules                        │
├──────────────────────────────────────────────────────────────────────────────┤
│ <enter> toggle  i install  r repo  ? keys                                    │
└──────────────────────────────────────────────────────────────────────────────┘
```

A batch keeps its position and reboot need; partial completion is never
projected as a full success.

#### Superuser

Pending requests pinned above the app list.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ JELLYSU · Manager                                      1 pending · 4 allowed │
│ ▀▀▀▀▀▀▀▀▀▀▀▀               ▄              ▄▄             ▄                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ HOME   Jailbreak   Modules   ▏Superuser▕   Logs   Settings                   │
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌─ PENDING ──────────────────────────────────────────────────────────────┐  │
│  │ com.example.app  10240  su -c id          ▸ Allow  ▪ Deny              │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ┌─ APPS ─────────────────────────────────────────────────────────────────┐  │
│  │ ▸ com.android.shell      2000   [ALLOW]   2 min ago                    │  │
│  │   org.termux            10123   [ALLOW]   1 h ago                      │  │
│  │   com.example.rootcheck 10240   [DENY ]   yesterday                    │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ▸ Policy    ▪ Forget app    ▪ Clear log                                     │
├──────────────────────────────────────────────────────────────────────────────┤
│ <enter> act  p policy  f forget  ? keys                                      │
└──────────────────────────────────────────────────────────────────────────────┘
```

A deny renders the word `[DENY ]` in jelly accent, not a red wall.

#### Logs

One filter row, a copy-safe stream, follow mode.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ JELLYSU · Manager                                       follow on · 3 errors │
│ ▀▀▀▀▀▀▀▀▀▀▀▀               ▄              ▄▄             ▄                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ HOME   Jailbreak   Modules   Superuser   ▏Logs▕   Settings                   │
├──────────────────────────────────────────────────────────────────────────────┤
│  sulog · 200 lines · sources: su mod jb sdk kern                             │
│  / filter      level: all ▾   source: all ▾                                  │
│                                                                              │
│  ┌─ STREAM ───────────────────────────────────────────────────────────────┐  │
│  │ 12:04:01  su    allow  uid=10123  su -c id                             │  │
│  │ 12:04:02  mod   mount  maple-onepiece                                  │  │
│  │ 12:04:05  jb    stage  daemon ready                                    │  │
│  │ 12:04:09  su    deny   uid=10240  policy                               │  │
│  │ 12:04:11  sdk   ok     helper 1.4                                      │  │
│  │ ▸12:04:12  kern  idle   wait queue 0                                   │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ▮ following · <space> pause · e export · c clear                            │
├──────────────────────────────────────────────────────────────────────────────┤
│ <space> pause  e export  c clear  ? keys                                     │
└──────────────────────────────────────────────────────────────────────────────┘
```

The `▮` cursor pulses only when motion is on; pause keeps the word
`paused`.

#### Settings

Appearance, behavior, about. Every playful option has an off switch.

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ JELLYSU · Manager                                            ultra · SDK 1.4 │
│ ▀▀▀▀▀▀▀▀▀▀▀▀               ▄              ▄▄             ▄                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ HOME   Jailbreak   Modules   Superuser   Logs   ▏Settings▕                   │
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│  ┌─ APPEARANCE ───────────────────────────────────────────────────────────┐  │
│  │ language   English · Русский                                    [ EN ] │  │
│  │ theme      Terminal mono                                         [ ▾ ] │  │
│  │ accents    slime · 2 max                                            ▰▰ │  │
│  │ motion     full · reduce · off                                  [full] │  │
│  │ glyphs     unicode                                               [ON ] │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ┌─ BEHAVIOR ─────────────────────────────────────────────────────────────┐  │
│  │ confirm destructive actions                                      [ON ] │  │
│  │ auto-follow logs                                                 [ON ] │  │
│  │ keep screen awake                                                [off] │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ┌─ ABOUT ────────────────────────────────────────────────────────────────┐  │
│  │ JellySU 0.9.1 · SDK 1.4 · ayyko-wewe/MapleSU                           │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
├──────────────────────────────────────────────────────────────────────────────┤
│ ↑↓ move  <enter> change  ? keys  q back                                      │
└──────────────────────────────────────────────────────────────────────────────┘
```

`motion` is a three-way value, not a hidden preference: `full`, `reduce`,
`off`.

### 7. Moments · изюминка

Small, optional, never in the way.

| Moment | What happens | Off switch |
| --- | --- | --- |
| Launch | the wordmark drips two frames; any key skips | `motion` |
| Idle | mascot blinks about every 20 s | `motion` |
| Stage change | one drop falls in the header rail; no spinner noise | `motion` |
| Meter tick | a new `▰` blinks once when a subsystem becomes ready | `motion` |
| SU deny | a flat slime `▬ ×` sits in the result line | never (no motion) |
| Palette `jelly` | the mascot wobbles once and adds a drip for the session | `motion` |

### 8. Practical constraints

- Alternate screen; hide the cursor except in inputs; restore terminal state on
  exit and on crash.
- Redraw changed lines only; no full-screen flash. Re-layout on resize
  (`SIGWINCH`), never crop the footer away.
- Decorative motion ≤ 2 fps, stops on `reduce`/`off` and under
  `JELLYSU_MOTION=0`.
- No meaning in color alone; test on dark and light backgrounds and with
  `NO_COLOR`.
- Single-width glyphs only; ambiguous-width characters (e.g. `●`, `▸`) never sit
  at a frame edge.
- Logs are a virtualized ring buffer; filter and follow are one row each.
- `--plain` keeps reading order stable for screen readers and pipes.

---

## Русский

Тот же контракт по-русски. Терминальный интерфейс JellySU: моноширинная сетка,
иерархия рамок, управление с клавиатуры.

### Правила

1. **Сначала монохром.** Интерфейс читается без цвета; цвет только подсказка.
2. **Два акцента, оба смысловые.** Slime (бирюза) = активное / OK. Jelly
   (розово-красный) = запрет / сбой / разрушительное действие. Третьего нет.
3. **Градиент только у маскота и иконки.** Розово-красный → бирюзовый живёт на
   слизи и иконке; панели, рамки и полосы остаются плоскими.
4. **Иерархия рамок.** Тонкая `┌─┐` = каркас и панели; жирная `┏━┓` = фокус;
   двойная `╔═╗` = модальное окно; пунктир `╌` = тихий разделитель.
5. **У каждого состояния есть слово.** Символ + слово + необязательный цвет.
   Цвет никогда не единственный носитель смысла.
6. **Украшение занимает ровно свою строку.** Капли — одна строка, шкала — одна,
   маскот — четыре. На экране 80×24 контент не вытесняется.

Движение необязательно и отключается: `full`, `reduce`, `off` или
`JELLYSU_MOTION=0`.

### Элементы

| Элемент | Обозначение |
| --- | --- |
| Каркас | тонкая рамка, вкладки сверху, строка клавиш снизу |
| Панель | `┌─ НАЗВАНИЕ ─┐`, отступ 2 клетки |
| Фокус | жирная рамка или `▏метка▕` + единственный маркер `▸` |
| Модальное окно | двойная рамка поверх приглушённого фона |
| Капли слизи | строка `▀` под словесным знаком + 2–4 капли `▄` |
| Сегментная полоса | 4 группы по 4: `▰` готово, `▱` нет, `┄` неизвестно |
| Бейджи | `[ OK ]` `[WARN]` `[FAIL]` `[ -- ]` `[BUSY]` |
| Маскот tui | 4 строки; единственное место градиента |

`┄` (неизвестно) никогда не рисуется как `▱` (отсутствует).

### Главная

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│ JELLYSU · Менеджер                                           ultra · SDK 1.4 │
│ ▀▀▀▀▀▀▀▀▀▀▀▀               ▄              ▄▄             ▄                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ ▏Главная▕   Jailbreak   Модули   SU   Журнал   Настройки                     │
├──────────────────────────────────────────────────────────────────────────────┤
│                                                                              │
│    ▄▄▄▄▄                                                                     │
│   █ ● ● █            JellySU Ultra · 0.9.1                      [ OK ]       │
│   █▄▄▄▄▄█            root-менеджер · Android 17 · arm64-v8a                  │
│     ▀ ▀              SDK 1.4 · совместим с KernelSU                          │
│                                                                              │
│  СТАТУС   ▰▰▰▰│▰▰▰▰│▰▰▱▱│▰▱▱▱   11/16                                        │
│            SU  МОД  ЯДРО  JB                                                 │
│                                                                              │
│  ┌─ ОКРУЖЕНИЕ ────────────────────────────────────────────────────────────┐  │
│  │ режим        Ultra (A)                                          [ OK ] │  │
│  │ sdk          1.4 · текущий                                      [ OK ] │  │
│  │ jailbreak    простой · нет аренды                               [ -- ] │  │
│  │ перезагрузка не требуется                                       [ OK ] │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
│                                                                              │
│  ┌─ ДЕЙСТВИЯ ─────────────────────────────────────────────────────────────┐  │
│  │ ▸ Установить / обновить SDK…                                           │  │
│  │ ▪ Пропатчить boot-образ…                                               │  │
│  │ ▪ Проверить обновление менеджера                                       │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
├──────────────────────────────────────────────────────────────────────────────┤
│ <tab> фокус  <enter> открыть  / фильтр  ? клавиши  q назад                   │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Словарь интерфейса

| EN | RU |
| --- | --- |
| Home | Главная |
| Jailbreak | Jailbreak (термин не переводится) |
| Modules | Модули |
| Superuser (SU) | Суперпользователь (SU) |
| Logs / sulog | Журнал |
| Settings | Настройки |
| Allow / Deny | Разрешить / Запретить |
| work mode Ultra / Normal | режим Ultra / Normal |
| install / patch | установить / пропатчить |
| update | обновление |

### Локализация

- Не переводим: `Jailbreak`, `su`, `SDK`, `KMI`, имена модулей, коды ошибок,
  команды и пути.
- Русские строки длиннее на 20–30%: закладывать запас по ширине колонок.
- Числа, версии и пути всегда слева направо (LTR).
- Плюрализация: `1 модуль / 2 модуля / 5 модулей` — не склеивать вручную.
- Английский и русский используют одну сетку 80×24; перевод не меняет
  раскладку экрана.

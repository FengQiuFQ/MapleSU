# JellySU mascot

A Terraria-style jelly slime in monospace character art: chunky 4-5 tone
shading, a glossy top-left highlight and a minimal two-eye face.
Canonical art: `docs/assets/brand/mascot-ascii.txt`. Brand rules: `docs/BRAND.md`.

Слизь-маскот в стиле Terraria из моноширинных символов: крупная 4-5-тоновая
штриховка, глянцевый блик сверху слева и минимальное лицо с двумя глазами.
Канонический арт: `docs/assets/brand/mascot-ascii.txt`. Правила бренда: `docs/BRAND.md`.

## Rules / Правила

- Monochrome first: `░` highlight, blank body, `▓` shadow, `▄ ▁` face.
  Colour is optional and sits on top of these glyphs.
- idle, blink and squish share one 22-cell, 8-row canvas: only rows change
  between frames, so animation never shifts the layout.
- Canonical variant names: idle, blink, squish, mini, tui. Older notes may say
  wink (blink) or squash (squish); those are aliases, not extra frames.
- UTF-8 block glyphs are assumed for the large frames. The four-row tui mark
  has a plain-ASCII fallback in `TERMINAL_UI.md` (`--ascii`: `▄ █ ▀ ●` → `_ # - o`).

- Сначала монохром: `░` блик, пустое тело, `▓` тень, `▄ ▁` лицо.
  Цвет опционален и накладывается поверх этих символов.
- idle, blink и squish используют одно полотно 22 клетки × 8 строк: между
  кадрами меняются только строки, поэтому анимация не смещает макет.
- Канонические имена вариантов: idle, blink, squish, mini, tui. В старых
  заметках встречаются wink (blink) и squash (squish) - это синонимы, не кадры.
- Для крупных кадров предполагается UTF-8. У четырёхстрочной марки tui есть
  чисто-ASCII запасной вариант в `TERMINAL_UI.md` (`--ascii`: `▄ █ ▀ ●` → `_ # - o`).

## idle

```
        .-──────-.
      .'          '.
     /    ░░         \
    |    ░░░░        |
    |    ░░   ▄▄  ▄▄ |
    |           ▁▁   |
     \    ▓▓▓▓▓▓▓▓   /
      '-.________.-'
```

EN: the default mark - README header, docs landing pages, static splash.
RU: знак по умолчанию - шапка README, титульные страницы docs, статичный splash.

## blink

```
        .-──────-.
      .'          '.
     /    ░░         \
    |    ░░░░        |
    |    ░░   ──  ── |
    |           ▁▁   |
     \    ▓▓▓▓▓▓▓▓   /
      '-.________.-'
```

EN: one frame every few seconds in an interactive CLI; never in static docs.
RU: один кадр раз в несколько секунд в интерактивном CLI; не в статичных docs.

## squish

```
        .-──────────-.
      .'            '.
     /    ░░         \
    |    ░░░░ ▄▄  ▄▄ |
    |          ▁▁    |
    |   ▓▓▓▓▓▓▓▓▓▓   |
     \               /
      '-.__________.-'
```

EN: the impact frame - a CLI task finished or the splash bounce; always played
after idle. Same 22-cell canvas as idle.
RU: кадр «приземления» - CLI завершил задачу или отскок на splash; всегда
играется после idle. То же полотно 22 клетки, что у idle.

## tui

The real four-row mark used in the terminal header (Home sample in
`TERMINAL_UI.md`):

```
    ▄▄▄▄▄
   █ ● ● █
   █▄▄▄▄▄█
     ▀ ▀
```

EN: compact header mark; eyes blink `●` → `–` if motion is on. Falls back to
`_ # - o` under `--ascii`.
RU: компактная марка для шапки; глаза мигают `●` → `–`, если движение включено.
Под `--ascii` заменяется на `_ # - o`.

## mini

```
▐▄█▄█▄▌
```

EN: inline where height matters - prompt prefix (`jellysu ▐▄█▄█▄▌`), log lines.
RU: встраиваемый вариант там, где важна высота - префикс приглашения
(`jellysu ▐▄█▄█▄▌`), строки логов.

## Where each variant is used / Где что используется

| Variant | README | CLI | App splash | Docs |
| --- | --- | --- | --- | --- |
| idle | header | idle prompt | static mark | hero |
| blink | - | every few seconds | - | - |
| squish | - | task finished | bounce frame | - |
| tui | - | header mark | - | compact mark |
| mini | inline | prompt prefix | - | inline |

The graphical Android splash keeps the raster icon
(`docs/assets/brand/jellysu-icon.png`); the ASCII variants apply to the console
splash, terminal output and documentation.

Графический splash Android оставляет растровую иконку
(`docs/assets/brand/jellysu-icon.png`); ASCII-варианты относятся к консольному
splash, выводу терминала и документации.

## Accent colour / Акцентный цвет

EN: the pink-red → turquoise gradient belongs to the mascot and the app icon,
never to the surrounding UI. Nearest xterm-256 codes for stops 1, 4 and 7
(`PALETTE.md`): 203 pink-red (`#F0426E`), 63 indigo (`#5F42F0`), 86 turquoise
(`#42F0D9`). The `░` highlight takes the turquoise end, the `▓` shadow the
pink-red end. Everything around it - README text, CLI prompts, tables, panels,
the app UI - stays terminal-neutral: no gradient on whole-UI surfaces, no
coloured chrome.

RU: градиент розово-красный → бирюзовый принадлежит маскоту и иконке
приложения и никогда не переходит на окружающий интерфейс. Ближайшие коды
xterm-256 для стопов 1, 4 и 7 (`PALETTE.md`): 203 розово-красный (`#F0426E`),
63 индиго (`#5F42F0`), 86 бирюзовый (`#42F0D9`). Блик `░` берёт бирюзовый
край, тень `▓` - розово-красный. Всё вокруг - текст README, приглашения CLI,
таблицы, панели, интерфейс приложения - остаётся терминально-нейтральным:
никакого градиента на целых экранах и цветного «хрома».

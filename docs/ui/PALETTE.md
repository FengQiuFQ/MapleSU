# JellySU terminal palette

Terminal mapping of the brand gradient in [../BRAND.md](../BRAND.md). Truecolor
SGR is the target; ANSI-256 codes are the fallback for terminals without
24-bit support.

## Gradient stops

| # | Role | Hex | RGB | Truecolor (fg / bg) | ANSI-256 | 256 approx |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Pink-red | `#F0426E` | 240, 66, 110 | `38;2;240;66;110` / `48;2;240;66;110` | 203 | `#FF5F5F` |
| 2 | Magenta | `#F042C4` | 240, 66, 196 | `38;2;240;66;196` / `48;2;240;66;196` | 206 | `#FF5FD7` |
| 3 | Orchid | `#C442F0` | 196, 66, 240 | `38;2;196;66;240` / `48;2;196;66;240` | 171 | `#D75FFF` |
| 4 | Indigo pivot | `#5F42F0` | 95, 66, 240 | `38;2;95;66;240` / `48;2;95;66;240` | 63 | `#5F5FFF` |
| 5 | Azure | `#428BF0` | 66, 139, 240 | `38;2;66;139;240` / `48;2;66;139;240` | 69 | `#5F87FF` |
| 6 | Cyan | `#42D3F0` | 66, 211, 240 | `38;2;66;211;240` / `48;2;66;211;240` | 81 | `#5FD7FF` |
| 7 | Turquoise | `#42F0D9` | 66, 240, 217 | `38;2;66;240;217` / `48;2;66;240;217` | 86 | `#5FFFD7` |

Ink: `#1E110D` (30, 17, 13) - `38;2;30;17;13` / `48;2;30;17;13`, ANSI-256 233
(`#121212`).

SGR prefix: `\x1b[` + the value + `m`, e.g. `\x1b[38;2;240;66;110m` for pink-red
text and `\x1b[38;5;203m` as its 256 fallback.

## Neutral terminal base

The interface is neutral. The gradient never tints the base surfaces.

| Token | Dark (default) | Truecolor | 256 | Light | Truecolor | 256 |
| --- | --- | --- | --- | --- | --- | --- |
| Background | `#1E110D` (ink) | `48;2;30;17;13` | 233 | `#FAF7F6` | `48;2;250;247;246` | 231 |
| Foreground | `#E6E1DF` | `38;2;230;225;223` | 254 | `#1E110D` (ink) | `38;2;30;17;13` | 233 |
| Box lines | `#3A3432` | `38;2;58;52;50` | 237 | `#D8CFCC` | `38;2;216;207;204` | 252 |
| Muted text | `#9A928F` | `38;2;154;146;143` | 246 | `#6B605C` | `38;2;107;96;92` | 241 |
| Interactive border | `#6B6360` | `38;2;107;96;92` | 241 | `#6B605C` | `38;2;107;96;92` | 241 |

Box lines are decorative separators. When a border carries meaning (focus,
selection), use the interactive border token, not the box-line token.

## Accent-only rule

The gradient appears on the mascot and the app icon. It does not run across
the UI: no gradient headers, panels, progress bars or body text. In the
terminal the accent is one stop per element at a time: stop 7 turquoise
`#42F0D9` (ANSI 86) is the single focus accent, stop 1 pink-red `#F0426E`
(ANSI 203) marks the prompt, and stop 7 also carries the success glow. On
light backgrounds turquoise fails text contrast - use the dark-cyan fallback
from [TERMINAL_UI.md](TERMINAL_UI.md). Everything else uses the neutral base.
Glow is an accent, not decoration.

## Contrast (WCAG 2.x)

Relative-luminance ratios of each stop against the base backgrounds:

| Stop | On ink `#1E110D` (dark) | On `#FAF7F6` (light) |
| --- | --- | --- |
| 1 `#F0426E` | 5.00 AA | 3.45 large / UI |
| 2 `#F042C4` | 5.50 AA | 3.14 large / UI |
| 3 `#C442F0` | 4.72 AA | 3.66 large / UI |
| 4 `#5F42F0` | 3.09 large / UI | 5.59 AA |
| 5 `#428BF0` | 5.42 AA | 3.19 large / UI |
| 6 `#42D3F0` | 10.35 AAA | 1.67 fail text |
| 7 `#42F0D9` | 12.88 AAA | 1.34 fail text |

Notes:

- Dark theme: stops 1-3, 5-7 pass AA for normal text. Stop 4 is 3.09 - use it
  for large text or non-text UI only, never small body text on ink.
- Light theme: only stop 4 passes AA for normal text. Stops 6-7 fail entirely
  on light backgrounds - cyan/turquoise is graphics-only there.
- Base pairs: dark fg on ink 14.20:1, muted on ink 6.03:1, box on ink 1.50:1
  (decorative); light ink on bg 17.26:1, muted on light 5.71:1, box on light
  1.44:1 (decorative).
- Ink text on stops 6-7: 10.35:1 / 12.88:1. White on stop 1: 3.68:1, on stop 4:
  5.96:1, on stop 7: 1.43:1 - never white on the turquoise half.
- Small text over the full gradient needs a 40-60% scrim or a deep variant.

## 256-color fallback

ANSI-256 approximations shift hue slightly (stop 1 reads more red, stop 4 more
blue). These are the nearest xterm-256 codes to each hex, computed by RGB
distance, and they are the only codes used for stops 1/4/7 anywhere in the docs
or UI: 203 (`#F0426E`), 63 (`#5F42F0`), 86 (`#42F0D9`). Keep the stop order and
the accent-only rule unchanged; do not substitute a different stop because its
256 approximation looks closer.

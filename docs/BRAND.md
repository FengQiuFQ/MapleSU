# JellySU brand direction

ASCII/console first: monospace, box-drawing, terminal output. The UI stays
terminal-neutral; the pink-red → turquoise gradient is reserved for the
mascot and app-icon accent, not spread over the interface.

## Gradient

- 135° linear for banners/wordmarks (turquoise top-left → pink-red bottom-right).
- Radial for the mascot body: turquoise specular top-left, pink-red underside.

| # | Hex | Role |
| --- | --- | --- |
| 1 | `#F0426E` | Endpoint A - pink-red |
| 2 | `#F042C4` | Magenta |
| 3 | `#C442F0` | Orchid |
| 4 | `#5F42F0` | Indigo pivot |
| 5 | `#428BF0` | Azure |
| 6 | `#42D3F0` | Cyan (smoothing) |
| 7 | `#42F0D9` | Endpoint B - turquoise |

Ink: `#1E110D`.

## Contrast rules

- White text only on stops 1-4 (AA normal only on `#5F42F0`).
- Ink `#1E110D` only on the cyan/turquoise half (stops 6-7).
- Never ink on the indigo pivot, never white on the turquoise half.
- Small text over the full gradient: 40-60% scrim or a deep variant.

## Style note

**EN:** JellySU is a glossy slime shifting from pink-red to turquoise; every
mark carries the gradient, the mascot shades with it, and surfaces stay
textured (pixel ramp, dot dither, microprint) instead of flat fills. Terraria
inspiration stays at chunky 4-5 tone shading and a minimal two-eye face, never
copied sprites.

**RU:** JellySU - глянцевая слизь с переливом от розово-красного к бирюзовому;
градиент есть на каждом знаке, маскот затеняется им, а поверхности остаются
текстурными (пиксельная шкала, точечный дизеринг, микропечать), а не плоскими
заливками. Вдохновение Terraria - крупная 4-5-тоновая штриховка и минимальное
лицо с двумя глазами, без копирования спрайтов.

## ASCII / console rule

Primary surfaces (README, docs, terminal UI, logs) are monospace text and
box-drawing. Gradient colours are an ANSI accent (`256-colour` approximations
of stops 1, 4 and 7), applied only where a terminal can render them. A banner
that needs a raster gradient is secondary, not the default.

## Asset gaps

- Gradient banner + social preview, dark and light.
- Mascot variants: idle/blink/squish (aliases: wink/squash), monochrome, 24 px,
  adaptive icon foreground/background, splash, notification icon, favicon.
- One shared gradient token file for renderer, app and docs.
- Recolored advisor wall and community cards.
- Existing warm marks (`maplesu-*`, `normal-*`, `ultra-*`, community cards)
  clash with the turquoise half and should be recolored or retired.

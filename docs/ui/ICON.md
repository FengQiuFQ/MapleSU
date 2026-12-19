# JellySU app icon / Иконка приложения JellySU

Status: design proposal, text only. No binary assets are produced here.
Статус: дизайн-предложение, только текст. Бинарные файлы здесь не создаются.

**Owner reference:** a dark halftone/dithered silhouette of a hooded figure in monochrome
dots. We keep the **technique** - ordered dither, atmospheric falloff, dark field - and
change the **subject** to the jelly slime mascot, coloured with the brand gradient.
**Референс владельца:** тёмный полутоновый силуэт фигуры в капюшоне из монохромных точек.
Мы сохраняем **технику** - упорядоченный дизеринг, атмосферное затухание, тёмное поле -
и меняем **субъект** на маскот-слизь в брендовом градиенте.

**Current repo state:** `manager/src/main/res/values/colors.xml` still uses a blue
launcher background `#FF3267C0`; the adaptive icon has no `<monochrome>` layer wired;
the existing monochrome drawable is the old geometric mark. This direction replaces all
three.
**Текущее состояние:** в `colors.xml` синий фон иконки `#FF3267C0`; слой
`<monochrome>` не подключён; текущий монохром - старая геометрическая марка. Это
направление заменяет всё три.

---

## 1. Brief / Бриф

**EN:** JellySU is a glossy slime mascot shifting from pink-red to turquoise. The icon
must feel atmospheric and dithered like the reference, yet read unmistakably as *our*
slime - in a launcher grid, as a themed icon, at 16 px, and in a store listing.
Adjectives: glossy, nocturnal, terminal-native, playful, precise.
**RU:** JellySU - глянцевая слизь-маскот с переливом от розово-красного к бирюзовому.
Иконка должна быть атмосферной и дизеренной, как референс, но однозначно читаться как
*наша* слизь - в лаунчере, в тематической иконке, в 16 px и в карточке магазина.
Прилагательные: глянцевая, ночная, терминальная, игривая, точная.

---

## 2. Field and palette / Поле и палитра

The field stays neutral; the gradient never leaks into it. BRAND.md already names dot
dither as an on-brand surface texture.
Поле остаётся нейтральным, градиент в него не протекает. BRAND.md уже называет точечный
дизеринг фирменной текстурой.

| Token | Hex | Use / Роль |
| --- | --- | --- |
| Field | `#151318` | icon field, knocked-out eyes, adaptive background |
| Ink | `#1E110D` | mono version, eyes on the light field (BRAND.md) |
| A - pink-red | `#F0426E` | underside dots (stop 1) |
| Pivot - indigo | `#5F42F0` | centre band only, never thin dots (stop 4) |
| B - turquoise | `#42F0D9` | specular cap, top-left (stop 7) |
| Paper | `#F6F3F7` | reversed field |

Indigo pivot is 3.10:1 against the field: it may appear only in large dot areas, never
as an edge or a highlight.
Индиго-пивот даёт 3,10:1 к полю: только крупные точки, никогда не край и не блик.

---

## 3. Dither technique / Техника дизеринга

- 256×256 master; dot cell 4 units (64×64 cells).
- Ordered Bayer 4×4 threshold map; 5 tone levels - dot diameters 0, 1.2, 1.8, 2.4, 3.2.
- Dot diameter encodes tone; dot colour encodes position on the radial gradient
  (turquoise specular top-left → indigo centre → pink-red base), quantised to 5 buckets.
- Edge falloff over 10-14 units: density reaches 0 with no hard outline.
- Interior density never below 60%, or the mascot dissolves.
- Vector dots only: circles or paths. No raster, noise texture, blur or filter.

- Мастер 256×256; ячейка точки 4 единицы (сетка 64×64).
- Упорядоченная матрица Байера 4×4; 5 уровней тона - диаметры 0, 1,2, 1,8, 2,4, 3,2.
- Диаметр кодирует тон, цвет точки - позицию на радиальном градиенте (бирюзовый блик
  сверху слева → индиго в центре → розово-красный низ), квантование в 5 корзин.
- Затухание к краю на 10-14 единиц: плотность доходит до 0 без жёсткой обводки.
- Внутри плотность не ниже 60%, иначе маскот распадается.
- Только векторные точки: круги или пути. Без растра, шума, блюра и фильтров.

Blue-noise dither is an alternative at ≥48 dp only; never at 16 px.
Шум Блю-нойз - альтернатива только от 48 dp; никогда в 16 px.

---

## 4. Silhouette / Силуэт

- Bounding box 176×148 units, centred at (128, 130) on the 256 master.
- Dome top at y=56; skirt at y=184-204 with three lobes, depth 10.
- Two eyes, 12-unit dots at (104, 128) and (152, 128); no mouth.
- Specular crescent top-left; pink-red underside; optical overshoot +2 on the round top.

- Габарит 176×148, центр (128, 130) на поле 256.
- Купол сверху y=56; юбка y=184-204, три лепестка глубиной 10.
- Два глаза-точки по 12 единиц в (104, 128) и (152, 128); без рта.
- Полумесяц блика сверху слева; розово-красный низ; оптический вылет +2 сверху.

---

## 5. Three variants / Три варианта

Legend / легенда: `.` 5-15%, `:` 20-35%, `+` 40-55%, `*` 60-75%, `#` 80-100%, `o` eye.

### A - Dome / «Купол» (pictorial mascot)

```text
        . : + + : .
     . : * # # * : .
    : * # # # # * : .
  . * # # o # o # # * .
  . * # # # # # # # * .
    : + * # # * + :
      : + * + : .
        ' : '
```

**Idea:** a front-facing slime portrait, the safest read of the mascot.
**At 16 px:** silhouette plus two tone bands survive; the gradient split stays visible.
**За 16 px:** силуэт и две тоновые полосы выживают, перелив читается.

### B - Drip / «Капля» (abstract)

```text
        . :
      : * # :
      + # # *
    . * # o # : .
    : # # o # # :
    + # # # # # + :
      ' * # * '
        : # :
        + # :
          ' :
```

**Idea:** a vertical drip with a dithered tail, like ink running down the field.
**At 16 px:** reads as a droplet or a blob; slime identity is lost. Good as a splash or
store secondary, not as the launcher icon.
**За 16 px:** читается как капля или клякса; идентичность слизи теряется. Годится для
сплэша и магазина, не для лаунчера.

### C - Halo / «Гало» (negative space)

```text
    . : + * * + : .
   : * # # # # * :
  + # # : : : # # +
  * # :       : # *
  * # :  o o  : # *
  + # # : : : # # +
   : * # # # # * :
    ' : + * + : '
```

**Idea:** the slime carved out of a dithered gradient corona, an eclipse.
**At 16 px:** reads as a ring with a hole, not as the mascot. Wallpaper/social only.
**За 16 px:** читается как кольцо с дырой, а не маскот. Только обои и соцсети.

---

## 6. Recommendation / Рекомендация

**A - Dome.** It is the only variant that keeps the mascot's face and body at every
size, and the dither is decoration rather than the load-bearing structure. Use B only
where the product name is already present.
**A - «Купол».** Единственный вариант, где лицо и тело маскота живут на всех размерах,
а дизеринг - декор, а не несущая конструкция. B - только там, где рядом есть название.

---

## 7. 16 px legibility / Читаемость в 16 px

- On the 256 master, 1 unit = 0.0625 px at 16 px: anything thinner than 8 units is gone.
- Small cut for ≤24 dp: 3 flat tones plus field, no dither, no eyes below 20 dp,
  skirt lobes ≥2 px, specular 3×2 px, 2 px pink base.
- Test on the launcher grid over `#FFF`, `#808080`, `#000` and a wallpaper; apply the
  squint and 3 px blur test.
- Keep at least 1 px of clear gap between eye, specular and edge.
- На мастере 256 одна единица при 16 px = 0,0625 px: всё тоньше 8 единиц исчезает.
- Малый кроп ≤24 dp: 3 плоских тона плюс поле, без дизеринга, без глаз ниже 20 dp,
  лепестки юбки ≥2 px, блик 3×2 px, розовое основание 2 px.
- Проверять в сетке лаунчера на `#FFF`, `#808080`, `#000` и обоях; тесты прищура и
  блюра 3 px.
- Не меньше 1 px зазора между глазом, бликом и краем.

---

## 8. Monochrome and reversed / Монохром и инверсия

Monochrome drops the dither entirely - it turns to grey mush - and keeps a solid
silhouette with knocked-out eyes (`fill-rule="evenodd"`).
Монохром полностью убирает дизеринг - он превращается в серую кашу - и оставляет
сплошной силуэт с вырезанными глазами (`evenodd`).

| Variant | Field | Body | Eyes |
| --- | --- | --- | --- |
| Colour - primary | `#151318` | gradient dither | field (knockout) |
| Colour - reversed | `#F6F3F7` | gradient dither, dots −10% | `#1E110D` |
| Mono - ink | `#F6F3F7` | `#1E110D` solid | knockout |
| Mono - paper | `#1E110D` | `#F6F3F7` solid | knockout |
| Adaptive foreground | transparent | gradient dither | knockout |
| Adaptive monochrome | transparent (tinted) | single alpha | knockout |
| Notification | transparent | single alpha | knockout |

Reversed is not an RGB inversion: rebalance contrast, thin the dots by ~10% (light
backgrounds bloom), and redraw the eyes in Ink.
Инверсия - не инвертирование RGB: перебалансировать контраст, утоньшить точки на ~10%
(на светлом фоне они «распухают»), глаза перерисовать Ink-цветом.

---

## 9. Adaptive icon / Адаптивная иконка

- `mipmap-anydpi-v26/ic_launcher.xml`: background + foreground; a `-v33` copy adds
  `<monochrome>`.
- Canvas 108 dp; visible mask 72 dp; **safe zone: 66 dp circle**; slime ≤52 dp wide,
  centred at (54, 54).
- Background layer: full-bleed Field `#151318`, optional ≤3% corner vignette, no subject.
- Foreground layer: transparent, fully opaque dots, no baked shadow, no text, nothing
  outside the safe circle.
- Monochrome layer: one solid alpha path, no gradient, must read at 24 dp.
- Legacy 48 dp icon and round icon; Play listing 512 px; splash (192 dp+) may use the
  full gradient since it is not masked.

- `ic_launcher.xml` (v26): фон + передний план; копия `-v33` добавляет `<monochrome>`.
- Холст 108 dp; видимая маска 72 dp; **безопасная зона - круг 66 dp**; слизь ≤52 dp,
  центр (54, 54).
- Фон: поле `#151318` на весь холст, опционально виньетка ≤3%, без субъекта.
- Передний план: прозрачный, точки полностью непрозрачные, без тени и текста, ничего
  за пределами безопасного круга.
- Монохром: один сплошной alpha-путь, без градиента; обязан читаться в 24 dp.
- Наследие: 48 dp и круглая иконка; магазин 512 px; сплэш (192 dp+) может нести полный
  градиент, потому что не маскируется.

---

## 10. What to avoid / Чего избегать

1. Hooded figure, mask or hacker cliché - the reference is technique only.
   Фигура в капюшоне, маска, хакерский штамп - у референса берём только технику.
2. Dot pitch below 4 units, or random noise - moiré and dirt.
   Шаг точек меньше 4 единиц или случайный шум - муар и грязь.
3. Gradient in the background field. Градиент в поле фона.
4. The full 7-stop rainbow - use endpoints plus pivot.
   Полная радуга из 7 стопов - только крайние и пивот.
5. Thin indigo dots. Тонкие индиго-точки.
6. Eyes or facial detail at 16 px. Глаза и лицо в 16 px.
7. Hairlines, 1-unit outlines, details under 1/48 of the mark.
   Волосяные линии, обводки в 1 единицу, детали меньше 1/48 марки.
8. Text: "J", "SU", any wordmark. Текст: «J», «SU», любой логотип.
9. The old blue `#FF3267C0` or the warm MapleSU marks.
   Старый синий `#FF3267C0` или тёплые марки MapleSU.
10. Bevels, gloss, drop shadows, filters in masters.
    Фаски, глянец, тени и фильтры в мастерах.
11. Semi-transparent edges that rely on the background.
    Полупрозрачные края, зависящие от фона.
12. Raster dither embedded in a "final" vector. Растровый дизеринг в «финальном» векторе.
13. Rim light below 32 dp. Контровой свет ниже 32 dp.
14. Copying the reference's composition. Копирование композиции референса.

---

## 11. Acceptance checklist / Чек-лист приёмки

- [ ] Reads at 16, 24, 48 and 108 dp. / Читается в 16, 24, 48 и 108 dp.
- [ ] One-colour version exists and reads. / Есть и читается одноцветная версия.
- [ ] Reversed version tested on `#F6F3F7`. / Инверсия проверена на `#F6F3F7`.
- [ ] Nothing outside the 66 dp safe circle. / Ничего вне круга 66 dp.
- [ ] Monochrome legible at 24 dp. / Монохром читается в 24 dp.
- [ ] No raster in the masters. / В мастерах нет растра.
- [ ] Indigo only at large dot area. / Индиго только на крупных точках.
- [ ] Does not resemble the hooded reference or existing marks.
      Не похожа на референс с капюшоном или существующие марки.
- [ ] Dither sits on an integer grid, no moiré at 100/200/300%.
      Дизеринг на целой сетке, без муара на 100/200/300%.

---

## 12. Deliverables / Поставка

This change is text only. The vector files below are named for the follow-up build and
are **not** created here: `jellysu-icon-master.svg` (256), `jellysu-icon-small.svg`
(16/24 cut), `ic_launcher_background.xml`, `ic_launcher_foreground.xml`,
`ic_launcher_monochrome.xml`, `ic_launcher.xml` (v26 + v33). The legacy PNG foregrounds
in `drawable-*/` are binary and must be regenerated by a vector-capable pipeline later.

Это изменение только текстовое. Векторные файлы ниже названы для следующей сборки и
здесь **не** создаются: `jellysu-icon-master.svg` (256), `jellysu-icon-small.svg`
(кроп 16/24), `ic_launcher_background.xml`, `ic_launcher_foreground.xml`,
`ic_launcher_monochrome.xml`, `ic_launcher.xml` (v26 + v33). Старые PNG-передние планы в
`drawable-*/` бинарны и должны быть перегенерированы позже.

# Отчёт: файлы игры Perfect World + сопоставление с PWtool

**Игра:** `Y:\PW\Perfect World\element\…` (Perfect World, Windows; есть `element\x64\`; бинарники `elementskill.dll` / `elementskill_64.dll`).
**Проект:** `Z:\Projects\pw-tool`. **Запись:** `…\PWtool\Записи\2026-11-27_21-27-08\запись.pcap`.
**Выводы ниже — из реальных файлов игры и расшифрованных потоков; непроверенное помечено.**

---

## 0. Честное резюме

- Полная **расшифровка трафика** + **сохранение всего** уже есть (`PWtool`, `dump\`). Этот отчёт про **сопоставление с файлами игры**.
- **Скилы (навыки):** числовые **ID подтверждены** и совпадают между **сетью PWtool**, **FightStat** и `elementskill.dll`. **Русское/английское НАЗВАНИЕ навыка в тривиально-читаемом виде в файлах НЕ найдено** (`elementskill.dll` хранит определения + ссылки на иконки + флаги `buff/debuff/npc/AOE/boss`, не имена; `configs.pck`/`interfaces.pck` упакованы zlib-PCK; **PW FightStat Archiver прямо пишет «Названий умений в файлах нет»** и предлагает `skills.json`). Подписать названиями на русском **автоматически не могу честно**. Подготовил **`PWtool\skills\skills.csv`** (89 ID + `skills.json`) с пустым полем `Название_РУС_EN` + иконка + статистика + источники — **пришли `skills.json`/список, заполним**. **Дополнение 29.11.2026:** названия позже найдены в таблице `skillstr` базы `skills.db` по правилу `skillstr.skill_id = skill_id × 10`; для `7936`/`8603` это проверено описаниями и числом событий урона. Все подписи вынесены в `PWtool\skills\skill_names*.csv` с указанием источника и статуса; кандидаты ×10 и форумный список помечены как неподтверждённые.
- **Иконки:** **есть** в игре; **именной map `skill_id → иконка` в открытом виде не извлечён** (упакованы `.pck`, `.dds` внутри). Инвентарь иконок ниже.
- **Названия (РУС/EN):** **монстры/боссы/драконы, локации, гильдии, клан, классы, должности, каналы чата, функции, комиссионный магазин/аукцион/ставки, ГВГ/осада, горн/рупор** — **подтверждено**. См. ниже.
- **Чат:** **каналы подтверждены файлами игры**; **чат-пакет в записи НЕ подтверждён**; `s2ccmdlog.bin` есть, но пуст. `PWtool\chat_channels.md`.
- **Игровая FightStat** (родной лог боя!) найдена + разобрана готовым `PW_FightStat_Archiver`: **629 боёв**. См. §4.

---

## 1. Структура файлов игры

`Y:\PW\Perfect World\element\`
- `data\`: `elements.data` (25 МБ, предметы/NPC/объекты, ссылки `A_F…`, `.ecm`, иконки), `gshop.data`,`gshop1/2/3/4.data`, `tasks.data`, `task_npc.data`, `domain*.data`
- `elementskill.dll`, `x64\elementskill_64.dll` — **движок навыков**; `userdata\skill\` (минимальное)
- **упакованные PCK (zlib `78 01`/`9c`/`da`, магик `ef23ca4d`)**: `configs.pck`, `interfaces.pck`, `textures.pck`, `gfx.pck`, `sfx.pck`, `fonts.pck`, `models*.pck`, `litmodels*.pck`, `surfaces.pck`, `facedata.pck`, `grasses.pck`, `trees.pck`, `shaders.pck`, `loddata.pck`, `building*.pck`, …
  - `interfaces.pck`: `Version01\skill.xml`, `skilledit.xml`, `skill_pet.xml`, `elf_skilltree1/2.xml`, … (раскладка UI; иконки по ссылкам)
- `info\`: справка `*.txt` (**`2.1.3.*` чат, `guildbattlehelp`, `fortresswarhelp`, `fortressinfohelp`, `shoplisthelp`, `bshophelp`, `webshophelp`, `guilddiplomacyapplyhelp`**) + `*.dds` (66 иконок справки)
- `userdata\`: `FightStat\`, `FactionData\FactionHistoryData\`, `skill\`, `.back`, `logs\…`
- `logs\`: `A3D.log`, `AF.log`, `AM.log`, `APhysXEngine.log`, `bbs.log`, `EC_64_*.log`, `FWEditor.log`, `Tasks*.log`, **`s2ccmd.log` + `s2ccmdlog.bin`** («Server to Client command log!»; пусто сейчас)
- `maps\`, `music\`, `cursors\`, `font\`, `help\`, `cache\`, `temp\`, `screenshots\`, `video\`, `locales\*.pak` (**CEF/UI-локали, не имена навыков**)
- `..\Perfect World\`: `pw.exe`-окружение, `patcher`, `packages`, `GameIcon.ico`
- Рядом на `Y:\`: **`PWtools\PWtools.exe`** (GUI, распаковщик PCK), **`PW_FightStat_Archiver_v2\…\pw_fightstat.py`**, **`PW_FightStat_Archiver_v2.zip`**; на `Z:\`: **`PW_Arena_Tracker\`**, `PW_FightStat…`, `PWtools`

---

## 2. СКИЛЫ / НАВЫКИ — сопоставление нашего кода

### Что у нас за код
Мы извлекаем **числовой `skill_id`** из расшифрованного GNET:
- маркер урона s2c `22 19 18 8e 00`, **`+9 u32le навык`** (см. `damage.txt`, `damage.rs`); урон `+13`, цель `+5`, флаги `+21/+25/+26`;
- применение клиентом c2s `22 0d 0c cb 7b`, **`+5 u32le навык`**, `+11 u32le цель`;
- клан-босс-сессия `запись.pcap` conn6: **`7936 (0x1F00)`** ×17 (+клан-бой `0x84103F9E/0x841040E4..EA`, урон 400 575 294); conn5 `92.38.244.112`: **`7936`×27 + `8603/0x219B`,`3502/0x0DAE`,`3476/0x0D94`,`3489/0x0DA1`,`3484/0x0D9C`**, `0x800009…`,`0x8410…`;
- корневая запись `s2c.bin`: `7933/0x1EFD`,`8599/0x2197`,`6978/0x1B42`,`6348/0x18CC`,`3229/0x0C9D`,`253/0x00FD`,`3476`,…

### Что нашлось в файлах игры
- **`elementskill.dll`** (=`elementskill_64.dll`): навыки; строки `debuff`,`debuf`,`boss`,`npc`,`NPC`,`NPCAOE`,`AOE`,`BUFF`,`HP`,`HPMP`,`MP`,`xA1..xA4`,`%`, `.dds` (ссылки иконок); **не имена**; ссылки `.ecm`.
- **`configs.pck`** / **`interfaces.pck`**: упакованы zlib; `interfaces.pck` содержит `skill.xml`,`skilledit.xml`,`skill_pet.xml`,`elf_skilltree*.xml` (UI) + ссылки на иконки; распаковка `PWtools`/PCK; **читаемых русских имён навыков простым сканом нет**.
- **FightStat** (родной лог, §4): **числовые `skill_id`, НЕ имена**; там же **имена монстров/карт**; `pw_fightstat` **«Названий умений в файлах нет»** + `skills.json {"id":"Название"}`.
- **`PWtools`/`pwdatabase.ru`/`pwobs.com`** подсказки: ник по `role_id`, предмет по `item_id` (из самого PWtool README + pw_fightstat).

### Сопоставление `skill_id` ↔ источники (сгенерировано)
**`PWtool\skills\skills.csv`** + **`PWtool\skills\skills.json`**. **89 навыков.** Колонки `skill_id, skill_id_hex, Название_РУС_EN(пусто), Иконка(пусто), Ударов, Урон_сумма, Источники`. Совпадения FightStat↔сеть, напр.:

| ID | hex | Ударов(FS+сеть) | Источники | Название |
|---|---|---|---|---|
| **7936** | 0x1F00 | 893 + 17 | FightStat + pcap conn6 | *не найдено* |
| 7933 | 0x1EFD | 2747 | FightStat + pcap | *не найдено* |
| 8599 | 0x2197 | 412 | FightStat + pcap | *не найдено* |
| 8603 | 0x219B | 10 + 5 | FightStat + pcap conn5 | *не найдено* |
| 3502/3476/3489/3484 | 0x0DAE/94/A1/9C | … | FightStat + pcap conn5 | *не найдено* |
| 6978 | 0x1B42 | 23 | FightStat + pcap | *не найдено* |
| 6348 | 0x18CC | 10 | FightStat + pcap | *не найдено* |
| 3476 | 0x0D94 | 9 | FightStat + pcap | *не найдено* |
| 253 | 0x00FD | — | pcap | *не найдено* |

**`-1`** = «ВСЕГО (сумма)», `-2` = ? (в FightStat), `0`/пусто = прочее. `sid==-1` итог.
**Как подписать на русском:** возьми `skills.json`, заполни `{"7936":"Название"}`, положи в `%USERPROFILE%\PW_FightStat_Archive\skills.json` (для PW FightStat) и/или `tables.ini map(...)`, либо пришли мне — добавим столбец. **Иконку** зададим путём к `.dds` после распаковки PCK.

---

## 3. ИКОНКИ — инвентарь

- `element\info\*.dds` — **66** иконок справки (`1.x`,`2.x`,`3.x`,`4.x`,…)
- `interfaces.pck` — иконки UI + `Version01\*.xml` + ссылки на `.dds`
- `textures.pck`, `gfx.pck`, `sfx.pck`, `surfaces.pck`, `facedata.pck`, `fonts.pck`, `elements.data`, `elementskill.dll` `.dds` — **иконки навыков/предметов/объектов внутри упакованных `.pck`**
- `element\cursors`, `element\info\*.dds`, `..\Perfect World\GameIcon.ico`
- `element\data\elements.data` — ссылки `A_F…`, `.ecm`, `.dds`
- **Иконки гильдий (подтверждено, извлечено):**
  - `element\surfaces.pck` → `surfaces\iconset\iconlist_guild.dds` — **атлас** 16×16 ячеек по **128×256** px (размер распакованного 8 388 736 байт).
  - `surfaces\iconset\iconlist_guild.txt` — **GBK-текст**, 4 строки заголовка `16 / 16 / 128 / 256`, затем **13 376 имён** вида `<категория>_<id>.dds`: категории `0`(1), `2`(4393), `3`(4083), `5`(3159), `24`(515), `25`(267), `26`(274), `27`(204), `28`(278), `29`(202); id от 0 до 204660. Примеры: `0_0.dds`, `2_11442.dds`, `3_10352.dds`, `5_711.dds`, `24_1.dds`.
  - Рядом `surfaces\iconset\iconlist_faction.dds/.txt` — **другой, маленький** атлас (16×16, ячейка 8×8), это **не** эмблемы гильдий, а мелкие иконки состояний/эффектов (`faction` в имени PCK — внутриигровой термин, не гильдия).
  - **Соответствия «гильдия → иконка» в клиентских файлах НЕТ**: эмблему выбирает игрок, ID иконки приходит в сетевом пакете информации о гильдии. В этой записи надёжного поля с ID иконки не найдено; `tables.ini[ guilds ]` (`magic=7b60e130`) даёт ложные совпадения и не даёт строк. **Поэтому PWtool показывает гильдии по имени/ID, а не по картинке — честно.**
  - Дополнительно найдены `surfaces\ingame\帮派.tga`, `帮派标.tga`, `旗帜.tga` и `surfaces\version02\系统\帮派基地\...` — это **UI-графика меню гильдии**, не эмблемы конкретных гильдий.
  - `gfx.pck` (70 917 записей) и `facedata.pck` (3 232 записи) проиндексированы: `facedata\...\表情库\*.eface` — мимика персонажа, `gfx\models\2017馒头怪表情\*` — модель монстра. Ни то, ни другое не является чат-смайлами или эмблемами гильдий. См. `chat_emotes.md`.
- **`PWtool\...\dump\`** хранит сырое; сопоставление `id→иконка` требует распаковки PCK (`PWtools`, zlib) и парсинга `elementskill.dll`. **Автоматический map не сделан — честно.**

---

## 4. Игровая FightStat (родной боевой лог!) + готовый архиватор

**`Y:\PW\Perfect World\element\userdata\FightStat\`** — **33 файла без расширения** (UTF-8), клиент хранит **20 последних** на файл.
**Формат** (`pw_fightstat.parse_text`): заголовок `id`,`version`,`count`; бой `ts duration map`; `n_monsters` `{template,role,name}`; `n_skills` `sid + 7 чисел`; `n_targets` `{template,role,skills}`; `n_incoming` `{template,role,7 чисел}`; `extra_a`,`extra_b`. `-1`=итог. **`STAT_FIELDS = total,min_hit,max_hit,attacks,attacks2,hits,extra`**; `attacks2`≈`attacks`; «Крит?» 6-е, «Доп.» 7-е (смысл не подтверждён); «получено» incoming + `template==0&role==0`=все источники; `template==0`→игрок `role`; **ников в FightStat нет**, имена монстров есть; **названий умений нет**.

**`Y:\PW_FightStat_Archiver_v2\PW_FightStat_Archiver_v2\pw_fightstat.py`** (Python 3.9+, без зависимостей; **только читает, не трогает игру/сеть**):
```
python pw_fightstat.py --folder "...\element\userdata\FightStat" --once --export-csv
python pw_fightstat.py --folder "..." --watch
python pw_fightstat.py --report "Дракон"   # урон по монстру с таким именем
```
→ **SQLite `fightstat.db`** + `raw\` + `csv\` + `skills.json`. Прогнал: **629 боёв**. Таблицы `fights,monsters,fight_skills,target_skills,incoming,extra_lists` — **готовая база**.
**Монстры/драконы (РУС):** `Скорбная душа`,`Король фениксов Му Хуан`,`Истинный облик Му Хуана`,`Жаждущий имени`,`Разорванная душа`,`Стражник пламени`,**`Пылающий Дракон`**,**`Ледяной Дракон`**,`Звездный дух`,`Древний аннигилятор`,**`Темный феникс`**,`Ледяная принцесса`,`Великая жрица Соледад`,`Павший в бою`,… `Гробница шепотов`…
**Дракон/ГВГ урон по кланам** → `pwtool damage`/`faction` + `pw_fightstat --report "Дракон"/"Му Хуан"` + `targets.csv` + эти имена монстров; **готового «по драконам по кланам» отчёта нет, но данные есть.**

---

## 5. Названия (РУС/EN) — что подтверждено

- **Классы** (`tables.ini map`, `clan.csv`): Воин, Маг, Шаман, Друид, Оборотень, Убийца, Лучник, Жрец, Страж, Мистик, Гост, Жнец, Стрелок, Паладин, Странник, Бард, Дух Крови.
- **Должности клана:** Мастер, Маршал, Майор, Капитан, Рядовой. **Клан `rednight`/`Crag_Hack`…**; `ident=153909633`; `rednight`; `role_id`; сервер `#30000263f56a71582569bb6d0e`.
- **Клан/гильдии:** `clan.csv`, `guilds.csv`, `faction`, `guilddiplomacyapplyhelp`, `guildbattlehelp`, `fortress*`, `7b60e130`.
- **ГВГ / осада базы гильдии:** «Вызов на бой» (`guildbattlehelp`), «Осада базы гильдии» `Осада А/Б` (`fortresswarhelp`), «Приглашение на бой», роли Мастер/Маршал/Майор, **союзники/альянс**, системные сообщения, 5 000 000 монет, `fortressinfohelp`; `PW_Arena_Tracker`; `PW_FightStat`. **GvG-пакеты в этой записи не найдены** (но форматы имён в игре есть; «владении кат(по времени)» **точно не расшифровано**).
- **Арена Авроры:** готовый **`PW_Arena_Tracker`** (`Z:\PW_Arena_Tracker`, PyQt6 + OpenCV): `Arena Aurora Stats Tracker — Perfect World`, SQLite `arena_aurora_stats.db`, `seasons`/`matches`, `my_kills/my_deaths`, `enemy_kills/enemy_deaths`, `my_damage/enemy_damage`, `my_composition/enemy_composition`, `screenshot_path`, **`parse_screenshot(cv2.imread)`** + `_extract_team_names/_extract_score/_extract_players`, классы `archer/mage/priest/barbarian/assassin`, `match_result`. **НЕ сетевой парсер** — разбор **скриншотов** + ручной ввод. Аврора-пакеты в записи не подтверждены; арены/бои PvP → `FightStat`, `dump`. **В этом проекте тоже есть `Снимки`/`Скриншоты`-подход.**
- **Комиссионный магазин / аукцион / ставки:** `shoplisthelp_content.txt`,`bshophelp_content.txt`,`webshophelp`,`gshop.data`/`gshop1-4`, `gshop`-модули; «Комиссионер Идеального Мира», без комиссии; `bshop`, ставки блокировка, «Вернуть золото», авто-предложение, сессия, 20:00, 15 мин, почта; **GNET-пакеты не подтверждены**.
- **Чат-каналы:** §`PWtool\chat_channels.md` + `element\info\2.1.3.*`.
- **Предметы:** `elements.data`, `gshop`, `item_id`→pwdatabase.ru; `clan`/`guilds`.

---

## 6. Чат

- **Каналы (из игры, `2.1.3.*`):** обычный; **торговля `$`**; **личное `/Имя`**; **клан/гильдия `!~`**; **группа/отряд `!!`**; **мир `!@`**; **горн «Горн» `!#`**; **системный**; **общий**. См. `PWtool\chat_channels.md`.
- **Мировой чат `!@`:** 5 уровень + **рупор**; ≥30 с; всем на сервере; **один из двух особых каналов**; отображается в общем окне.
- **Горн `!#`:** всем; **один «горн» за фразу** (игровой магазин); цвет + особые смайлы.
- **В записи `запись.pcap` чат-пакет НЕ подтверждён.** Всё сохранено; `dump\strings_utf16.txt`,`markers.csv`,`gnet_packets.csv`; **отдельной полной разбивки по каналам пока нет (формат не опознан).**
- **`s2ccmdlog.bin`** s2c-лог **пуст**; `s2ccmd.log` только шапка. Отдельных файлов истории чата нет.

---

## 7. Что можно добавить (имея записи/распаковку)
`pwtool dump` сохраняет всё → добавляем `tables.ini`/модули: **имя навыка** (`skills.json`), **иконка**, **источник/получатель урона**, **чат по каналам**, **комиссионный магазин/аукцион/ставки**, **снаряжение/руны/статы**, **ГВГ по кланам + драконы по драконам**, **Аврора**, **`s2ccmdlog.bin`**, **PCK-распаковка**. Пришли фрагменты/записи — занесём.

---

## 8. Без запуска клиента игры (см. §`PWtool\chat_channels.md`, предыдущий отчёт)
- **Расшифровка** уже офлайн + кэш ключей + без перезахода + переиспользование + новые ключи + смена сервера.
- **FightStat** читается `pw_fightstat.py` **без трогания игры/сети**; `s2ccmdlog.bin`/`s2ccmd.log` читаются как файлы.
- **Но сниффинг живого трафика требует источник трафика + ключ; чужие сессии не расшифровывать; «весь сервер» без зеркалирования и чужих ключей — нет; без клиента, порождающего трафик и лог, данных нет.** Отдельный «текущий мировой чат без клиента» — **не подтверждён** (нет формата + нет источника); возможен только как сниффинг своей сессии + `dump`, либо чтение `s2ccmdlog.bin` (сейчас пуст), **не как безаккаунтный серверный парсер**.

#!/usr/bin/env python3
"""Собирает макет интерфейса PWtool (docs/mockup.html) на реальных данных.

Данные берутся из examples/history (история гильдии) и из examples/session/s2c.bin
репозитория (разбор боя). Макет — визуальный образец того, как выглядят
новые шаги в egui-интерфейсе PWtool.
"""
import glob
import os
import struct
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import traffic_history as th  # noqa: E402
import faction_reference as fr  # noqa: E402

DAMAGE_MARKER = bytes.fromhex("2219188e00")


def damage_stats(path):
    data = open(path, "rb").read()
    hits = []
    i = 0
    while True:
        k = data.find(DAMAGE_MARKER, i)
        if k < 0:
            break
        if k + 27 <= len(data):
            target, skill, dmg = struct.unpack_from("<III", data, k + 5)
            hits.append((skill, target, dmg))
        i = k + 1
    skills = {}
    for skill, target, dmg in hits:
        s = skills.setdefault(skill, dict(hits=0, total=0, mn=None, mx=0, targets=set()))
        s["hits"] += 1
        s["total"] += dmg
        s["mn"] = dmg if s["mn"] is None else min(s["mn"], dmg)
        s["mx"] = max(s["mx"], dmg)
        s["targets"].add(target)
    out = sorted(skills.items(), key=lambda kv: -kv[1]["total"])
    total = sum(h[2] for h in hits)
    return out, total, len(hits)


def fmt(n):
    return f"{n:,}".replace(",", " ")


CSS = """
:root{
  --panel:#111319; --card:#181b23; --tile:#1e222d; --border:#303644;
  --muted:#96a0b2; --accent:#60a5fa; --good:#5ac882; --warn:#ffbe50; --bad:#f07878;
  --grid-bg:#14171f; --head:#1f2430; --zebra:#181c25; --hover:#222a38; --sel:#264470;
  --text:#e2e7f0; --line:#2e3544;
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--panel);color:var(--text);font:14px/1.45 "Segoe UI",Inter,system-ui,sans-serif;padding:18px}
.win{display:flex;flex-direction:column;height:calc(100vh - 36px);border:1px solid var(--border);border-radius:10px;overflow:hidden;background:var(--panel)}
.top{display:flex;align-items:center;gap:10px;padding:12px 16px;border-bottom:1px solid var(--border)}
.top h1{font-size:20px;color:var(--accent)}
.top .sub{color:var(--muted)}
.dot{margin-left:auto;width:9px;height:9px;border-radius:50%;background:var(--good);display:inline-block}
.body{flex:1;display:flex;min-height:0}
.nav{width:208px;border-right:1px solid var(--border);padding:16px 12px}
.nav .cap{font-size:12px;color:var(--muted);letter-spacing:.1em;margin-bottom:10px}
.nav a{display:flex;gap:10px;padding:10px 12px;border-radius:8px;color:var(--text);text-decoration:none;font-weight:600;margin-bottom:6px}
.nav a.on{background:#2d5a96}
.nav a span{color:var(--muted);font-weight:400}
.nav a.on span{color:#cfe2ff}
.tip{margin-top:20px;padding-top:12px;border-top:1px solid var(--border);color:var(--muted);font-size:12px}
.tip b{color:var(--accent);display:block;margin-bottom:4px}
.main{flex:1;overflow:auto;padding:16px 18px}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px;margin-bottom:16px}
.card h2{font-size:20px;margin-bottom:12px}
.hint{color:var(--muted);font-size:12.5px;margin-bottom:10px}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:10px}
input{background:var(--grid-bg);border:1px solid var(--border);color:var(--text);border-radius:6px;padding:5px 9px;font:inherit;font-size:13px}
input.wide{width:430px}
select{background:var(--grid-bg);border:1px solid var(--border);color:var(--text);border-radius:6px;padding:5px 9px;font:inherit;font-size:13px}
button{background:#2e3442;border:1px solid #414957;color:var(--text);border-radius:6px;padding:6px 12px;font:inherit;font-size:13px;cursor:pointer}
button.primary{background:#2e64a0;border-color:#3d78bb;font-weight:600}
button.green{background:#2e785a;border-color:#3a9673;font-weight:600}
button:hover{filter:brightness(1.12)}
.tiles{display:flex;gap:12px;flex-wrap:wrap}
.tile{background:var(--tile);border:1px solid var(--border);border-radius:10px;padding:10px 14px;min-width:120px}
.tile .v{font-size:21px;font-weight:700}
.tile .c{font-size:12.5px;color:var(--muted);margin-top:2px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{position:sticky;top:0;background:var(--head);text-align:left;padding:8px 10px;font-weight:600;color:var(--muted);border-bottom:1px solid var(--line);white-space:nowrap}
th.sorted{color:var(--accent)}
th.num,td.num{text-align:right;font-variant-numeric:tabular-nums}
tbody tr:nth-child(even){background:var(--zebra)}
tbody tr:hover{background:var(--hover)}
tbody tr.sel{background:var(--sel)}
td{padding:6px 10px;border-bottom:1px solid #232838;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:520px}
td .bar{width:3px;height:16px;border-radius:2px;display:inline-block;margin-right:8px;vertical-align:-3px}
.k{color:var(--muted)}
.filelist td{font-size:13px}
.badge{color:var(--accent);font-size:12.5px}
.chart{margin-top:6px}
.chart .b{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.chart .lbl{width:150px;color:var(--text)}
.chart .track{flex:1;height:14px;background:#222836;border-radius:4px;overflow:hidden}
.chart .fill{height:100%;background:var(--accent);border-radius:4px}
.chart .val{width:150px;text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
.note{color:var(--muted);font-size:12.5px;margin-top:8px}
.tabs{display:flex;gap:8px;margin-bottom:12px}
.tabs a{padding:6px 12px;border-radius:6px;background:var(--tile);border:1px solid var(--border);color:var(--muted);text-decoration:none;font-size:13px}
.tabs a.on{color:var(--text);border-color:#3d78bb}
"""

ACTIONS = {
    "board:0": "#a78bfa", "board:1": "#facc15", "board:2": "#fbbf24",
    "board:5": "#60a5fa", "board:6": "#4ade80", "board:7": "#fb923c",
    "board:8": "#f87171", "board:9": "#38bdf8", "board:10": "#f43f5e",
    "deivde": "#2dd4bf", "storage": "#fb923c",
}


def accent(code):
    if ":" in code:
        k = code.split(":")[0]
        return ACTIONS.get(code) or ACTIONS.get(k, "#94a3b8")
    return "#94a3b8"


def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def hist_table(events):
    head = ["ИСТОЧНИК", "ID", "ДАТА", "ИГРОК", "ДЕЙСТВИЕ", "П0", "П1", "П2", "ОПИСАНИЕ"]
    numeric = {1, 3, 5, 6, 7}
    out = ["<table><thead><tr>"]
    for i, h in enumerate(head):
        cls = ' class="num"' if i in numeric else ""
        out.append(f"<th{cls}>{esc(h)}</th>")
    out.append("</tr></thead><tbody>")
    for e in events[:26]:
        row = fr.merged_row(e)
        out.append("<tr>")
        for i, c in enumerate(row):
            cls = ' class="num"' if i in numeric else ""
            if i == 0:
                c = f'<span class="bar" style="background:{accent(e["code"])}"></span>{esc(c)}'
            out.append(f"<td{cls}>{c}</td>")
        out.append("</tr>")
    out.append("</tbody></table>")
    return "\n".join(out)


def damage_table(skills, total):
    out = ["<table><thead><tr><th>НАВЫК</th><th class='num'>УДАРОВ</th>"
           "<th class='num'>МИН</th><th class='num'>МАКС</th><th class='num'>СУММА</th>"
           "<th class='num'>ДОЛЯ</th><th>ЦЕЛИ</th></tr></thead><tbody>"]
    for skill, s in skills:
        share = s["total"] / total * 100 if total else 0
        targets = ", ".join(f"0x{t:08X}" for t in sorted(s["targets"]))
        out.append(
            f"<tr><td>0x{skill:04X} ({skill})</td><td class='num'>{s['hits']}</td>"
            f"<td class='num'>{fmt(s['mn'])}</td><td class='num'>{fmt(s['mx'])}</td>"
            f"<td class='num'>{fmt(s['total'])}</td><td class='num'>{share:.1f}%</td>"
            f"<td class='k'>{targets}</td></tr>")
    out.append("</tbody></table>")
    return "\n".join(out)


def chart(skills, total):
    mx = max((s["total"] for _, s in skills), default=1) or 1
    out = ['<div class="chart">']
    for skill, s in skills[:8]:
        w = s["total"] / mx * 100
        out.append(
            f'<div class="b"><div class="lbl">0x{skill:04X} &times;{s["hits"]}</div>'
            f'<div class="track"><div class="fill" style="width:{w:.1f}%"></div></div>'
            f'<div class="val">{fmt(s["total"])}</div></div>')
    out.append("</div>")
    return "\n".join(out)


def main():
    hist_dir = os.path.join(ROOT, "examples", "history")
    files = fr.read_dir(hist_dir)
    events, dup = fr.merge(files)
    st = fr.stats(events)

    s2c = os.path.join(ROOT, "examples", "session", "s2c.bin")
    skills, total, hits = damage_stats(s2c) if os.path.exists(s2c) else ([], 0, 0)
    avg = total // hits if hits else 0

    # Блок истории, найденный прямо в трафике (на тестовом файле).
    traf_path = os.path.join(ROOT, "examples", "traffic", "s2c.bin")
    traf_rows = ""
    if os.path.exists(traf_path):
        blocks = th.find_blocks(open(traf_path, "rb").read())
        for b in blocks:
            period = (time.strftime("%d.%m.%Y", time.localtime(b["records"][0]["timestamp"]))
                      + " — " + time.strftime("%d.%m.%Y", time.localtime(b["records"][-1]["timestamp"])))
            traf_rows += (
                f'<tr><td class="num">{b["offset"]}</td><td class="num">{b["count"]}</td>'
                f'<td>{esc(period)}</td><td class="badge">FactionBoard</td>'
                f'<td><button>добавить в таблицу</button></td></tr>')

    file_rows = []
    for f in files:
        name = os.path.basename(f["path"])
        recs = f["records"]
        period = "—"
        if recs:
            period = (time.strftime("%d.%m.%Y", time.localtime(recs[0][2]))
                      + " — " + time.strftime("%d.%m.%Y", time.localtime(recs[-1][2])))
        file_rows.append(
            f'<tr><td>☑</td><td>{esc(name)}</td><td class="badge">{esc(fr.KIND_TITLE[f["kind"]])}</td>'
            f'<td class="num">{len(recs)}</td><td>{period}</td>'
            f'<td class="num">{os.path.getsize(f["path"])} Б</td></tr>')

    html = f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<title>PWtool — макет интерфейса</title><style>{CSS}</style></head><body>
<div class="win">
  <div class="top"><h1>PWtool</h1><span class="sub">перехват, таблицы и история гильдии Perfect World</span>
    <span class="dot"></span></div>
  <div class="body">
    <div class="nav">
      <div class="cap">ШАГИ</div>
      <a><span>1</span>Перехват</a><a><span>2</span>Расшифровка</a>
      <a><span>3</span>Таблицы</a><a class="on"><span>4</span>История гильдии</a>
      <a><span>5</span>Разбор боя</a>
      <div class="tip"><b>Совет</b>Первый раз — запись до входа в игру. Потом ключ берётся
      из keys.txt и перезаходить не нужно.</div>
    </div>
    <div class="main">
      <div class="card">
        <h2>Папка PWtool</h2>
        <div class="hint">Сюда программа складывает все файлы — записи, расшифровку и таблицы.</div>
        <div class="hint" style="color:#60a5fa">C:\\Program Files\\PWtool\\PWtool</div>
        <div class="row" style="margin-top:10px">
          <button>открыть папку</button><button>записи</button><button>снимки</button>
        </div>
        <div class="hint">В папке «Записи» каждая сессия лежит в своей папке с датой и временем:
        запись.pcap, s2c.bin, c2s.bin, session.txt, таблицы CSV и описание.txt.
        «История гильдии», «Разбор боя» и «Снимки» — отдельные папки.</div>
      </div>

      <div class="card">
        <h2>Npcap и wpcap.dll</h2>
        <div class="row"><span class="dot ok"></span>
          <b style="color:#7ad07a">Npcap работает</b>
          <span class="hint" style="margin:0">адаптеров: 9</span></div>
        <div class="hint">wpcap.dll рядом с программой: C:\\Program Files\\PWtool\\wpcap.dll<br>
        wpcap.dll в системе: C:\\Windows\\System32\\Npcap\\wpcap.dll</div>
        <div class="row" style="margin-top:10px">
          <button>установить Npcap</button><button>проверить заново</button><button>папка tools</button>
        </div>
        <div class="hint">install-npcap.cmd ставит Npcap с включённым
        «WinPcap API compatible mode» (/winpcap_mode=yes) и кладёт wpcap.dll рядом с программой.</div>
      </div>

      <div class="card">
        <h2>4. История гильдии</h2>
        <div class="hint">Файлы истории лежат в папке игры:
        element\\userdata\\FactionData\\FactionHistoryData</div>
        <div class="hint">Клиент теряет часть записей — PWtool читает все файлы
        и объединяет их в одну таблицу без дублей.</div>
        <div class="row">
          <input class="wide" value="{esc(hist_dir)}">
          <button>обзор ...</button><button>найти в игре</button><button>пример</button>
        </div>
        <div class="hint">файлов: {len(files)} &nbsp; событий: {len(events)}</div>
      </div>

      <div class="card">
        <h2>Файлы истории</h2>
        <table class="filelist"><thead><tr><th></th><th>файл</th><th>тип</th>
        <th class="num">записей</th><th>период</th><th class="num">размер</th></tr></thead>
        <tbody>{''.join(file_rows)}</tbody></table>
        <div class="row" style="margin-top:10px">
          <button>выбрать все</button><button>снять все</button><button>объединить заново</button>
        </div>
      </div>

      <div class="card">
        <h2>История в трафике</h2>
        <div class="hint">Клиент получает историю от сервера и складывает её в файлы на диске —
        значит, те же записи идут по сети. PWtool умеет искать их прямо в s2c.bin.</div>
        <div class="row" style="margin-top:10px">
          <button>Найти в s2c.bin</button>
          <span class="hint" style="margin:0">источник: result</span>
        </div>
        <table class="filelist" style="margin-top:10px"><thead><tr>
        <th class="num">смещение</th><th class="num">записей</th><th>период</th>
        <th>как читать</th><th></th></tr></thead>
        <tbody>{traf_rows}</tbody></table>
        <div class="hint">Вид истории по одним и тем же кодам определить нельзя —
        по умолчанию стоит догадка, её можно сменить в колонке «как читать».</div>
      </div>

      <div class="card">
        <h2>Сводка</h2>
        <div class="tiles">
          <div class="tile"><div class="v" style="color:var(--accent)">{len(events)}</div><div class="c">событий</div></div>
          <div class="tile"><div class="v" style="color:var(--good)">{st['players']}</div><div class="c">участников</div></div>
          <div class="tile"><div class="v" style="color:#facc15">{fmt(st['merit'])}</div><div class="c">доблести</div></div>
          <div class="tile"><div class="v" style="color:#fbbf24">{fmt(st['gold'])}</div><div class="c">золота гильдии</div></div>
          <div class="tile"><div class="v" style="color:#2dd4bf">{fmt(st['items'])}</div><div class="c">предметов</div></div>
          <div class="tile"><div class="v" style="color:#a78bfa">{time.strftime('%d.%m.%Y', time.localtime(events[0]['time']))} — {time.strftime('%d.%m.%Y', time.localtime(events[-1]['time']))}</div><div class="c">период</div></div>
        </div>
      </div>

      <div class="card">
        <h2>События гильдии</h2>
        <div class="row">
          <span>Действие:</span><select style="width:220px"><option>все</option></select>
          <span>Поиск:</span><input style="width:220px" placeholder="ник, действие ...">
          <span class="hint">строк: {len(events)}</span>
          <button>копировать</button><button>выгрузить CSV</button><button>сохранить снимок</button>
        </div>
        {hist_table(events)}
        <div class="note">Цветная полоска слева показывает тип действия.
        Нажмите на заголовок, чтобы отсортировать.</div>
      </div>

      <div class="card">
        <h2>5. Разбор боя</h2>
        <div class="hint">Берёт расшифрованные потоки s2c.bin и c2s.bin из папки результата
        и собирает статистику по урону.</div>
        <div class="row"><input class="wide" value="{esc(os.path.join(ROOT, 'result'))}">
          <button>папка ...</button><button>из результата</button>
          <button class="primary">Разобрать</button></div>
      </div>

      <div class="card">
        <h2>Сводка по бою</h2>
        <div class="tiles">
          <div class="tile"><div class="v" style="color:var(--bad)">{fmt(total)}</div><div class="c">всего урона</div></div>
          <div class="tile"><div class="v" style="color:var(--accent)">{hits}</div><div class="c">ударов</div></div>
          <div class="tile"><div class="v" style="color:#a78bfa">{len(skills)}</div><div class="c">навыков</div></div>
          <div class="tile"><div class="v" style="color:var(--good)">{len({t for _, s in skills for t in s['targets']})}</div><div class="c">целей</div></div>
          <div class="tile"><div class="v" style="color:#facc15">{fmt(avg)}</div><div class="c">средний удар</div></div>
        </div>
        {chart(skills, total)}
      </div>

      <div class="card">
        <h2>Детали</h2>
        <div class="tabs"><a class="on">по навыкам</a><a>по целям</a><a>все удары</a></div>
        {damage_table(skills, total)}
      </div>
    </div>
  </div>
</div>
</body></html>"""

    out = os.path.join(ROOT, "docs", "mockup.html")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        f.write(html)
    print("макет:", out)


if __name__ == "__main__":
    main()

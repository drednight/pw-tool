"""Regenerate PWtool/skills/skill_names*.csv.

Sources (read only when this script is run manually, never by pwtool.exe):
  PWtool/skills/skills.db              tables `skills` and `skillstr`
  https://zhyk.org/forum/showthread.php?t=302730   first post list

Usage:  python tools\\make_skill_names.py
"""

import re
import sqlite3
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILLS = ROOT / "PWtool" / "skills"
HEADER = "skill_id;name;source;status"
FORUM_URL = "https://r.jina.ai/https://zhyk.org/forum/showthread.php?t=302730"


def write_csv(name, rows):
    (SKILLS / name).write_text(
        "\n".join([HEADER] + rows) + "\n", encoding="utf-8-sig"
    )
    print(f"{name}: {len(rows)} rows")


def main():
    con = sqlite3.connect(SKILLS / "skills.db")

    # Exact IDs from the localisation table.
    confirmed = {}
    for sid, name in con.execute(
        "select skill_id,name_rus from skills "
        "where name_rus is not null and trim(name_rus)<>''"
    ):
        confirmed[int(sid)] = (name.strip(), "skills.db:skills", "точно")

    # Two pairs checked against the battle log: skillstr stores id * 10 and
    # the descriptions match 2 and 5 damage events respectively.
    for sid, l10n in ((7936, 79360), (8603, 86030)):
        row = con.execute(
            "select name_rus from skillstr where skill_id=?", (l10n,)
        ).fetchone()
        if row and row[0]:
            confirmed[sid] = (
                row[0].strip(),
                "skills.db:skillstr",
                "×10, проверено по бою",
            )

    write_csv(
        "skill_names.csv",
        [
            f"{sid};{confirmed[sid][0]};{confirmed[sid][1]};{confirmed[sid][2]}"
            for sid in sorted(confirmed)
        ],
    )

    # Candidate names via the same x10 rule, explicitly unverified.
    l10n_rows = []
    for sid, name in con.execute(
        "select skill_id,name_rus from skillstr "
        "where name_rus is not null and trim(name_rus)<>''"
    ):
        sid = int(sid)
        if sid % 10 == 0 and name.strip():
            l10n_rows.append(
                f"{sid//10};{name.strip()};skills.db:skillstr;×10, не подтверждено"
            )
    write_csv("skill_names_l10n.csv", l10n_rows)

    # Forum list: another fallback from a different server era.
    try:
        with urllib.request.urlopen(FORUM_URL, timeout=40) as r:
            text = r.read().decode("utf-8", "replace")
    except Exception as e:
        print(f"forum fetch failed: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    start = text.find("Код:")
    end = text.find("Ответить с цитированием", start)
    block = text[start : end if end > start else start + 60000]
    found = {}
    for m in re.finditer(r'(\d{1,4})\s+"([^"]{2,80})"', block):
        sid, name = int(m.group(1)), m.group(2).replace(";", ",").strip()
        if sid in found or name == "*" or name.isdigit():
            continue
        if re.match(r"^(с \d+ по \d+|Последняя страница|Правила Форума)", name):
            continue
        found[sid] = name
    write_csv(
        "skill_names_forum.csv",
        [
            f"{sid};{found[sid]};forum:zhyk_t302730;не подтверждено"
            for sid in sorted(found)
        ],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

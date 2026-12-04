// Пространства числовых ID: персонаж игрока и шаблон монстра.
//
// Число само по себе не говорит, кто перед нами: у игрока и у монстра
// разные ID, и значения могут совпадать. В игре это не редкость —
// например, ID 36448 принадлежит и монстру «Бес храма Заката», и
// персонажу «NеvеrSm1l». Поэтому ID всегда идёт вместе с пространством:
// без него персонаж легко превращается в монстра, а монстр — в
// персонажа.
//
// Пространство приходит двумя путями:
//   * из снимка клиента — поле `вид` («игрок» или «моб»); это точный
//     признак, он и решает, в каком справочнике искать имя;
//   * из таблицы записи — там вида нет, но есть ник: у монстра ника не
//     бывает, поэтому строка с ником принадлежит пространству персонажей.

/// Пространство числовых ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Namespace {
    /// Персонаж игрока: ID из `clan.csv` и `characters.csv`.
    Character,
    /// Шаблон монстра: ID из `monsters.csv`.
    Monster,
    /// Пространство неизвестно.
    Unknown,
}

impl Default for Namespace {
    fn default() -> Self {
        Namespace::Unknown
    }
}

impl Namespace {
    /// Пространство по виду сущности из снимка клиента.
    ///
    /// Снимок различает игроков и мобов словом `вид`: «игрок» или «моб».
    /// Пустой или незнакомый вид — пространство неизвестно, и решать при
    ///ходится по другим признакам.
    pub fn from_runtime_kind(kind: &str) -> Namespace {
        let kind = kind.trim().to_lowercase();
        if kind.is_empty() {
            return Namespace::Unknown;
        }
        if kind.contains("игрок") || kind.contains("player") {
            return Namespace::Character;
        }
        if kind.contains("моб") || kind.contains("mob") || kind.contains("monster") {
            return Namespace::Monster;
        }
        Namespace::Unknown
    }

    /// Пространство по нику: у монстра ника нет, значит ник — это игрок.
    pub fn from_nickname(nickname: &str) -> Namespace {
        if nickname.trim().is_empty() {
            Namespace::Unknown
        } else {
            Namespace::Character
        }
    }

    /// Название пространства для базы и интерфейса.
    pub fn as_str(self) -> &'static str {
        match self {
            Namespace::Character => "character",
            Namespace::Monster => "monster",
            Namespace::Unknown => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_kind_decides_namespace() {
        assert_eq!(Namespace::from_runtime_kind("игрок"), Namespace::Character);
        assert_eq!(Namespace::from_runtime_kind("моб"), Namespace::Monster);
        assert_eq!(Namespace::from_runtime_kind(" МОБ "), Namespace::Monster);
        assert_eq!(Namespace::from_runtime_kind(""), Namespace::Unknown);
        assert_eq!(Namespace::from_runtime_kind("кто-то"), Namespace::Unknown);
    }

    #[test]
    fn nickname_means_character() {
        assert_eq!(Namespace::from_nickname("~BаD_BоY~"), Namespace::Character);
        assert_eq!(Namespace::from_nickname("  "), Namespace::Unknown);
    }

    #[test]
    fn namespaces_are_distinct() {
        assert_ne!(Namespace::Character, Namespace::Monster);
        assert_eq!(Namespace::Monster.as_str(), "monster");
        assert_eq!(Namespace::Unknown.as_str(), "unknown");
    }
}

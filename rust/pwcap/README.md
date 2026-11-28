# pw-capture-rs (крейт `pwcap`)

Переписанный на Rust модуль захвата и расшифровки трафика Perfect World. Заменяет Npcap:
без драйвера, без отдельной программы и **без внешних crates** (только стандартная библиотека;
winsock вызывается напрямую через FFI). Результат - один `pwcap.exe`.

> **Важно: этот код я не компилировал.** В моей среде нет ни Rust, ни интернета. Логика один в один
> повторяет Python-версию (`pw-capture`), которая прогнана на вашем `запись.pcap`, а эталонные данные для
> тестов сгенерированы именно ею. Но синтаксические ошибки или придирки компилятора возможны:
> начните с `cargo test` и пришлите вывод, если что-то не соберётся.

## Сборка и запуск

Нужен Rust (https://rustup.rs), Windows 10/11.
```
cargo test                      # сверка с эталоном Python-версии
cargo build --release           # target\release\pwcap.exe

pwcap interfaces
pwcap pcap запись.pcap --keys keys.txt --out out
pwcap live --keys keys.txt --out out --save-pcap live.pcap     # консоль «От имени администратора»
```
Ключи те же, что у Python-версии: `--ip`, `--port` (29000), `--no-split`, `--c2s-plain N`, `--s2c-plain N`, `--quiet`.
Формат результата тоже тот же (папка `<порт>_<ip>`: потоки, `packets.txt`, `by_opcode/`, `strings_utf16.txt`, `events.txt`, `info.txt`).

Сверка на вашей записи:
```
set PW_PCAP=C:\...\запись.pcap
set PW_KEYS=C:\...\keys.txt
cargo test --test real_pcap -- --nocapture
```
Для соединения 50263 должно получиться 7 пакетов клиента и 9 сервера (включая открытые).

## Устройство (src/)

| файл | назначение |
|---|---|
| `capture.rs` | живой захват: raw-сокет + `SIO_RCVALL` через `ws2_32`, Ctrl+C, UTF-8 в консоли |
| `pcapio.rs` | чтение/запись .pcap (Ethernet и Raw IP) |
| `net.rs` | разбор IPv4/TCP (VLAN, TSO с нулевой длиной, фрагменты) |
| `stream.rs` | сборка TCP-потока: перестановки, повторы, переполнение seq, пропуски |
| `crypto.rs` | RC4 и потоковый MPPC-8K |
| `protocol.rs` | кадрирование пакетов (cuint opcode, cuint len, тело), критерий «похоже на пакеты» |
| `keys.rs` | keys.txt, перечитывается на лету |
| `engine.rs` | движок: определение рукопожатия -> RC4 -> MPPC -> пакеты |
| `sinks.rs` | приёмники: `DumpSink` (папка) и `CallbackSink` (свои обработчики) |

Свои обработчики:
```rust
let mut sink = CallbackSink::new();
sink.on(0x53, Some(Dir::S2C), |p| println!("0x53: {} байт", p.payload.len()));
let mut eng = Engine::new(Some(KeyStore::new(Some("keys.txt"))), 29000);
eng.add_sink(Box::new(sink));
// для каждого сегмента: eng.feed_segment(&seg);  раз в секунду: eng.poll();  в конце: eng.close();
```
Паника в вашем обработчике (в отличие от Python-версии) останавливает программу.

## Ограничения

- Те же, что у Python-версии: права администратора, только IPv4 выбранного адреса (`--ip`), захват нужно
  запускать до входа в игру, при потере сегмента RC4/MPPC дальше не расшифровать.
- **Живой захват не проверялся ни в одной из версий** (в моей среде нет Windows). `capture.rs` написан по
  документации `SIO_RCVALL`; первый запуск делайте с `--save-pcap` и сверьте с записью Npcap.
- Определение числа открытых пакетов в начале потока эвристическое. Для слишком коротких потоков возможна
  ошибка; тогда задайте вручную `--c2s-plain` / `--s2c-plain` (для входа: 1 и 2).
- Игровые сессии (не вход) без ваших ключей не проверялись.

## Эталонные данные

`tests/golden_data.inc` генерируется `tools/gen_golden.py` из Python-версии:
```
python tools/gen_golden.py ..\pw-capture
```

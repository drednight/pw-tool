# Проверка типов для `probe.rs`

`rust/src/probe.rs` — снимок структур клиента игры, единственный модуль,
который работает с памятью чужого процесса через Windows API. Ошибка в
сигнатуре вызова (`ReadProcessMemory`, `EnumProcessModulesEx`,
`GetModuleInformation`) проявилась бы только при сборке на Windows, а
Windows-сборка идёт редко.

Здесь `probe.rs` собирается на любой машине:

* `windows-sys-stub/` — заглушка `windows-sys` с теми же сигнатурами, что в
  привязках windows-rs 0.61.x (взять из репозитория `microsoft/windows-rs`,
  тег `0.61.0`, commit `5888c8c472ab9b35c3159c2912bb045dc3020a82`);
* `probe-check/` — сам `probe.rs` целиком плюс минимальные заглушки `csv`,
  `workspace` и `time` (сигнатуры — из настоящих модулей).

## Запуск

```
cd tools/probe-check/probe-check && cargo check
```

Если в системе нет линковщика по умолчанию:

```
cat > tools/probe-check/probe-check/.cargo/config.toml <<'EOF'
[target.x86_64-unknown-linux-gnu]
linker = "gcc"
EOF
```

## Что это даёт

Проверяются типы всех вызовов Windows API в `probe.rs`. Ошибка вроде
«база модуля пришла 32-битной» или «лишний параметр у
`GetModuleInformation`» будет найдена на любой машине, а не только при
сборке на Windows.

Заодно проверка выявила ошибку в самой заглушке: у настоящих структур
ToolHelp `Default` сделан вручную через `mem::zeroed()` — массивы
`[u16; 260]` не умеют `derive(Default)`. Заглушка повторяет это.

Настоящий `probe.rs` собирается только на Windows: там нужен настоящий
`windows-sys` с настоящими адресами DLL.

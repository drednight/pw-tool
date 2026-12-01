// Встраивание иконки и описания в pwtool.exe (только Windows).
//
// Файл иконки лежит в корне репозитория — assets\pwtool.ico; он собирается
// скриптом tools\make_icon.py. Если rc.exe недоступен, сборка не падает:
// программа работает и без встроенной иконки (трей тогда берёт системную).

fn main() {
    println!("cargo:rerun-if-changed=../assets/pwtool.ico");
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("../assets/pwtool.ico");
        res.set("ProductName", "PWtool");
        res.set(
            "FileDescription",
            "PWtool — перехват и разбор трафика Perfect World",
        );
        res.set("OriginalFilename", "pwtool.exe");
        res.set("LegalCopyright", "");
        if let Err(e) = res.compile() {
            println!("cargo:warning=иконка exe не встроена: {}", e);
        }
    }
}

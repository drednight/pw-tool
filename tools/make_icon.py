#!/usr/bin/env python3
"""Сгенерировать иконку PWtool: assets/pwtool.ico, .png и сырой RGBA для окна.

Иконка рисуется кодом, чтобы её можно было пересобрать без графического
редактора и без бинарных «исходников». Нужен Pillow:

    python tools\\make_icon.py

Что получается:
  assets/pwtool.png        — 256×256, для README и просмотра;
  assets/pwtool.ico        — 16…256, встраивается в exe (build.rs, winres);
  assets/pwtool_64.rgba    — 64×64 RGBA, иконка окна через include_bytes!.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "assets"
SIZE = 1024
FINAL = 256

BG_TOP = (11, 18, 32, 255)
BG_BOTTOM = (17, 28, 51, 255)
BORDER = (46, 74, 112, 255)
CYAN = (56, 189, 248, 255)
TEAL = (45, 212, 191, 255)
WHITE = (248, 250, 252, 255)
AMBER = (251, 191, 36, 255)
RED = (248, 113, 113, 255)


def font(size: int) -> ImageFont.FreeTypeFont:
    for name in ("segoeuib.ttf", "arialbd.ttf", "calibrib.ttf"):
        path = Path(r"C:\Windows\Fonts") / name
        if path.exists():
            return ImageFont.truetype(str(path), size)
    return ImageFont.load_default()


def vertical_gradient(size: int, top: tuple[int, int, int, int], bottom: tuple[int, int, int, int]) -> Image.Image:
    img = Image.new("RGBA", (size, size))
    px = img.load()
    for y in range(size):
        t = y / max(size - 1, 1)
        color = tuple(round(top[i] + (bottom[i] - top[i]) * t) for i in range(4))
        for x in range(size):
            px[x, y] = color
    return img


def rounded_mask(size: int, radius: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, size - 1, size - 1), radius=radius, fill=255)
    return mask


def ring(draw: ImageDraw.ImageDraw, box: tuple[float, float, float, float], width: int) -> None:
    """Дуга-радар: две трети окружности, чтобы значок читался и в 16 px."""
    draw.arc(box, start=118, end=392, fill=CYAN, width=width)
    draw.arc(box, start=392, end=470, fill=TEAL, width=width)


def build() -> Image.Image:
    img = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    body = vertical_gradient(SIZE, BG_TOP, BG_BOTTOM)
    mask = rounded_mask(SIZE, radius=232)
    img.paste(body, (0, 0), mask)

    draw = ImageDraw.Draw(img)

    # Тонкая рамка, чтобы значок не сливался с тёмной панелью задач.
    draw.rounded_rectangle((18, 18, SIZE - 19, SIZE - 19), radius=218, outline=BORDER, width=10)

    # Радарный круг.
    ring(draw, (170, 170, SIZE - 170, SIZE - 169), 46)
    # Внутренний намёк на «захват»: короткая дуга и точка.
    draw.arc((288, 288, SIZE - 289, SIZE - 289), start=205, end=335, fill=(56, 189, 248, 150), width=22)
    draw.ellipse((SIZE // 2 + 150, 250, SIZE // 2 + 218, 318), fill=AMBER)
    draw.ellipse((SIZE // 2 + 168, 268, SIZE // 2 + 200, 300), fill=(11, 18, 32, 255))

    # Монограмма «P» — читается даже в 16 px, в отличие от «PW».
    f = font(470)
    text = "P"
    box = draw.textbbox((0, 0), text, font=f)
    tw, th = box[2] - box[0], box[3] - box[1]
    draw.text(
        (SIZE / 2 - tw / 2 - box[0], SIZE / 2 - th / 2 - box[1] - 18),
        text,
        font=f,
        fill=WHITE,
        stroke_width=10,
        stroke_fill=(8, 14, 26, 255),
    )

    # Красная точка записи внизу слева — узнаваемая деталь «идёт захват».
    draw.ellipse((250, 742, 402, 894), fill=(8, 14, 26, 255))
    draw.ellipse((272, 764, 380, 872), fill=RED)

    return img.resize((FINAL, FINAL), Image.LANCZOS)


def main() -> int:
    ASSETS.mkdir(parents=True, exist_ok=True)
    icon = build()
    icon.save(ASSETS / "pwtool.png")
    icon.save(
        ASSETS / "pwtool.ico",
        sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (40, 40), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    rgba = icon.resize((64, 64), Image.LANCZOS).tobytes()
    (ASSETS / "pwtool_64.rgba").write_bytes(rgba)
    print("иконка:", ASSETS / "pwtool.ico")
    print("RGBA:", ASSETS / "pwtool_64.rgba", len(rgba), "байт")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""a-Shell mini, whose Python has no Pillow: png.py decodes every filter and
colour type as Pillow does, makes the icon files signing needs, and icons.py
falls back on it (Pillow hidden): Apple's CgBI icons made plain, screenshots
kept as they are, the user's icon checked and sized into the app.

    python3 -I tests/test_png.py"""

import io
import os
import struct
import sys
import time
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch home)
from PIL import Image  # noqa: E402  (only to check against)

from baristore import icons, png  # noqa: E402
from baristore.sign import bundle  # noqa: E402


def pattern(w, h, mode):
    img = Image.new("RGBA", (w, h))
    img.putdata([((x * 7 + y * 3) & 255, (x * y) & 255, (255 - x * 5) & 255, (x * 11 + y * 13) & 255)
                 for y in range(h) for x in range(w)])
    return img.convert(mode)


def with_filter(img, kind):
    """`img` (RGB) as a PNG whose every row uses filter `kind`."""
    w, h, bpp = img.width, img.height, 3
    raw, stride, prior, rows = img.tobytes(), w * 3, bytes(w * 3), b""
    for y in range(h):
        row = raw[y * stride:(y + 1) * stride]
        out = bytearray(stride)
        for i in range(stride):
            a = row[i - bpp] if i >= bpp else 0
            b, c = prior[i], prior[i - bpp] if i >= bpp else 0
            if kind == 0:
                f = 0
            elif kind == 1:
                f = a
            elif kind == 2:
                f = b
            elif kind == 3:
                f = (a + b) >> 1
            else:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                f = a if pa <= pb and pa <= pc else b if pb <= pc else c
            out[i] = (row[i] - f) & 255
        rows += bytes((kind,)) + bytes(out)
        prior = row
    return png.SIGNATURE + png.chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + \
        png.chunk(b"IDAT", zlib.compress(rows)) + png.chunk(b"IEND", b"")


def over_white(img):
    """What png.decode gives: RGB, alpha put over white."""
    rgba = img.convert("RGBA")
    white = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
    return Image.alpha_composite(white, rgba).convert("RGB").tobytes()


def saved(img, kind="PNG"):
    out = io.BytesIO()
    img.save(out, kind)
    return out.getvalue()


class Decode(unittest.TestCase):
    def test_every_filter(self):
        img = pattern(37, 23, "RGB")
        for kind in range(5):
            w, h, rgb = png.decode(with_filter(img, kind))
            self.assertEqual((w, h, rgb), (37, 23, img.tobytes()), "filter %d" % kind)

    def test_every_colour_type_as_pillow(self):
        for mode in ("L", "LA", "RGB", "RGBA"):
            img = pattern(64, 40, mode)
            w, h, rgb = png.decode(saved(img))
            expected = over_white(img)
            self.assertEqual((w, h), (64, 40))
            self.assertLessEqual(max(abs(a - b) for a, b in zip(rgb, expected)), 1, mode)

    def test_refusals(self):
        for bad in (b"", b"not a png", saved(pattern(8, 8, "RGB"), "JPEG"), saved(pattern(8, 8, "P")),
                    saved(pattern(8, 8, "RGB"))[:60]):
            with self.assertRaises(ValueError):
                png.decode(bad)
        big = png.SIGNATURE + png.chunk(b"IHDR", struct.pack(">IIBBBBB", 4000, 10, 8, 2, 0, 0, 0))
        with self.assertRaisesRegex(ValueError, "too big"):
            png.decode(big)

    def test_round_trip_and_resize(self):
        img = pattern(300, 200, "RGB")
        side, sq = png.square(300, 200, img.tobytes())
        self.assertEqual(sq, img.crop((50, 0, 250, 200)).tobytes())
        for size in (120, 167, 200):
            small = png.resized(side, sq, size)
            back = Image.open(io.BytesIO(png.encode(size, size, small)))
            self.assertEqual((back.size, back.mode), ((size, size), "RGB"))
            self.assertEqual(back.tobytes(), small)
            ref = img.crop((50, 0, 250, 200)).resize((size, size), Image.BOX).tobytes()
            self.assertLess(sum(abs(a - b) for a, b in zip(small, ref)) / len(ref), 12)


class WithoutPillow(unittest.TestCase):
    """icons.py as a-Shell mini runs it."""

    def setUp(self):
        self.saved = icons.Image, icons.LANCZOS
        icons.Image = icons.LANCZOS = None

    def tearDown(self):
        icons.Image, icons.LANCZOS = self.saved

    def test_pictures(self):
        # A screenshot or an icon is kept as it is.
        shot = saved(pattern(900, 1900, "RGB"), "JPEG")
        self.assertEqual(icons.shrink(shot, 1100), ("fits", None))
        # Xcode's CgBI icon made plain (an opaque one: its colours exact).
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from test_icons import crush
        icon = pattern(60, 60, "RGBA")
        icon.putalpha(255)
        result, made = icons.shrink(crush(icon), icons.ICON)
        self.assertEqual(result, "smaller")
        back = Image.open(io.BytesIO(made))
        self.assertEqual(back.convert("RGBA").tobytes(), icon.tobytes())
        self.assertEqual(icons.shrink(b"\x89PNG\r\n\x1a\n\0\0\0\x0dCgBIbroken", icons.ICON), ("unreadable", None))

    def test_the_users_icon(self):
        # What the page sends: a square PNG drawn on white, 512 px.
        picture = saved(pattern(512, 512, "RGBA"))
        name = icons.save_custom_icon(picture)
        self.assertEqual(icons.custom_icon(name), picture)
        with self.assertRaisesRegex(ValueError, "读不了"):
            icons.save_custom_icon(saved(pattern(16, 16, "RGB"), "JPEG"))
        started = time.monotonic()
        files = icons.icon_files(picture, [px for _, px in bundle.ICON_FILES])
        took = time.monotonic() - started
        for data, (_, px) in zip(files, bundle.ICON_FILES):
            self.assertEqual(Image.open(io.BytesIO(data)).size, (px, px))
        print("\n  four icon files from a 512 px PNG without Pillow: %.2f s" % took)
        # Signing puts them in the app, as with Pillow.
        d = helpers.scratch("ipa")
        src = os.path.join(d, "in.ipa")
        info = b'<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.a</string>' \
               b'<key>CFBundleExecutable</key><string>A</string></dict></plist>'
        helpers.make_ipa(src, [("Payload/A.app/Info.plist", info, 0o644), ("Payload/A.app/A", helpers.macho(0x8000), 0o755)])
        ipa = bundle.Ipa(src)
        bundle.replace_icon(ipa, ipa.main_app(), picture)
        for name, px in bundle.ICON_FILES:
            self.assertEqual(ipa.files["Payload/A.app/" + name].data, files[[n for n, _ in bundle.ICON_FILES].index(name)])
        helpers.rmtree(d)


if __name__ == "__main__":
    unittest.main()

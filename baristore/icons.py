"""App icons and screenshots, served from BariStore's own cache: each one is
fetched once, shrunk (PNG/JPEG; other formats are kept as they are) and
kept in ~/.baristore/icons. Sources link images of up to several megabytes
on slow hosts; the page then loads small copies from the device itself.
Screenshots must be shrunk: a 1290×2796 one takes 14 MB once decoded, and a
page of them would take the web view's memory. The icon of an app added as
an IPA comes from inside the IPA ("ipa:<file>"); a picture the user chose as
an app's icon from app-icons/ ("custom:<file>"). Pictures are decoded with
Pillow, which a-Shell's Python ships. a-Shell mini's has no Pillow: there
pictures are kept as they are (screenshots too), Apple's CgBI icons are made
plain, and the user's icons are read and sized by png.py."""

import hashlib
import io
import os
import struct
import threading
import time
import urllib.parse
import zlib
from concurrent.futures import ThreadPoolExecutor

from . import png, state
from .log import line as log

try:
    from PIL import Image
    LANCZOS = getattr(Image, "Resampling", Image).LANCZOS
except ImportError:     # a-Shell mini: png.py instead
    Image = LANCZOS = None

# Icons fit 120 px, screenshots 1100 px (an app's page; Featured's tiles
# show none since 1.1.0). The page asks only for these.
ICON = 120
SIZES = (ICON, 1100)
MAX_BYTES = 8 << 20
CAP = 80 << 20          # the cache's size at most: the oldest pictures go first

# Bounded decoding: one icon and two screenshots at a time (iOS gives an app
# only so much memory, and takes some back in the background); icons never
# wait behind a screenshot.
_ICON_TURN = threading.Semaphore(1)
_SHOT_TURN = threading.Semaphore(2)

# A picture being made: who asks for it meanwhile waits for it instead of
# making it again (the page and the prefetch ask for the same icons).
_making = {}
_making_lock = threading.Lock()

# Pictures that could not be had are not asked for again until a while
# later, and a host that answered 429 (too many requests) is left alone
# until it said, as long as nothing else is asked of it meanwhile: 1.3.2
# asked again each time the page drew an icon or the prefetch came to it
# (a user's log: one icon twenty times in a second, a source's CDN then
# answering 429 to every icon of the source).
AGAIN_MISSING = 3600        # not there, or not a picture
AGAIN_LOST = 120            # no answer, or a server error
AGAIN_BUSY = 600            # 429 without a Retry-After
BUSY = "正忙（HTTP 429）"
_failed = {}                # path -> (monotonic time to try again, why)
_busy_hosts = {}            # host -> monotonic time to ask it again


def _path(url, size):
    key = url if size == ICON else "%s@%d" % (url, size)
    return os.path.join(state.path("icons"), hashlib.sha256(key.encode()).hexdigest()[:24])


def kind(data):
    """The MIME type of image bytes, from their magic number."""
    if data[:4] == b"\x89PNG":
        return "image/png"
    if data[:2] == b"\xff\xd8":
        return "image/jpeg"
    if data[:3] == b"GIF":
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if b"<svg" in data[:259]:
        return "image/svg+xml"
    return "application/octet-stream"


def crushed(data):
    """Whether PNG bytes are Apple's "CgBI" variant (see `uncrush`)."""
    return len(data) > 16 and data[:4] == b"\x89PNG" and data[12:16] == b"CgBI"


def plain(data):
    """Apple's "CgBI" PNG, as Xcode stores the icons in an app, as a plain
    PNG (its alpha still premultiplied), or None: a CgBI chunk first, the
    image data deflated without zlib's wrapper, pixels as BGRA. Only Apple's
    own decoder reads it as it is. 8-bit, not interlaced, RGB or RGBA (what
    Xcode writes). PNG filters work channel by channel, so red and blue are
    swapped in the filtered rows as they are."""
    at, width, height, channels, ihdr = 8, 0, 0, 0, None
    deflated = bytearray()
    while at + 8 <= len(data):
        n = struct.unpack_from(">I", data, at)[0]
        kind_, body = data[at + 4:at + 8], data[at + 8:at + 8 + n]
        if len(body) != n:
            return None
        if kind_ == b"IHDR" and n == 13:
            width, height = struct.unpack_from(">II", body)
            if body[8] != 8 or body[12] != 0 or body[9] not in (2, 6):
                return None
            channels, ihdr = (4 if body[9] == 6 else 3), body
        elif kind_ == b"IDAT":
            deflated += body
        elif kind_ == b"IEND":
            break
        at += 12 + n
    if not ihdr or not (0 < width <= 2048 and 0 < height <= 2048):
        return None
    stride = width * channels
    try:
        rows = bytearray(zlib.decompressobj(-15).decompress(bytes(deflated), (stride + 1) * height))
    except zlib.error:
        return None
    if len(rows) != (stride + 1) * height:
        return None
    for y in range(height):
        start = y * (stride + 1) + 1
        row = rows[start:start + stride]
        row[0::channels], row[2::channels] = row[2::channels], row[0::channels]
        rows[start:start + stride] = row
    return png.SIGNATURE + png.chunk(b"IHDR", ihdr) + png.chunk(b"IDAT", zlib.compress(bytes(rows))) + \
        png.chunk(b"IEND", b"")


def uncrush(data):
    """A CgBI PNG decoded (Pillow), its alpha made straight; None when it
    cannot be read."""
    made = plain(data)
    if made is None:
        return None
    try:
        img = Image.open(io.BytesIO(made))
        img.load()
    except Exception:
        return None
    if img.mode == "RGBA":
        alpha = img.getchannel("A").tobytes()
        if alpha.count(255) != len(alpha):
            px = bytearray(img.tobytes())
            for i, a in enumerate(alpha):
                if a != 255:
                    p = i * 4
                    for c in range(3):
                        px[p + c] = 0 if a == 0 else min(255, (px[p + c] * 255 + a // 2) // a)
            img = Image.frombytes("RGBA", img.size, bytes(px))
    return img


def open_picture(data, most=2048):
    """A PNG or JPEG of at most `most` px a side, decoded (Pillow). Raises
    ValueError."""
    try:
        img = Image.open(io.BytesIO(data))
        if img.width > most or img.height > most or img.format not in ("PNG", "JPEG"):
            raise ValueError("太大，或者不是 PNG 或 JPEG")
        img.load()
        return img
    except ValueError:
        raise
    except Exception as e:
        raise ValueError(str(e)) from e


def shrink(data, size):
    """("smaller", bytes), ("fits", None) or ("unreadable", None): fits the
    image into size×size, PNG for icons (transparency), JPEG for screenshots
    (a tenth of the bytes). A CgBI PNG always becomes a plain one. Without
    Pillow (a-Shell mini) pictures stay as they are, a CgBI PNG made plain."""
    apple = crushed(data)
    if Image is None:
        made = plain(data) if apple else None
        return ("smaller", made) if made else ("unreadable", None) if apple else ("fits", None)
    try:
        if apple:
            img = uncrush(data)
        else:
            img = Image.open(io.BytesIO(data))
            if img.width > 3000 or img.height > 3000:
                return "unreadable", None
            img.load()
    except Exception:
        img = None
    if img is None:
        return "unreadable", None
    fits = img.width <= size and img.height <= size
    if fits and not apple:
        return "fits", None
    try:
        if not fits:
            img.thumbnail((size, size), LANCZOS)
        out = io.BytesIO()
        if size == ICON:
            img.save(out, "PNG")
        else:
            img.convert("RGB").save(out, "JPEG", quality=75)
        return "smaller", out.getvalue()
    except Exception:
        return "unreadable", None


def cached(url, size):
    try:
        with open(_path(url, size), "rb") as f:
            data = f.read()
        return data or None
    except OSError:
        return None


def ipa_icon_url(path):
    """The icon address of an app added as the IPA at `path` (in ipas/)."""
    return "ipa:" + os.path.basename(path)


def custom_dir():
    """Where the pictures the user chose as app icons are kept (the page sends
    them square, 512 px): an app signed again later (an update) keeps its
    icon."""
    return state.path("app-icons")


def custom_icon(name):
    """The picture called `name` in app-icons/ (names BariStore made only)."""
    ours = len(name) == 28 and name.endswith(".png") and all(c in "0123456789abcdef" for c in name[:24])
    if not ours:
        return None
    try:
        with open(os.path.join(custom_dir(), name), "rb") as f:
            return f.read()
    except OSError:
        return None


def custom_icon_url(name):
    return "custom:" + name


def icon_files(picture, sizes):
    """The user's picture as square RGB PNGs of each of `sizes` px: its
    middle square, made smaller (Pillow, else png.py). Raises ValueError."""
    if Image is None:
        side, rgb = png.square(*png.decode(picture))
        return [png.encode(px, px, png.resized(side, rgb, px)) for px in sizes]
    img = open_picture(picture)
    side = min(img.width, img.height)
    left, top = (img.width - side) // 2, (img.height - side) // 2
    img = img.crop((left, top, left + side, top + side)).convert("RGB")
    out = []
    for px in sizes:
        b = io.BytesIO()
        img.resize((px, px), LANCZOS).save(b, "PNG")
        out.append(b.getvalue())
    return out


def save_custom_icon(data):
    """Keeps a picture the page sent as an app's icon, once it is known to be
    a PNG or JPEG of at most 2048 px (a PNG without Pillow: the page sends
    one); its name in app-icons/."""
    try:
        open_picture(data) if Image is not None else png.decode(data)
    except ValueError:
        raise ValueError("这张图读不了：选 PNG 或 JPEG。")
    name = os.urandom(12).hex() + ".png"
    os.makedirs(custom_dir(), exist_ok=True)
    with open(os.path.join(custom_dir(), name), "wb") as f:
        f.write(data)
    return name


def _original(client, url):
    """The picture's bytes as they are: from the web, or the app icon inside
    an IPA BariStore keeps ("ipa:<file name in ipas/>")."""
    from . import http, store
    from .sign import bundle
    if url.startswith("ipa:"):
        name = url[4:]
        if "/" in name or not name.endswith(".ipa"):
            raise ValueError("不是 BariStore 保存的 IPA")
        try:
            return bundle.icon(os.path.join(state.path("ipas"), name))
        except bundle.BundleError as e:
            raise ValueError(str(e)) from e
    if url.startswith("custom:"):
        data = custom_icon(url[7:])
        if data is None:
            raise ValueError("没有这个图标")
        return data
    if not url.startswith(("https://", "http://")):
        raise ValueError("不是网址")
    host = urllib.parse.urlsplit(url).hostname or ""
    if _busy_hosts.get(host, 0) > time.monotonic():
        raise _unavailable("%s %s" % (host, BUSY), _busy_hosts[host] - time.monotonic())
    try:
        r = store.get(client, url, "image/*")
        if not r.ok:
            r.read()
            if r.status == 429:
                again = _seconds(r.headers.get("Retry-After"))
                _busy_hosts[host] = time.monotonic() + again
                raise _unavailable("HTTP 429", again)
            raise _unavailable("HTTP %d" % r.status, AGAIN_LOST if r.status >= 500 else AGAIN_MISSING)
        return r.read()
    except (http.HttpError, RuntimeError) as e:
        raise _unavailable(str(e), AGAIN_LOST) from e


def _unavailable(why, again):
    """A ValueError saying `why`, the picture asked for again in `again` s."""
    e = ValueError(why)
    e.again = again
    return e


def _seconds(retry_after):
    """Retry-After in seconds (only its number of seconds is read), between
    a minute and an hour."""
    try:
        return min(max(int(retry_after), 60), 3600)
    except (TypeError, ValueError):
        return AGAIN_BUSY


def get(client, url, size):
    """The image at `url` fitted into `size` (one of SIZES), from the cache
    or made (and cached) now. An icon that cannot be decoded is kept as it is
    (SVG, WebP); a screenshot is not, it would be too big. Raises ValueError,
    the same one again while the picture is not to be asked for again."""
    if size not in SIZES:
        raise ValueError("没有这个尺寸")
    data = cached(url, size)
    if data:
        return data
    path = _path(url, size)
    with _making_lock:
        lock = _making.setdefault(path, threading.Lock())
    try:
        with lock:
            data = cached(url, size)
            if data:
                return data
            failed = _failed.get(path)
            if failed and failed[0] > time.monotonic():
                raise ValueError(failed[1])
            try:
                return _make(client, url, size, path)
            except ValueError as e:
                if url.startswith(("https://", "http://")):
                    _failed[path] = (time.monotonic() + getattr(e, "again", AGAIN_MISSING), str(e))
                raise
    finally:
        with _making_lock:
            _making.pop(path, None)


def _make(client, url, size, path):
    data = _original(client, url)
    if len(data) > MAX_BYTES or kind(data) == "application/octet-stream":
        raise ValueError("不是图片")
    with _ICON_TURN if size == ICON else _SHOT_TURN:
        result, small = shrink(data, size)
    if result == "smaller":
        data = small
    elif result == "unreadable" and size != ICON:
        raise ValueError("截图太大或读不了")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)
    return data


def prefetch(urls, size):
    """Makes the images not cached yet at `size`, two at a time, so opening
    the store later shows them at once."""
    from . import store
    client = store.client()
    missing = [u for u in urls if u and not cached(u, size)]
    if not missing:
        return
    started = time.monotonic()

    busy = []

    def one(url):
        try:
            get(client, url, size)
        except ValueError as e:
            if str(e).endswith(BUSY):
                busy.append(url)
            else:
                log("icons: %s: %s" % (url, e))

    with ThreadPoolExecutor(2) as pool:
        list(pool.map(one, missing))
    log("icons: %d at %d px made in %.1f s%s" % (len(missing), size, time.monotonic() - started,
                                               "; %d left for later: their host is busy" % len(busy) if busy else ""))


def prune(keep):
    """Keeps the pictures of `keep` (every picture the page may still show, at
    any size) and drops the rest; then the oldest while the cache is bigger
    than CAP."""
    wanted = {os.path.basename(_path(u, s)) for u in keep for s in SIZES}
    d = state.path("icons")
    try:
        names = os.listdir(d)
    except OSError:
        return
    freed, kept = 0, []
    for name in names:
        p = os.path.join(d, name)
        try:
            st = os.stat(p)
        except OSError:
            continue
        if name in wanted:
            kept.append((st.st_mtime, st.st_size, p))
        else:
            try:
                os.remove(p)
                freed += st.st_size
            except OSError:
                pass
    total = sum(k[1] for k in kept)
    for _, size, p in sorted(kept):
        if total <= CAP:
            break
        try:
            os.remove(p)
            total -= size
            freed += size
        except OSError:
            pass
    if freed:
        log("icons: %d KB of pictures no longer shown removed" % (freed // 1000))

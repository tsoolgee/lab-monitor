"""Screen capture, tuned to be LIGHT on old/weak CPUs.

Cost savers (big difference on a slow machine):
  * downscale the grab to `max_width` before encoding — fewer pixels to compress,
    smaller upload, less load on the Apps Script side;
  * WebP `method=0` (the fastest encoder setting);
  * modest quality.
Still WebP so the server side is unchanged. Needs `mss` + `Pillow`.
"""
from __future__ import annotations
import io


def grab_webp(quality: int = 50, max_width: int = 1366) -> tuple[bytes, int, int]:
    import mss
    from PIL import Image
    with mss.mss() as sct:
        mon = sct.monitors[0]          # all screens together
        raw = sct.grab(mon)
        img = Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")
    if max_width and img.width > max_width:
        h = round(img.height * max_width / img.width)
        img = img.resize((max_width, h))
    buf = io.BytesIO()
    img.save(buf, format="WEBP", quality=quality, method=0)
    return buf.getvalue(), img.width, img.height

"""生成 MSIX 所需的占位 PNG。

Add-AppxPackage -Register 要求 manifest 里声明的图片资源都存在；这些 PNG 只
用于满足校验，并不会作为最终产品 logo。
"""
from pathlib import Path
import struct
import zlib


def _png(width: int, height: int, rgba: tuple[int, int, int, int] = (40, 99, 211, 255)) -> bytes:
    sig = b"\x89PNG\r\n\x1a\n"

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)  # bit depth 8, RGBA
    raw = bytearray()
    row = bytes(rgba) * width
    for _ in range(height):
        raw.append(0)
        raw.extend(row)
    idat = zlib.compress(bytes(raw), 9)
    return sig + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def main() -> None:
    out_dir = Path(__file__).resolve().parent.parent / "src" / "BitwardenPasskeyProvider" / "Assets"
    out_dir.mkdir(parents=True, exist_ok=True)
    images = {
        "StoreLogo.png": (50, 50),
        "Square150x150Logo.png": (150, 150),
        "Square44x44Logo.png": (44, 44),
    }
    for name, (w, h) in images.items():
        (out_dir / name).write_bytes(_png(w, h))
        print(f"wrote {name}")


if __name__ == "__main__":
    main()

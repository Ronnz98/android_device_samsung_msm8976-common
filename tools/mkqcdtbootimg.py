#!/usr/bin/env python3
"""Build a Qualcomm QCDT v2 + Samsung SEANDROIDENFORCE v0 Android boot.img.

Samsung MSM8976 ABOOT (SM-T813 / gts210vewifi) requires:
  1. Android boot image header v0 with dt_size at offset 40 (repurposed as
     header_version in modern AOSP mkbootimg, which dropped --dt support).
  2. A QCDT v2 device-tree table (dt.img) following the ramdisk, page-aligned.
  3. Trailing 16-byte 'SEANDROIDENFORCE' marker.
"""

import argparse
import hashlib
import struct
import sys

PAGE_SIZE = 2048


def pad(data: bytes, align: int = PAGE_SIZE) -> bytes:
    rem = len(data) % align
    return data if rem == 0 else data + b"\x00" * (align - rem)


def build_qcdt_v2(dtb_bytes: bytes, entries: list[tuple[int, int, int, int]]) -> bytes:
    """Build a QCDT v2 image where all entries point to the single padded DTB."""
    dtb_padded = pad(dtb_bytes, PAGE_SIZE)
    dtb_size = len(dtb_padded)
    dtb_offset = PAGE_SIZE  # 0x800, right after 1-page QCDT header

    hdr = bytearray()
    hdr += b"QCDT"
    hdr += struct.pack("<II", 2, len(entries))  # version=2, num_entries
    for chipset, platform, subtype, soc_rev in entries:
        hdr += struct.pack("<6I", chipset, platform, subtype, soc_rev, dtb_offset, dtb_size)
    hdr += struct.pack("<I", 0)  # end-of-table sentinel
    if len(hdr) > PAGE_SIZE:
        raise ValueError(f"QCDT header too large: {len(hdr)} > {PAGE_SIZE}")
    return pad(bytes(hdr), PAGE_SIZE) + dtb_padded


def build_boot_img(
    kernel: bytes,
    ramdisk: bytes,
    dt_img: bytes,
    cmdline: str,
    board: str = "FPRPG21W000KU",
    base: int = 0x80000000,
    kernel_offset: int = 0x00008000,
    ramdisk_offset: int = 0x02000000,
    second_offset: int = 0x00F00000,
    tags_offset: int = 0x01E00000,
    os_version: int = 0,
    seandroid: bool = True,
) -> bytes:
    ksize = len(kernel)
    rsize = len(ramdisk)
    ssize = 0
    dt_size = len(dt_img)

    h = hashlib.sha1()
    h.update(kernel)
    h.update(struct.pack("<I", ksize))
    h.update(ramdisk)
    h.update(struct.pack("<I", rsize))
    h.update(b"")
    h.update(struct.pack("<I", ssize))
    h.update(dt_img)
    h.update(struct.pack("<I", dt_size))
    sha_id = h.digest() + b"\x00" * 12  # 32 bytes total (id[8])

    board_bytes = board.encode("ascii")[:15].ljust(16, b"\x00")
    cmd_bytes = cmdline.encode("ascii")
    if len(cmd_bytes) > 511:
        extra_cmd = cmd_bytes[511:511 + 1023].ljust(1024, b"\x00")
        cmd_main = cmd_bytes[:511] + b"\x00"
    else:
        cmd_main = cmd_bytes.ljust(512, b"\x00")
        extra_cmd = b"\x00" * 1024

    header = struct.pack(
        "<8s10I16s512s32s1024s",
        b"ANDROID!",
        ksize,
        base + kernel_offset,
        rsize,
        base + ramdisk_offset,
        ssize,
        base + second_offset,
        base + tags_offset,
        PAGE_SIZE,
        dt_size,
        os_version,
        board_bytes,
        cmd_main,
        sha_id,
        extra_cmd,
    )
    assert len(header) == 1632

    img = pad(header) + pad(kernel) + pad(ramdisk) + pad(dt_img)
    if seandroid:
        img += b"SEANDROIDENFORCE"
    return img


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--ramdisk", required=True)
    ap.add_argument("--dtb", required=True)
    ap.add_argument("--cmdline", required=True)
    ap.add_argument("--board", default="FPRPG21W000KU")
    ap.add_argument("--dt-out", help="Optional path to also write dt.img")
    ap.add_argument("--output", "-o", required=True)
    args = ap.parse_args()

    kernel = open(args.kernel, "rb").read()
    ramdisk = open(args.ramdisk, "rb").read()
    dtb = open(args.dtb, "rb").read()

    # SM-T813 (gts210vewifi): qcom,msm-id = <278 0x10001>, qcom,board-id = <8 1>, <8 2>, <8 4>
    entries = [
        (278, 8, 1, 0x10001),
        (278, 8, 2, 0x10001),
        (278, 8, 4, 0x10001),
    ]
    dt_img = build_qcdt_v2(dtb, entries)
    if args.dt_out:
        open(args.dt_out, "wb").write(dt_img)

    boot_img = build_boot_img(
        kernel=kernel,
        ramdisk=ramdisk,
        dt_img=dt_img,
        cmdline=args.cmdline,
        board=args.board,
    )
    open(args.output, "wb").write(boot_img)
    print(
        f"Wrote {args.output} ({len(boot_img)} bytes): "
        f"kernel={len(kernel)}, ramdisk={len(ramdisk)}, dt={len(dt_img)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

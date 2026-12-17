#!/usr/bin/env python3
"""
decrypt-wyze-panv4-unit.py — decrypt Josh's Wyze Cam Pan v4 flash dump (one unit, keys pinned).

This is the single-unit build of decrypt-wyze-panv4.py (generic version kept on the
workbench as decrypt-wyze-panv4-flex.py). The FDE key is HARDCODED — it lives in this
chip's eFuse and never changes, so no efuse dump is needed alongside this script.

Unit identity (2026-12-17/18 bench sessions):
    unit     : Wyze Cam Pan v4, Hualai HL_PAN4, serial HLHL80482C97FA13
    SoC      : Ingenic T32NQ ("T31V" bootrom magic), zeratul platform, PRJ007 board
    flash    : 16 MB SPI NOR, sha256 5a2b3d54037e90f13d683001e52b7c590d5169378e7e47a06f72aa280c87c54b
    source   : FDEKEY = eFuse OTP controller words 40-47 (T32_OTP_FDEKEY segment),
               read via the diag dump tool at window offset 0xA0 (phys 0x135402A0).

Crypto (reversed + validated against this exact unit's dump, 2026-12):
    cipher    : AES-256-CBC
    key       : 32 raw key bytes — NO transform, passed straight to dm-crypt
    essiv hash: sha256(key), used as AES-ECB encryption key
    IV        : essiv_hash_ECB_encrypt( sector_number as little-endian u64 + zero u64 ),
                i.e. dm-crypt plain IV with iv_offset 0, skip 0, 512-byte sectors
    Encrypted : system (A) @0x4A0000 and back/AI (B) @0xA20000, 5632K each.
                Everything else on the chip is plaintext.

Usage:
    pip install pycryptodome        # only third-party dependency
    ./decrypt-wyze-panv4-unit.py <flash-dump.bin>
    ./decrypt-wyze-panv4-unit.py --list

Outputs:  ./decrypted/system.dec.bin + ./decrypted/back.dec.bin  (squashfs images,
validated: 'hsqs' magic at sector 0 + sane superblock). A wrong unit's dump will
fail validation loudly — garbage in, refusal out, never silent nonsense.
"""

import argparse
import hashlib
import os
import struct
import sys
import time

try:
    from Crypto.Cipher import AES
except ImportError:
    sys.exit("pycryptodome missing:  pip install pycryptodome")

# ---------------------------------------------------------------- pinned identity
FDEKEY_HEX = ("5a5d5441263f6025273c6d536059473e"
              "74232e3129334b6848227b3f25583368")   # words 40-47, raw 32 bytes
EXPECT_FLASH_SHA256 = "5a2b3d54037e90f13d683001e52b7c590d5169378e7e47a06f72aa280c87c54b"

KEY = bytes.fromhex(FDEKEY_HEX)
assert len(KEY) == 32

DEFAULT_PARTS = [                     # name, flash offset, size, encrypted
    ("uboot",        0x000000, 192*1024,  False),
    ("boot",         0x030000, 4544*1024, False),
    ("system",       0x4A0000, 5632*1024, True),
    ("back",         0xA20000, 5632*1024, True),
    ("configs",      0xFA0000, 320*1024,  False),
    ("provisioning", 0xFF0000, 64*1024,   False),
]

# ---------------------------------------------------------------- crypto helpers

def decrypt_partition(data):
    """dm-crypt aes-cbc-essiv:sha256, sector-number IV (LE u64 + zero u64)."""
    ecb = AES.new(hashlib.sha256(KEY).digest(), AES.MODE_ECB)
    out = bytearray(len(data))
    for s in range(len(data) // 512):
        iv = ecb.encrypt(struct.pack("<QQ", s, 0))
        out[s*512:(s+1)*512] = AES.new(KEY, AES.MODE_CBC, iv).decrypt(data[s*512:(s+1)*512])
    return bytes(out)

def sqfs_check(data):
    """Return (is_valid, human summary)."""
    if data[:4] != b"hsqs":
        return False, "no squashfs magic at sector 0"
    bs = struct.unpack("<I", data[12:16])[0]   # block_size  (12, NOT 16 — 16 is fragments)
    bu = struct.unpack("<I", data[40:44])[0]   # bytes_used
    ok = 1024 <= bu <= len(data) and 4096 <= bs <= 1 << 20 and (bs & (bs - 1)) == 0
    return ok, f"squashfs OK: bytes_used={bu} block_size={bs}"

# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(
        description="Decrypt Josh's Wyze Cam Pan v4 dump (key pinned — no efuse dump needed).")
    ap.add_argument("flash", nargs="?", default="panv4.bin", help="16MB flash dump")
    ap.add_argument("-o", "--outdir", default="./decrypted")
    ap.add_argument("--list", action="store_true", help="print flash map and exit")
    args = ap.parse_args()

    try:
        flash = open(args.flash, "rb").read()
    except OSError as e:
        sys.exit(f"cannot read {args.flash}: {e}")
    if len(flash) != 16*1024*1024:
        print(f"WARNING: expected 16MB dump, got {len(flash)} bytes")

    sha = hashlib.sha256(flash).hexdigest()
    print(f"flash: {args.flash}  ({len(flash)} bytes)")
    print(f"  sha256   {sha}")
    if sha == EXPECT_FLASH_SHA256:
        print("  matches pinned unit image  ✓")
    else:
        print("  NOTE: not the pinned 16MB image (re-dump or OTA-updated flash?)")
        print("        FDE key lives in eFuse and does NOT change — decryption is "
              "still attempted; the squashfs validation below is the real verdict.")

    print(f"key: FDEKEY eFuse words 40-47 (pinned) {FDEKEY_HEX[:16]}…{FDEKEY_HEX[-8:]}")

    if args.list:
        for name, off, size, enc in DEFAULT_PARTS:
            print(f"  {name:13s} @0x{off:06X}  {size//1024:5d}K  {'ENCRYPTED' if enc else 'plaintext'}")
        return

    os.makedirs(args.outdir, exist_ok=True)
    failures = 0
    for name, off, size, enc in DEFAULT_PARTS:
        if not enc:
            print(f"[skip] {name}: plaintext partition, nothing to do")
            continue
        if off + size > len(flash):
            print(f"[FAIL] {name}: partition extends past end of flash"); failures += 1; continue
        t0 = time.time()
        plain = decrypt_partition(flash[off:off+size])
        dt = time.time() - t0
        ok, msg = sqfs_check(plain)
        out = os.path.join(args.outdir, f"{name}.dec.bin")
        open(out, "wb").write(plain)
        tag = "ok  " if ok else "FAIL"
        if not ok:
            failures += 1
        print(f"[{tag}] {name}: 0x{off:06X}+0x{size:X} -> {out}  ({dt:.1f}s, "
              f"sha256 {hashlib.sha256(plain).hexdigest()[:16]}…)\n       {msg}")
        if ok:
            print(f"       extract with: unsquashfs -d {name}-tree {out}")

    if failures:
        sys.exit(f"\n{failures} partition(s) failed validation — this is almost certainly "
                 f"a dump from a DIFFERENT unit (each chip burns its own eFuse key); "
                 f"the pinned key only fits the unit it was read from.")
    print("\nall encrypted partitions decrypted + validated.")


if __name__ == "__main__":
    main()

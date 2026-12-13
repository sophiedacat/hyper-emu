
from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path



def parse_profile(hpp_text: str) -> dict[str, str]:
    vals: dict[str, str] = {}
    for k, v in re.findall(r'inline\s+constexpr\s+const\s+char\s*\*\s*(\w+)\s*=\s*"([^"]*)"\s*;', hpp_text):
        vals[k] = v
    for k, v in re.findall(r"inline\s+constexpr\s+uint32_t\s+(\w+)\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*;", hpp_text):
        vals[k] = v
    return vals


def main() -> int:
    project_root = Path(__file__).resolve().parent.parent
    offsets_path = project_root / "src" / "emu" / "offsets" / "offsets.hxx"
    header_path = project_root / "src" / "emu" / "profile" / "profile.hxx"
    source_path = project_root / "src" / "emu" / "profile" / "profile.cxx"
    zst_path = project_root / "assets" / "payload.zst"
    rc_path = project_root / "res" / "version.rc"
    dll_path = project_root / "build" / "RobloxPlayerBeta.dll"

    checks = 0
    fails = 0

    def ok(msg: str) -> None:
        nonlocal checks
        checks += 1
        print(f"ok    {msg}")

    def fail(msg: str) -> None:
        nonlocal checks, fails
        checks += 1
        fails += 1
        print(f"FAIL  {msg}")

    if not offsets_path.is_file() or not header_path.is_file() or not source_path.is_file():
        fail("offsets.hxx or profile.hxx or profile.cxx missing")
        return 1

    prof = parse_profile(header_path.read_text(encoding="utf-8"))
    prof.update(parse_profile(offsets_path.read_text(encoding="utf-8")))
    text_map = int(prof["text_map"], 0)
    text_vsize = int(prof["text_vsize"], 0)
    unwind_count = int(prof["unwind_count"], 0)
    payload_size = text_map + 8 + unwind_count * 12
    expected_sha = prof["payload_restore_sha256"]

    if rc_path.is_file():
        rc_text = rc_path.read_text(encoding="utf-8")
        if prof["client_build"] in rc_text:
            ok(f"version.rc matches client_build {prof['client_build']}")
        else:
            fail(f"version.rc missing client_build {prof['client_build']}")

    if zst_path.is_file():
        import zstandard as zstd

        dctx = zstd.ZstdDecompressor()
        raw = dctx.decompress(zst_path.read_bytes(), max_output_size=payload_size + 1024)
        if len(raw) == payload_size:
            ok(f"payload.zst decompressed size == {payload_size}")
        else:
            fail(f"payload.zst decompressed size {len(raw)} != {payload_size}")

        got_sha = hashlib.sha256(raw).hexdigest()
        if got_sha == expected_sha:
            ok(f"payload.zst sha256 == {got_sha[:16]}...")
        else:
            fail(f"payload.zst sha256 {got_sha} != {expected_sha}")

        count_in_payload = struct.unpack_from("<Q", raw, text_map)[0]
        if count_in_payload == unwind_count:
            ok(f"payload unwind count == {unwind_count}")
        else:
            fail(f"payload unwind count {count_in_payload} != {unwind_count}")

        traps = raw[:text_vsize].count(b"\x0f\x0b\xcc\xcc")
        if traps <= 16:
            ok(f"trap signature count == {traps} (<= 16)")
        else:
            fail(f"trap signature count == {traps} (> 16)")
    else:
        fail("assets/payload.zst missing")

    if dll_path.is_file():
        sz = dll_path.stat().st_size
        if sz >= 30_000_000:
            ok(f"built DLL size == {sz:,} B")
        else:
            fail(f"built DLL too small: {sz:,} B (payload missing?)")

    print(f"validate: {checks - fails}/{checks} passed")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

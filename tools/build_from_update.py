
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gen_profile_cxx import emit_cxx, parse_pe

project_root = Path(__file__).resolve().parent.parent


def u32_consts(text: str) -> dict[str, int]:
    return {k: int(v, 0) for k, v in
            re.findall(r"inline constexpr std::uint32_t (\w+)\s*=\s*(0x[0-9A-Fa-f]+|\d+);", text)}


def str_consts(text: str) -> dict[str, str]:
    return dict(re.findall(r'inline constexpr std::string_view (\w+)\s*=\s*"([^"]*)";', text))


def bool_consts(text: str) -> dict[str, str]:
    return dict(re.findall(r"inline constexpr bool (\w+)\s*=\s*(true|false);", text))


def array_bytes(text: str, name: str, count: int) -> list[str]:
    m = re.search(r"std::array<unsigned char,\s*(\d+)>\s+" + name + r"\s*\{([^}]*)\};", text, re.S)
    if not m:
        raise RuntimeError(f"missing array {name}")
    vals = [f"0x{int(v, 16):02X}" for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(2))]
    if len(vals) != count:
        raise RuntimeError(f"{name}: got {len(vals)} bytes, expected {count}")
    return vals


def tls_rvas(text: str) -> list[str]:
    m = re.search(r"std::array<std::uint32_t,\s*\d+>\s+tls_rvas\s*\{([^}]*)\};", text, re.S)
    if not m:
        raise RuntimeError("missing tls_rvas")
    vals = [f"0x{int(v, 16):08X}" for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
    while len(vals) < 4:
        vals.append("0x00000000")
    return vals[:4]


def imports_hpp(text: str) -> list[tuple[str, str, str]]:
    m = re.search(r"std::array<Import,\s*\d+>\s+imports\s*\{\{(.*?)\}\};", text, re.S)
    rows = re.findall(r'\{"([^"]+)","([^"]+)",(0x[0-9A-Fa-f]+)\}', m.group(1))
    return [(mod, sym, f"0x{int(r, 16):08X}") for mod, sym, r in rows]


def services_hpp(text: str) -> list[tuple[int, int, int, int, int]]:
    m = re.search(r"kServices\[\]\s*=\s*\{(.*?)\};", text, re.S)
    return [(int(f), int(s, 16), int(r), int(x), int(k))
            for f, s, r, x, k in
            re.findall(r"\{(-?\d+),(0x[0-9A-Fa-f]+),(\d+),(\d+),(\d+)\}", m.group(1))]


def imports_cxx(text: str) -> list[tuple[str, str, str]]:
    m = re.search(r"const import imports\[import_count\]\s*=\s*\{(.*?)\};", text, re.S)
    rows = re.findall(r'\{\s*"([^"]+)",\s*"([^"]+)",\s*(0x[0-9A-Fa-f]+)\s*\}', m.group(1))
    return [(mod, sym, f"0x{int(r, 16):08X}") for mod, sym, r in rows]


def rules_cxx(text: str):
    m = re.search(r"const rule rules\[rule_count\]\s*=\s*\{(.*?)\};", text, re.S)
    out = []
    for f, ret, rcx, req, svc, ok in re.findall(
            r"\{\s*(-?\d+),\s*(0x[0-9A-Fa-f]+),\s*(\d+),\s*(true|false),\s*service::(\w+),\s*(0x[0-9A-Fa-f]+)\s*\}",
            m.group(1)):
        out.append((f, f"0x{int(ret, 16):08X}", rcx, req, svc, f"0x{int(ok, 16):08X}"))
    return out


def challenge_cxx(text: str, count: int = 128) -> list[str]:
    m = re.search(r"const uint8_t challenge\[128\]\s*=\s*\{(.*?)\};", text, re.S)
    vals = [f"0x{int(v, 16):02X}" for v in re.findall(r"0x[0-9A-Fa-f]+", m.group(1))]
    if len(vals) != count:
        raise RuntimeError(f"challenge: got {len(vals)}, expected {count}")
    return vals


def hx(v: int) -> str:
    return f"0x{v:08X}"


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: build_from_update.py <hyperion.hpp> <live exe>", file=sys.stderr)
        return 1
    header_path = Path(sys.argv[1]).resolve()
    live_path = Path(sys.argv[2]).resolve()
    hpp = header_path.read_text(encoding="utf-8")
    source_path = project_root / "src" / "emu" / "profile" / "profile.cxx"
    cpp = source_path.read_text(encoding="utf-8")

    s, b, u = str_consts(hpp), bool_consts(hpp), u32_consts(hpp)
    imports = imports_cxx(cpp)
    rules = rules_cxx(cpp)
    challenge = challenge_cxx(cpp)


    svc = services_hpp(hpp)
    if len(svc) != len(rules):
        raise RuntimeError(f"kServices={len(svc)} != rules={len(rules)}")
    for i, ((fault, site, rcx, rax, kind), (rf, rret, rrcx, rreq, rsvc, rok)) in enumerate(zip(svc, rules)):
        if site != int(rret, 16) or fault != int(rf):
            raise RuntimeError(f"kServices[{i}] {fault:#x}@{site:#x} != rules {rf}@{rret}")


    pe = parse_pe(live_path)
    t_va, t_vsize, t_raw, t_rsize = pe["sections"][".text"]
    text_head = [f"0x{b:02X}" for b in pe["bytes"][t_raw:t_raw + 32]]
    timestamp = pe["timestamp"]

    text_map = u["text_bytes"]
    u32 = [
        ("decrypted_image_size", hx(u["decrypted_image_size"])),
        ("image_size", hx(u["image_size"])),
        ("original_entry", hx(u["original_entry"])),
        ("image_timestamp", hx(timestamp)),
        ("text_rva", hx(u["text_rva"])),
        ("text_map", hx(text_map)),
        ("payload_text", hx(u["payload_text"])),
        ("profile_pad_bytes", hx(u["pad_bytes"])),
        ("unwind_rva", hx(u["unwind_rva"])),
        ("unwind_count", hx(u["unwind_count"])),
        ("lua_rva", hx(u["lua_rva"])),
        ("png_rva", hx(u["png_rva"])),
        ("identity_rva", hx(u["identity_rva"])),
        ("tray_spawn", hx(u["tray_spawn"])),
        ("tray_close", hx(u["tray_close"])),
        ("tray_close_target", hx(u["tray_close_target"])),
        ("mux_rva", hx(u["mux_rva"])),
        ("proxy_rva", hx(u["proxy_rva"])),
        ("hyperion_timestamp", hx(u["hyperion_timestamp"])),
        ("hyperion_image_size", hx(u["hyperion_image_size"])),
        ("raw_taskscheduler", hx(u["rawTaskscheduler"])),
        ("heartbeat_name", hx(u["heartbeatName"])),
        ("job_start", hx(u["jobStart"])),
        ("heartbeat_name_offset", hx(u["heartbeatNameOffset"])),
        ("k_yara", hx(u["kYara"])),
        ("k_yara_in", hx(u["kYaraIn"])),
        ("k_yara_free", hx(u["kYaraFree"])),
        ("k_pkt", hx(u["kPkt"])),
        ("k_id_json", hx(u["kIdJson"])),
        ("main_call_rva", hx(u["MAIN_CALL_RVA"])),
        ("main_resume_rva", hx(u["MAIN_RESUME_RVA"])),
        ("main_init_rva", hx(u["MAIN_INIT_RVA"])),
        ("codecvt_jne_rva", hx(u["CODECVT_JNE_RVA"])),
        ("kill1_rva", hx(u["KILL1_RVA"])),
        ("kill2_rva", hx(u["KILL2_RVA"])),
        ("restored_entry", hx(u["restored_entry"])),
        ("profile_restored_entry", hx(u["restored_entry"])),
        ("watermark_entry", hx(u["restored_entry"])),
        ("text_vsize", hx(t_vsize)),
        ("text_pad", "text_map - text_vsize"),
        ("unwind_size", "unwind_count * 12"),
        ("payload_size", "text_map + 8 + unwind_size"),
    ]

    data = {
        "str_consts": [
            ("client_version", s["client_version"]),
            ("client_build", s["client_build"]),
            ("source_sha256", s["source_sha256"]),
            ("trap_payload_sha256", s["source_sha256"]),
            ("payload_restore_sha256", s["payload_sha256"]),
            ("payload_archive", s["payload_archive"]),
        ],
        "bool_consts": [
            ("protected_services_verified", b["protected_services_verified"]),
            ("service_success_values_verified", b["service_success_values_verified"]),
            ("tls_callback_order_verified", b["tls_callback_order_verified"]),
            ("challenge_constants_verified", b["challenge_constants_verified"]),
            ("original_host_headers_verified", b["original_host_headers_verified"]),
            ("runtime_verified", b["runtime_verified"]),
        ],
        "u32_consts": u32,
        "u64_consts": [("payload_count", "unwind_count")],
        "tls_rvas": tls_rvas(hpp),
        "text_head": text_head,
        "png_expected": array_bytes(hpp, "png_expected", 7),
        "png_replacement": array_bytes(hpp, "png_replacement", 7),
        "lua_expected": array_bytes(hpp, "lua_expected", 10),
        "tray_spawn_exp": array_bytes(hpp, "tray_spawn_expected", 6),
        "tray_close_exp": array_bytes(hpp, "tray_close_expected", 6),
        "tray_close_rep": array_bytes(hpp, "tray_close_replacement", 6),
        "challenge": challenge,
        "imports": imports,
        "rules": rules,
    }

    emit_cxx(data, project_root / "src" / "emu" / "offsets" / "offsets.hxx", project_root / "src" / "emu" / "profile" / "profile.hxx", source_path, project_root / "res" / "version.rc")

    print(f"hpp: {s['client_build']}  imports={len(imports)} rules={len(rules)}")
    print(f"live: image_size={hx(u['image_size'])} entry={hx(u['original_entry'])} "
          f"ts={hx(timestamp)} text_vsize={hx(t_vsize)}")
    print(f"live .text head: {' '.join(f'{b:02X}' for b in pe['bytes'][t_raw:t_raw+8])} ...")
    print(f"restored_entry={hx(u['restored_entry'])} decrypted_image_size={hx(u['decrypted_image_size'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

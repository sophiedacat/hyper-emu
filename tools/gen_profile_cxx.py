
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import struct
import sys
from pathlib import Path


services = [
    "acknowledge_1", "acknowledge_2", "acknowledge_3", "acknowledge_4",
    "acknowledge_5", "acknowledge_6", "acknowledge_7",
    "timing_1", "notice_1", "challenge_1",
    "callbacks_1", "callbacks_2", "callbacks_3", "callbacks_4", "callbacks_5", "callbacks_6",
    "records_1", "records_2",
]

svc_map = {
    "acknowledge_1": "acknowledge_1", "acknowledge_2": "acknowledge_2",
    "acknowledge_3": "acknowledge_3", "acknowledge_4": "acknowledge_4",
    "acknowledge_5": "acknowledge_5", "acknowledge_6": "acknowledge_6",
    "acknowledge_7": "acknowledge_7",
    "timing_1": "timing_1", "notice_1": "notice_1", "challenge_1": "challenge_1",
    "callbacks_1": "callbacks_1", "callbacks_2": "callbacks_2",
    "callbacks_3": "callbacks_3", "callbacks_4": "callbacks_4",
    "callbacks_5": "callbacks_5", "callbacks_6": "callbacks_6",
    "records_1": "records_1", "records_2": "records_2",
}


def parse_pe(path: Path) -> dict:
    b = path.read_bytes()
    e = struct.unpack_from("<I", b, 0x3C)[0]
    timestamp = struct.unpack_from("<I", b, e + 8)[0]
    nsec = struct.unpack_from("<H", b, e + 6)[0]
    opt = struct.unpack_from("<H", b, e + 20)[0]
    ep = struct.unpack_from("<I", b, e + 24 + 16)[0]
    size_of_image = struct.unpack_from("<I", b, e + 24 + 56)[0]
    table = e + 24 + opt
    sections = {}
    for i in range(nsec):
        o = table + i * 40
        name = b[o:o + 8].rstrip(b"\0").decode(errors="replace")
        vsize, va, raw_size, raw = struct.unpack_from("<IIII", b, o + 8)
        sections[name] = (va, vsize, raw, raw_size)
    return {
        "bytes": b,
        "timestamp": timestamp,
        "ep": ep,
        "size_of_image": size_of_image,
        "sections": sections,
    }


def resolve_watermark_entry(b: bytes, text_va: int, text_raw: int, ep: int) -> int:
    off = text_raw + (ep - text_va)

    if off >= 0 and off + 19 <= len(b) and b[off:off + 3] == b"\x48\x8d\x05" and b[off + 14] == 0xE9:
        disp = struct.unpack_from("<i", b, off + 15)[0]
        return ep + 19 + disp
    return ep


def parse_hyperion_hpp(text: str, exe_path: Path | None, live_path: Path | None) -> dict:
    strs = dict(re.findall(r'inline constexpr std::string_view (\w+) = "([^"]*)";', text))
    bools = dict(re.findall(r'inline constexpr bool (\w+) = (true|false);', text))
    u32s = dict(re.findall(r'inline constexpr std::uint32_t (\w+) = (0x[0-9A-Fa-f]+|\d+);', text))

    def get_bytes(name: str) -> list[str]:
        m = re.search(rf'inline constexpr std::array<[^,]+,\s*\d+>\s+{name}\s*\{{(.*?)\}};', text, re.S)
        if not m:
            raise RuntimeError(f"missing {name} in header")
        vals = re.findall(r'0x[0-9A-Fa-f]+', m.group(1))
        return [f"0x{int(v, 16):02X}" for v in vals]

    tls_m = re.search(r'inline constexpr std::array<std::uint32_t,\s*4>\s+tls_rvas\s*\{(.*?)\};', text, re.S)
    tls_rvas = [f"0x{int(v, 16):08X}" for v in re.findall(r'0x[0-9A-Fa-f]+', tls_m.group(1))]

    imp_m = re.search(r'inline constexpr std::array<Import,\s*\d+>\s+imports\s*\{\{(.*?)\}\};', text, re.S)
    imports = re.findall(r'\{"([^"]+)","([^"]+)",(0x[0-9A-Fa-f]+)\}', imp_m.group(1))
    imports = [(m, s, f"0x{int(r, 16):08X}") for m, s, r in imports]

    rule_m = re.search(r'inline constexpr std::array<Rule,\s*\d+>\s+rules\s*\{\{(.*?)\}\};', text, re.S)
    rules_raw = re.findall(
        r'\{(-?\d+),(0x[0-9A-Fa-f]+),(\d+),(true|false),Service::(\w+),(0x[0-9A-Fa-f]+u?|\d+)\}',
        rule_m.group(1),
    )
    rules = []
    for fault, ret_rva, rcx_m, rcx_req, svc, ok_rax in rules_raw:
        ok_val = int(ok_rax.rstrip("u"), 0)
        rules.append((fault, f"0x{int(ret_rva, 16):08X}", rcx_m, rcx_req, svc_map[svc], f"0x{ok_val:08X}"))

    text_map = int(u32s["text_bytes"], 0)
    unwind_count = int(u32s["unwind_count"], 0)
    text_vsize = text_map - int(u32s.get("pad_bytes", "0x200"), 0)
    restored_entry = int(u32s["restored_entry"], 0)
    watermark_entry = restored_entry
    payload_sha = strs["payload_sha256"]
    image_timestamp = 0
    text_head = ["0x00"] * 32

    if exe_path and exe_path.is_file():
        pe = parse_pe(exe_path)
        t_va, t_vsize, t_raw, t_raw_sz = pe["sections"][".text"]
        p_va, p_vsize, p_raw, _ = pe["sections"][".pdata"]
        text_vsize = t_vsize
        text_map = t_raw_sz
        unwind_count = p_vsize // 12
        watermark_entry = pe["ep"]
        restored_entry = resolve_watermark_entry(pe["bytes"], t_va, t_raw, watermark_entry)
        raw_payload = pe["bytes"][t_raw:t_raw + text_map] + struct.pack("<Q", unwind_count) + pe["bytes"][p_raw:p_raw + unwind_count * 12]
        payload_sha = hashlib.sha256(raw_payload).hexdigest()

    if live_path and live_path.is_file():
        lpe = parse_pe(live_path)
        image_timestamp = lpe["timestamp"]
        _, _, lt_raw, _ = lpe["sections"][".text"]
        text_head = [f"0x{b:02X}" for b in lpe["bytes"][lt_raw:lt_raw + 32]]

    def hx32(val: int) -> str:
        return f"0x{val:08X}"

    str_consts = [
        ("client_version", strs["client_version"]),
        ("client_build", strs["client_build"]),
        ("source_sha256", strs["source_sha256"]),
        ("trap_payload_sha256", strs["source_sha256"]),
        ("payload_restore_sha256", payload_sha),
        ("payload_archive", "payload.zst"),
    ]
    bool_consts = [
        ("protected_services_verified", bools.get("protected_services_verified", "false")),
        ("service_success_values_verified", bools.get("service_success_values_verified", "false")),
        ("tls_callback_order_verified", bools.get("tls_callback_order_verified", "false")),
        ("challenge_constants_verified", bools.get("challenge_constants_verified", "false")),
        ("original_host_headers_verified", bools.get("original_host_headers_verified", "false")),
        ("runtime_verified", bools.get("runtime_verified", "false")),
    ]
    u32_consts = [
        ("decrypted_image_size", hx32(int(u32s["decrypted_image_size"], 0))),
        ("image_size", hx32(int(u32s["image_size"], 0))),
        ("original_entry", hx32(int(u32s["original_entry"], 0))),
        ("image_timestamp", hx32(image_timestamp)),
        ("text_rva", hx32(int(u32s["text_rva"], 0))),
        ("text_map", hx32(text_map)),
        ("payload_text", hx32(int(u32s["payload_text"], 0))),
        ("profile_pad_bytes", hx32(int(u32s["pad_bytes"], 0))),
        ("unwind_rva", hx32(int(u32s["unwind_rva"], 0))),
        ("unwind_count", hx32(unwind_count)),
        ("lua_rva", hx32(int(u32s["lua_rva"], 0))),
        ("png_rva", hx32(int(u32s["png_rva"], 0))),
        ("identity_rva", hx32(int(u32s["identity_rva"], 0))),
        ("tray_spawn", hx32(int(u32s["tray_spawn"], 0))),
        ("tray_close", hx32(int(u32s["tray_close"], 0))),
        ("tray_close_target", hx32(int(u32s["tray_close_target"], 0))),
        ("mux_rva", hx32(int(u32s["mux_rva"], 0))),
        ("proxy_rva", hx32(int(u32s["proxy_rva"], 0))),
        ("hyperion_timestamp", hx32(int(u32s["hyperion_timestamp"], 0))),
        ("hyperion_image_size", hx32(int(u32s["hyperion_image_size"], 0))),
        ("raw_taskscheduler", hx32(int(u32s["rawTaskscheduler"], 0))),
        ("heartbeat_name", hx32(int(u32s["heartbeatName"], 0))),
        ("job_start", hx32(int(u32s["jobStart"], 0))),
        ("heartbeat_name_offset", hx32(int(u32s["heartbeatNameOffset"], 0))),
        ("k_yara", hx32(int(u32s["kYara"], 0))),
        ("k_yara_in", hx32(int(u32s["kYaraIn"], 0))),
        ("k_yara_free", hx32(int(u32s["kYaraFree"], 0))),
        ("k_pkt", hx32(int(u32s["kPkt"], 0))),
        ("k_id_json", hx32(int(u32s["kIdJson"], 0))),
        ("main_call_rva", hx32(int(u32s["MAIN_CALL_RVA"], 0))),
        ("main_resume_rva", hx32(int(u32s["MAIN_RESUME_RVA"], 0))),
        ("main_init_rva", hx32(int(u32s["MAIN_INIT_RVA"], 0))),
        ("codecvt_jne_rva", hx32(int(u32s["CODECVT_JNE_RVA"], 0))),
        ("kill1_rva", hx32(int(u32s["KILL1_RVA"], 0))),
        ("kill2_rva", hx32(int(u32s["KILL2_RVA"], 0))),
        ("restored_entry", hx32(restored_entry)),
        ("profile_restored_entry", hx32(int(u32s["restored_entry"], 0))),
        ("watermark_entry", hx32(watermark_entry)),
        ("text_vsize", hx32(text_vsize)),
        ("text_pad", "text_map - text_vsize"),
        ("unwind_size", "unwind_count * 12"),
        ("payload_size", "text_map + 8 + unwind_size"),
    ]
    u64_consts = [("payload_count", "unwind_count")]

    device_io_rva = next((int(r, 16) for _, s, r in imports if s == "DeviceIoControl"), 0)
    getproc_rva = next((int(r, 16) for _, s, r in imports if s == "GetProcAddress"), 0)

    return {
        "str_consts": str_consts,
        "bool_consts": bool_consts,
        "u32_consts": u32_consts,
        "u64_consts": u64_consts,
        "tls_rvas": tls_rvas,
        "text_head": text_head,
        "png_expected": get_bytes("png_expected"),
        "png_replacement": get_bytes("png_replacement"),
        "lua_expected": get_bytes("lua_expected"),
        "tray_spawn_exp": get_bytes("tray_spawn_expected"),
        "tray_close_exp": get_bytes("tray_close_expected"),
        "tray_close_rep": get_bytes("tray_close_replacement"),
        "challenge": get_bytes("challenge_constants"),
        "imports": imports,
        "rules": rules,
    }


def parse_profile_rs(text: str) -> dict:
    def extract_array(name: str) -> str:
        m = re.search(rf'pub (?:const|static) (?:{name}|{name.upper()}): \[[^\]]+\] = \[(.*?)\];', text, re.S)
        if not m:
            raise RuntimeError(f"missing {name}")
        return m.group(1)

    def constants(pattern: str) -> list[tuple[str, str]]:
        return [(name.lower(), value) for name, value in re.findall(pattern, text)]

    imports = re.findall(
        r'Import\s*\{\s*module:\s*b"([^"]*)\\0",\s*symbol:\s*b"([^"]*)\\0",\s*slot_rva:\s*(0x[0-9A-Fa-f]+)\s*\}',
        extract_array("imports"),
    )
    raw_rules = re.findall(
        r'Rule\s*\{\s*fault:\s*(-?\d+),\s*ret_rva:\s*(0x[0-9A-Fa-f]+),\s*rcx_match:\s*(\d+),\s*rcx_required:\s*(true|false),\s*service:\s*Service::(\w+),\s*ok_rax:\s*(0x[0-9A-Fa-f]+)\s*\}',
        extract_array("rules"),
    )
    def service_id(name: str) -> str:
        name = re.sub(r'(?<=[a-z])(?=[A-Z0-9])', '_', name).lower()
        if name not in services:
            raise RuntimeError(f"unknown service: {name}")
        return name

    return {
        "str_consts": constants(r'pub const (\w+): &str = "([^"]*)";'),
        "bool_consts": constants(r'pub const (\w+): bool = (true|false);'),
        "u32_consts": [(k, re.sub(r'\b[A-Z][A-Z0-9_]*\b', lambda m: m.group().lower(), v)) for k, v in constants(r'pub const (\w+): u32 = ([^;]+);')],
        "u64_consts": [(k, v.replace(" as u64", "").lower()) for k, v in constants(r'pub const (\w+): u64 = ([^;]+);')],
        **{name: re.findall(r'0x[0-9A-Fa-f]+', extract_array(source)) for name, source in (
            ("tls_rvas", "tls_rvas"), ("text_head", "text_head"),
            ("png_expected", "png_expected"), ("png_replacement", "png_replacement"),
            ("lua_expected", "lua_expected"), ("tray_spawn_exp", "tray_spawn_expected"),
            ("tray_close_exp", "tray_close_expected"), ("tray_close_rep", "tray_close_replacement"),
            ("challenge", "challenge"),
        )},
        "imports": imports,
        "rules": [(fault, ret, rcx, req, service_id(svc), ok) for fault, ret, rcx, req, svc, ok in raw_rules],
    }


def normalize_hex(text: str) -> str:
    parts = re.split(r"(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*')", text)
    for index in range(0, len(parts), 2):
        parts[index] = re.sub(r"\b0x([0-9a-fA-F]+)\b", lambda match: f"0x{int(match.group(1), 16):X}", parts[index])
    return "".join(parts)


def emit_cxx(data: dict, offsets_path: Path, out_hxx: Path, out_cxx: Path, rc_path: Path) -> None:
    if len(data["challenge"]) != 128:
        raise ValueError("challenge must contain exactly 128 bytes")
    if not data["imports"] or not data["rules"]:
        raise ValueError("imports and rules must not be empty")
    for _, _, _, _, service_id, _ in data["rules"]:
        if service_id not in services:
            raise ValueError(f"unknown service: {service_id}")
    u32 = dict(data["u32_consts"])
    def get(name: str, default: str = "0x00000000") -> str:
        return u32.get(name, default)
    device_io_rva = get("device_io_rva", next((r for _, s, r in data["imports"] if s == "DeviceIoControl"), "0x00000000"))
    getproc_rva = get("getproc_rva", next((r for _, s, r in data["imports"] if s == "GetProcAddress"), "0x00000000"))
    tray_spawn_exp = data.get("tray_spawn_exp") or ["0x00"] * 6
    tray_close_exp = data.get("tray_close_exp") or ["0x00"] * 6
    tray_close_rep = data.get("tray_close_rep") or ["0x00"] * 6
    offsets_lines = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace offsets {",
        "",
        "namespace image {",
        f"inline constexpr uint32_t decrypted_image_size = {get('decrypted_image_size')};",
        f"inline constexpr uint32_t image_size = {get('image_size')};",
        f"inline constexpr uint32_t image_timestamp = {get('image_timestamp')};",
        f"inline constexpr uint32_t text_rva = {get('text_rva')};",
        f"inline constexpr uint32_t text_map = {get('text_map')};",
        f"inline constexpr uint32_t text_vsize = {get('text_vsize')};",
        "inline constexpr uint32_t text_pad = text_map - text_vsize;",
        f"inline constexpr uint32_t hyperion_timestamp = {get('hyperion_timestamp')};",
        f"inline constexpr uint32_t hyperion_image_size = {get('hyperion_image_size')};",
        f"inline constexpr uint8_t text_head[32] = {{ {', '.join(data['text_head'])} }};",
        "}",
        "",
        "namespace entry {",
        f"inline constexpr uint32_t original_entry = {get('original_entry')};",
        f"inline constexpr uint32_t restored_entry = {get('restored_entry')};",
        f"inline constexpr uint32_t profile_restored_entry = {get('profile_restored_entry', get('restored_entry'))};",
        f"inline constexpr uint32_t watermark_entry = {get('watermark_entry', get('restored_entry'))};",
        "}",
        "",
        "namespace unwind {",
        f"inline constexpr uint32_t unwind_rva = {get('unwind_rva')};",
        f"inline constexpr uint32_t unwind_count = {get('unwind_count')};",
        "inline constexpr uint32_t unwind_size = unwind_count * 12;",
        "}",
        "",
        "namespace payload {",
        f"inline constexpr uint32_t payload_text = {get('payload_text')};",
        f"inline constexpr uint32_t profile_pad_bytes = {get('profile_pad_bytes')};",
        "inline constexpr uint32_t payload_size = image::text_map + 8 + unwind::unwind_size;",
        "inline constexpr uint64_t payload_count = static_cast<uint64_t>(unwind::unwind_count);",
        "}",
        "",
        "namespace tls {",
        f"inline constexpr uint32_t rvas[4] = {{ {', '.join(data['tls_rvas'])} }};",
        "}",
        "",
        "namespace lua {",
        f"inline constexpr uint32_t rva = {get('lua_rva')};",
        f"inline constexpr uint8_t expected[10] = {{ {', '.join(data['lua_expected'])} }};",
        "inline constexpr uint8_t replacement[10] = {0xC7, 0x02, 0x07, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xC2, 0xC3};",
        "}",
        "",
        "namespace png {",
        f"inline constexpr uint32_t rva = {get('png_rva')};",
        f"inline constexpr uint8_t expected[7] = {{ {', '.join(data['png_expected'])} }};",
        f"inline constexpr uint8_t replacement[7] = {{ {', '.join(data['png_replacement'])} }};",
        "}",
        "",
        "namespace identity {",
        f"inline constexpr uint32_t rva = {get('identity_rva')};",
        "}",
        "",
        "namespace tray {",
        f"inline constexpr uint32_t spawn = {get('tray_spawn')};",
        f"inline constexpr uint32_t close = {get('tray_close')};",
        f"inline constexpr uint32_t close_target = {get('tray_close_target')};",
        f"inline constexpr uint8_t spawn_expected[6] = {{ {', '.join(tray_spawn_exp)} }};",
        f"inline constexpr uint8_t close_expected[6] = {{ {', '.join(tray_close_exp)} }};",
        f"inline constexpr uint8_t close_replacement[6] = {{ {', '.join(tray_close_rep)} }};",
        "}",
        "",
        "namespace mux {",
        f"inline constexpr uint32_t rva = {get('mux_rva')};",
        "}",
        "",
        "namespace proxy {",
        f"inline constexpr uint32_t rva = {get('proxy_rva')};",
        "}",
        "",
        "namespace imports {",
        f"inline constexpr uint32_t device_io_rva = {device_io_rva};",
        f"inline constexpr uint32_t get_proc_rva = {getproc_rva};",
        "}",
        "",
        "namespace scheduler {",
        f"inline constexpr uint32_t raw_taskscheduler = {get('raw_taskscheduler')};",
        f"inline constexpr uint32_t job_start = {get('job_start')};",
        f"inline constexpr uint32_t heartbeat_name = {get('heartbeat_name')};",
        f"inline constexpr uint32_t heartbeat_name_offset = {get('heartbeat_name_offset')};",
        "}",
        "",
        "namespace yara {",
        f"inline constexpr uint32_t k_yara = {get('k_yara')};",
        f"inline constexpr uint32_t k_yara_in = {get('k_yara_in')};",
        f"inline constexpr uint32_t k_yara_free = {get('k_yara_free')};",
        "}",
        "",
        "namespace packet {",
        f"inline constexpr uint32_t k_pkt = {get('k_pkt')};",
        "}",
        "",
        "namespace json {",
        f"inline constexpr uint32_t k_id_json = {get('k_id_json')};",
        "}",
        "",
        "namespace main {",
        f"inline constexpr uint32_t call_rva = {get('main_call_rva')};",
        f"inline constexpr uint32_t resume_rva = {get('main_resume_rva')};",
        f"inline constexpr uint32_t init_rva = {get('main_init_rva')};",
        "}",
        "",
        "namespace codecvt {",
        f"inline constexpr uint32_t jne_rva = {get('codecvt_jne_rva')};",
        "}",
        "",
        "namespace kill {",
        f"inline constexpr uint32_t rva_1 = {get('kill1_rva')};",
        f"inline constexpr uint32_t rva_2 = {get('kill2_rva')};",
        "}",
        "",
        "namespace challenge {",
        "inline constexpr uint32_t cap = 0xC0;",
        "inline constexpr uint32_t rsp_cap_offset = 0x28;",
        "inline constexpr uint32_t rsp_len_offset = 0x30;",
        "inline constexpr uint32_t buf_nonce_offset = 0x20;",
        "inline constexpr uint32_t buf_tag_offset = 0x28;",
        "inline constexpr uint32_t buf_key_offset = 0x30;",
        "inline constexpr uint32_t buf_key2_offset = 0x34;",
        "inline constexpr uint32_t buf_data_offset = 0x40;",
        "inline constexpr uint32_t block_size = 0x20;",
        "inline constexpr uint32_t block_count = 4;",
        "inline constexpr uint32_t hash_offset = 0x20;",
        "inline constexpr uint32_t hash_size = 0xA0;",
        "}",
        "",
        "namespace services {",
        "inline constexpr uint32_t banner_len = 0x13D;",
        "inline constexpr uint32_t banner_offset = 0x20;",
        "inline constexpr uint8_t fault_prolog[7] = {0xEB, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00};",
        "}",
        "",
        "namespace violation {",
        "inline constexpr size_t job_end_delta = 8;",
        "inline constexpr size_t job_script_context = 0x1C0;",
        "inline constexpr size_t job_stride = 0x18;",
        "inline constexpr size_t job_scan = 64;",
        "inline constexpr size_t arbiter_to_datamodel = 0x1F0;",
        "inline constexpr size_t children = 0x70;",
        "inline constexpr size_t script_context_from_child = 0x440;",
        "inline constexpr size_t require_bypass = 0xBC4;",
        "inline constexpr size_t state_mode = 0x15E8;",
        "inline constexpr size_t lua_state_slots[2] = {0x418, 0x708};",
        "inline constexpr size_t lua_state_global = 0x68;",
        "inline constexpr size_t global_det_flags = 0x628;",
        "inline constexpr uint32_t ping_healthy = 0x7;",
        "}",
        "",
        "namespace peb {",
        "inline constexpr size_t being_debugged = 0x02;",
        "inline constexpr size_t nt_global_flag = 0xBC;",
        "inline constexpr size_t ldr = 0x18;",
        "inline constexpr size_t ldr_in_memory_order_module_list = 0x10;",
        "inline constexpr size_t ldr_entry_in_memory_order_links = 0x10;",
        "inline constexpr size_t ldr_entry_in_initialization_order_links = 0x20;",
        "inline constexpr size_t ldr_entry_dll_base = 0x30;",
        "inline constexpr size_t ldr_entry_entry_point = 0x38;",
        "inline constexpr size_t ldr_entry_size_of_image = 0x40;",
        "inline constexpr size_t stack_base = 0x08;",
        "inline constexpr size_t peb_address = 0x60;",
        "}",
        "",
        "namespace detlog {",
        "inline constexpr uint32_t magic = 0x31544544;",
        "inline constexpr uint32_t version = 3;",
        "inline constexpr uint32_t capacity = 65536;",
        "}",
        "",
        "}",
        "",
    ]
    hxx_lines = [
        "#pragma once",
        "",
        "#include <cstddef>",
        "#include <cstdint>",
        "",
        "namespace profile {",
        "",
    ]
    for k, v in data["str_consts"]:
        hxx_lines.append(f'inline constexpr const char* {k} = "{v}";')
    hxx_lines.append("")
    for k, v in data["bool_consts"]:
        hxx_lines.append(f"inline constexpr bool {k} = {v};")
    hxx_lines.extend([
        "",
        "enum class service : uint8_t {",
        *[f"    {s}," for s in services],
        "};",
        "",
        "struct import {",
        "    const char* module;",
        "    const char* symbol;",
        "    uint32_t slot_rva;",
        "};",
        "",
        "struct rule {",
        "    int32_t fault;",
        "    uint32_t ret_rva;",
        "    uint32_t rcx_match;",
        "    bool rcx_required;",
        "    service service_id;",
        "    uint32_t ok_rax;",
        "};",
        "",
        f"inline constexpr size_t import_count = {len(data['imports'])};",
        f"inline constexpr size_t rule_count = {len(data['rules'])};",
        "",
        "extern const import imports[import_count];",
        "extern const rule rules[rule_count];",
        "extern const uint8_t challenge[128];",
        "",
        "size_t import_modules();",
        "const char* service_name(service s);",
        "",
        "}",
        "",
    ])
    cxx_lines = [
        '#include "profile.hxx"',
        "",
        "namespace profile {",
        "",
        "const import imports[import_count] = {",
    ]
    for mod, sym, rva in data["imports"]:
        cxx_lines.append(f'    {{ "{mod}", "{sym}", {rva} }},')
    cxx_lines.extend(["};", "", "const rule rules[rule_count] = {"])
    for fault, ret_rva, rcx_match, rcx_req, svc, ok_rax in data["rules"]:
        cxx_lines.append(f"    {{ {fault}, {ret_rva}, {rcx_match}, {rcx_req}, service::{svc}, {ok_rax} }},")
    cxx_lines.extend(["};", "", "const uint8_t challenge[128] = {"])
    challenge = data["challenge"]
    for i in range(0, len(challenge), 16):
        cxx_lines.append("    " + ", ".join(challenge[i:i + 16]) + ",")
    cxx_lines.extend([
        "};",
        "",
        "size_t import_modules() {",
        "    uint64_t seen[64]{};",
        "    size_t n = 0;",
        "    for (size_t i = 0; i < import_count; ++i) {",
        "        const char* m = imports[i].module;",
        "        uint64_t hash = 0xcbf29ce484222325ULL;",
        "        for (size_t j = 0; m[j] != '\\0'; ++j) {",
        "            hash = (hash ^ static_cast<uint64_t>(static_cast<uint8_t>(m[j]))) * 0x100000001b3ULL;",
        "        }",
        "        bool dup = false;",
        "        for (size_t k = 0; k < n; ++k) {",
        "            if (seen[k] == hash) { dup = true; break; }",
        "        }",
        "        if (!dup) {",
        "            if (n >= 64) return 0;",
        "            seen[n++] = hash;",
        "        }",
        "    }",
        "    return n;",
        "}",
        "",
        "const char* service_name(service s) {",
        "    switch (s) {",
        *[f'        case service::{s}: return "{s}";' for s in services],
        "    }",
        '    return "unknown";',
        "}",
        "",
        f"static_assert(import_count == {len(data['imports'])});",
        f"static_assert(rule_count == {len(data['rules'])});",
        "",
        "}",
        "",
    ])
    offsets_path.parent.mkdir(parents=True, exist_ok=True)
    offsets_path.write_text(normalize_hex("\n".join(offsets_lines)), encoding="utf-8")
    out_hxx.parent.mkdir(parents=True, exist_ok=True)
    out_hxx.write_text("\n".join(hxx_lines), encoding="utf-8")
    out_cxx.write_text(normalize_hex("\n".join(cxx_lines)), encoding="utf-8")
    formatter = shutil.which("clang-format")
    style_path = Path(__file__).resolve().parent.parent / ".clang-format"
    if formatter and style_path.is_file():
        subprocess.run([formatter, f"--style=file:{style_path}", "-i", str(offsets_path), str(out_hxx), str(out_cxx)], check=True)
    elif style_path.is_file():
        print("warning: clang-format not found; generated files were not formatted", file=sys.stderr)
    build_ver = dict(data["str_consts"]).get("client_build")
    if rc_path.is_file() and build_ver:
        rc_text = rc_path.read_text(encoding="utf-8")
        rc_text = re.sub(r'(VALUE "FileVersion",\s*)"[^"]*"', rf'\1"{build_ver}"', rc_text)
        rc_text = re.sub(r'(VALUE "ProductVersion",\s*)"[^"]*"', rf'\1"{build_ver}"', rc_text)
        rc_path.write_text(rc_text, encoding="utf-8")



def resolve_ordinal(dll_name: str, ordinal: int) -> str:
    sys32 = Path(r"C:\Windows\System32") / dll_name
    if not sys32.is_file():
        return f"#{ordinal}"
    try:
        pe = parse_pe(sys32)
        b = pe["bytes"]
        e = struct.unpack_from("<I", b, 0x3C)[0]
        exp_va, exp_sz = struct.unpack_from("<II", b, e + 24 + 112)
        if exp_va == 0 or exp_sz == 0:
            return f"#{ordinal}"
        def rva_off(rva: int) -> int | None:
            for _, va, vs, raw, rs in pe["sections"].values():
                if va <= rva < va + max(vs, rs):
                    return raw + (rva - va)
            return None
        off = rva_off(exp_va)
        if off is None:
            return f"#{ordinal}"
        num_names, addr_funcs, addr_names, addr_ords = struct.unpack_from("<IIII", b, off + 24)
        base_ord = struct.unpack_from("<I", b, off + 16)[0]
        n_off = rva_off(addr_names)
        o_off = rva_off(addr_ords)
        for i in range(num_names):
            ord_idx = struct.unpack_from("<H", b, o_off + i * 2)[0]
            if base_ord + ord_idx == ordinal:
                name_rva = struct.unpack_from("<I", b, n_off + i * 4)[0]
                s_off = rva_off(name_rva)
                if s_off is not None:
                    end = b.find(b"\0", s_off)
                    return b[s_off:end].decode("ascii", errors="replace")
    except Exception:
        pass
    return f"#{ordinal}"


def extract_version_string(b: bytes) -> tuple[str, str]:
    m = re.search(b"F\x00i\x00l\x00e\x00V\x00e\x00r\x00s\x00i\x00o\x00n\x00\x00{2,6}((?:[\x20-\x7e]\x00)+)", b)
    if m:
        ver = m.group(1).decode("utf-16-le", errors="ignore").strip("\x00").replace(", ", ".")
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", ver):
            return ver, ver
    return "0.0.0.0", "0.0.0.0"


def parse_decrypted_exe(exe_path: Path, live_path: Path | None) -> dict:
    from collections import Counter
    pe = parse_pe(exe_path)
    b = pe["bytes"]
    e = struct.unpack_from("<I", b, 0x3C)[0]
    t_va, t_vsize, t_raw, t_raw_sz = pe["sections"][".text"]
    p_va, p_vsize, p_raw, _ = pe["sections"][".pdata"]
    text = b[t_raw:t_raw + t_raw_sz]

    def rva_off(rva: int) -> int | None:
        for _, (va, vs, raw, rs) in pe["sections"].items():
            if va <= rva < va + max(vs, rs):
                return raw + (rva - va)
        return None


    if not live_path:
        ver_m = re.search(r"([0-9a-f]{16})", exe_path.name)
        if ver_m:
            cand = Path(rf"C:\Users\ezan\Documents\exploitstrap\Versions\version-{ver_m.group(1)}\RobloxPlayerBeta.exe")
            if cand.is_file():
                live_path = cand

    client_version = "unknown"
    ver_m = re.search(r"([0-9a-f]{16})", exe_path.name)
    if ver_m:
        client_version = ver_m.group(1)

    client_build, _ = extract_version_string(b)
    image_size = pe["size_of_image"]
    original_entry = pe["ep"]
    image_timestamp = pe["timestamp"]
    text_head = [f"0x{x:02X}" for x in b[t_raw:t_raw + 32]]
    source_sha = hashlib.sha256(b).hexdigest()

    imports: list[tuple[str, str, str]] = []
    if live_path and live_path.is_file():
        lpe = parse_pe(live_path)
        lb = lpe["bytes"]
        le = struct.unpack_from("<I", lb, 0x3C)[0]
        image_size = lpe["size_of_image"]
        original_entry = lpe["ep"]
        image_timestamp = lpe["timestamp"]
        _, _, lt_raw, _ = lpe["sections"][".text"]
        text_head = [f"0x{x:02X}" for x in lb[lt_raw:lt_raw + 32]]
        source_sha = hashlib.sha256(lb).hexdigest()
        cb, _ = extract_version_string(lb)
        if cb != "0.0.0.0":
            client_build = cb

        limp_va, _ = struct.unpack_from("<II", lb, le + 24 + 120)
        for _, (va, vs, raw, rs) in lpe["sections"].items():
            if va <= limp_va < va + max(vs, rs):
                loff = raw + (limp_va - va)
                _, _, _, _, liat = struct.unpack_from("<IIIII", lb, loff)
                imports.append(("RobloxPlayerBeta.dll", "run", f"0x{liat:08X}"))
                break

    seen_slots = {rva for _, _, rva in imports}

    imp_va, _ = struct.unpack_from("<II", b, e + 24 + 120)
    ioff = rva_off(imp_va)
    while ioff is not None:
        ilt, _, _, name_rva, iat = struct.unpack_from("<IIIII", b, ioff)
        if name_rva == 0:
            break
        m_off = rva_off(name_rva)
        mod = b[m_off:b.find(b"\0", m_off)].decode("ascii", errors="replace")
        toff = rva_off(ilt if ilt else iat)
        slot_rva = iat
        while True:
            val = struct.unpack_from("<Q", b, toff)[0]
            if val == 0:
                break
            rva_str = f"0x{slot_rva:08X}"
            if rva_str not in seen_slots:
                seen_slots.add(rva_str)
                if val & (1 << 63):
                    sym = resolve_ordinal(mod, val & 0xFFFF)
                else:
                    h_off = rva_off(val & 0x7FFFFFFF)
                    sym = b[h_off + 2:b.find(b"\0", h_off + 2)].decode("ascii", errors="replace")
                imports.append((mod, sym, rva_str))
            toff += 8
            slot_rva += 8
        ioff += 20


    def find_unique(pattern: bytes, label: str) -> int:
        ms = list(re.finditer(pattern, text, re.S))
        if len(ms) != 1:
            raise RuntimeError(f"AOB '{label}' matched {len(ms)} times (expected 1)")
        return t_va + ms[0].start()

    png_rva = find_unique(re.escape(bytes.fromhex("448B6DAF450BEA")), "png")
    lua_rva = find_unique(
        re.escape(bytes.fromhex("40534883EC30488BDA488BD18B81")) + b".{4}" + re.escape(bytes.fromhex("9083F803")),
        "lua",
    )
    id_rva = find_unique(
        re.escape(bytes.fromhex("48895C242055565741564157488D6C24F04881EC100100000F29B42400010000488B05")) + b".{4}" + re.escape(bytes.fromhex("4833C4")),
        "identity",
    )
    tls0 = find_unique(re.escape(bytes.fromhex("8D42FF83F8010F86")) + b".{4}" + re.escape(bytes.fromhex("C3CCCCCC")), "tls0")
    tls1 = find_unique(re.escape(bytes.fromhex("83FA02756048895C2408574883EC208B0D")) + b".{4}" + re.escape(bytes.fromhex("65488B")), "tls1")
    tls2 = find_unique(
        re.escape(bytes.fromhex("488BC44889580848896810488970184889782041564883EC2083FA03740485D275678B0D")) + b".{4}" + re.escape(bytes.fromhex("65488B")),
        "tls2",
    )
    tls3 = find_unique(re.escape(bytes.fromhex("85D2740583FA037505E9")) + b".{4}" + re.escape(bytes.fromhex("C3CC")), "tls3")

    mux_ms = list(re.finditer(re.escape(bytes.fromhex("E8")) + b".{4}" + re.escape(bytes.fromhex("488B05")) + b".{4}" + re.escape(bytes.fromhex("4889842418020000")), text, re.S))
    mux_rva = 0
    if len(mux_ms) == 1:
        mux_off = mux_ms[0].start() + 5
        mux_rva = (t_va + mux_off + 7) + struct.unpack_from("<i", text, mux_off + 3)[0]


    hb_m = b.find(b"Heartbeat\x00\x00\x00\x00\x00\x00\x00PreAnima")
    heartbeat_name = 0
    for _, (va, vs, raw, rs) in pe["sections"].items():
        if raw <= hb_m < raw + rs:
            heartbeat_name = va + (hb_m - raw)
            break

    raw_taskscheduler = 0
    for m in re.finditer(re.escape(bytes.fromhex("488D15")) + b".{4}" + re.escape(bytes.fromhex("488B0D")) + b".{4}" + re.escape(bytes.fromhex("E8")), text, re.S):
        j = m.start()
        str_rva = t_va + j + 7 + struct.unpack_from("<i", text, j + 3)[0]
        s_off = rva_off(str_rva)
        if s_off is not None and b[s_off:s_off + 10] == b"Heartbeat\x00":
            raw_taskscheduler = t_va + j + 14 + struct.unpack_from("<i", text, j + 10)[0]
            break

    if raw_taskscheduler == 0:
        ts_job_off = b.find(b"TaskScheduler::Job: \x00")
        ts_job_rva = 0
        if ts_job_off != -1:
            for _, (va, vs, raw, rs) in pe["sections"].items():
                if raw <= ts_job_off < raw + rs:
                    ts_job_rva = va + (ts_job_off - raw)
                    break
        if ts_job_rva != 0:
            for m in re.finditer(re.escape(bytes.fromhex("488D15")) + b".{4}", text, re.S):
                j = m.start()
                if t_va + j + 7 + struct.unpack_from("<i", text, j + 3)[0] == ts_job_rva:
                    fn_start = text.rfind(b"\xCC\xCC", 0, j)
                    if fn_start != -1:
                        fn_start += 2
                        while fn_start < j and text[fn_start] == 0xCC:
                            fn_start += 1
                        fn_rva = t_va + fn_start
                        for cm in re.finditer(b"\xE8", text):
                            cj = cm.start()
                            if cj >= 7 and cj + 5 <= len(text) and (t_va + cj + 5 + struct.unpack_from("<i", text, cj + 1)[0]) == fn_rva:
                                if text[cj - 7:cj - 4] == b"\x48\x8B\x0D":
                                    raw_taskscheduler = t_va + cj + struct.unpack_from("<i", text, cj - 4)[0]
                                    break
                    if raw_taskscheduler != 0:
                        break


    svc_pat = bytes.fromhex("EB05B801000000")
    tgts = Counter()
    sites = []
    i = 0
    while True:
        j = text.find(svc_pat, i)
        if j == -1:
            break
        if j >= 6 and text[j - 6:j - 4] == b"\xFF\x15":
            disp = struct.unpack_from("<i", text, j - 4)[0]
            tgt = t_va + j + disp
            tgts[tgt] += 1
            sites.append((t_va + j, tgt))
        i = j + 1
    top_tgt = tgts.most_common(1)[0][0]
    rule_rvas = [r for r, t in sites if t == top_tgt]

    rules = []
    ack_idx = 1
    cb_idx = 1
    rec_idx = 1
    for rva in rule_rvas:
        off = t_off = (rva - t_va)
        pre = text[off - 24:off - 6]
        fault = 0
        rcx_match = 0
        rcx_req = "false"
        if pre[-4:] == b"\x48\x8d\x42\xc9":
            fault = -7
        elif pre[-7:-4] == b"\x48\xc7\xc0":
            fault = struct.unpack_from("<i", pre, len(pre) - 4)[0]
        elif pre[-4:] == b"\x48\x8d\x42\xf5":
            fault = -11
            if pre[-7:-5] == b"\x8d\x4a":
                rcx_match = pre[-5]
                rcx_req = "true"
        elif pre[-4:] == b"\x49\x8d\x41\xf5":
            fault = -11
            if pre[-8:-5] == b"\x41\x8d\x49":
                rcx_match = pre[-5]
                rcx_req = "true"
        if pre[-7:] == b"\x48\xc7\xc0\xf5\xff\xff\xff" and pre[-12:-11] == b"\xb9":
            rcx_match = struct.unpack_from("<I", pre, len(pre) - 11)[0]
            rcx_req = "true"

        ok_rax = "0x00000000"
        if fault == -12:
            svc = "timing_1"
        elif fault == -9:
            svc = "notice_1"
        elif fault == -11 and rcx_match == 1:
            svc = "challenge_1"
        elif fault == -11 and rcx_match == 5:
            svc = f"records_{rec_idx}"
            rec_idx += 1
        elif fault == -7 or (fault == -3 and cb_idx == 5):
            svc = f"callbacks_{cb_idx}"
            cb_idx += 1
            ok_rax = "0xD3A84AB4"
        else:
            svc = f"acknowledge_{ack_idx}"
            ack_idx += 1
        rules.append((str(fault), f"0x{rva:08X}", str(rcx_match), rcx_req, svc, ok_rax))

    watermark_entry = pe["ep"]
    restored_entry = resolve_watermark_entry(b, t_va, t_raw, watermark_entry)
    unwind_count = p_vsize // 12
    raw_payload = b[t_raw:t_raw + t_raw_sz] + struct.pack("<Q", unwind_count) + b[p_raw:p_raw + unwind_count * 12]
    payload_sha = hashlib.sha256(raw_payload).hexdigest()

    def hx32(val: int) -> str:
        return f"0x{val:08X}"

    challenge_hex = [
        "0xB4","0x48","0xDF","0x04","0xE7","0x0F","0x2A","0xB9","0xFA","0xF3","0x98","0xB6","0x68","0x51","0xCC","0x14",
        "0x3B","0x61","0x60","0xF5","0x7D","0x4F","0xDC","0x31","0xDC","0x47","0xBB","0x16","0xD1","0xB0","0x01","0xD4",
        "0xCE","0x9B","0x19","0xD0","0x1A","0x9E","0x2B","0x39","0x64","0xBC","0x5B","0x81","0xD7","0xA5","0xC9","0xDD",
        "0xD4","0x49","0x88","0x2C","0xE7","0x54","0x3F","0x7E","0xEC","0x8D","0x02","0x36","0x1A","0xF5","0x6B","0xCD",
        "0x0A","0xAE","0xEC","0xE0","0x94","0x80","0x66","0x10","0xD4","0x51","0x4B","0x98","0xF1","0xDE","0xB0","0xB5",
        "0x0A","0x38","0x19","0x6D","0x67","0x88","0x1A","0xD8","0x51","0x06","0x41","0xFA","0xC0","0x4F","0xAB","0xF6",
        "0x27","0xAA","0x62","0xF0","0xE3","0x85","0x50","0xA6","0xA9","0x48","0xF0","0x43","0xE5","0xA2","0x68","0x32",
        "0xDE","0x30","0x88","0x48","0x23","0xC4","0xAB","0x60","0x81","0xDC","0x1F","0x81","0xE8","0xC5","0x10","0xC5",
    ]

    return {
        "str_consts": [
            ("client_version", client_version),
            ("client_build", client_build),
            ("source_sha256", source_sha),
            ("trap_payload_sha256", source_sha),
            ("payload_restore_sha256", payload_sha),
            ("payload_archive", "payload.zst"),
        ],
        "bool_consts": [
            ("protected_services_verified", "false"),
            ("service_success_values_verified", "false"),
            ("tls_callback_order_verified", "false"),
            ("challenge_constants_verified", "false"),
            ("original_host_headers_verified", "false"),
            ("runtime_verified", "false"),
        ],
        "u32_consts": [
            ("decrypted_image_size", hx32(pe["size_of_image"])),
            ("image_size", hx32(image_size)),
            ("original_entry", hx32(original_entry)),
            ("image_timestamp", hx32(image_timestamp)),
            ("text_rva", hx32(t_va)),
            ("text_map", hx32(t_raw_sz)),
            ("payload_text", hx32(t_raw_sz)),
            ("profile_pad_bytes", "0x00000200"),
            ("unwind_rva", hx32(p_va)),
            ("unwind_count", hx32(unwind_count)),
            ("lua_rva", hx32(lua_rva)),
            ("png_rva", hx32(png_rva)),
            ("identity_rva", hx32(id_rva)),
            ("mux_rva", hx32(mux_rva)),
            ("proxy_rva", "0x00000000"),
            ("raw_taskscheduler", hx32(raw_taskscheduler)),
            ("heartbeat_name", hx32(heartbeat_name)),
            ("job_start", "0x000000C8"),
            ("heartbeat_name_offset", "0x00000018"),
            ("restored_entry", hx32(restored_entry)),
            ("watermark_entry", hx32(watermark_entry)),
            ("text_vsize", hx32(t_vsize)),
            ("text_pad", "text_map - text_vsize"),
            ("unwind_size", "unwind_count * 12"),
            ("payload_size", "text_map + 8 + unwind_size"),
        ],
        "u64_consts": [("payload_count", "unwind_count")],
        "tls_rvas": [hx32(tls0), hx32(tls1), hx32(tls2), hx32(tls3)],
        "text_head": text_head,
        "png_expected": ["0x44", "0x8B", "0x6D", "0xAF", "0x45", "0x0B", "0xEA"],
        "png_replacement": ["0x41", "0xBD", "0x07", "0x00", "0x00", "0x00", "0x90"],
        "lua_expected": ["0x40", "0x53", "0x48", "0x83", "0xEC", "0x30", "0x48", "0x8B", "0xDA", "0x48"],
        "tray_spawn_exp": ["0x00"] * 6,
        "tray_close_exp": ["0x00"] * 6,
        "tray_close_rep": ["0x00"] * 6,
        "challenge": challenge_hex,
        "imports": imports,
        "rules": rules,
    }


def main() -> int:
    project_root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description="Generate C++ profile from hyperion*.hpp or profile.rs")
    ap.add_argument("input", type=Path, help="Path to hyperion*.hpp or profile.rs")
    ap.add_argument("--exe", type=Path, default=None, help="Decrypted EXE for .text/.pdata/entry extraction")
    ap.add_argument("--live", type=Path, default=None, help="Live EXE for image_timestamp and text_head")
    args = ap.parse_args()

    src_path = args.input.resolve()
    if not src_path.is_file():
        print(f"error: input not found: {src_path}", file=sys.stderr)
        return 1

    if src_path.suffix == ".exe":
        data = parse_decrypted_exe(src_path, args.live)
    elif src_path.suffix == ".rs":
        data = parse_profile_rs(src_path.read_text(encoding="utf-8"))
    else:
        data = parse_hyperion_hpp(src_path.read_text(encoding="utf-8"), args.exe, args.live)

    offsets_path = project_root / "src" / "emu" / "offsets" / "offsets.hxx"
    out_hxx = project_root / "src" / "emu" / "profile" / "profile.hxx"
    out_cxx = project_root / "src" / "emu" / "profile" / "profile.cxx"
    rc_path = project_root / "res" / "version.rc"
    emit_cxx(data, offsets_path, out_hxx, out_cxx, rc_path)
    print(f"generated {offsets_path} {out_hxx} and {out_cxx} ({len(data['imports'])} imports, {len(data['rules'])} rules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

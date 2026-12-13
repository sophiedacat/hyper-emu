import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "tools"))

import build_from_update
import gen_profile_cpp


class generator_tests(unittest.TestCase):
    def test_legacy_rust_parser(self):
        arrays = {
            "TLS_RVAS": 4,
            "TEXT_HEAD": 32,
            "PNG_EXPECTED": 7,
            "PNG_REPLACEMENT": 7,
            "LUA_EXPECTED": 10,
            "TRAY_SPAWN_EXPECTED": 6,
            "TRAY_CLOSE_EXPECTED": 6,
            "TRAY_CLOSE_REPLACEMENT": 6,
            "CHALLENGE": 128,
        }
        text = 'pub const CLIENT_BUILD: &str = "0.1";\n'
        text += 'pub const TEXT_MAP: u32 = 0x200;\npub const TEXT_VSIZE: u32 = 0x100;\n'
        text += 'pub const TEXT_PAD: u32 = TEXT_MAP - TEXT_VSIZE;\n'
        for name, count in arrays.items():
            text += f'pub const {name}: [u8; {count}] = [{", ".join(["0x01"] * count)}];\n'
        text += 'pub static IMPORTS: [Import; 1] = [Import { module: b"x.dll\\0", symbol: b"DeviceIoControl\\0", slot_rva: 0x100 }];\n'
        text += 'pub static RULES: [Rule; 1] = [Rule { fault: -7, ret_rva: 0x200, rcx_match: 0, rcx_required: false, service: Service::Callbacks1, ok_rax: 0x0 }];\n'
        data = gen_profile_cpp.parse_profile_rs(text)
        self.assertEqual(dict(data["u32_consts"])["text_pad"], "text_map - text_vsize")
        self.assertEqual(data["imports"][0][1], "DeviceIoControl")
        self.assertEqual(data["rules"][0][4], "callbacks_1")

    def test_generator_and_update_parsers(self):
        source = (root / "src" / "profile.cpp").read_text(encoding="utf-8")
        imports = build_from_update.imports_cpp(source)
        rules = build_from_update.rules_cpp(source)
        challenge = build_from_update.challenge_cpp(source)
        self.assertGreater(len(imports), 0)
        self.assertGreater(len(rules), 0)
        self.assertEqual(len(challenge), 128)
        data = {
            "str_consts": [("client_build", "1.2.3.4")],
            "bool_consts": [],
            "u32_consts": [("text_map", "0x1000"), ("text_vsize", "0x800"), ("unwind_count", "0x2")],
            "tls_rvas": ["0x0"] * 4,
            "text_head": ["0x00"] * 32,
            "png_expected": ["0x00"] * 7,
            "png_replacement": ["0x00"] * 7,
            "lua_expected": ["0x00"] * 10,
            "challenge": challenge,
            "imports": imports,
            "rules": rules,
        }
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            offsets = directory / "offsets.hxx"
            header = directory / "profile.hpp"
            cpp = directory / "profile.cpp"
            rc = directory / "version.rc"
            rc.write_text('VALUE "FileVersion", "0"\nVALUE "ProductVersion", "0"\n', encoding="utf-8")
            gen_profile_cpp.emit_cpp(data, offsets, header, cpp, rc)
            self.assertIn("namespace imports", offsets.read_text(encoding="utf-8"))
            device_io = next((rva for _, symbol, rva in imports if symbol == "DeviceIoControl"), "0x00000000")
            self.assertIn(f"device_io_rva = {device_io}", offsets.read_text(encoding="utf-8"))
            self.assertIn("service service_id;", header.read_text(encoding="utf-8"))
            self.assertIn('"1.2.3.4"', rc.read_text(encoding="utf-8"))
            generated = cpp.read_text(encoding="utf-8")
            self.assertEqual(build_from_update.imports_cpp(generated), imports)
            self.assertEqual(build_from_update.rules_cpp(generated), rules)
            self.assertEqual(build_from_update.challenge_cpp(generated), challenge)
            compiler = shutil.which("g++")
            if compiler:
                subprocess.run([compiler, "-std=c++20", "-fsyntax-only", str(cpp)], check=True)

    def test_hyperion_header_parser(self):
        names = ["text_bytes", "unwind_count", "pad_bytes", "restored_entry", "decrypted_image_size",
                 "image_size", "original_entry", "text_rva", "payload_text", "unwind_rva", "lua_rva",
                 "png_rva", "identity_rva", "tray_spawn", "tray_close", "tray_close_target", "mux_rva",
                 "proxy_rva", "hyperion_timestamp", "hyperion_image_size", "rawTaskscheduler", "heartbeatName",
                 "jobStart", "heartbeatNameOffset", "kYara", "kYaraIn", "kYaraFree", "kPkt", "kIdJson",
                 "MAIN_CALL_RVA", "MAIN_RESUME_RVA", "MAIN_INIT_RVA", "CODECVT_JNE_RVA", "KILL1_RVA", "KILL2_RVA"]
        text = '\n'.join(f'inline constexpr std::uint32_t {name} = 0x1000;' for name in names)
        for name in ("client_version", "client_build", "source_sha256", "payload_sha256"):
            text += f'\ninline constexpr std::string_view {name} = "fixture";'
        text += '\ninline constexpr std::array<std::uint32_t, 4> tls_rvas {0x1,0x2,0x3,0x4};'
        text += '\ninline constexpr std::array<Import, 1> imports {{ {"x.dll","DeviceIoControl",0x100} }};'
        text += '\ninline constexpr std::array<Rule, 1> rules {{ {-7,0x200,0,false,Service::callbacks_1,0x0} }};'
        for name, count in (("png_expected", 7), ("png_replacement", 7), ("lua_expected", 10),
                            ("tray_spawn_expected", 6), ("tray_close_expected", 6),
                            ("tray_close_replacement", 6), ("challenge_constants", 128)):
            text += f'\ninline constexpr std::array<unsigned char, {count}> {name} {{' + ','.join(['0x01'] * count) + '};'
        data = gen_profile_cpp.parse_hyperion_hpp(text, None, None)
        self.assertEqual(dict(data["u32_consts"])["main_call_rva"], "0x00001000")
        self.assertEqual(data["rules"][0][4], "callbacks_1")
        self.assertEqual(data["imports"][0][1], "DeviceIoControl")

    def test_portable_cpp(self):
        compiler = shutil.which("g++")
        if not compiler:
            self.skipTest("g++ not installed")
        code = r"""
#include "profile.hpp"
#include "zstd.hpp"
#include <vector>
int main() {
    const uint8_t raw[] = {0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x05, 0x29, 0, 0, 'h', 'e', 'l', 'l', 'o'};
    std::vector<uint8_t> out;
    if (!zstd::decompress(raw, sizeof(raw), out, 5)) return 1;
    if (out != std::vector<uint8_t>({'h', 'e', 'l', 'l', 'o'})) return 2;
    if (zstd::decompress(raw, sizeof(raw) - 1, out, 5)) return 3;
    if (!profile::import_count || !profile::rule_count || !profile::import_modules()) return 4;
    return 0;
}
"""
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            source = directory / "test.cpp"
            binary = directory / "test"
            source.write_text(code, encoding="utf-8")
            subprocess.run([compiler, "-std=c++20", "-I", str(root / "include"), str(source),
                            str(root / "src" / "zstd.cpp"), str(root / "src" / "profile.cpp"),
                            "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

    def test_input_keys_remain_compatible(self):
        parser_source = (root / "tools" / "gen_profile_cpp.py").read_text(encoding="utf-8")
        update_source = (root / "tools" / "build_from_update.py").read_text(encoding="utf-8")
        for key in ("MAIN_CALL_RVA", "MAIN_RESUME_RVA", "MAIN_INIT_RVA", "CODECVT_JNE_RVA", "KILL1_RVA", "KILL2_RVA"):
            self.assertIn(f'u32s["{key}"]', parser_source)
            self.assertIn(f'u["{key}"]', update_source)


if __name__ == "__main__":
    unittest.main()

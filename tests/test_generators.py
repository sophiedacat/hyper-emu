import contextlib
import io
import re
from unittest import mock
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "tools"))

import build_from_update
import gen_profile_cxx
import validate


class generator_tests(unittest.TestCase):
    def test_module_layout_and_includes(self):
        source_root = root / "src"
        deps_root = root / "deps"
        self.assertTrue((deps_root / "zstd" / "zstd.hxx").is_file())
        self.assertTrue((deps_root / "zstd" / "zstd.cxx").is_file())
        self.assertTrue((source_root / "entrypoint.cxx").is_file())
        self.assertFalse(list(root.rglob("*.cpp")))
        self.assertFalse(list(root.rglob("*.hpp")))
        groups = {"emu", "diagnostics", "common"}
        self.assertEqual({directory.name for directory in source_root.iterdir() if directory.is_dir()}, groups)
        for group in groups:
            for directory in (source_root / group).iterdir():
                self.assertTrue(directory.is_dir(), directory)
                self.assertLessEqual(len(list(directory.iterdir())), 2, directory)
        umbrella = source_root / "includes.hxx"
        self.assertTrue(umbrella.is_file())
        umbrella_includes = set(re.findall(r'^#include "([^"]+)"', umbrella.read_text(encoding="utf-8"), re.M))
        project_headers = {p.relative_to(source_root).as_posix() for p in source_root.rglob("*.hxx") if p != umbrella}
        project_headers.update(p.relative_to(deps_root).as_posix() for p in deps_root.rglob("*.hxx"))
        self.assertEqual(umbrella_includes, project_headers)
        self.assertEqual(umbrella.read_text(encoding="utf-8").splitlines()[2], '#include "common/win/win.hxx"')
        self.assertEqual((source_root / "entrypoint.cxx").read_text(encoding="utf-8").splitlines()[0], '#include "includes.hxx"')
        for implementation in source_root.rglob("*.cxx"):
            includes = re.findall(r'^#include (.+)$', implementation.read_text(encoding="utf-8"), re.M)
            expected = '"profile.hxx"' if implementation.name == "profile.cxx" else '"includes.hxx"'
            self.assertEqual(includes, [expected], implementation)
        self.assertEqual(re.findall(r'^#include (.+)$', (root / "tests" / "test_main.cxx").read_text(encoding="utf-8"), re.M), ['"includes.hxx"'])
        makefile = (root / "Makefile").read_text(encoding="utf-8")
        for relative in re.findall(r"(?:src|deps)\\[a-zA-Z0-9_.\\]+", makefile):
            self.assertTrue((root / relative.replace("\\", "/")).is_file(), relative)
        for path in list(source_root.rglob("*.cxx")) + list(source_root.rglob("*.hxx")) + list(deps_root.rglob("*.cxx")) + list(deps_root.rglob("*.hxx")) + list((root / "tests").glob("*.cxx")):
            for include in re.findall(r'^#include "([^"]+)"', path.read_text(encoding="utf-8"), re.M):
                self.assertTrue((path.parent / include).is_file() or (source_root / include).is_file() or (deps_root / include).is_file(),
                                f"{path}: missing {include}")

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
        data = gen_profile_cxx.parse_profile_rs(text)
        self.assertEqual(dict(data["u32_consts"])["text_pad"], "text_map - text_vsize")
        self.assertEqual(data["imports"][0][1], "DeviceIoControl")
        self.assertEqual(data["rules"][0][4], "callbacks_1")
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project / "tools").mkdir()
            shutil.copy(root / "tools" / "gen_profile_cxx.py", project / "tools")
            shutil.copy(root / ".clang-format", project)
            fixture = project / "profile.rs"
            fixture.write_text(text, encoding="utf-8")
            subprocess.run([sys.executable, str(project / "tools" / "gen_profile_cxx.py"), str(fixture)],
                           check=True, capture_output=True, text=True)
            offsets = project / "src" / "emu" / "offsets" / "offsets.hxx"
            header = project / "src" / "emu" / "profile" / "profile.hxx"
            source = project / "src" / "emu" / "profile" / "profile.cxx"
            self.assertTrue(offsets.is_file())
            self.assertNotRegex(offsets.read_text(encoding="utf-8"), r"\b0x0[0-9A-Fa-f]+\b")
            self.assertNotRegex(source.read_text(encoding="utf-8"), r"\b0x0[0-9A-Fa-f]+\b")
            self.assertTrue(header.is_file())
            self.assertTrue(source.is_file())
            self.assertIn('service::callbacks_1', source.read_text(encoding="utf-8"))
            compiler = shutil.which("g++")
            if compiler:
                subprocess.run([compiler, "-std=c++20", "-fsyntax-only", str(source)], check=True)

    def test_generator_and_update_parsers(self):
        source = (root / "src" / "emu" / "profile" / "profile.cxx").read_text(encoding="utf-8")
        imports = build_from_update.imports_cxx(source)
        rules = build_from_update.rules_cxx(source)
        challenge = build_from_update.challenge_cxx(source)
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
            header = directory / "profile.hxx"
            cpp = directory / "profile.cxx"
            rc = directory / "version.rc"
            rc.write_text('VALUE "FileVersion", "0"\nVALUE "ProductVersion", "0"\n', encoding="utf-8")
            gen_profile_cxx.emit_cxx(data, offsets, header, cpp, rc)
            self.assertIn("namespace imports", offsets.read_text(encoding="utf-8"))
            device_io = next((rva for _, symbol, rva in imports if symbol == "DeviceIoControl"), "0x00000000")
            self.assertRegex(offsets.read_text(encoding="utf-8"), rf"device_io_rva\s*=\s*0x{int(device_io, 16):X}\b")
            self.assertIn("service service_id;", header.read_text(encoding="utf-8"))
            self.assertIn('"1.2.3.4"', rc.read_text(encoding="utf-8"))
            generated = cpp.read_text(encoding="utf-8")
            self.assertEqual(build_from_update.imports_cxx(generated), imports)
            self.assertEqual(build_from_update.rules_cxx(generated), rules)
            self.assertEqual(build_from_update.challenge_cxx(generated), challenge)
            formatter = shutil.which("clang-format")
            if formatter:
                subprocess.run([formatter, f"--style=file:{root / '.clang-format'}", "--dry-run", "--Werror",
                                str(offsets), str(header), str(cpp)], check=True)
            compiler = shutil.which("g++")
            if compiler:
                subprocess.run([compiler, "-std=c++20", "-fsyntax-only", str(cpp)], check=True)

    def test_update_writes_module_files(self):
        source_text = (root / "src" / "emu" / "profile" / "profile.cxx").read_text(encoding="utf-8")
        rules = build_from_update.rules_cxx(source_text)
        service_rows = [(int(fault), int(ret, 16), 0, 0, 0) for fault, ret, _, _, _, _ in rules]
        update_source = (root / "tools" / "build_from_update.py").read_text(encoding="utf-8")
        values = {name: 0x1000 for name in re.findall(r'u\["([^"]+)"\]', update_source)}
        strings = {name: "fixture" for name in ("client_version", "client_build", "source_sha256", "payload_sha256", "payload_archive")}
        bools = {name: "false" for name in ("protected_services_verified", "service_success_values_verified", "tls_callback_order_verified", "challenge_constants_verified", "original_host_headers_verified", "runtime_verified")}
        pe = {"sections": {".text": (0x1000, 0x1000, 0, 0x1000)}, "bytes": bytes(32), "timestamp": 1}
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            profile_dir = project / "src" / "emu" / "profile"
            profile_dir.mkdir(parents=True)
            (profile_dir / "profile.cxx").write_text(source_text, encoding="utf-8")
            fixture = project / "update.hxx"
            fixture.write_text("fixture", encoding="utf-8")
            with mock.patch.object(build_from_update, "project_root", project), \
                 mock.patch.object(build_from_update, "str_consts", return_value=strings), \
                 mock.patch.object(build_from_update, "bool_consts", return_value=bools), \
                 mock.patch.object(build_from_update, "u32_consts", return_value=values), \
                 mock.patch.object(build_from_update, "services_hpp", return_value=service_rows), \
                 mock.patch.object(build_from_update, "parse_pe", return_value=pe), \
                 mock.patch.object(build_from_update, "tls_rvas", return_value=["0x0"] * 4), \
                 mock.patch.object(build_from_update, "array_bytes", side_effect=lambda text, name, count: ["0x00"] * count), \
                 mock.patch.object(sys, "argv", ["build_from_update.py", str(fixture), str(project / "live.exe")]), \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(build_from_update.main(), 0)
            self.assertTrue((project / "src" / "emu" / "offsets" / "offsets.hxx").is_file())
            self.assertTrue((profile_dir / "profile.hxx").is_file())
            self.assertEqual(build_from_update.rules_cxx((profile_dir / "profile.cxx").read_text(encoding="utf-8")), rules)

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
        data = gen_profile_cxx.parse_hyperion_hpp(text, None, None)
        self.assertEqual(dict(data["u32_consts"])["main_call_rva"], "0x00001000")
        self.assertEqual(data["rules"][0][4], "callbacks_1")
        self.assertEqual(data["imports"][0][1], "DeviceIoControl")

    def test_portable_cpp(self):
        compiler = shutil.which("g++")
        if not compiler:
            self.skipTest("g++ not installed")
        code = r"""
#include "emu/profile/profile.hxx"
#include "zstd/zstd.hxx"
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
            source = directory / "test.cxx"
            binary = directory / "test"
            source.write_text(code, encoding="utf-8")
            subprocess.run([compiler, "-std=c++20", "-I", str(root / "src"), "-I", str(root / "deps"), str(source),
                            str(root / "deps" / "zstd" / "zstd.cxx"), str(root / "src" / "emu" / "profile" / "profile.cxx"),
                            "-o", str(binary)], check=True)
            subprocess.run([str(binary)], check=True)

    def test_validate_formatted_constants(self):
        header = (root / "src" / "emu" / "profile" / "profile.hxx").read_text(encoding="utf-8")
        offsets = (root / "src" / "emu" / "offsets" / "offsets.hxx").read_text(encoding="utf-8")
        parsed = validate.parse_profile(header)
        parsed.update(validate.parse_profile(offsets))
        self.assertEqual(len(parsed["payload_restore_sha256"]), 64)
        self.assertGreater(int(parsed["text_map"], 0), 0)
        self.assertGreater(int(parsed["unwind_count"], 0), 0)
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            for relative in ("tools/validate.py", "src/emu/profile/profile.hxx", "src/emu/profile/profile.cxx",
                             "src/emu/offsets/offsets.hxx", "res/version.rc"):
                destination = project / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(root / relative, destination)
            result = subprocess.run([sys.executable, str(project / "tools" / "validate.py")],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertIn("assets/payload.zst missing", result.stdout)
            self.assertNotIn("Traceback", result.stderr)

    def test_input_keys_remain_compatible(self):
        parser_source = (root / "tools" / "gen_profile_cxx.py").read_text(encoding="utf-8")
        update_source = (root / "tools" / "build_from_update.py").read_text(encoding="utf-8")
        for key in ("MAIN_CALL_RVA", "MAIN_RESUME_RVA", "MAIN_INIT_RVA", "CODECVT_JNE_RVA", "KILL1_RVA", "KILL2_RVA"):
            self.assertIn(f'u32s["{key}"]', parser_source)
            self.assertIn(f'u["{key}"]', update_source)


if __name__ == "__main__":
    unittest.main()

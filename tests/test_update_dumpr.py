import shutil
import tempfile
import subprocess
import sys
import unittest
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "tools"))
import gen_profile_cxx


class update_dumpr_tests(unittest.TestCase):
    def test_hex_normalization_preserves_strings(self):
        result = gen_profile_cxx.normalize_hex('0x0000000D 0x00000000 "0x0000001F" 0x000A')
        self.assertEqual(result, '0xD 0x0 "0x0000001F" 0xA')

    def test_dumpr_image_parser(self):
        compiler = shutil.which("g++") or shutil.which("clang++")
        if not compiler:
            self.skipTest("a portable c++ compiler is not installed")
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "dumpr_test"
            subprocess.run([compiler, "-std=c++20", "-Wall", "-Wextra", "-Werror", "-I", str(root / "dumpr"),
                            str(root / "tests" / "dumpr_test.cxx"), str(root / "dumpr" / "hyperion" / "image" / "image.cxx"),
                            str(root / "dumpr" / "hyperion" / "discovery" / "discovery.cxx"),
                            "-o", str(executable)], check=True, capture_output=True, text=True)
            result = subprocess.run([str(executable)], check=True, capture_output=True, text=True)
            output = result.stdout
            self.assertIn("namespace offsets {", output)
            self.assertIn("namespace image {", output)
            self.assertIn("namespace entry {", output)
            self.assertIn("uint32_t image_timestamp = 0x12345678;", output)
            self.assertIn("uint32_t text_rva = 0x1000;", output)
            self.assertIn("uint32_t text_vsize = 0x1500;", output)
            self.assertIn("uint32_t original_entry = 0x1234;", output)
            self.assertNotIn("hyperion_timestamp", output)
            self.assertNotRegex(output, r"\b0x0[0-9A-Fa-f]+\b")
            header = Path(directory) / "dumped_offsets.hxx"
            header.write_text(output, encoding="utf-8")
            check = Path(directory) / "check.cxx"
            check.write_text('#include "dumped_offsets.hxx"\nstatic_assert(offsets::image::image_size == 0x5000);\n'
                             'static_assert(offsets::entry::original_entry == 0x1234);\n', encoding="utf-8")
            subprocess.run([compiler, "-std=c++20", "-fsyntax-only", str(check)], check=True, capture_output=True, text=True)

    def test_update_help_and_platform(self):
        result = subprocess.run([sys.executable, str(root / "update.py"), "--help"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("--skip-build", result.stdout)
        if sys.platform != "win32":
            result = subprocess.run([sys.executable, str(root / "update.py")], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("requires windows", result.stderr)


if __name__ == "__main__":
    unittest.main()

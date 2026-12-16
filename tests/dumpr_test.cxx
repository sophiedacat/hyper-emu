#include "includes.hxx"

#include <cassert>

namespace {

	void write_u16(std::vector<uint8_t>& bytes, size_t offset, uint16_t value) {
		bytes[offset]	  = static_cast<uint8_t>(value);
		bytes[offset + 1] = static_cast<uint8_t>(value >> 8);
	}

	void write_u32(std::vector<uint8_t>& bytes, size_t offset, uint32_t value) {
		for (size_t i = 0; i < 4; ++i)
			bytes[offset + i] = static_cast<uint8_t>(value >> (i * 8));
	}

	bool rejects(const std::vector<uint8_t>& data) {
		try {
			image::parse_headers(data);
			return false;
		} catch (const std::runtime_error&) { return true; }
	}

}

int main() {
	std::vector<uint8_t> bytes(512);
	bytes[0] = 'M';
	bytes[1] = 'Z';
	write_u32(bytes, 0x3c, 0x80);
	write_u32(bytes, 0x80, 0x4550);
	write_u16(bytes, 0x86, 1);
	write_u32(bytes, 0x88, 0x12345678);
	write_u16(bytes, 0x94, 0xf0);
	write_u16(bytes, 0x98, 0x20b);
	write_u32(bytes, 0x98 + 16, 0x1234);
	write_u32(bytes, 0x98 + 56, 0x5000);
	const size_t table = 0x98 + 0xf0;
	std::string name   = ".text";
	std::copy(name.begin(), name.end(), bytes.begin() + table);
	write_u32(bytes, table + 8, 0x1500);
	write_u32(bytes, table + 12, 0x1000);
	assert(image::required_header_size(bytes) == table + 40);
	auto headers = image::parse_headers(bytes);
	assert(headers.timestamp == 0x12345678);
	assert(headers.image_size == 0x5000);
	assert(headers.entry_rva == 0x1234);
	assert(headers.sections.size() == 1);
	assert(headers.sections[0].name == ".text");
	assert(headers.sections[0].rva == 0x1000);
	assert(headers.sections[0].virtual_size == 0x1500);
	assert(rejects(std::vector<uint8_t>(bytes.begin(), bytes.begin() + 100)));
	assert(rejects(std::vector<uint8_t>(bytes.begin(), bytes.begin() + table + 39)));
	auto bad = bytes;
	write_u32(bad, 0x3c, 0xffffffff);
	assert(rejects(bad));
	bad = bytes;
	write_u16(bad, 0x98, 0);
	assert(rejects(bad));
	bad = bytes;
	write_u16(bad, 0x94, 2);
	assert(rejects(bad));
	bad = bytes;
	write_u16(bad, 0x86, 0xffff);
	assert(rejects(bad));
	assert(discovery::choose_pid({{99, L"other.exe"}, {123, L"ROBLOXPLAYERBETA.EXE"}}) == 123);
	try {
		discovery::choose_pid({{42, L"other.exe"}});
		assert(false);
	} catch (const std::runtime_error& error) { assert(std::string(error.what()).find("not found") != std::string::npos); }
	try {
		discovery::choose_pid({{1, L"RobloxPlayerBeta.exe"}, {2, L"robloxplayerbeta.exe"}});
		assert(false);
	} catch (const std::runtime_error& error) { assert(std::string(error.what()).find("--pid") != std::string::npos); }
	auto no_text = headers;
	no_text.sections.clear();
	try {
		image::offsets(no_text);
		assert(false);
	} catch (const std::runtime_error&) {}
	auto duplicate = headers;
	duplicate.sections.push_back(headers.sections.front());
	try {
		image::offsets(duplicate);
		assert(false);
	} catch (const std::runtime_error&) {}
	std::cout << image::offsets(headers);
}

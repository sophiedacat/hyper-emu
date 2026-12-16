#include "includes.hxx"

namespace image {

	namespace {

		uint16_t read_u16(const std::vector<uint8_t>& data, size_t offset) {
			if (offset > data.size() || data.size() - offset < 2) throw std::runtime_error("incomplete pe headers");
			return static_cast<uint16_t>(data[offset] | (static_cast<uint16_t>(data[offset + 1]) << 8));
		}

		uint32_t read_u32(const std::vector<uint8_t>& data, size_t offset) {
			if (offset > data.size() || data.size() - offset < 4) throw std::runtime_error("incomplete pe headers");
			return static_cast<uint32_t>(data[offset]) | (static_cast<uint32_t>(data[offset + 1]) << 8) | (static_cast<uint32_t>(data[offset + 2]) << 16) |
				   (static_cast<uint32_t>(data[offset + 3]) << 24);
		}

		size_t pe_offset(const std::vector<uint8_t>& data) {
			if (data.size() < 64 || data[0] != 'M' || data[1] != 'Z') throw std::runtime_error("invalid dos header");
			size_t pe = read_u32(data, 0x3c);
			if (pe > data.size() || data.size() - pe < 24 || read_u32(data, pe) != 0x4550) throw std::runtime_error("invalid pe header");
			return pe;
		}

		std::string hex(uint64_t value) {
			std::ostringstream stream;
			stream << "0x" << std::uppercase << std::hex << value;
			return stream.str();
		}

	}

	size_t required_header_size(const std::vector<uint8_t>& data) {
		const size_t pe			   = pe_offset(data);
		const size_t optional_size = read_u16(data, pe + 20);
		const size_t count		   = read_u16(data, pe + 6);
		if (optional_size < 64) throw std::runtime_error("invalid optional header size");
		return pe + 24 + optional_size + count * 40;
	}

	headers parse_headers(const std::vector<uint8_t>& data) {
		const size_t pe		  = pe_offset(data);
		const size_t required = required_header_size(data);
		if (required > data.size()) throw std::runtime_error("incomplete pe headers");
		const size_t optional = pe + 24;
		const uint16_t magic  = read_u16(data, optional);
		if (magic != 0x10b && magic != 0x20b) throw std::runtime_error("unsupported pe format");
		headers result{read_u32(data, pe + 8), read_u32(data, optional + 56), read_u32(data, optional + 16), {}};
		const size_t table = optional + read_u16(data, pe + 20);
		const size_t count = read_u16(data, pe + 6);
		for (size_t index = 0; index < count; ++index) {
			const size_t offset = table + index * 40;
			std::string name;
			for (size_t i = 0; i < 8 && data[offset + i]; ++i) {
				const auto ch = data[offset + i];
				name += ch < 0x80 ? static_cast<char>(ch) : '?';
			}
			result.sections.push_back({name, read_u32(data, offset + 12), read_u32(data, offset + 8)});
		}
		return result;
	}

	std::string offsets(const headers& value) {
		const section* text = nullptr;
		for (const auto& item : value.sections) {
			if (item.name == ".text") {
				if (text) throw std::runtime_error("multiple .text sections found");
				text = &item;
			}
		}
		if (!text) throw std::runtime_error(".text section not found");
		std::ostringstream stream;
		stream << "#pragma once\n\n#include <cstdint>\n\nnamespace offsets {\n\n";
		stream << "\tnamespace image {\n";
		stream << "\t\tinline constexpr uint32_t image_size = " << hex(value.image_size) << ";\n";
		stream << "\t\tinline constexpr uint32_t image_timestamp = " << hex(value.timestamp) << ";\n";
		stream << "\t\tinline constexpr uint32_t text_rva = " << hex(text->rva) << ";\n";
		stream << "\t\tinline constexpr uint32_t text_vsize = " << hex(text->virtual_size) << ";\n";
		stream << "\t}\n\n\tnamespace entry {\n";
		stream << "\t\tinline constexpr uint32_t original_entry = " << hex(value.entry_rva) << ";\n";
		stream << "\t}\n\n}\n";
		return stream.str();
	}

}

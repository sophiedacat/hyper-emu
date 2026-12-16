#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace image {

	struct section {
		std::string name;
		uint32_t rva;
		uint32_t virtual_size;
	};

	struct headers {
		uint32_t timestamp;
		uint32_t image_size;
		uint32_t entry_rva;
		std::vector<section> sections;
	};

	size_t required_header_size(const std::vector<uint8_t>& data);
	headers parse_headers(const std::vector<uint8_t>& data);
	std::string offsets(const headers& value);

}

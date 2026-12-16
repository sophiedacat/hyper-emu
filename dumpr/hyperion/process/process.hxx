#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace process {

	struct module_data {
		std::string path;
		uint64_t base;
		std::vector<uint8_t> bytes;
	};

	uint32_t find_pid();
	module_data read_module(uint32_t pid, const std::wstring& module_name);

}

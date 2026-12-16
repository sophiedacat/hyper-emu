#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace discovery {

	inline constexpr wchar_t target_name[] = L"RobloxPlayerBeta.exe";

	struct candidate {
		uint32_t pid;
		std::wstring name;
	};

	uint32_t choose_pid(const std::vector<candidate>& candidates);

}

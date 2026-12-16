#include "includes.hxx"

namespace discovery {

	namespace {

		bool matches(std::wstring_view left, std::wstring_view right) {
			if (left.size() != right.size()) return false;
			for (size_t i = 0; i < left.size(); ++i) {
				wchar_t a = left[i];
				wchar_t b = right[i];
				if (a >= L'A' && a <= L'Z') a += L'a' - L'A';
				if (b >= L'A' && b <= L'Z') b += L'a' - L'A';
				if (a != b) return false;
			}
			return true;
		}

	}

	uint32_t choose_pid(const std::vector<candidate>& candidates) {
		std::vector<uint32_t> matches_found;
		for (const auto& item : candidates) {
			if (item.pid && matches(item.name, target_name)) matches_found.push_back(item.pid);
		}
		if (matches_found.empty()) throw std::runtime_error("robloxplayerbeta.exe process not found");
		if (matches_found.size() > 1) {
			std::ostringstream message;
			message << "multiple robloxplayerbeta.exe processes found; use --pid (pids:";
			for (uint32_t pid : matches_found)
				message << ' ' << pid;
			message << ')';
			throw std::runtime_error(message.str());
		}
		return matches_found.front();
	}

}

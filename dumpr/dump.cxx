#include "includes.hxx"

namespace {

	uint32_t parse_pid(std::wstring_view text) {
		uint64_t pid = 0;
		if (text.empty()) throw std::runtime_error("invalid pid");
		for (wchar_t ch : text) {
			if (ch < L'0' || ch > L'9' || pid > (UINT32_MAX - static_cast<uint64_t>(ch - L'0')) / 10) throw std::runtime_error("invalid pid");
			pid = pid * 10 + static_cast<uint64_t>(ch - L'0');
		}
		if (!pid) throw std::runtime_error("invalid pid");
		return static_cast<uint32_t>(pid);
	}

	void write_new_file(const std::wstring& path, const std::string& output) {
		HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
		if (file == INVALID_HANDLE_VALUE) {
			const DWORD error = GetLastError();
			if (error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS) throw std::runtime_error("output file already exists; choose a new path");
			throw std::runtime_error("could not create output file (windows error " + std::to_string(error) + ")");
		}
		DWORD written	  = 0;
		const bool ok	  = WriteFile(file, output.data(), static_cast<DWORD>(output.size()), &written, nullptr) != FALSE && written == output.size();
		const bool closed = CloseHandle(file) != FALSE;
		if (!ok || !closed) throw std::runtime_error("could not write output file");
	}

}

int wmain(int argc, wchar_t** argv) {
	try {
		uint32_t pid		= 0;
		std::wstring module = discovery::target_name;
		std::wstring path;
		bool has_pid	= false;
		bool has_module = false;
		bool has_output = false;
		std::vector<std::wstring> positional;
		for (int index = 1; index < argc; ++index) {
			std::wstring_view option(argv[index]);
			if (option == L"--help") {
				std::cout << "usage: dumpr [--pid <pid>] [--module <module>] [--output <new_file>]\n"
						  << "defaults to the running roblox client and its executable module.\n"
						  << "outputs only live pe header offsets; it does not generate a complete profile.\n"
						  << "output files must not already exist.\n";
				return 0;
			}
			if (option == L"--pid" || option == L"--module" || option == L"--output") {
				if (++index >= argc) throw std::runtime_error("option requires a value");
				if (option == L"--pid") {
					if (has_pid) throw std::runtime_error("duplicate pid");
					pid		= parse_pid(argv[index]);
					has_pid = true;
				} else if (option == L"--module") {
					if (has_module || !*argv[index]) throw std::runtime_error("invalid module");
					module	   = argv[index];
					has_module = true;
				} else {
					if (has_output || !*argv[index]) throw std::runtime_error("invalid output path");
					path	   = argv[index];
					has_output = true;
				}
			} else if (option.size() >= 2 && option.substr(0, 2) == L"--") {
				throw std::runtime_error("unknown option");
			} else {
				positional.emplace_back(option);
			}
		}
		if (!positional.empty()) {
			if (positional.size() != 2 || has_pid || has_module || positional[1].empty()) throw std::runtime_error("expected <pid> <module>");
			pid		= parse_pid(positional[0]);
			module	= positional[1];
			has_pid = true;
		}
		if (!has_pid) pid = process::find_pid();
		auto module_data		 = process::read_module(pid, module);
		const std::string output = image::offsets(image::parse_headers(module_data.bytes));
		if (has_output) {
			write_new_file(path, output);
		} else {
			std::cout << output;
			if (!std::cout) throw std::runtime_error("could not write output");
		}
		return 0;
	} catch (const std::exception& error) {
		std::cerr << "error: " << error.what() << '\n';
		return 1;
	}
}

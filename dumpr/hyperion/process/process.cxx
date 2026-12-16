#include "includes.hxx"

namespace process {

	namespace {

		class unique_handle {
		  public:
			explicit unique_handle(HANDLE value) : value_(value) {
			}

			~unique_handle() {
				if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
			}

			unique_handle(const unique_handle&)			   = delete;
			unique_handle& operator=(const unique_handle&) = delete;

			HANDLE get() const {
				return value_;
			}

		  private:
			HANDLE value_;
		};

		std::runtime_error win_error(const char* operation, DWORD code) {
			return std::runtime_error(std::string(operation) + " failed (windows error " + std::to_string(code) + ")");
		}

		std::string utf8(const wchar_t* text) {
			int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1, nullptr, 0, nullptr, nullptr);
			if (!count) throw win_error("module path conversion", GetLastError());
			std::string result(static_cast<size_t>(count), '\0');
			if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1, result.data(), count, nullptr, nullptr))
				throw win_error("module path conversion", GetLastError());
			result.pop_back();
			return result;
		}

		std::vector<uint8_t> read_headers(HANDLE handle, const uint8_t* base, size_t size) {
			std::vector<uint8_t> bytes(size);
			SIZE_T read = 0;
			if (!ReadProcessMemory(handle, base, bytes.data(), bytes.size(), &read)) throw win_error("read process memory", GetLastError());
			if (read != bytes.size()) throw std::runtime_error("incomplete process memory read");
			return bytes;
		}

	}

	uint32_t find_pid() {
		unique_handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
		if (snapshot.get() == INVALID_HANDLE_VALUE) throw win_error("process snapshot", GetLastError());
		PROCESSENTRY32W entry{};
		entry.dwSize = sizeof(entry);
		std::vector<discovery::candidate> candidates;
		BOOL found = Process32FirstW(snapshot.get(), &entry);
		while (found) {
			candidates.push_back({entry.th32ProcessID, entry.szExeFile});
			found = Process32NextW(snapshot.get(), &entry);
		}
		DWORD error = GetLastError();
		if (error != ERROR_NO_MORE_FILES) throw win_error("process enumeration", error);
		return discovery::choose_pid(candidates);
	}

	module_data read_module(uint32_t pid, const std::wstring& module_name) {
		HANDLE snapshot_handle = INVALID_HANDLE_VALUE;
		for (int attempt = 0; attempt < 4; ++attempt) {
			snapshot_handle = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
			if (snapshot_handle != INVALID_HANDLE_VALUE || GetLastError() != ERROR_BAD_LENGTH) break;
		}
		if (snapshot_handle == INVALID_HANDLE_VALUE) throw win_error("module snapshot", GetLastError());
		unique_handle snapshot(snapshot_handle);
		MODULEENTRY32W entry{};
		entry.dwSize = sizeof(entry);
		BOOL found	 = Module32FirstW(snapshot.get(), &entry);
		while (found && _wcsicmp(entry.szModule, module_name.c_str()) != 0)
			found = Module32NextW(snapshot.get(), &entry);
		if (!found) {
			DWORD error = GetLastError();
			if (error != ERROR_NO_MORE_FILES) throw win_error("module enumeration", error);
			throw std::runtime_error("module not found");
		}
		unique_handle handle(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
		if (!handle.get()) throw win_error("open process", GetLastError());
		auto bytes			  = read_headers(handle.get(), entry.modBaseAddr, std::min<size_t>(entry.modBaseSize, 0x1000));
		const size_t required = image::required_header_size(bytes);
		if (required > std::min<size_t>(entry.modBaseSize, 0x10000)) throw std::runtime_error("pe headers exceed module or size limit");
		if (required > bytes.size()) bytes = read_headers(handle.get(), entry.modBaseAddr, required);
		return {utf8(entry.szExePath), reinterpret_cast<uint64_t>(entry.modBaseAddr), std::move(bytes)};
	}

}

#pragma once

#include "common/win/win.hxx"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <ctime>
#include <string>

namespace moonlight {

	using log_sink_t = void (*)(const char* text, unsigned int size);

	class logger_t {
	  public:
		static constexpr const char* tag = "moonlight";

		log_sink_t& sink() {
			static log_sink_t value = nullptr;
			return value;
		}

		bool& silent() {
			static bool value = false;
			return value;
		}

		BYTE& alpha() {
			static BYTE value = 215;
			return value;
		}

		bool init() {
			std::lock_guard<std::recursive_mutex> lock(mutex_);
			if (output_ != INVALID_HANDLE_VALUE) return true;
			if (!GetConsoleWindow()) owned_console_ = AllocConsole() != FALSE;
			if (!GetConsoleWindow()) return false;
			original_ = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
			output_	  = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CONSOLE_TEXTMODE_BUFFER, nullptr);
			if (output_ == INVALID_HANDLE_VALUE || !SetConsoleActiveScreenBuffer(output_)) {
				shutdown();
				return false;
			}
			DWORD mode = 0;
			if (GetConsoleMode(output_, &mode)) SetConsoleMode(output_, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
			set_title("moonlight");
			make_transparent(alpha());
			center_window();
			return true;
		}

		void shutdown() {
			std::lock_guard<std::recursive_mutex> lock(mutex_);
			if (original_ != INVALID_HANDLE_VALUE) SetConsoleActiveScreenBuffer(original_);
			if (output_ != INVALID_HANDLE_VALUE) CloseHandle(output_);
			if (original_ != INVALID_HANDLE_VALUE) CloseHandle(original_);
			output_	  = INVALID_HANDLE_VALUE;
			original_ = INVALID_HANDLE_VALUE;
			if (owned_console_) FreeConsole();
			owned_console_ = false;
		}

		std::string input() {
			HANDLE handle = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
			if (handle == INVALID_HANDLE_VALUE) return {};
			char buffer[512]{};
			DWORD count	  = 0;
			const bool ok = ReadConsoleA(handle, buffer, sizeof(buffer) - 1, &count, nullptr) != FALSE;
			CloseHandle(handle);
			if (!ok) return {};
			while (count > 0 && (buffer[count - 1] == '\r' || buffer[count - 1] == '\n'))
				--count;
			return std::string(buffer, count);
		}

		void set_title(const std::string& text) {
			SetConsoleTitleA(text.c_str());
		}

		void clear() {
			std::lock_guard<std::recursive_mutex> lock(mutex_);
			if (!silent()) write("\x1b[2J\x1b[H");
		}

		template <typename... Args> void print(const char* format, Args... args) {
			render(false, format, args...);
		}

		void print(const std::string& text) {
			print("%s", text.c_str());
		}

		void print(const std::string& text, int level) {
			if (level == 2)
				warn("%s", text.c_str());
			else
				print("%s", text.c_str());
		}

		template <typename... Args> void warn(const char* format, Args... args) {
			render(true, format, args...);
		}

		void warn(const std::string& text) {
			warn("%s", text.c_str());
		}

	  private:
		std::recursive_mutex mutex_;
		HANDLE output_		= INVALID_HANDLE_VALUE;
		HANDLE original_	= INVALID_HANDLE_VALUE;
		bool owned_console_ = false;

		void write(const std::string& text) {
			if (output_ == INVALID_HANDLE_VALUE || text.empty()) return;
			DWORD written = 0;
			WriteConsoleA(output_, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
		}

		template <typename... Args> void render(bool warning, const char* format, Args... args) {
			if (!format) return;
			std::lock_guard<std::recursive_mutex> lock(mutex_);
			char plain[1024]{};
			std::snprintf(plain, sizeof(plain), format, args...);
			for (char* p = plain; *p; ++p) {
				if (*p >= 'A' && *p <= 'Z') *p = static_cast<char>(*p - 'A' + 'a');
			}
			if (!silent() && output_ != INVALID_HANDLE_VALUE) {
				char timestamp[16]{};
				stamp(timestamp, sizeof(timestamp));
				std::string line = "  \x1b[38;2;70;78;96m[\x1b[0m\x1b[38;2;150;170;205m";
				line += timestamp;
				line += "\x1b[0m\x1b[38;2;70;78;96m]\x1b[0m  ";
				line += gradient(tag, 125, 190, 255, 40, 95, 220);
				line += "  \x1b[38;2;66;74;92m>\x1b[0m  ";
				line += warning ? "\x1b[38;2;255;205;120m" : "\x1b[38;2;226;232;240m";
				line += plain;
				line += "\x1b[0m\r\n";
				write(line);
			}
			if (sink()) sink()(plain, static_cast<unsigned int>(std::strlen(plain)));
		}

		static void stamp(char* out, size_t size) {
			const auto now		   = std::chrono::system_clock::now();
			const std::time_t time = std::chrono::system_clock::to_time_t(now);
			std::tm local{};
			localtime_s(&local, &time);
			std::snprintf(out, size, "%02d:%02d:%02d", local.tm_hour, local.tm_min, local.tm_sec);
		}

		static std::string rgb(int r, int g, int b) {
			return "\x1b[38;2;" + std::to_string(r) + ";" + std::to_string(g) + ";" + std::to_string(b) + "m";
		}

		static std::string gradient(const std::string& text, int r1, int g1, int b1, int r2, int g2, int b2) {
			std::string out;
			out.reserve(text.size() * 24);
			for (size_t i = 0; i < text.size(); ++i) {
				const float t = text.size() <= 1 ? 0.f : static_cast<float>(i) / static_cast<float>(text.size() - 1);
				out += rgb(r1 + static_cast<int>((r2 - r1) * t), g1 + static_cast<int>((g2 - g1) * t), b1 + static_cast<int>((b2 - b1) * t));
				out += text[i];
			}
			out += "\x1b[0m";
			return out;
		}

		static void make_transparent(BYTE value) {
			HWND hwnd = GetConsoleWindow();
			if (!hwnd) return;
			LONG_PTR style = GetWindowLongPtr(hwnd, GWL_EXSTYLE);
			style |= WS_EX_LAYERED;
			style &= ~(WS_EX_CLIENTEDGE | WS_EX_WINDOWEDGE | WS_EX_DLGMODALFRAME);
			style |= WS_EX_TOOLWINDOW;
			SetWindowLongPtr(hwnd, GWL_EXSTYLE, style);
			SetLayeredWindowAttributes(hwnd, 0, value, LWA_ALPHA);
			LONG_PTR window_style = GetWindowLongPtr(hwnd, GWL_STYLE);
			window_style &= ~(WS_VSCROLL | WS_HSCROLL);
			SetWindowLongPtr(hwnd, GWL_STYLE, window_style);
			SetWindowPos(hwnd, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);
		}

		static void center_window() {
			HWND hwnd = GetConsoleWindow();
			if (!hwnd) return;
			RECT rect{};
			if (!GetWindowRect(hwnd, &rect)) return;
			const int x = (GetSystemMetrics(SM_CXSCREEN) - (rect.right - rect.left)) / 2;
			const int y = (GetSystemMetrics(SM_CYSCREEN) - (rect.bottom - rect.top)) / 2;
			SetWindowPos(hwnd, nullptr, x, y, 0, 0, SWP_NOZORDER | SWP_NOSIZE);
		}
	};

	inline logger_t& log() {
		static logger_t instance;
		return instance;
	}

}

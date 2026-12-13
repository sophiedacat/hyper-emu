#pragma once

#include <cstdint>

namespace config {

	inline constexpr bool debug_log		   = false;
	inline constexpr bool observe		   = false;
	inline constexpr bool debug_console	   = false;
	inline constexpr bool rotate_hwid	   = true;
	inline constexpr bool tls_enable	   = true;
	inline constexpr bool mux_write		   = false;
	inline constexpr bool violation_enable = true;
	inline constexpr bool rand_hwid		   = true;
	inline constexpr bool rand_id		   = true;
	inline constexpr bool load_module	   = true;
	inline constexpr bool stealth		   = true;
	inline constexpr bool status_file	   = true;
	inline constexpr bool multi_instance   = true;
	inline constexpr bool iat_clean		   = true;
	inline constexpr bool win_crash_dialog = true;
	inline constexpr bool has_hwid_seed	   = false;
	inline constexpr uint32_t hwid_seed	   = 0;
	inline constexpr wchar_t module_dll[]  = L"module.dll";

}

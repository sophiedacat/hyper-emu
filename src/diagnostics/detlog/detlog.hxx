#pragma once

#include "emu/offsets/offsets.hxx"

#include <cstddef>
#include <cstdint>

namespace detlog {

	enum class det_source : uint8_t {
		unknown	 = 0,
		hyperion = 1,
		luau	 = 2,
		emulator = 3,
	};

	enum class det_kind : uint16_t {
		none			   = 0,
		resolve			   = 1,
		mem_query		   = 2,
		prot_change		   = 3,
		handle_query	   = 4,
		module_enum		   = 5,
		proc_open		   = 6,
		thread_enum		   = 7,
		debug_check		   = 8,
		timing_probe	   = 9,
		hwid_read		   = 10,
		pdata_check		   = 11,
		service_stub	   = 12,
		service_unknown	   = 13,
		patch_applied	   = 14,
		patch_failed	   = 15,
		patch_reverted	   = 16,
		self_seen		   = 17,
		challenge_fail	   = 18,
		callback_miss	   = 19,
		timing_implausible = 20,
		debug_info		   = 21,
		stack_walk		   = 22,
		env_access		   = 23,
		meta_access		   = 24,
		identity_check	   = 25,
		error_leak		   = 26,
	};

	enum class det_verdict : uint8_t {
		observed   = 0,
		suspicious = 1,
		confirmed  = 2,
	};

	struct det_event {
		uint64_t tick;
		uint64_t caller;
		uint64_t a0;
		uint64_t a1;
		uint64_t a2;
		uint64_t a3;
		uint32_t tid;
		uint16_t kind;
		uint8_t source;
		uint8_t verdict;
		uint32_t seq;
		uint32_t pad;
	};

	static_assert(sizeof(det_event) == 64);

	struct det_header {
		uint32_t magic;
		uint32_t version;
		uint32_t capacity;
		uint32_t head;
		uint64_t base;
		uint64_t start;
		uint64_t last;
		uint32_t heat;
		uint32_t drop;
		uint32_t pid;
		uint32_t rate;
	};

	static_assert(sizeof(det_header) == 56);

	inline constexpr size_t section_size = sizeof(det_header) + static_cast<size_t>(offsets::detlog::capacity) * sizeof(det_event);

	bool enabled();
	void det_init();
	void det_close();
	void det_snapshot();

	void det(det_source source, det_kind kind, det_verdict verdict, uintptr_t caller, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3);

	void trace(const char* text);
	void trace_fmt(const char* fmt, ...);
	void fatal(const char* text);
	void fatal_fmt(const char* fmt, ...);

	void set_module_status(const char* status, uint32_t err);
	void write_status(const char* stage, uint32_t code, const char* detail);
	void start_debug_console();
	void stop_debug_console();
	bool extract_json_field(const char* json, size_t len, const char* key, char* out, size_t out_cap);

	struct stats {
		uint32_t total			 = 0;
		uint32_t suspicious		 = 0;
		uint32_t confirmed		 = 0;
		uint32_t self_seen		 = 0;
		uint32_t debug_checks	 = 0;
		uint32_t mem_scans		 = 0;
		uint32_t mod_enums		 = 0;
		uint32_t thread_stack	 = 0;
		uint32_t timing_probes	 = 0;
		uint32_t hwid_reads		 = 0;
		uint32_t svc_events		 = 0;
		uint64_t last_rva		 = 0;
		det_source last_source	 = det_source::unknown;
		det_kind last_kind		 = det_kind::none;
		det_verdict last_verdict = det_verdict::observed;
	};

	uint64_t boot_us();
	uint64_t boot_ms();
	uint32_t det_heat();
	uint32_t det_events();
	uint32_t det_rate_drop();
	void det_stats(stats& out);
	void det_log_state(uintptr_t& handle, uint64_t& bytes, uint32_t& fail, uint32_t& err);

	const char* kind_name(det_kind kind);
	const char* source_name(det_source source);
	const char* verdict_name(det_verdict verdict);

}

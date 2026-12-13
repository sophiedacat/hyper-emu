#pragma once

#include "common/win/win.hxx"

#include <cstdint>

namespace services {

	bool install();
	void remove();
	void coverage(uint32_t& mask, uint32_t& hits);
	void coverage_log(const char* tag);
	void self_test(uint32_t& probe_mask, uint32_t& fails);

	bool hash(const uint8_t* input, size_t len, uint8_t out[32]);

	LONG run_veh_test(uint64_t fault, uint64_t ret_rva, uint8_t* ret_site, uint64_t* stack, CONTEXT* cx);

}

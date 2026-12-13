#pragma once

#include <cstddef>
#include <cstdint>

namespace offsets {

	namespace image {
		inline constexpr uint32_t decrypted_image_size = 0x0A087000;
		inline constexpr uint32_t image_size		   = 0x0A07E000;
		inline constexpr uint32_t image_timestamp	   = 0x328FB7FF;
		inline constexpr uint32_t text_rva			   = 0x00001000;
		inline constexpr uint32_t text_map			   = 0x06807000;
		inline constexpr uint32_t text_vsize		   = 0x06806D2C;
		inline constexpr uint32_t text_pad			   = text_map - text_vsize;
		inline constexpr uint32_t hyperion_timestamp   = 0x9C8F1366;
		inline constexpr uint32_t hyperion_image_size  = 0x01190000;
		inline constexpr uint8_t text_head[32]		   = {0x13, 0x01, 0x66, 0x5C, 0x58, 0x32, 0xB1, 0x74, 0xCC, 0x3A, 0x88, 0xC2, 0xE1, 0xA7, 0x92, 0xB4,
														  0x7E, 0xD7, 0xBD, 0x94, 0x79, 0xE3, 0x19, 0x06, 0x70, 0x61, 0xBF, 0x30, 0xFA, 0x1D, 0x3F, 0xCE};
	}

	namespace entry {
		inline constexpr uint32_t original_entry		 = 0x0A07C004;
		inline constexpr uint32_t restored_entry		 = 0x063C8C70;
		inline constexpr uint32_t profile_restored_entry = 0x063C8C70;
		inline constexpr uint32_t watermark_entry		 = 0x063C8C70;
	}

	namespace unwind {
		inline constexpr uint32_t unwind_rva   = 0x09B66000;
		inline constexpr uint32_t unwind_count = 0x00042508;
		inline constexpr uint32_t unwind_size  = unwind_count * 12;
	}

	namespace payload {
		inline constexpr uint32_t payload_text		= 0x06807000;
		inline constexpr uint32_t profile_pad_bytes = 0x00000200;
		inline constexpr uint32_t payload_size		= image::text_map + 8 + unwind::unwind_size;
		inline constexpr uint64_t payload_count		= static_cast<uint64_t>(unwind::unwind_count);
	}

	namespace tls {
		inline constexpr uint32_t rvas[4] = {0x00753E50, 0x063C8470, 0x063C88C0, 0x00000000};
	}

	namespace lua {
		inline constexpr uint32_t rva			 = 0x01FACF40;
		inline constexpr uint8_t expected[10]	 = {0x40, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8B, 0xDA, 0x48};
		inline constexpr uint8_t replacement[10] = {0xC7, 0x02, 0x07, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xC2, 0xC3};
	}

	namespace png {
		inline constexpr uint32_t rva			= 0x04D67D52;
		inline constexpr uint8_t expected[7]	= {0x44, 0x8B, 0x6D, 0xAF, 0x45, 0x0B, 0xEA};
		inline constexpr uint8_t replacement[7] = {0x41, 0xBD, 0x07, 0x00, 0x00, 0x00, 0x90};
	}

	namespace identity {
		inline constexpr uint32_t rva = 0x034D53F0;
	}

	namespace tray {
		inline constexpr uint32_t spawn				  = 0x007DDA82;
		inline constexpr uint32_t close				  = 0x007A0FB8;
		inline constexpr uint32_t close_target		  = 0x007A10BA;
		inline constexpr uint8_t spawn_expected[6]	  = {0xFF, 0x15, 0x90, 0xB9, 0x02, 0x06};
		inline constexpr uint8_t close_expected[6]	  = {0x0F, 0x84, 0xFC, 0x00, 0x00, 0x00};
		inline constexpr uint8_t close_replacement[6] = {0xE9, 0xFD, 0x00, 0x00, 0x00, 0x90};
	}

	namespace mux {
		inline constexpr uint32_t rva = 0x0897C6D8;
	}

	namespace proxy {
		inline constexpr uint32_t rva = 0x085F3960;
	}

	namespace imports {
		inline constexpr uint32_t device_io_rva = 0x068094E0;
		inline constexpr uint32_t get_proc_rva	= 0x06809CE0;
	}

	namespace scheduler {
		inline constexpr uint32_t raw_taskscheduler		= 0x075A22B8;
		inline constexpr uint32_t job_start				= 0x000000C8;
		inline constexpr uint32_t heartbeat_name		= 0x075A4070;
		inline constexpr uint32_t heartbeat_name_offset = 0x00000018;
	}

	namespace yara {
		inline constexpr uint32_t k_yara	  = 0x0303CC00;
		inline constexpr uint32_t k_yara_in	  = 0x030B9840;
		inline constexpr uint32_t k_yara_free = 0x063EA400;
	}

	namespace packet {
		inline constexpr uint32_t k_pkt = 0x030B97C0;
	}

	namespace json {
		inline constexpr uint32_t k_id_json = 0x049E4F60;
	}

	namespace main {
		inline constexpr uint32_t call_rva	 = 0x007C7E1F;
		inline constexpr uint32_t resume_rva = 0x007C7E24;
		inline constexpr uint32_t init_rva	 = 0x007668B0;
	}

	namespace codecvt {
		inline constexpr uint32_t jne_rva = 0x0079A4BC;
	}

	namespace kill {
		inline constexpr uint32_t rva_1 = 0x053C5B75;
		inline constexpr uint32_t rva_2 = 0x053C48D7;
	}

	namespace challenge {
		inline constexpr uint32_t cap			   = 0xC0;
		inline constexpr uint32_t rsp_cap_offset   = 0x28;
		inline constexpr uint32_t rsp_len_offset   = 0x30;
		inline constexpr uint32_t buf_nonce_offset = 0x20;
		inline constexpr uint32_t buf_tag_offset   = 0x28;
		inline constexpr uint32_t buf_key_offset   = 0x30;
		inline constexpr uint32_t buf_key2_offset  = 0x34;
		inline constexpr uint32_t buf_data_offset  = 0x40;
		inline constexpr uint32_t block_size	   = 0x20;
		inline constexpr uint32_t block_count	   = 4;
		inline constexpr uint32_t hash_offset	   = 0x20;
		inline constexpr uint32_t hash_size		   = 0xA0;
	}

	namespace services {
		inline constexpr uint32_t banner_len	 = 0x13D;
		inline constexpr uint32_t banner_offset	 = 0x20;
		inline constexpr uint8_t fault_prolog[7] = {0xEB, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00};
	}

	namespace violation {
		inline constexpr size_t job_end_delta			  = 8;
		inline constexpr size_t job_script_context		  = 0x1C0;
		inline constexpr size_t job_stride				  = 0x18;
		inline constexpr size_t job_scan				  = 64;
		inline constexpr size_t arbiter_to_datamodel	  = 0x1F0;
		inline constexpr size_t children				  = 0x70;
		inline constexpr size_t script_context_from_child = 0x440;
		inline constexpr size_t require_bypass			  = 0xBC4;
		inline constexpr size_t state_mode				  = 0x15E8;
		inline constexpr size_t lua_state_slots[2]		  = {0x418, 0x708};
		inline constexpr size_t lua_state_global		  = 0x68;
		inline constexpr size_t global_det_flags		  = 0x628;
		inline constexpr uint32_t ping_healthy			  = 0x7;
	}

	namespace peb {
		inline constexpr size_t being_debugged							= 0x02;
		inline constexpr size_t nt_global_flag							= 0xBC;
		inline constexpr size_t ldr										= 0x18;
		inline constexpr size_t ldr_in_memory_order_module_list			= 0x10;
		inline constexpr size_t ldr_entry_in_memory_order_links			= 0x10;
		inline constexpr size_t ldr_entry_in_initialization_order_links = 0x20;
		inline constexpr size_t ldr_entry_dll_base						= 0x30;
		inline constexpr size_t ldr_entry_entry_point					= 0x38;
		inline constexpr size_t ldr_entry_size_of_image					= 0x40;
		inline constexpr size_t stack_base								= 0x08;
		inline constexpr size_t peb_address								= 0x60;
	}

	namespace detlog {
		inline constexpr uint32_t magic	   = 0x31544544;
		inline constexpr uint32_t version  = 3;
		inline constexpr uint32_t capacity = 65536;
	}

}

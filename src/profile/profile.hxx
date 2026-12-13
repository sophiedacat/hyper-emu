#pragma once

#include <cstddef>
#include <cstdint>

namespace profile {

inline constexpr const char* client_version = "70bb79661b974de9";
inline constexpr const char* client_build = "0.750.0.7502041";
inline constexpr const char* source_sha256 = "9d35014da8e7e1af27f2bb69234521a2ee39675f94fc6690a7cf6636b48954ef";
inline constexpr const char* trap_payload_sha256 = "9d35014da8e7e1af27f2bb69234521a2ee39675f94fc6690a7cf6636b48954ef";
inline constexpr const char* payload_restore_sha256 = "05e7760aec06290f49d10c27b78c12747ad5ea69b0b94bddfe574c864893164a";
inline constexpr const char* payload_archive = "payload.7z";

inline constexpr bool protected_services_verified = false;
inline constexpr bool service_success_values_verified = false;
inline constexpr bool tls_callback_order_verified = false;
inline constexpr bool challenge_constants_verified = false;
inline constexpr bool original_host_headers_verified = false;
inline constexpr bool runtime_verified = false;

enum class service : uint8_t {
    acknowledge_1,
    acknowledge_2,
    acknowledge_3,
    acknowledge_4,
    acknowledge_5,
    acknowledge_6,
    acknowledge_7,
    timing_1,
    notice_1,
    challenge_1,
    callbacks_1,
    callbacks_2,
    callbacks_3,
    callbacks_4,
    callbacks_5,
    callbacks_6,
    records_1,
    records_2,
};

struct import {
    const char* module;
    const char* symbol;
    uint32_t slot_rva;
};

struct rule {
    int32_t fault;
    uint32_t ret_rva;
    uint32_t rcx_match;
    bool rcx_required;
    service service_id;
    uint32_t ok_rax;
};

inline constexpr size_t import_count = 860;
inline constexpr size_t rule_count = 18;

extern const import imports[import_count];
extern const rule rules[rule_count];
extern const uint8_t challenge[128];

size_t import_modules();
const char* service_name(service s);

}

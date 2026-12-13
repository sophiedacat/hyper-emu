#include "config/config.hxx"
#include "detlog/detlog.hxx"
#include "hooks/hooks.hxx"
#include "hwid/hwid.hxx"
#include "image/image.hxx"
#include "init/init.hxx"
#include "offsets/offsets.hxx"
#include "probes/probes.hxx"
#include "profile/profile.hxx"
#include "services/services.hxx"
#include "state/state.hxx"
#include "util/util.hxx"
#include "violation/violation.hxx"
#include "win/win.hxx"
#include "zstd/zstd.hxx"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

#define check(cond)                                                                                                    \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            std::printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);                                              \
            ++g_fail;                                                                                                  \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

void test_config() {
    check(config::module_dll[0] != L'\0');
    check(offsets::image::text_rva == 0x00001000);
    check(offsets::entry::original_entry != 0);
    check(offsets::payload::payload_size == offsets::image::text_map + 8 + offsets::unwind::unwind_size);
    check(profile::client_build != nullptr && profile::client_build[0] != '\0');
    check(profile::import_count > 0);
    check(profile::rule_count > 0);

    const char json[] = "{\"UserId\":\"987654321\",\"Username\":\"TestPlayer\",\"DisplayName\":\"Test Display\"}";
    char jbuf[64]{};
    check(detlog::extract_json_field(json, sizeof(json) - 1, "Username", jbuf, sizeof(jbuf)));
    check(std::strcmp(jbuf, "TestPlayer") == 0);
    check(detlog::extract_json_field(json, sizeof(json) - 1, "UserId", jbuf, sizeof(jbuf)));
    check(std::strcmp(jbuf, "987654321") == 0);

    state::add_hidden_name(L"C:\\Mods\\extra.dll");
    check(probes::is_self_module_name_w(L"extra.dll"));
    check(probes::is_self_module_name_a("C:\\Any\\EXTRA.DLL"));
    ++g_pass;
}

void test_util() {
    uint32_t s = 0x12345678u;
    check(util::xors(s) == 0x87985AA5u);
    check(util::xors(s) == 0x155B24A3u);
    check(util::xors(s) == 0x4820F4C4u);

    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x20000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(mem != nullptr);
    uint8_t src[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    check(util::wr(mem + 123, src, sizeof(src), PAGE_READONLY));
    check(std::memcmp(mem + 123, src, sizeof(src)) == 0);
    check(util::wr_zero(mem + 123, 8, PAGE_READONLY));
    for (int i = 0; i < 8; ++i)
        check(mem[123 + i] == 0);
    check(util::jmp_rel(mem + 0x1000, mem + 0x10000, PAGE_EXECUTE_READ));
    check(mem[0x1000] == 0xE9);
    check(util::cfg(mem));
    VirtualFree(mem, 0, MEM_RELEASE);

    auto joined = util::path(L"C:\\Games\\Roblox", 15, L"module.dll", 10);
    check(wcscmp(joined.data(), L"C:\\Games\\Roblox\\module.dll") == 0);
    ++g_pass;
}

void test_hwid() {
    const uint8_t tag[] = "emu-4080-hwid-v1";
    const uint8_t a[] = "guid-a";
    const uint8_t b[] = "guid-b";
    uint32_t s1 = hwid::derive_seed(tag, sizeof(tag) - 1, a, sizeof(a) - 1);
    uint32_t s2 = hwid::derive_seed(tag, sizeof(tag) - 1, a, sizeof(a) - 1);
    uint32_t s3 = hwid::derive_seed(tag, sizeof(tag) - 1, b, sizeof(b) - 1);
    check(s1 != 0 && s1 == s2 && s1 != s3);
    ++g_pass;
}

void test_hooks() {
    const char* k1 = "PostLoginUserID";
    const char* k2 = "browserTrackerId";
    hooks::sv sv1{reinterpret_cast<const uint8_t*>(k1), 15};
    hooks::sv sv2{reinterpret_cast<const uint8_t*>(k2), 16};
    hooks::sv sv_ord{reinterpret_cast<const uint8_t*>(uintptr_t(42)), 15};
    check(hooks::id_kind(&sv1) == 2);
    check(hooks::id_kind(&sv2) == 1);
    check(hooks::id_kind(&sv_ord) == 0);

    const char* val = "123456-abcdef";
    auto out = hooks::spoof_value(1, 0x12345678u, reinterpret_cast<const uint8_t*>(val), std::strlen(val));
    check(out.size() == std::strlen(val));
    check(out[6] == '-');

    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(mem != nullptr);
    uint8_t expect[16]{};
    uint8_t desire[16]{};
    for (int i = 0; i < 16; ++i) {
        expect[i] = static_cast<uint8_t>(i + 1);
        desire[i] = static_cast<uint8_t>(0xA0 + i);
    }
    std::memcpy(mem, expect, 16);
    check(hooks::cas128_test(mem, expect, desire));
    check(std::memcmp(mem, desire, 16) == 0);
    VirtualFree(mem, 0, MEM_RELEASE);
    ++g_pass;
}

void test_probes() {
    check(probes::wrapper_for("VirtualQuery") != 0);
    check(probes::wrapper_for("NtQueryInformationProcess") != 0);
    check(probes::wrapper_for("Module32FirstW") != 0);
    check(probes::wrapper_for("Module32NextW") != 0);
    check(probes::wrapper_for("GetModuleHandleExA") != 0);
    check(probes::wrapper_for("K32EnumProcessModulesEx") != 0);
    check(probes::wrapper_for("NtQueryInformationThread") != 0);
    check(probes::wrapper_for("RtlCaptureStackBackTrace") != 0);
    check(probes::wrapper_for("NtOpenSection") != 0);
    check(probes::wrapper_for("RtlPcToFileHeader") != 0);
    check(probes::wrapper_for("CreateEventA") != 0);
    check(probes::wrapper_for("CreateMutexA") != 0);
    check(probes::wrapper_for("CreateMutexW") != 0);
    check(probes::wrapper_for("CreateMutexExW") != 0);
    check(probes::wrapper_for("CreateEventExW") != 0);
    check(probes::wrapper_for("CreateFileMappingW") != 0);
    check(probes::wrapper_for("OpenEventA") != 0);
    check(probes::wrapper_for("Process32FirstW") != 0);
    check(probes::wrapper_for("Process32NextW") != 0);
    check(probes::wrapper_for("FindWindowW") != 0);
    check(probes::wrapper_for("FindWindowExW") != 0);
    check(probes::wrapper_for("QueryUnbiasedInterruptTime") != 0);
    check(probes::wrapper_for("GetSystemTimePreciseAsFileTime") != 0);
    check(probes::wrapper_for("GetSystemTimeAsFileTime") != 0);
    check(probes::wrapper_for("GetThreadContext") != 0);
    check(probes::wrapper_for("VirtualQueryEx") != 0);
    check(probes::wrapper_for("LdrGetDllHandle") != 0);
    check(probes::wrapper_for("LdrGetProcedureAddress") != 0);
    check(probes::wrapper_for("GetModuleFileNameW") != 0);
    check(probes::wrapper_for("GetMappedFileNameW") != 0);
    check(probes::wrapper_for("GetModuleInformation") != 0);
    check(probes::wrapper_for("Thread32First") != 0);
    check(probes::wrapper_for("NtGetNextThread") != 0);
    check(probes::wrapper_for("SymGetModuleBase64") != 0);
    check(probes::wrapper_for("ZwQueryInformationProcess") != 0);
    check(probes::wrapper_for("RegQueryValueExA") != 0);
    check(probes::wrapper_for("RegQueryValueExW") != 0);
    check(probes::wrapper_for("NonExistent") == 0);

    check(probes::smooth_timing_step(1000, 1016, 1000, 2000, 16) == 1016);
    check(probes::smooth_timing_step(1016, 10000, 1016, 2000, 16) == 1032);
    check(probes::smooth_timing_step(1000, 990, 1000, 2000, 16) == 1000);
    check(reinterpret_cast<uintptr_t>(image::proc_name_for_symbol("#412")) == 412);
    check(std::strcmp(image::proc_name_for_symbol("VirtualQuery"), "VirtualQuery") == 0);

    state::clear_hidden_regions();
    state::set_hidden_module(0x10000000ULL, 0x20000);
    state::set_hidden_module(0x20000000ULL, 0x30000);
    state::set_id_tramp(0x30000000ULL, 0x1000);
    check(state::is_hidden_addr(0x10001234ULL));
    check(state::is_hidden_addr(0x20020000ULL));
    check(state::is_hidden_addr(0x30000100ULL));
    check(!state::is_hidden_addr(0x40000000ULL));
    check(state::is_hidden_base(0x10000000ULL));
    check(state::is_hidden_base(0x20000000ULL));
    check(!state::is_hidden_base(0x10001234ULL));

    check(probes::is_self_module_name_a("C:\\Games\\MODULE.DLL"));
    check(probes::is_self_module_name_w(L"module.dll"));
    check(!probes::is_self_module_name_a("kernel32.dll"));
    ++g_pass;
}

void test_services() {
    BCRYPT_ALG_HANDLE alg = nullptr;
    check(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0);
    uint32_t obj_len = 0;
    ULONG got = 0;
    check(BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &got, 0) >= 0);
    state::set_hash(alg, obj_len);
    state::set_t0(100);
    state::set_t1(200);

    auto* img_mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, offsets::image::text_map + 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(img_mem != nullptr);
    uint64_t stack_buf[32]{};

    {
        const profile::rule* found = nullptr;
        for (const auto& rule : profile::rules)
            if (rule.service_id == profile::service::callbacks_1) { found = &rule; break; }
        check(found != nullptr);
        const auto& r = *found;
        uint8_t args[0x40]{};
        CONTEXT cx{};
        cx.Rcx = reinterpret_cast<uintptr_t>(args);
        cx.Rdx = 0x18;
        LONG res = services::run_veh_test(static_cast<uint64_t>(static_cast<int64_t>(r.fault)), r.ret_rva, img_mem + r.ret_rva, stack_buf, &cx);
        check(res == EXCEPTION_CONTINUE_EXECUTION);
        check(cx.Rax == r.ok_rax);
        check(*reinterpret_cast<uint32_t*>(args) == 2);
    }

    {
        const profile::rule* found = nullptr;
        for (const auto& rule : profile::rules)
            if (rule.service_id == profile::service::challenge_1) { found = &rule; break; }
        check(found != nullptr);
        const auto& r = *found;
        uint8_t args[0x100]{};
        uint32_t len_out = 0;
        stack_buf[offsets::challenge::rsp_cap_offset / 8] = offsets::challenge::cap;
        stack_buf[offsets::challenge::rsp_len_offset / 8] = reinterpret_cast<uintptr_t>(&len_out);
        CONTEXT cx{};
        cx.Rcx = r.rcx_match;
        cx.R9 = reinterpret_cast<uintptr_t>(args);
        LONG res = services::run_veh_test(static_cast<uint64_t>(static_cast<int64_t>(r.fault)), r.ret_rva, img_mem + r.ret_rva, stack_buf, &cx);
        check(res == EXCEPTION_CONTINUE_EXECUTION);
        check(len_out == offsets::challenge::cap);
        uint8_t digest[32]{};
        check(services::hash(args + offsets::challenge::hash_offset, offsets::challenge::hash_size, digest));
        check(std::memcmp(args, digest, 32) == 0);
    }

    VirtualFree(img_mem, 0, MEM_RELEASE);
    ++g_pass;
}

void test_violation() {
    auto* base = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x9400000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    check(base != nullptr);
    uintptr_t b = reinterpret_cast<uintptr_t>(base);
    uintptr_t sched = b + 0x10000;
    uintptr_t job = b + 0x20000;
    uintptr_t ctx = b + 0x30000;
    uintptr_t slots = b + 0x70000;
    *reinterpret_cast<uint64_t*>(b + offsets::scheduler::raw_taskscheduler) = sched;
    *reinterpret_cast<uint64_t*>(sched + offsets::scheduler::job_start) = slots;
    *reinterpret_cast<uint64_t*>(sched + offsets::scheduler::job_start + 8) = slots + 8;
    *reinterpret_cast<uint64_t*>(slots) = job;
    *reinterpret_cast<uint64_t*>(job + offsets::violation::job_script_context) = ctx;
    *reinterpret_cast<uint8_t*>(ctx + offsets::violation::require_bypass) = 1;
    *reinterpret_cast<uint32_t*>(ctx + offsets::violation::state_mode) = 5;

    uintptr_t found = 0;
    check(violation::from_heartbeat_job(b, found) && found == ctx);
    VirtualFree(base, 0, MEM_RELEASE);

    violation::snapshot_data vs{};
    violation::snapshot(vs);
    check(!vs.ctx_found);

    detlog::det(detlog::det_source::hyperion, detlog::det_kind::debug_check, detlog::det_verdict::suspicious, 0x1234, 0, 0, 0, 0);
    detlog::stats ds{};
    detlog::det_stats(ds);
    check(ds.total >= 1 && ds.suspicious >= 1 && ds.debug_checks >= 1);
    check(ds.last_kind == detlog::det_kind::debug_check && ds.last_verdict == detlog::det_verdict::suspicious);
    ++g_pass;
}

void test_init_scan() {
    uint64_t arr[8] = {1, 0xAABB, 3, 0xAABB, 5, 6, 7, 8};
    uint64_t cur = reinterpret_cast<uintptr_t>(arr);
    uint32_t hits = init::scan(cur, cur + sizeof(arr), 0xAABB, 0xCCDD);
    check(hits == 2 && arr[1] == 0xCCDD && arr[3] == 0xCCDD);
    ++g_pass;
}

void test_zstd_payload() {
    HANDLE f = CreateFileW(L"assets\\payload.zst", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(f != INVALID_HANDLE_VALUE);
    LARGE_INTEGER sz{};
    check(GetFileSizeEx(f, &sz) && sz.QuadPart > 0);
    std::vector<uint8_t> comp(static_cast<size_t>(sz.QuadPart));
    DWORD got = 0;
    check(ReadFile(f, comp.data(), static_cast<DWORD>(comp.size()), &got, nullptr) && got == comp.size());
    CloseHandle(f);

    std::vector<uint8_t> decomp;
    check(zstd::decompress(comp.data(), comp.size(), decomp, offsets::payload::payload_size));
    check(decomp.size() == offsets::payload::payload_size);

    uint8_t digest[32]{};
    check(services::hash(decomp.data(), decomp.size(), digest));
    char hex[65]{};
    for (int i = 0; i < 32; ++i)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    check(std::strcmp(hex, profile::payload_restore_sha256) == 0);
    ++g_pass;
}

}

int main() {
    test_config();
    test_util();
    test_hwid();
    test_hooks();
    test_probes();
    test_services();
    test_violation();
    test_init_scan();
    test_zstd_payload();
    std::printf("C++ tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

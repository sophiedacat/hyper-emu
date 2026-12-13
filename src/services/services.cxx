#include "services.hxx"
#include "detlog/detlog.hxx"
#include "offsets/offsets.hxx"
#include "profile/profile.hxx"
#include "state/state.hxx"

#include <algorithm>
#include <atomic>
#include <cstring>

namespace services {

namespace {

std::atomic<uint32_t> g_cov_mask{0};
std::atomic<uint32_t> g_cov_hits{0};
std::atomic<uint64_t> g_first_us[profile::rule_count]{};
std::atomic<uint32_t> g_reported{0};

std::atomic<uint32_t> g_probe_mask{0};
std::atomic<uint64_t> g_probe_lo{0};
std::atomic<uint64_t> g_probe_hi{0};
std::atomic<uint32_t> g_probe_ok{0};


constexpr char banner[] = "Copyright (c) Roblox Corporation. Hyperion anti-tamper technology and "
                          "the Roblox client are protected under 17 U.S.C. Section 1201. "
                          "Development, distribution, or use of circumvention tools constitutes "
                          "willful infringement, including violation of terms of use (User Terms, "
                          "Section 6.a; see also 17 U.S.C. Section 106).";
static_assert(sizeof(banner) - 1 == offsets::services::banner_len);

struct probe_frame {
    uint64_t rcx;
    uint64_t rdx;
    uint64_t r8;
    uint64_t r9;
    uint64_t rsp;
    uint64_t target;
};

extern "C" {
void emu_probe_dispatch(const probe_frame* frame);
void emu_probe_trampoline();
}

uint64_t read_u64(uint64_t at) {
    uint64_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void*>(at), 8);
    return v;
}

uint32_t read_u32(uint64_t at) {
    uint32_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void*>(at), 4);
    return v;
}

void write_u64(uint64_t at, uint64_t v) {
    std::memcpy(reinterpret_cast<void*>(at), &v, 8);
}

void write_u32(uint64_t at, uint32_t v) {
    std::memcpy(reinterpret_cast<void*>(at), &v, 4);
}

__declspec(noinline) size_t WINAPI cb_a() {
    return 0;
}
__declspec(noinline) size_t WINAPI cb_b() {
    return 0;
}

bool handle_challenge(CONTEXT* cx) {
    if (!cx || cx->R9 == 0) return false;
    uint32_t cap = read_u32(cx->Rsp + offsets::challenge::rsp_cap_offset);
    uint64_t len_slot = read_u64(cx->Rsp + offsets::challenge::rsp_len_offset);
    if (len_slot == 0 || cap < offsets::challenge::cap) return false;

    uint64_t rnd = 0;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&rnd), 8, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        return false;
    }
    uint64_t nonce = (rnd != 0) ? rnd : 1;
    uint64_t tag = 0x00000C3823000000ULL | (GetTickCount64() & 0x00FFFFFFULL);
    uint32_t key = static_cast<uint32_t>(nonce);
    uint8_t kb[4]{};
    std::memcpy(kb, &key, 4);

    uint8_t buf[offsets::challenge::cap]{};
    write_u64(reinterpret_cast<uintptr_t>(buf) + offsets::challenge::buf_nonce_offset, nonce);
    write_u64(reinterpret_cast<uintptr_t>(buf) + offsets::challenge::buf_tag_offset, nonce ^ tag);
    write_u32(reinterpret_cast<uintptr_t>(buf) + offsets::challenge::buf_key_offset, key ^ 1);
    write_u32(reinterpret_cast<uintptr_t>(buf) + offsets::challenge::buf_key2_offset, key);
    for (size_t block = 0; block < offsets::challenge::block_count; ++block) {
        for (size_t i = 0; i < offsets::challenge::block_size; ++i) {
            buf[offsets::challenge::buf_data_offset + block * offsets::challenge::block_size + i] = profile::challenge[block * offsets::challenge::block_size + i] ^ kb[block];
        }
    }
    uint8_t digest[32]{};
    if (!hash(buf + offsets::challenge::hash_offset, offsets::challenge::hash_size, digest)) return false;
    std::memcpy(buf, digest, 32);
    std::memcpy(reinterpret_cast<void*>(cx->R9), buf, sizeof(buf));
    write_u32(len_slot, offsets::challenge::cap);
    return true;
}

void handle_timing(CONTEXT* cx) {
    if (!cx || cx->Rcx == 0) return;
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);

    uint64_t last = static_cast<uint64_t>(now.QuadPart);
    uint64_t first = static_cast<uint64_t>(state::t0());
    uint64_t mid = static_cast<uint64_t>(state::t1());
    if (first == 0 || first > last) first = last;
    if (mid == 0 || mid < first || mid > last) mid = first + (last - first) * 3 / 4;

    uint64_t ds[8]{};
    ds[0] = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    ds[1] = first;
    ds[2] = first;
    ds[3] = mid;
    ds[4] = mid;
    ds[5] = last;
    uint64_t span = last - first;
    ds[6] = std::max<uint64_t>((mid - first) / 10, 1);
    ds[7] = std::max<uint64_t>(span * 45 / 100, 1);
    std::memcpy(reinterpret_cast<void*>(cx->Rcx), ds, sizeof(ds));
}

bool handle_callbacks(CONTEXT* cx) {
    if (!cx || cx->Rcx == 0 || cx->Rdx < 0x18) return false;
    write_u32(cx->Rcx, 2);
    write_u64(cx->Rcx + 0x08, reinterpret_cast<uintptr_t>(&cb_a));
    write_u64(cx->Rcx + 0x10, reinterpret_cast<uintptr_t>(&cb_b));
    return true;
}

bool handle_banner(CONTEXT* cx) {
    if (!cx || cx->Rcx == 0) return false;
    std::memcpy(reinterpret_cast<void*>(cx->Rcx + offsets::services::banner_offset), banner, offsets::services::banner_len);
    return true;
}

bool handle_records(CONTEXT* cx) {
    if (!cx || cx->Rdx == 0 || cx->R8 != 0x120) return false;
    uint64_t len_slot = read_u64(cx->Rsp + offsets::challenge::rsp_len_offset);
    if (len_slot == 0) return false;
    write_u32(len_slot, 0);
    return true;
}

bool dispatch_svc(CONTEXT* cx, profile::service s) {
    switch (s) {
    case profile::service::timing_1:
        handle_timing(cx);
        return true;
    case profile::service::notice_1:
        return handle_banner(cx);
    case profile::service::challenge_1:
        return handle_challenge(cx);
    case profile::service::callbacks_1:
    case profile::service::callbacks_2:
    case profile::service::callbacks_3:
    case profile::service::callbacks_4:
    case profile::service::callbacks_5:
    case profile::service::callbacks_6:
        return handle_callbacks(cx);
    case profile::service::records_1:
    case profile::service::records_2:
        return handle_records(cx);
    default:
        return true;
    }
}

bool needs_report(profile::service s, detlog::det_kind& out) {
    if (s == profile::service::challenge_1) {
        out = detlog::det_kind::challenge_fail;
        return true;
    }
    switch (s) {
    case profile::service::callbacks_1:
    case profile::service::callbacks_2:
    case profile::service::callbacks_3:
    case profile::service::callbacks_4:
    case profile::service::callbacks_5:
    case profile::service::callbacks_6:
        out = detlog::det_kind::callback_miss;
        return true;
    default:
        return false;
    }
}

LONG CALLBACK veh_filter(EXCEPTION_POINTERS* pointers) {
    if (!pointers || !pointers->ExceptionRecord || !pointers->ContextRecord) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const EXCEPTION_RECORD* rec = pointers->ExceptionRecord;
    CONTEXT* cx = pointers->ContextRecord;
    if ((rec->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION || rec->ExceptionCode == EXCEPTION_PRIV_INSTRUCTION) &&
        cx->Rip != 0) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cx->Rip), &mbi, sizeof(mbi)) == sizeof(mbi) &&
            mbi.State == MEM_COMMIT && mbi.Protect != PAGE_NOACCESS) {
            const auto* ip = reinterpret_cast<const uint8_t*>(cx->Rip);
            if (ip[0] == 0x0F && ip[1] == 0x01 && (ip[2] == 0xC1 || ip[2] == 0xD9)) {
                cx->Rax = 0;
                cx->Rip += 3;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (rec->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    uint64_t fault = reinterpret_cast<uintptr_t>(rec->ExceptionAddress);
    if (static_cast<int64_t>(fault) < -0x1000) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    uint64_t ret = read_u64(cx->Rsp);
    uint64_t base = reinterpret_cast<uintptr_t>(state::base());
    uint64_t lo = base + offsets::image::text_rva;
    uint64_t hi = base + offsets::image::text_map;
    if (ret < lo || ret + sizeof(offsets::services::fault_prolog) > hi) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (std::memcmp(reinterpret_cast<const void*>(ret), offsets::services::fault_prolog, sizeof(offsets::services::fault_prolog)) != 0) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    uint64_t ret_rva = ret - base;
    uint64_t plo = g_probe_lo.load(std::memory_order_acquire);
    uint64_t phi = g_probe_hi.load(std::memory_order_acquire);
    bool probing = (plo != 0 && cx->Rsp >= plo && cx->Rsp < phi);

    for (size_t i = 0; i < profile::rule_count; ++i) {
        const auto& rule = profile::rules[i];
        uint64_t fkey = static_cast<uint64_t>(static_cast<int64_t>(rule.fault));
        if (fault != fkey || ret_rva != rule.ret_rva) continue;
        if (rule.rcx_required && cx->Rcx != rule.rcx_match) continue;

        if (probing) {
            g_probe_mask.fetch_or(1u << i, std::memory_order_acq_rel);
        } else {
            g_cov_mask.fetch_or(1u << i, std::memory_order_acq_rel);
            g_cov_hits.fetch_add(1, std::memory_order_acq_rel);
            uint64_t zero = 0;
            uint64_t us = std::max<uint64_t>(detlog::boot_us(), 1);
            g_first_us[i].compare_exchange_strong(zero, us, std::memory_order_acq_rel, std::memory_order_relaxed);
        }

        bool ok = dispatch_svc(cx, rule.service_id);
        if (probing) {
            g_probe_ok.store(ok ? 1u : 0u, std::memory_order_release);
        }
        detlog::det(detlog::det_source::hyperion, detlog::det_kind::service_stub, detlog::det_verdict::observed,
                    static_cast<uintptr_t>(base + ret_rva), fkey, rule.ret_rva, cx->Rcx, ok ? 1 : 0);
        if (!ok) {
            detlog::det_kind k{};
            if (needs_report(rule.service_id, k)) {
                detlog::det(detlog::det_source::emulator, k, detlog::det_verdict::suspicious,
                            static_cast<uintptr_t>(base + ret_rva), fkey, rule.ret_rva, 0, 0);
            }
        }
        cx->Rax = ok ? rule.ok_rax : 1;
        cx->Rip = read_u64(cx->Rsp);
        cx->Rsp += 8;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    int64_t sfault = static_cast<int64_t>(fault);
    if (sfault >= -64 && sfault <= -1) {
        detlog::det(detlog::det_source::hyperion, detlog::det_kind::service_unknown, detlog::det_verdict::suspicious,
                    static_cast<uintptr_t>(base + ret_rva), fault, ret_rva, 0, 0);
        cx->Rax = 0;
        cx->Rip = read_u64(cx->Rsp);
        cx->Rsp += 8;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

enum class expect {
    ack,
    callbacks,
    banner,
    challenge,
    timing,
    records
};

bool probe_verified(expect exp, const uint8_t* args, const uint32_t* len_slot) {
    switch (exp) {
    case expect::ack:
        return true;
    case expect::callbacks:
        return read_u32(reinterpret_cast<uintptr_t>(args)) == 2 && read_u64(reinterpret_cast<uintptr_t>(args) + 8) != 0;
    case expect::banner:
        return std::memcmp(args + offsets::services::banner_offset, "Copyright", 9) == 0;
    case expect::challenge:
        if (*len_slot != offsets::challenge::cap) return false;
        for (size_t i = 0; i < 32; ++i) {
            if (args[i] != 0) return true;
        }
        return false;
    case expect::timing: {
        const auto* ds = reinterpret_cast<const uint64_t*>(args);
        return ds[0] != 0 && ds[1] == ds[2] && ds[3] == ds[4] && ds[1] <= ds[3] && ds[3] <= ds[5];
    }
    case expect::records:
        return *len_slot == 0;
    }
    return false;
}

}

bool hash(const uint8_t* input, size_t len, uint8_t out[32]) {
    void* alg = state::hash();
    uint32_t obj_len = state::hash_obj();
    if (!alg || obj_len == 0 || obj_len > 1024) return false;

    uint8_t object[1024]{};
    BCRYPT_HASH_HANDLE handle = nullptr;
    NTSTATUS st = BCryptCreateHash(alg, &handle, object, obj_len, nullptr, 0, 0);
    if (st >= 0) st = BCryptHashData(handle, const_cast<PUCHAR>(input), static_cast<ULONG>(len), 0);
    if (st >= 0) st = BCryptFinishHash(handle, out, 32, 0);
    if (handle) BCryptDestroyHash(handle);
    return st >= 0;
}

bool install() {
    if (profile::rule_count > 32) return false;
    if (state::veh()) return true;
    void* handle = AddVectoredExceptionHandler(1, veh_filter);
    if (!handle) return false;
    state::set_veh(handle);
    return true;
}

void remove() {
    void* handle = state::veh();
    if (handle) {
        RemoveVectoredExceptionHandler(handle);
        state::set_veh(nullptr);
    }
}

void coverage(uint32_t& mask, uint32_t& hits) {
    mask = g_cov_mask.load(std::memory_order_acquire);
    hits = g_cov_hits.load(std::memory_order_acquire);
}

void coverage_log(const char* tag) {
    if (!detlog::enabled()) return;
    uint32_t mask = 0, hits = 0;
    coverage(mask, hits);
    uint32_t probe = g_probe_mask.load(std::memory_order_acquire);
    int seen = __popcnt(mask);
    int probed = __popcnt(probe);
    detlog::trace_fmt("%s: svc client=%d/%zu hits=%u mask=0x%08x", tag, seen, profile::rule_count, hits, mask);
    detlog::trace_fmt("%s: svc self=%d/%zu mask=0x%08x", tag, probed, profile::rule_count, probe);
    uint32_t prev = g_reported.exchange(mask, std::memory_order_acq_rel);
    uint32_t fresh = mask & ~prev;
    for (size_t i = 0; i < profile::rule_count; ++i) {
        if (fresh & (1u << i)) {
            detlog::trace_fmt("%s: svc new %zu %s at=%llums", tag, i, profile::service_name(profile::rules[i].service_id),
                              static_cast<unsigned long long>(g_first_us[i].load(std::memory_order_acquire) / 1000));
        }
    }
    if (std::strcmp(tag, "boot") == 0) {
        for (size_t i = 0; i < profile::rule_count; ++i) {
            if ((mask & (1u << i)) == 0) {
                detlog::trace_fmt("%s: svc idle %zu %s fault=%d ret=0x%08X", tag, i,
                                  profile::service_name(profile::rules[i].service_id), profile::rules[i].fault,
                                  profile::rules[i].ret_rva);
            }
        }
    }
}

void self_test(uint32_t& probe_mask, uint32_t& fails) {
    constexpr size_t probe_frame_size = 0x200;
    constexpr size_t probe_args = 0x1000;
    constexpr size_t probe_len = 0x1800;
    constexpr size_t probe_size = 0x2000;

    uint64_t base = reinterpret_cast<uintptr_t>(state::base());
    if (base == 0) {
        probe_mask = 0;
        fails = 0;
        return;
    }
    auto* region = static_cast<uint8_t*>(VirtualAlloc(nullptr, probe_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!region) {
        probe_mask = 0;
        fails = 0;
        return;
    }

    uint8_t* frame = region;
    uint8_t* args = region + probe_args;
    auto* len_slot = reinterpret_cast<uint32_t*>(region + probe_len);
    fails = 0;

    for (size_t i = 0; i < profile::rule_count; ++i) {
        const auto& rule = profile::rules[i];
        uint64_t ret = base + rule.ret_rva;
        const auto* tail = reinterpret_cast<const uint8_t*>(ret + 7);
        if (tail[0] != 0x48 || tail[1] != 0x83 || tail[2] != 0xC4 || tail[4] != 0xC3) {
            ++fails;
            continue;
        }
        size_t epilogue = tail[3];
        std::memset(frame, 0, probe_frame_size);
        std::memset(args, 0, 0x400);
        *len_slot = 0xFFFFFFFFu;
        write_u64(reinterpret_cast<uintptr_t>(frame), ret);
        write_u64(reinterpret_cast<uintptr_t>(frame + 8 + epilogue),
                  reinterpret_cast<uintptr_t>(&emu_probe_trampoline));

        probe_frame cx{};
        cx.rcx = rule.rcx_match;
        cx.rsp = reinterpret_cast<uintptr_t>(frame);
        cx.target = static_cast<uint64_t>(static_cast<int64_t>(rule.fault));
        expect exp = expect::ack;

        switch (rule.service_id) {
        case profile::service::callbacks_1:
        case profile::service::callbacks_2:
        case profile::service::callbacks_3:
        case profile::service::callbacks_4:
        case profile::service::callbacks_5:
        case profile::service::callbacks_6:
            cx.rcx = reinterpret_cast<uintptr_t>(args);
            cx.rdx = 0x18;
            exp = expect::callbacks;
            break;
        case profile::service::notice_1:
            cx.rcx = reinterpret_cast<uintptr_t>(args);
            exp = expect::banner;
            break;
        case profile::service::challenge_1:
            cx.r9 = reinterpret_cast<uintptr_t>(args);
            write_u32(reinterpret_cast<uintptr_t>(frame + offsets::challenge::rsp_cap_offset), offsets::challenge::cap);
            write_u64(reinterpret_cast<uintptr_t>(frame + offsets::challenge::rsp_len_offset), reinterpret_cast<uintptr_t>(len_slot));
            exp = expect::challenge;
            break;
        case profile::service::timing_1:
            cx.rcx = reinterpret_cast<uintptr_t>(args);
            exp = expect::timing;
            break;
        case profile::service::records_1:
        case profile::service::records_2:
            cx.rdx = 0x40;
            cx.r8 = 0x120;
            write_u64(reinterpret_cast<uintptr_t>(frame + offsets::challenge::rsp_len_offset), reinterpret_cast<uintptr_t>(len_slot));
            exp = expect::records;
            break;
        default:
            break;
        }

        g_probe_lo.store(reinterpret_cast<uintptr_t>(frame), std::memory_order_release);
        g_probe_hi.store(reinterpret_cast<uintptr_t>(frame) + probe_frame_size, std::memory_order_release);
        g_probe_ok.store(UINT32_MAX, std::memory_order_release);
        emu_probe_dispatch(&cx);
        g_probe_lo.store(0, std::memory_order_release);
        g_probe_hi.store(0, std::memory_order_release);

        bool handled = (g_probe_ok.load(std::memory_order_acquire) == 1);
        if (!handled || !probe_verified(exp, args, len_slot)) {
            ++fails;
        }
    }

    VirtualFree(region, 0, MEM_RELEASE);
    probe_mask = g_probe_mask.load(std::memory_order_acquire);
}

LONG run_veh_test(uint64_t fault, uint64_t ret_rva, uint8_t* ret_site, uint64_t* stack, CONTEXT* cx) {
    std::memcpy(ret_site, offsets::services::fault_prolog, sizeof(offsets::services::fault_prolog));
    *stack = reinterpret_cast<uintptr_t>(ret_site);
    cx->Rsp = reinterpret_cast<uintptr_t>(stack);
    EXCEPTION_RECORD rec{};
    rec.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
    rec.ExceptionAddress = reinterpret_cast<PVOID>(fault);
    EXCEPTION_POINTERS ep{&rec, cx};
    state::set_base(ret_site - ret_rva);
    return veh_filter(&ep);
}

}

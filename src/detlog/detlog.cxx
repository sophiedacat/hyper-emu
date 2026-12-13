#include "detlog.hxx"
#include "config/config.hxx"
#include "offsets/offsets.hxx"
#include "profile/profile.hxx"
#include "services/services.hxx"
#include "state/state.hxx"
#include "violation/violation.hxx"
#include "win/win.hxx"

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <vector>

namespace detlog {

namespace {

constexpr uint64_t k_decay_ms = 30000;
constexpr uint64_t k_repeat_ms = 1000;
constexpr size_t k_seen_slots = 128;
constexpr uint64_t k_rate_ms = 100;
constexpr size_t k_rate_slots = 64;
constexpr uint32_t k_rate_mask = 1u << static_cast<uint32_t>(det_kind::timing_probe);
constexpr uint64_t k_log_limit = 64ULL * 1024 * 1024;
constexpr size_t k_log_files = 4;
constexpr uint64_t k_boot_limit = 4ULL * 1024 * 1024;
constexpr const wchar_t* k_section_sddl = L"D:(A;;GA;;;OW)(A;;GR;;;WD)";

std::atomic<bool> g_active{false};
std::atomic<int64_t> g_freq{0};

struct seen_slot {
    uint64_t caller = 0;
    uint64_t key = 0;
    uint64_t ms = 0;
    uint16_t kind = 0;
    uint8_t source = 0;
};

struct rate_slot {
    uint64_t key = UINT64_MAX;
    uint64_t last = 0;
};

struct globals {
    det_header* hdr = nullptr;
    det_event* ring = nullptr;
    HANDLE map = nullptr;
    HANDLE log = INVALID_HANDLE_VALUE;
    CRITICAL_SECTION cs{};
    bool cs_ok = false;
    uint32_t heat = 0;
    uint64_t last_ms = 0;
    uint64_t base = 0;
    seen_slot seen[k_seen_slots]{};
    rate_slot rate[k_rate_slots]{};
    uint32_t rate_drop = 0;
    wchar_t dir[MAX_PATH]{};
    size_t dir_len = 0;
    uint64_t log_bytes = 0;
    uint32_t write_fail = 0;
    uint32_t last_error = 0;
};

globals g_sink;

bool observe_armed() {
    HANDLE h = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\RobloxObserve");
    if (!h) return false;
    CloseHandle(h);
    return true;
}

bool observe() {
    return config::observe || observe_armed();
}

int64_t qpc_now() {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

int64_t qpc_freq() {
    int64_t f = g_freq.load(std::memory_order_acquire);
    if (f == 0) {
        LARGE_INTEGER li{};
        QueryPerformanceFrequency(&li);
        f = li.QuadPart > 0 ? li.QuadPart : 10000000LL;
        g_freq.store(f, std::memory_order_release);
    }
    return f;
}

bool rate_gate(globals& g, det_kind kind, uint32_t tid, uint64_t ms) {
    if ((k_rate_mask & (1u << static_cast<uint32_t>(kind))) == 0) return true;
    uint64_t key = (static_cast<uint64_t>(tid) << 16) | static_cast<uint64_t>(kind);
    size_t index = static_cast<size_t>((key * 0x9E3779B97F4A7C15ULL) >> 58);
    rate_slot& slot = g.rate[index];
    if (slot.key != key) {
        slot.key = key;
        slot.last = ms;
        return true;
    }
    if (ms >= slot.last && (ms - slot.last) < k_rate_ms) {
        ++g.rate_drop;
        return false;
    }
    slot.last = ms;
    return true;
}

uint32_t weight(det_kind kind, det_verdict verdict) {
    uint32_t base = 1;
    if (verdict == det_verdict::suspicious)
        base = 4;
    else if (verdict == det_verdict::confirmed)
        base = 20;

    switch (kind) {
    case det_kind::handle_query:
    case det_kind::module_enum:
    case det_kind::proc_open:
    case det_kind::thread_enum:
        return base * 3;
    case det_kind::debug_check:
        return base * 4;
    case det_kind::service_unknown:
    case det_kind::callback_miss:
    case det_kind::timing_implausible:
        return base * 6;
    case det_kind::patch_failed:
    case det_kind::patch_reverted:
    case det_kind::self_seen:
    case det_kind::challenge_fail:
        return base * 10;
    default:
        return base;
    }
}

uint64_t seen_key(det_kind kind, uint64_t caller, uint64_t a0) {
    if (kind == det_kind::resolve) {
        return caller ^ (a0 * 0x9E3779B97F4A7C15ULL);
    }
    return caller;
}

size_t seen_index(det_source source, det_kind kind, uint64_t key) {
    uint64_t h = key ^ (static_cast<uint64_t>(kind) << 48) ^ (static_cast<uint64_t>(source) << 56);
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33;
    return static_cast<size_t>(h % k_seen_slots);
}

bool is_repeat(globals& g, det_source source, det_kind kind, det_verdict verdict, uint64_t caller, uint64_t a0,
               uint64_t ms) {
    if (verdict != det_verdict::observed) return false;
    uint64_t key = seen_key(kind, caller, a0);
    size_t idx = seen_index(source, kind, key);
    seen_slot& slot = g.seen[idx];
    if (slot.key == key && slot.kind == static_cast<uint16_t>(kind) && slot.source == static_cast<uint8_t>(source) &&
        (ms - slot.ms) < k_repeat_ms) {
        return true;
    }
    slot.caller = caller;
    slot.key = key;
    slot.ms = ms;
    slot.kind = static_cast<uint16_t>(kind);
    slot.source = static_cast<uint8_t>(source);
    return false;
}

HANDLE create_append(const wchar_t* path) {
    return CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, nullptr);
}

HANDLE create_truncate(const wchar_t* path) {
    return CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, nullptr);
}

void write_all(HANDLE h, const char* data, size_t len) {
    if (!h || h == INVALID_HANDLE_VALUE || !data || len == 0) return;
    DWORD written = 0;
    WriteFile(h, data, static_cast<DWORD>(len), &written, nullptr);
}

bool log_path(const globals& g, size_t index, wchar_t (&out)[MAX_PATH]) {
    if (g.dir_len == 0 || g.dir_len >= MAX_PATH - 20) return false;
    if (index == 0) {
        swprintf_s(out, L"%.*s\\detlog.jsonl", static_cast<int>(g.dir_len), g.dir);
    } else {
        swprintf_s(out, L"%.*s\\detlog.%zu.jsonl", static_cast<int>(g.dir_len), g.dir, index);
    }
    return true;
}

void rotate_files(const globals& g) {
    wchar_t from[MAX_PATH]{};
    wchar_t to[MAX_PATH]{};
    if (log_path(g, k_log_files - 1, from)) {
        DeleteFileW(from);
    }
    for (size_t i = k_log_files - 1; i >= 1; --i) {
        if (log_path(g, i - 1, from) && log_path(g, i, to)) {
            MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING);
        }
    }
}

void rotate_log(globals& g) {
    if (g.log && g.log != INVALID_HANDLE_VALUE) {
        CloseHandle(g.log);
    }
    g.log = INVALID_HANDLE_VALUE;
    rotate_files(g);
    wchar_t base[MAX_PATH]{};
    if (log_path(g, 0, base)) {
        g.log = create_truncate(base);
    }
    g.log_bytes = 0;
}

void emit_json(globals& g, const det_event& ev, uint64_t ms) {
    if (!g.log || g.log == INVALID_HANDLE_VALUE) return;
    uint64_t rva = (g.base != 0 && ev.caller >= g.base) ? (ev.caller - g.base) : 0;
    char line[352]{};
    int n = snprintf(line, sizeof(line),
                     "{\"seq\":%u,\"ms\":%llu,\"tid\":%u,\"src\":\"%s\",\"kind\":\"%s\","
                     "\"verdict\":\"%s\",\"rva\":\"0x%llx\",\"a0\":\"0x%llx\",\"a1\":\"0x%llx\","
                     "\"a2\":\"0x%llx\",\"a3\":\"0x%llx\",\"heat\":%u}\r\n",
                     ev.seq, static_cast<unsigned long long>(ms), ev.tid,
                     source_name(static_cast<det_source>(ev.source)), kind_name(static_cast<det_kind>(ev.kind)),
                     verdict_name(static_cast<det_verdict>(ev.verdict)), static_cast<unsigned long long>(rva),
                     static_cast<unsigned long long>(ev.a0), static_cast<unsigned long long>(ev.a1),
                     static_cast<unsigned long long>(ev.a2), static_cast<unsigned long long>(ev.a3), g.heat);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(line)) return;
    DWORD written = 0;
    if (!WriteFile(g.log, line, static_cast<DWORD>(n), &written, nullptr) || written != static_cast<DWORD>(n)) {
        ++g.write_fail;
        g.last_error = GetLastError();
        return;
    }
    g.log_bytes += written;
    if (g.log_bytes >= k_log_limit) {
        rotate_log(g);
    }
}

void write_trace_impl(const wchar_t* dir, size_t dir_len, const char* text) {
    if (!dir || dir_len == 0 || !text) return;
    wchar_t path[MAX_PATH]{};
    swprintf_s(path, L"%.*s\\boot.log", static_cast<int>(dir_len), dir);
    HANDLE h = create_append(path);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER sz{};
    if (GetFileSizeEx(h, &sz) && static_cast<uint64_t>(sz.QuadPart) > k_boot_limit) {
        CloseHandle(h);
        wchar_t bak[MAX_PATH]{};
        swprintf_s(bak, L"%.*s\\boot.1.log", static_cast<int>(dir_len), dir);
        MoveFileExW(path, bak, MOVEFILE_REPLACE_EXISTING);
        h = create_append(path);
        if (!h || h == INVALID_HANDLE_VALUE) return;
    }
    write_all(h, text, std::strlen(text));
    write_all(h, "\r\n", 2);
    CloseHandle(h);
}

void write_temp_trace(const char* text) {
    if (!text) return;
    wchar_t buf[MAX_PATH]{};
    DWORD len = GetTempPathW(MAX_PATH, buf);
    if (len == 0 || len >= MAX_PATH) return;
    while (len > 0 && buf[len - 1] == L'\\')
        --len;
    wchar_t path[MAX_PATH]{};
    swprintf_s(path, L"%.*s\\emu_boot.log", static_cast<int>(len), buf);
    HANDLE h = create_append(path);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    write_all(h, text, std::strlen(text));
    write_all(h, "\r\n", 2);
    CloseHandle(h);
}

char g_mod_status[32] = "not_started";
std::atomic<uint32_t> g_mod_err{0};

void format_module_utf8(char* out, size_t cap) {
    const wchar_t* mod = config::module_dll;
    int n = WideCharToMultiByte(CP_UTF8, 0, mod, -1, out, static_cast<int>(cap), nullptr, nullptr);
    if (n <= 0 && cap > 0) {
        std::snprintf(out, cap, "module.dll");
    }
}

}

bool enabled() {
    return config::debug_log;
}

void det_init() {
    bool want_log = enabled();
    bool want = want_log || observe() || config::debug_console;
    g_active.store(want, std::memory_order_release);
    if (!want) return;

    globals& g = g_sink;
    if (!g.cs_ok) {
        InitializeCriticalSection(&g.cs);
        g.cs_ok = true;
    }

    size_t dlen = 0;
    const wchar_t* d = state::dir(dlen);
    dlen = std::min<size_t>(dlen, MAX_PATH - 1);
    while (dlen > 0 && d[dlen - 1] == L'\\')
        --dlen;
    if (dlen > 0) std::memcpy(g.dir, d, dlen * sizeof(wchar_t));
    g.dir[dlen] = L'\0';
    g.dir_len = dlen;
    g.base = reinterpret_cast<uintptr_t>(state::base());

    wchar_t name[96]{};
    swprintf_s(name, L"Local\\RobloxDetLog_%lu", GetCurrentProcessId());

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(k_section_sddl, SDDL_REVISION_1, &sa.lpSecurityDescriptor,
                                                              nullptr)) {
        sa.lpSecurityDescriptor = nullptr;
    }

    g.map = CreateFileMappingW(INVALID_HANDLE_VALUE, sa.lpSecurityDescriptor ? &sa : nullptr, PAGE_READWRITE, 0,
                               static_cast<DWORD>(section_size), name);
    if (sa.lpSecurityDescriptor) LocalFree(sa.lpSecurityDescriptor);

    if (g.map) {
        void* view = MapViewOfFile(g.map, FILE_MAP_ALL_ACCESS, 0, 0, section_size);
        g.hdr = static_cast<det_header*>(view);
        if (g.hdr) {
            std::memset(g.hdr, 0, sizeof(det_header));
            g.hdr->magic = offsets::detlog::magic;
            g.hdr->version = offsets::detlog::version;
            g.hdr->capacity = offsets::detlog::capacity;
            g.hdr->base = g.base;
            g.hdr->start = static_cast<uint64_t>(state::t0());
            g.hdr->pid = GetCurrentProcessId();
            g.ring = reinterpret_cast<det_event*>(g.hdr + 1);
        }
    }

    if (want_log) {
        wchar_t lp[MAX_PATH]{};
        if (log_path(g, 0, lp)) {
            g.log = create_append(lp);
            if (g.log != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER sz{};
                if (GetFileSizeEx(g.log, &sz) && sz.QuadPart > 0) {
                    g.log_bytes = static_cast<uint64_t>(sz.QuadPart);
                }
                if (g.log_bytes >= k_log_limit) {
                    rotate_log(g);
                }
            }
        }
    }
}

void det_close() {
    stop_debug_console();
    globals& g = g_sink;
    if (g.cs_ok) EnterCriticalSection(&g.cs);
    if (g.log && g.log != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g.log);
        CloseHandle(g.log);
        g.log = INVALID_HANDLE_VALUE;
    }
    if (g.hdr) {
        UnmapViewOfFile(g.hdr);
        g.hdr = nullptr;
        g.ring = nullptr;
    }
    if (g.map) {
        CloseHandle(g.map);
        g.map = nullptr;
    }
    if (g.cs_ok) {
        LeaveCriticalSection(&g.cs);
        DeleteCriticalSection(&g.cs);
        g.cs_ok = false;
    }
    g_active.store(false, std::memory_order_release);
}

void det_snapshot() {
    if (!g_active.load(std::memory_order_acquire)) return;
    det(det_source::emulator, det_kind::patch_applied, det_verdict::observed, 0, 0, 0, 0, 0);
}

void record_stat(det_source source, det_kind kind, det_verdict verdict, uintptr_t caller);

void det(det_source source, det_kind kind, det_verdict verdict, uintptr_t caller, uint64_t a0, uint64_t a1, uint64_t a2,
         uint64_t a3) {
    record_stat(source, kind, verdict, caller);
    if (!g_active.load(std::memory_order_acquire)) return;

    globals& g = g_sink;
    if (g.cs_ok) EnterCriticalSection(&g.cs);

    int64_t now = qpc_now();
    int64_t t0 = state::t0();
    int64_t freq = qpc_freq();
    uint64_t ms = (now > t0 && freq > 0) ? static_cast<uint64_t>((now - t0) * 1000LL / freq) : 0;
    uint32_t tid = GetCurrentThreadId();

    if (!rate_gate(g, kind, tid, ms)) {
        if (g.hdr) g.hdr->rate = g.rate_drop;
        if (g.cs_ok) LeaveCriticalSection(&g.cs);
        return;
    }
    if (is_repeat(g, source, kind, verdict, caller, a0, ms)) {
        if (g.hdr) ++g.hdr->drop;
        if (g.cs_ok) LeaveCriticalSection(&g.cs);
        return;
    }

    if (ms > g.last_ms) {
        uint64_t elapsed = ms - g.last_ms;
        if (elapsed >= k_decay_ms)
            g.heat = 0;
        else
            g.heat = static_cast<uint32_t>(static_cast<uint64_t>(g.heat) * (k_decay_ms - elapsed) / k_decay_ms);
        g.last_ms = ms;
    }
    g.heat += weight(kind, verdict);

    det_event ev{};
    ev.tick = static_cast<uint64_t>(now);
    ev.caller = caller;
    ev.a0 = a0;
    ev.a1 = a1;
    ev.a2 = a2;
    ev.a3 = a3;
    ev.tid = tid;
    ev.kind = static_cast<uint16_t>(kind);
    ev.source = static_cast<uint8_t>(source);
    ev.verdict = static_cast<uint8_t>(verdict);

    if (g.hdr && g.ring) {
        uint32_t seq = g.hdr->head;
        ev.seq = seq;
        g.ring[seq % offsets::detlog::capacity] = ev;
        MemoryBarrier();
        g.hdr->head = seq + 1;
        g.hdr->last = static_cast<uint64_t>(now);
        g.hdr->heat = g.heat;
    }
    emit_json(g, ev, ms);

    if (g.cs_ok) LeaveCriticalSection(&g.cs);
}

void trace(const char* text) {
    if (!enabled() || !text) return;
    size_t len = 0;
    const wchar_t* d = state::dir(len);
    write_trace_impl(d, len, text);
}

void trace_fmt(const char* fmt, ...) {
    if (!enabled() || !fmt) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    trace(buf);
}

void fatal(const char* text) {
    if (!text) return;
    if (g_sink.log && g_sink.log != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_sink.log);
    }
    size_t len = 0;
    const wchar_t* d = state::dir(len);
    if (len == 0) {
        write_temp_trace(text);
    } else {
        write_trace_impl(d, len, text);
    }
}

void fatal_fmt(const char* fmt, ...) {
    if (!fmt) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fatal(buf);
}

void set_module_status(const char* status, uint32_t err) {
    if (!status) return;
    std::snprintf(g_mod_status, sizeof(g_mod_status), "%s", status);
    g_mod_err.store(err, std::memory_order_release);
}

const char* eval_status(const stats& st_det, const violation::snapshot_data& vs) {
    if (st_det.confirmed > 0 || vs.require_bypass != 0 || vs.state_mode >= 3) {
        return "FLAGGED";
    }
    return "CLEAN";
}

void write_status(const char* stage, uint32_t code, const char* detail) {
    if (!config::status_file) return;

    wchar_t path[MAX_PATH]{};
    size_t dlen = 0;
    const wchar_t* d = state::dir(dlen);
    if (d && dlen > 0) {
        swprintf_s(path, L"%.*s\\emu_status.txt", static_cast<int>(dlen), d);
    } else {
        wchar_t tmp[MAX_PATH]{};
        DWORD tlen = GetTempPathW(MAX_PATH, tmp);
        if (tlen == 0 || tlen >= MAX_PATH) return;
        while (tlen > 0 && tmp[tlen - 1] == L'\\')
            --tlen;
        swprintf_s(path, L"%.*s\\emu_status.txt", static_cast<int>(tlen), tmp);
    }

    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!h || h == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME st{};
    GetLocalTime(&st);

    char mod_utf8[MAX_PATH]{};
    format_module_utf8(mod_utf8, sizeof(mod_utf8));

    const char* seed_mode = config::has_hwid_seed ? "profile" : (config::rotate_hwid ? "random" : "stable");

    violation::snapshot_data vs{};
    violation::snapshot(vs);
    stats st_det{};
    det_stats(st_det);
    uint32_t svc_mask = 0, svc_hits = 0;
    services::coverage(svc_mask, svc_hits);
    const char* v_stat = eval_status(st_det, vs);

    char buf[2048]{};
    int n = std::snprintf(
        buf, sizeof(buf),
        "RobloxPlayerBeta Emulator Status\r\n"
        "================================\r\n"
        "Time     : %04u-%02u-%02u %02u:%02u:%02u\r\n"
        "Status   : %s (code=0x%08X)%s%s\r\n"
        "Build    : %s\r\n"
        "PID      : %lu\r\n"
        "BootTime : %llu ms\r\n"
        "Config   : debug_log=%s rotate_hwid=%s tls=%s violation=%s stealth=%s\r\n"
        "HWIDSeed : 0x%08X (%s)\r\n"
        "Module   : %s (%s, err=%lu)\r\n"
        "Checker  : stat=%s heat=%u susp=%u conf=%u svc_hits=%u (mask=0x%X)\r\n"
        "Luau     : ctx=%s req_bypass=%u mode=0x%X ping_mask=0x%X flags=[0x%08X, 0x%08X] fixes=%u\r\n"
        "Probes   : total=%u self=%u dbg=%u mem=%u mod=%u thr=%u time=%u hwid=%u\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, stage ? stage : "UNKNOWN", code,
        (detail && detail[0] != '\0') ? " - " : "", (detail && detail[0] != '\0') ? detail : "", profile::client_build,
        GetCurrentProcessId(), static_cast<unsigned long long>(boot_ms()), config::debug_log ? "on" : "off", config::rotate_hwid ? "on" : "off", config::tls_enable ? "on" : "off",
        config::violation_enable ? "on" : "off", config::stealth ? "on" : "off", state::seed(), seed_mode, mod_utf8,
        g_mod_status, static_cast<unsigned long>(g_mod_err.load(std::memory_order_acquire)), v_stat, det_heat(),
        st_det.suspicious, st_det.confirmed, svc_hits, svc_mask, vs.ctx_found ? "active" : "waiting", vs.require_bypass,
        vs.state_mode, vs.ping_mask, vs.lua_flags[0], vs.lua_flags[1], vs.fixes_applied, st_det.total, st_det.self_seen,
        st_det.debug_checks, st_det.mem_scans, st_det.mod_enums, st_det.thread_stack, st_det.timing_probes,
        st_det.hwid_reads);
    if (n > 0) {
        size_t len = std::min<size_t>(static_cast<size_t>(n), sizeof(buf) - 1);
        write_all(h, buf, len);
    }
    CloseHandle(h);
}

std::atomic<int> g_console_started{0};
std::atomic<bool> g_console_stop{false};

struct atomic_stats {
    std::atomic<uint32_t> total{0};
    std::atomic<uint32_t> suspicious{0};
    std::atomic<uint32_t> confirmed{0};
    std::atomic<uint32_t> self_seen{0};
    std::atomic<uint32_t> debug_checks{0};
    std::atomic<uint32_t> mem_scans{0};
    std::atomic<uint32_t> mod_enums{0};
    std::atomic<uint32_t> thread_stack{0};
    std::atomic<uint32_t> timing_probes{0};
    std::atomic<uint32_t> hwid_reads{0};
    std::atomic<uint32_t> svc_events{0};
    std::atomic<uint64_t> last_rva{0};
    std::atomic<uint8_t> last_source{0};
    std::atomic<uint16_t> last_kind{0};
    std::atomic<uint8_t> last_verdict{0};
};
atomic_stats g_stats;

void record_stat(det_source source, det_kind kind, det_verdict verdict, uintptr_t caller) {
    if (kind == det_kind::timing_probe) {
        g_stats.timing_probes.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_stats.total.fetch_add(1, std::memory_order_relaxed);
    if (verdict == det_verdict::suspicious)
        g_stats.suspicious.fetch_add(1, std::memory_order_relaxed);
    else if (verdict == det_verdict::confirmed)
        g_stats.confirmed.fetch_add(1, std::memory_order_relaxed);

    switch (kind) {
    case det_kind::self_seen:
        g_stats.self_seen.fetch_add(1, std::memory_order_relaxed);
        break;
    case det_kind::debug_check:
    case det_kind::debug_info:
        g_stats.debug_checks.fetch_add(1, std::memory_order_relaxed);
        break;
    case det_kind::mem_query:
    case det_kind::prot_change:
        g_stats.mem_scans.fetch_add(1, std::memory_order_relaxed);
        break;
    case det_kind::module_enum:
        g_stats.mod_enums.fetch_add(1, std::memory_order_relaxed);
        break;
    case det_kind::thread_enum:
    case det_kind::stack_walk:
    case det_kind::pdata_check:
        g_stats.thread_stack.fetch_add(1, std::memory_order_relaxed);
        break;
    case det_kind::timing_probe:
    case det_kind::timing_implausible:
        g_stats.timing_probes.fetch_add(1, std::memory_order_relaxed);
        break;
    case det_kind::hwid_read:
        g_stats.hwid_reads.fetch_add(1, std::memory_order_relaxed);
        break;
    case det_kind::service_stub:
    case det_kind::service_unknown:
    case det_kind::challenge_fail:
    case det_kind::callback_miss:
        g_stats.svc_events.fetch_add(1, std::memory_order_relaxed);
        break;
    default:
        break;
    }

    uintptr_t base = reinterpret_cast<uintptr_t>(state::base());
    uint64_t rva = (base && caller >= base) ? static_cast<uint64_t>(caller - base) : static_cast<uint64_t>(caller);
    g_stats.last_rva.store(rva, std::memory_order_release);
    g_stats.last_source.store(static_cast<uint8_t>(source), std::memory_order_release);
    g_stats.last_kind.store(static_cast<uint16_t>(kind), std::memory_order_release);
    g_stats.last_verdict.store(static_cast<uint8_t>(verdict), std::memory_order_release);
}

bool extract_json_field(const char* json, size_t len, const char* key, char* out, size_t out_cap) {
    if (!json || len == 0 || !key || !out || out_cap == 0) return false;
    out[0] = '\0';
    size_t klen = std::strlen(key);
    if (klen == 0 || klen + 2 >= 128) return false;

    char pat[132]{};
    pat[0] = '"';
    std::memcpy(pat + 1, key, klen);
    pat[1 + klen] = '"';
    size_t plen = klen + 2;

    for (size_t i = 0; i + plen < len; ++i) {
        if (std::memcmp(json + i, pat, plen) != 0) continue;
        size_t p = i + plen;
        while (p < len && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n'))
            ++p;
        if (p >= len || json[p] != ':') continue;
        ++p;
        while (p < len && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n'))
            ++p;
        if (p >= len) return false;

        if (json[p] == '"') {
            ++p;
            size_t o = 0;
            while (p < len && json[p] != '"') {
                if (json[p] == '\\' && p + 1 < len) ++p;
                if (o + 1 < out_cap) out[o++] = json[p];
                ++p;
            }
            out[o] = '\0';
            return o > 0;
        }
        size_t o = 0;
        while (p < len && json[p] != ',' && json[p] != '}' && json[p] != ' ' && json[p] != '\r' && json[p] != '\n') {
            if (o + 1 < out_cap) out[o++] = json[p];
            ++p;
        }
        out[o] = '\0';
        return o > 0 && std::strcmp(out, "null") != 0;
    }
    return false;
}

void read_roblox_user(char* user, size_t user_cap, char* disp, size_t disp_cap, char* uid, size_t uid_cap) {
    std::snprintf(user, user_cap, "(unknown)");
    std::snprintf(disp, disp_cap, "-");
    std::snprintf(uid, uid_cap, "-");

    wchar_t local[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return;

    wchar_t path[MAX_PATH]{};
    swprintf_s(path, L"%s\\Roblox\\LocalStorage\\appStorage.json", local);
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!h || h == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER sz{};
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 1048576) {
        std::vector<char> buf(static_cast<size_t>(sz.QuadPart));
        DWORD got = 0;
        if (ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0) {
            extract_json_field(buf.data(), got, "Username", user, user_cap);
            extract_json_field(buf.data(), got, "DisplayName", disp, disp_cap);
            extract_json_field(buf.data(), got, "UserId", uid, uid_cap);
        }
    }
    CloseHandle(h);
}

void render_console(HANDLE con_out, const char* notice) {
    if (!con_out || con_out == INVALID_HANDLE_VALUE) return;

    char user[64]{}, disp[64]{}, uid[32]{};
    read_roblox_user(user, sizeof(user), disp, sizeof(disp), uid, sizeof(uid));

    char mod_utf8[MAX_PATH]{};
    format_module_utf8(mod_utf8, sizeof(mod_utf8));

    const char* seed_mode = config::has_hwid_seed ? "profile" : (config::rotate_hwid ? "random" : "stable");

    violation::snapshot_data vs{};
    violation::snapshot(vs);
    stats st_det{};
    det_stats(st_det);
    uint32_t svc_mask = 0, svc_hits = 0;
    services::coverage(svc_mask, svc_hits);

    const char* v_stat = eval_status(st_det, vs);
    const char* stat_color = (std::strcmp(v_stat, "CLEAN") == 0) ? "\x1b[32m" : "\x1b[31m";

    uint64_t up_s = boot_ms() / 1000;
    char text[3072]{};
    int len = std::snprintf(
        text, sizeof(text),
        "\x1b[2J\x1b[H"
        "  [session]   build: %s | pid: %lu | uptime: %llus\r\n"
        "  [user]      name: %s (%s) | id: %s\r\n"
        "  [hwid]      seed: 0x%08X (%s) | rand_hwid=%s rand_id=%s rot=%s\r\n"
        "  [stealth]   stealth=%s tls=%s viol=%s mux=%s | mod: %s [%s]\r\n"
        "\r\n"
        "  [status]    stat: %s%s\x1b[0m | heat: %u | susp: %u | conf: %u\r\n"
        "  [luau]      ctx: %s | req_bypass: %u | mode: 0x%X | mask: 0x%X\r\n"
        "              flags: [0x%08X, 0x%08X] | fixes: %u\r\n"
        "  [hyperion]  svc_rules: %u/%zu (mask=0x%X) | svc_evt: %u | blocked: %u\r\n"
        "  [probes]    total: %u | dbg: %u | mem: %u | mod: %u | thr/stk: %u\r\n"
        "              time: %u | hwid: %u | rate_drop: %u\r\n"
        "  [last]      %s/%s/%s (rva=0x%llX)\r\n"
        "\r\n"
        "  [R] Refresh   [S] Save emu_status.txt   [Q] Close Console\r\n"
        "%s%s",
        profile::client_build, GetCurrentProcessId(), static_cast<unsigned long long>(up_s), user, disp, uid,
        state::seed(), seed_mode, config::rand_hwid ? "on" : "off", config::rand_id ? "on" : "off",
        config::rotate_hwid ? "on" : "off", config::stealth ? "on" : "off", config::tls_enable ? "on" : "off",
        config::violation_enable ? "on" : "off", config::mux_write ? "on" : "off", mod_utf8, g_mod_status,
        stat_color, v_stat, det_heat(), st_det.suspicious, st_det.confirmed, vs.ctx_found ? "active" : "waiting",
        vs.require_bypass, vs.state_mode, vs.ping_mask, vs.lua_flags[0], vs.lua_flags[1], vs.fixes_applied, svc_hits,
        profile::rule_count, svc_mask, st_det.svc_events, st_det.self_seen, st_det.total, st_det.debug_checks,
        st_det.mem_scans, st_det.mod_enums, st_det.thread_stack, st_det.timing_probes, st_det.hwid_reads,
        det_rate_drop(), source_name(st_det.last_source), kind_name(st_det.last_kind),
        verdict_name(st_det.last_verdict), static_cast<unsigned long long>(st_det.last_rva),
        (notice && notice[0]) ? "  Status: " : "", (notice && notice[0]) ? notice : "");
    if (len > 0) {
        DWORD written = 0;
        WriteConsoleA(con_out, text, static_cast<DWORD>(len), &written, nullptr);
    }
}

DWORD WINAPI console_thread(LPVOID) {
    state::add_hidden_tid(GetCurrentThreadId());
    if (!GetConsoleWindow()) {
        AllocConsole();
    }
    SetConsoleTitleW(L"ezanism on discord");
    HANDLE con_out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, 0, nullptr);
    HANDLE con_in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    if (con_out != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(con_out, &mode)) {
            SetConsoleMode(con_out, mode | 0x0004 );
        }
    }
    if (con_in != INVALID_HANDLE_VALUE) {
        SetConsoleMode(con_in, 0x0080 );
    }

    const char* notice = "";
    while (!g_console_stop.load(std::memory_order_acquire)) {
        render_console(con_out, notice);
        notice = "";

        for (int i = 0; i < 15 && !g_console_stop.load(std::memory_order_acquire); ++i) {
            if (con_in != INVALID_HANDLE_VALUE) {
                DWORD avail = 0;
                while (GetNumberOfConsoleInputEvents(con_in, &avail) && avail > 0) {
                    INPUT_RECORD rec{};
                    DWORD read = 0;
                    if (!ReadConsoleInputW(con_in, &rec, 1, &read) || read == 0) break;
                    if (rec.EventType == KEY_EVENT && rec.Event.KeyEvent.bKeyDown) {
                        wchar_t ch = rec.Event.KeyEvent.uChar.UnicodeChar;
                        WORD vk = rec.Event.KeyEvent.wVirtualKeyCode;
                        if (ch == L'q' || ch == L'Q' || vk == 'Q') {
                            g_console_stop.store(true, std::memory_order_release);
                            break;
                        }
                        if (ch == L'r' || ch == L'R' || vk == 'R') {
                            notice = "Refreshed.\r\n";
                            i = 15;
                            break;
                        }
                        if (ch == L's' || ch == L'S' || vk == 'S') {
                            write_status("OK", 0, "manual snapshot");
                            notice = "Saved emu_status.txt.\r\n";
                            i = 15;
                            break;
                        }
                    }
                }
            }
            Sleep(100);
        }
    }

    if (con_out != INVALID_HANDLE_VALUE) CloseHandle(con_out);
    if (con_in != INVALID_HANDLE_VALUE) CloseHandle(con_in);
    FreeConsole();
    return 0;
}

void start_debug_console() {
    if (!config::debug_console) return;
    int expected = 0;
    if (!g_console_started.compare_exchange_strong(expected, 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return;
    }
    g_console_stop.store(false, std::memory_order_release);
    HANDLE t = CreateThread(nullptr, 0, console_thread, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
}

void stop_debug_console() {
    g_console_stop.store(true, std::memory_order_release);
}

uint64_t boot_us() {
    int64_t now = qpc_now();
    int64_t t0 = state::t0();
    int64_t freq = qpc_freq();
    if (now <= t0 || freq <= 0) return 0;
    return static_cast<uint64_t>((now - t0) * 1000000LL / freq);
}

uint64_t boot_ms() {
    return boot_us() / 1000;
}

uint32_t det_heat() {
    return g_sink.heat;
}
uint32_t det_events() {
    return g_sink.hdr ? g_sink.hdr->head : 0;
}
uint32_t det_rate_drop() {
    return g_sink.rate_drop;
}
void det_stats(stats& out) {
    out.total = g_stats.total.load(std::memory_order_acquire);
    out.suspicious = g_stats.suspicious.load(std::memory_order_acquire);
    out.confirmed = g_stats.confirmed.load(std::memory_order_acquire);
    out.self_seen = g_stats.self_seen.load(std::memory_order_acquire);
    out.debug_checks = g_stats.debug_checks.load(std::memory_order_acquire);
    out.mem_scans = g_stats.mem_scans.load(std::memory_order_acquire);
    out.mod_enums = g_stats.mod_enums.load(std::memory_order_acquire);
    out.thread_stack = g_stats.thread_stack.load(std::memory_order_acquire);
    out.timing_probes = g_stats.timing_probes.load(std::memory_order_acquire);
    out.hwid_reads = g_stats.hwid_reads.load(std::memory_order_acquire);
    out.svc_events = g_stats.svc_events.load(std::memory_order_acquire);
    out.last_rva = g_stats.last_rva.load(std::memory_order_acquire);
    out.last_source = static_cast<det_source>(g_stats.last_source.load(std::memory_order_acquire));
    out.last_kind = static_cast<det_kind>(g_stats.last_kind.load(std::memory_order_acquire));
    out.last_verdict = static_cast<det_verdict>(g_stats.last_verdict.load(std::memory_order_acquire));
}
void det_log_state(uintptr_t& handle, uint64_t& bytes, uint32_t& fail, uint32_t& err) {
    handle = reinterpret_cast<uintptr_t>(g_sink.log);
    bytes = g_sink.log_bytes;
    fail = g_sink.write_fail;
    err = g_sink.last_error;
}

const char* kind_name(det_kind kind) {
    switch (kind) {
    case det_kind::resolve:
        return "resolve";
    case det_kind::mem_query:
        return "mem_query";
    case det_kind::prot_change:
        return "prot_change";
    case det_kind::handle_query:
        return "handle_query";
    case det_kind::module_enum:
        return "module_enum";
    case det_kind::proc_open:
        return "proc_open";
    case det_kind::thread_enum:
        return "thread_enum";
    case det_kind::debug_check:
        return "debug_check";
    case det_kind::timing_probe:
        return "timing_probe";
    case det_kind::hwid_read:
        return "hwid_read";
    case det_kind::pdata_check:
        return "pdata_check";
    case det_kind::service_stub:
        return "service_stub";
    case det_kind::service_unknown:
        return "service_unknown";
    case det_kind::patch_applied:
        return "patch_applied";
    case det_kind::patch_failed:
        return "patch_failed";
    case det_kind::patch_reverted:
        return "patch_reverted";
    case det_kind::self_seen:
        return "self_seen";
    case det_kind::challenge_fail:
        return "challenge_fail";
    case det_kind::callback_miss:
        return "callback_miss";
    case det_kind::timing_implausible:
        return "timing_implausible";
    case det_kind::debug_info:
        return "debug_info";
    case det_kind::stack_walk:
        return "stack_walk";
    case det_kind::env_access:
        return "env_access";
    case det_kind::meta_access:
        return "meta_access";
    case det_kind::identity_check:
        return "identity_check";
    case det_kind::error_leak:
        return "error_leak";
    default:
        return "none";
    }
}

const char* source_name(det_source source) {
    switch (source) {
    case det_source::hyperion:
        return "hyperion";
    case det_source::luau:
        return "luau";
    case det_source::emulator:
        return "emulator";
    default:
        return "unknown";
    }
}

const char* verdict_name(det_verdict verdict) {
    switch (verdict) {
    case det_verdict::suspicious:
        return "suspicious";
    case det_verdict::confirmed:
        return "confirmed";
    default:
        return "observed";
    }
}

}

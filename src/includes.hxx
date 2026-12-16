#pragma once

#include "common/win/win.hxx"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

#include "common/util/util.hxx"
#include "emu/config/config.hxx"
#include "emu/offsets/offsets.hxx"
#include "emu/profile/profile.hxx"
#include "emu/state/state.hxx"
#include "emu/hooks/hooks.hxx"
#include "emu/hwid/hwid.hxx"
#include "emu/image/image.hxx"
#include "emu/init/init.hxx"
#include "emu/probes/probes.hxx"
#include "emu/services/services.hxx"
#include "emu/violation/violation.hxx"
#include "diagnostics/detlog/detlog.hxx"
#include "diagnostics/logger/logger.hxx"
#include "zstd/zstd.hxx"

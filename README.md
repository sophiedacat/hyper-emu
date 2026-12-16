w emu

this is a windows dll that emulates selected parts of the hyperion protection used by the roblox client. it is designed around a specific client build and uses a matching profile of offsets, imports, and service rules rather than implementing the complete protection system.

when the dll loads, it checks the host executable against the expected image information. it then decompresses an embedded payload, restores the client code and unwind information in memory, resolves imports, applies configured patches, and redirects execution toward the restored client entry point. it can also run the configured tls callbacks during initialization.

protected service calls are handled through an exception handler that matches the fault and return address against the current profile. the emulator provides responses for selected services, including callbacks, timing data, and challenge handling. the responses are emulated behavior, not a guarantee that every original service is reproduced exactly.

other components install hooks around selected windows functions, manage randomized hardware and identity values, and monitor or adjust selected runtime state. optional stealth behavior changes how some modules and memory regions are exposed, while diagnostics record events and can write status information when enabled.

configuration is stored as compile time constants. the included tools can generate a compressed payload and update the offsets and profile from matching input files. compatibility depends on those files matching the target client build, and some service and runtime behavior remains unverified.

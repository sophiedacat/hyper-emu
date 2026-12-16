cxx = cl.exe
as = ml64.exe
rc = rc.exe
ld = link.exe

out_dir = build
obj_dir = $(out_dir)\obj
dll = $(out_dir)\RobloxPlayerBeta.dll
test_exe = $(out_dir)\emulator_tests.exe
dumpr_exe = $(out_dir)\dumpr.exe

cxxflags = /nologo /std:c++20 /O2 /MT /EHsc /W4 /WX- /Oy- /D_CRT_SECURE_NO_WARNINGS /Isrc /Ideps
libs = kernel32.lib user32.lib advapi32.lib bcrypt.lib iphlpapi.lib ws2_32.lib

headers = \
	src\includes.hxx \
	src\diagnostics\logger\logger.hxx \
	src\emu\config\config.hxx \
	src\diagnostics\detlog\detlog.hxx \
	src\emu\hooks\hooks.hxx \
	src\emu\hwid\hwid.hxx \
	src\emu\image\image.hxx \
	src\emu\init\init.hxx \
	src\emu\offsets\offsets.hxx \
	src\emu\probes\probes.hxx \
	src\emu\profile\profile.hxx \
	src\emu\services\services.hxx \
	src\emu\state\state.hxx \
	src\common\util\util.hxx \
	src\emu\violation\violation.hxx \
	src\common\win\win.hxx \
	deps\zstd\zstd.hxx

core_objs = \
	$(obj_dir)\zstd.obj \
	$(obj_dir)\detlog.obj \
	$(obj_dir)\hooks.obj \
	$(obj_dir)\hwid.obj \
	$(obj_dir)\image.obj \
	$(obj_dir)\init.obj \
	$(obj_dir)\probes.obj \
	$(obj_dir)\profile.obj \
	$(obj_dir)\services.obj \
	$(obj_dir)\state.obj \
	$(obj_dir)\util.obj \
	$(obj_dir)\violation.obj \
	$(obj_dir)\probe_asm.obj

dll_objs = $(core_objs) $(obj_dir)\entrypoint.obj
res_file = $(obj_dir)\resources.res

all: dirs $(dll) $(dumpr_exe)

dumpr: dirs $(dumpr_exe)

dirs:
	@if not exist "$(out_dir)" mkdir "$(out_dir)"
	@if not exist "$(obj_dir)" mkdir "$(obj_dir)"

$(obj_dir)\zstd.obj: deps\zstd\zstd.cxx $(headers)
	$(cxx) $(cxxflags) /c deps\zstd\zstd.cxx /Fo"$(obj_dir)\zstd.obj"

$(obj_dir)\detlog.obj: src\diagnostics\detlog\detlog.cxx $(headers)
	$(cxx) $(cxxflags) /c src\diagnostics\detlog\detlog.cxx /Fo"$(obj_dir)\detlog.obj"

$(obj_dir)\hooks.obj: src\emu\hooks\hooks.cxx $(headers)
	$(cxx) $(cxxflags) /c src\emu\hooks\hooks.cxx /Fo"$(obj_dir)\hooks.obj"

$(obj_dir)\hwid.obj: src\emu\hwid\hwid.cxx $(headers)
	$(cxx) $(cxxflags) /c src\emu\hwid\hwid.cxx /Fo"$(obj_dir)\hwid.obj"

$(obj_dir)\image.obj: src\emu\image\image.cxx $(headers)
	$(cxx) $(cxxflags) /c src\emu\image\image.cxx /Fo"$(obj_dir)\image.obj"

$(obj_dir)\init.obj: src\emu\init\init.cxx $(headers)
	$(cxx) $(cxxflags) /c src\emu\init\init.cxx /Fo"$(obj_dir)\init.obj"

$(obj_dir)\probes.obj: src\emu\probes\probes.cxx $(headers)
	$(cxx) $(cxxflags) /c src\emu\probes\probes.cxx /Fo"$(obj_dir)\probes.obj"

$(obj_dir)\profile.obj: src\emu\profile\profile.cxx $(headers)
	$(cxx) $(cxxflags) /c src\emu\profile\profile.cxx /Fo"$(obj_dir)\profile.obj"

$(obj_dir)\services.obj: src\emu\services\services.cxx $(headers)
	$(cxx) $(cxxflags) /c src\emu\services\services.cxx /Fo"$(obj_dir)\services.obj"

$(obj_dir)\state.obj: src\emu\state\state.cxx $(headers)
	$(cxx) $(cxxflags) /c src\emu\state\state.cxx /Fo"$(obj_dir)\state.obj"

$(obj_dir)\util.obj: src\common\util\util.cxx $(headers)
	$(cxx) $(cxxflags) /c src\common\util\util.cxx /Fo"$(obj_dir)\util.obj"

$(obj_dir)\violation.obj: src\emu\violation\violation.cxx $(headers)
	$(cxx) $(cxxflags) /c src\emu\violation\violation.cxx /Fo"$(obj_dir)\violation.obj"

$(obj_dir)\entrypoint.obj: src\entrypoint.cxx $(headers)
	$(cxx) $(cxxflags) /c src\entrypoint.cxx /Fo"$(obj_dir)\entrypoint.obj"

$(obj_dir)\probe_asm.obj: src\emu\asm\probe_asm.asm
	$(as) /nologo /c /Fo"$(obj_dir)\probe_asm.obj" src\emu\asm\probe_asm.asm

dumpr_headers = dumpr\includes.hxx dumpr\hyperion\discovery\discovery.hxx dumpr\hyperion\image\image.hxx dumpr\hyperion\process\process.hxx

$(obj_dir)\dumpr_discovery.obj: dumpr\hyperion\discovery\discovery.cxx $(dumpr_headers)
	$(cxx) /Idumpr $(cxxflags) /c dumpr\hyperion\discovery\discovery.cxx /Fo"$(obj_dir)\dumpr_discovery.obj"

$(obj_dir)\dumpr_image.obj: dumpr\hyperion\image\image.cxx $(dumpr_headers)
	$(cxx) /Idumpr $(cxxflags) /c dumpr\hyperion\image\image.cxx /Fo"$(obj_dir)\dumpr_image.obj"

$(obj_dir)\dumpr_process.obj: dumpr\hyperion\process\process.cxx $(dumpr_headers)
	$(cxx) /Idumpr $(cxxflags) /c dumpr\hyperion\process\process.cxx /Fo"$(obj_dir)\dumpr_process.obj"

$(obj_dir)\dumpr_main.obj: dumpr\dump.cxx $(dumpr_headers)
	$(cxx) /Idumpr $(cxxflags) /c dumpr\dump.cxx /Fo"$(obj_dir)\dumpr_main.obj"

$(dumpr_exe): $(obj_dir)\dumpr_main.obj $(obj_dir)\dumpr_process.obj $(obj_dir)\dumpr_image.obj $(obj_dir)\dumpr_discovery.obj
	$(ld) /nologo /OUT:"$(dumpr_exe)" $(obj_dir)\dumpr_main.obj $(obj_dir)\dumpr_process.obj $(obj_dir)\dumpr_image.obj $(obj_dir)\dumpr_discovery.obj kernel32.lib

$(res_file): res\resources.rc res\version.rc assets\payload.zst
	$(rc) /nologo /fo"$(res_file)" res\resources.rc

$(dll): $(dll_objs) $(res_file)
	$(ld) /nologo /DLL /OUT:"$(dll)" $(dll_objs) $(res_file) $(libs)

test: dirs $(test_exe) $(out_dir)\dumpr_tests.exe
	"$(test_exe)"
	"$(out_dir)\dumpr_tests.exe"

$(obj_dir)\dumpr_test.obj: tests\dumpr_test.cxx $(dumpr_headers)
	$(cxx) /Idumpr $(cxxflags) /c tests\dumpr_test.cxx /Fo"$(obj_dir)\dumpr_test.obj"

$(out_dir)\dumpr_tests.exe: $(obj_dir)\dumpr_test.obj $(obj_dir)\dumpr_image.obj $(obj_dir)\dumpr_discovery.obj
	$(ld) /nologo /OUT:"$(out_dir)\dumpr_tests.exe" $(obj_dir)\dumpr_test.obj $(obj_dir)\dumpr_image.obj $(obj_dir)\dumpr_discovery.obj

$(obj_dir)\test_main.obj: tests\test_main.cxx $(headers)
	$(cxx) $(cxxflags) /c tests\test_main.cxx /Fo"$(obj_dir)\test_main.obj"

$(test_exe): $(core_objs) $(obj_dir)\test_main.obj
	$(ld) /nologo /OUT:"$(test_exe)" $(core_objs) $(obj_dir)\test_main.obj $(libs)

clean:
	@if exist "$(out_dir)" rmdir /s /q "$(out_dir)"

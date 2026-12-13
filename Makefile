cxx = cl.exe
as = ml64.exe
rc = rc.exe
ld = link.exe

out_dir = build
obj_dir = $(out_dir)\obj
dll = $(out_dir)\RobloxPlayerBeta.dll
test_exe = $(out_dir)\emulator_tests.exe

cxxflags = /nologo /std:c++20 /O2 /MT /EHsc /W4 /WX- /Oy- /D_CRT_SECURE_NO_WARNINGS /Iinclude /Fo"$(obj_dir)\\"
libs = kernel32.lib user32.lib advapi32.lib bcrypt.lib iphlpapi.lib ws2_32.lib

headers = \
	include\zstd.hpp \
	include\config.hpp \
	include\detlog.hpp \
	include\hooks.hpp \
	include\hwid.hpp \
	include\image.hpp \
	include\init.hpp \
	include\offsets.hxx \
	include\probes.hpp \
	include\profile.hpp \
	include\services.hpp \
	include\state.hpp \
	include\util.hpp \
	include\violation.hpp \
	include\win.hpp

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

dll_objs = $(core_objs) $(obj_dir)\dllmain.obj
res_file = $(obj_dir)\resources.res

all: dirs $(dll)

dirs:
	@if not exist "$(out_dir)" mkdir "$(out_dir)"
	@if not exist "$(obj_dir)" mkdir "$(obj_dir)"

{src}.cpp{$(obj_dir)}.obj::
	$(cxx) $(cxxflags) /c $<

$(core_objs): $(headers)
$(obj_dir)\dllmain.obj: $(headers)

$(obj_dir)\probe_asm.obj: src\probe_asm.asm
	$(as) /nologo /c /Fo"$(obj_dir)\probe_asm.obj" src\probe_asm.asm

$(res_file): res\resources.rc res\version.rc assets\payload.zst
	$(rc) /nologo /fo"$(res_file)" res\resources.rc

$(dll): $(dll_objs) $(res_file)
	$(ld) /nologo /DLL /OUT:"$(dll)" $(dll_objs) $(res_file) $(libs)

test: dirs $(test_exe)
	"$(test_exe)"

$(obj_dir)\test_main.obj: tests\test_main.cpp $(headers)
	$(cxx) $(cxxflags) /c tests\test_main.cpp

$(test_exe): $(core_objs) $(obj_dir)\test_main.obj
	$(ld) /nologo /OUT:"$(test_exe)" $(core_objs) $(obj_dir)\test_main.obj $(libs)

clean:
	@if exist "$(out_dir)" rmdir /s /q "$(out_dir)"

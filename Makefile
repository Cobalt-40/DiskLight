# DiskLight Makefile (MinGW-w64 primary, zero network libraries, zero CMake)
# Keep this compatible with standard GNU Make / mingw32-make.

# Prefer x86_64-w64-mingw32-gcc so an older MinGW on PATH is never used.
ifneq ($(shell where x86_64-w64-mingw32-gcc 2>NUL),)
    CC      := x86_64-w64-mingw32-gcc
    WINDRES := windres
    OBJDUMP := objdump
else
    MINGW_BIN := D:/Tools/mingw64/mingw64/bin
    CC      := $(MINGW_BIN)/x86_64-w64-mingw32-gcc.exe
    WINDRES := $(MINGW_BIN)/windres.exe
    OBJDUMP := $(MINGW_BIN)/objdump.exe
endif

BUILD_DIR := build
CORE_OBJS := $(BUILD_DIR)/dl_format.o $(BUILD_DIR)/dl_safety.o \
             $(BUILD_DIR)/dl_system.o $(BUILD_DIR)/dl_scanner.o \
             $(BUILD_DIR)/dl_quarantine.o $(BUILD_DIR)/dl_config.o
UI_OBJS   := $(BUILD_DIR)/dl_ui.o $(BUILD_DIR)/main.o $(BUILD_DIR)/DiskLight_res.o

APP_BIN       := $(BUILD_DIR)/DiskLight.exe
TEST_CORE_BIN := $(BUILD_DIR)/test_core.exe
TEST_SCAN_BIN := $(BUILD_DIR)/test_scanner.exe
TEST_QUAR_BIN := $(BUILD_DIR)/test_quarantine.exe

# Pure C17, high warnings treated as errors, Windows 10/11 Unicode target.
CFLAGS := -std=c17 -O2 -Wall -Wextra -Werror -Wpedantic \
          -Wshadow -Wconversion -Wno-sign-conversion \
          -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -DWINVER=0x0A00 \
          -Icore -Iui

# Never link networking libraries (wininet, winhttp, ws2_32).
# Keep runtime self-contained (built-in Windows UCRT + system DLLs only).
LDFLAGS  := -static-libgcc
SYS_LIBS := -lkernel32 -luser32 -lgdi32 -lcomctl32 -lshell32 -ladvapi32 -lshlwapi -lole32 -luuid

.PHONY: all app test check-deps clean

all: app test

app: $(APP_BIN) check-deps

$(BUILD_DIR):
	@if not exist "$(BUILD_DIR)" mkdir "$(BUILD_DIR)"

$(BUILD_DIR)/dl_format.o: core/dl_format.c core/dl_format.h core/dl_types.h core/strings_en.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/dl_safety.o: core/dl_safety.c core/dl_safety.h core/dl_format.h core/dl_types.h core/strings_en.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/dl_system.o: core/dl_system.c core/dl_system.h core/dl_format.h core/dl_types.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/dl_scanner.o: core/dl_scanner.c core/dl_scanner.h core/dl_system.h core/dl_safety.h core/dl_format.h core/dl_types.h core/strings_en.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/dl_quarantine.o: core/dl_quarantine.c core/dl_quarantine.h core/dl_scanner.h core/dl_system.h core/dl_safety.h core/dl_format.h core/dl_types.h core/strings_en.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/dl_config.o: core/dl_config.c core/dl_config.h core/dl_safety.h core/dl_format.h core/dl_types.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/dl_ui.o: ui/dl_ui.c ui/dl_ui.h ui/dl_theme.h core/dl_config.h core/dl_quarantine.h core/dl_scanner.h core/dl_system.h core/dl_safety.h core/dl_format.h core/dl_types.h core/strings_en.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/main.o: ui/main.c ui/dl_ui.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/DiskLight_res.o: res/DiskLight.rc res/DiskLight.manifest res/DiskLight.ico | $(BUILD_DIR)
	$(subst /,\,$(WINDRES)) -Ires res/DiskLight.rc -O coff -o $@

$(APP_BIN): $(CORE_OBJS) $(UI_OBJS) res/mingw_manifest.spec | $(BUILD_DIR)
	$(CC) $(CFLAGS) -specs=res/mingw_manifest.spec $(CORE_OBJS) $(UI_OBJS) -o $@ -mwindows -municode $(LDFLAGS) $(SYS_LIBS)

$(TEST_CORE_BIN): $(CORE_OBJS) tests/test_core.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_core.c -o $@ $(LDFLAGS) $(SYS_LIBS)

$(TEST_SCAN_BIN): $(CORE_OBJS) tests/test_scanner.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_scanner.c -o $@ $(LDFLAGS) $(SYS_LIBS)

$(TEST_QUAR_BIN): $(CORE_OBJS) tests/test_quarantine.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_quarantine.c -o $@ $(LDFLAGS) $(SYS_LIBS)

test: $(TEST_CORE_BIN) $(TEST_SCAN_BIN) $(TEST_QUAR_BIN)
	$(subst /,\,$(TEST_CORE_BIN))
	$(subst /,\,$(TEST_SCAN_BIN))
	$(subst /,\,$(TEST_QUAR_BIN))

# Guardrail: fail the build if networking DLLs or non-system MinGW runtime DLLs appear.
check-deps: $(APP_BIN)
	@echo Checking imported DLLs on $(APP_BIN)...
	@$(subst /,\,$(OBJDUMP)) -p $(subst /,\,$(APP_BIN)) | findstr /I /C:"DLL Name:"
	@powershell -NoProfile -Command "$$d = & '$(OBJDUMP)' -p '$(APP_BIN)' | Select-String 'DLL Name:'; $$bad = $$d | Select-String -Pattern 'wininet|winhttp|ws2_32|wsock32|libgcc|libwinpthread|libstdc\+\+'; if ($$bad) { Write-Error ('Forbidden DLL import detected: ' + ($$bad -join ', ')); exit 1 } else { Write-Host 'DLL check passed: zero network or extra runtime DLLs.' }"

clean:
	@if exist "$(BUILD_DIR)" rmdir /S /Q "$(BUILD_DIR)"

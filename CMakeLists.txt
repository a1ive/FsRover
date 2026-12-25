cmake_minimum_required(VERSION 3.21)

project(FsRover VERSION 0.1 LANGUAGES C CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
	message(FATAL_ERROR "The CMake build currently targets Linux; use Rover.slnx on Windows")
endif()

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# libFuzzer build: instruments rover-grub and builds fuzz targets only.
option(ROVER_FUZZ "Build libFuzzer targets instead of LinuxRover" OFF)
set(ROVER_FUZZ_SANITIZERS "address,undefined" CACHE STRING
	"Sanitizers combined with -fsanitize=fuzzer")

if(ROVER_FUZZ)
	if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang" OR NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
		message(FATAL_ERROR "ROVER_FUZZ requires Clang (CC=clang CXX=clang++)")
	endif()
	set(ROVER_FUZZ_FLAGS -g -O1 -fno-omit-frame-pointer)
	if(ROVER_FUZZ_SANITIZERS)
		list(APPEND ROVER_FUZZ_FLAGS -fsanitize=${ROVER_FUZZ_SANITIZERS} -fno-sanitize-recover=all)
	endif()
else()
	find_package(PkgConfig REQUIRED)
	pkg_check_modules(FUSE3 REQUIRED IMPORTED_TARGET fuse3)
endif()

# Keep the Linux archive in lockstep with the curated MSVC source inventory.
# CMake substitutes the two host backends below; GUI-only sources are never read.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/grub/grub.vcxproj" GRUB_PROJECT_XML)
string(REGEX MATCHALL "<ClCompile Include=\"[^\"]+\\.c\"" GRUB_SOURCE_TAGS "${GRUB_PROJECT_XML}")
set(GRUB_SOURCES)
foreach(TAG IN LISTS GRUB_SOURCE_TAGS)
	string(REGEX REPLACE ".*Include=\"([^\"]+)\".*" "\\1" SOURCE "${TAG}")
	string(REPLACE "\\" "/" SOURCE "${SOURCE}")
	if(NOT SOURCE MATCHES "grub-core/(disk/(windisk|winfile)|fs/efivarfs)\\.c$")
		list(APPEND GRUB_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/grub/${SOURCE}")
	endif()
endforeach()
list(APPEND GRUB_SOURCES
	"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/disk/posixdisk.c"
	"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/disk/posixfile.c")

set_property(SOURCE
	"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/libgcrypt/const-time.c"
	APPEND PROPERTY COMPILE_OPTIONS -include stdint.h)

# Zstd retains the upstream layout and uses GRUB allocation.
foreach(SOURCE IN LISTS GRUB_SOURCES)
	if(SOURCE MATCHES "/grub-core/lib/zstd/.*\\.c$")
		set_property(SOURCE "${SOURCE}" APPEND PROPERTY COMPILE_DEFINITIONS
			ZSTD_DISABLE_ASM=1 ZSTD_TRACE=0 _GNU_SOURCE=1)
		set_property(SOURCE "${SOURCE}" APPEND PROPERTY INCLUDE_DIRECTORIES
			"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/posix_wrap")
		set_property(SOURCE "${SOURCE}" APPEND PROPERTY COMPILE_OPTIONS
			-ffreestanding -fno-builtin)
	endif()
endforeach()

add_library(rover-grub STATIC ${GRUB_SOURCES})
target_include_directories(rover-grub
	PUBLIC
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/rover"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/include"
	PRIVATE
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/7z"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/brotli/include"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/bzip2"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/json"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/libzbitmap"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/lzfse"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/lz4"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/minilzo"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/miniz"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/mscab"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/unrar"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/vbox"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/wimboot"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/xzembed"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/yxml"
		"${CMAKE_CURRENT_SOURCE_DIR}/grub/grub-core/lib/zstd")
target_compile_definitions(rover-grub PRIVATE
	GRUB=1
	GRUB_MACHINE_EMU=1
	MINIZ_NO_STDIO
	MINIZ_NO_DEFLATE_APIS
	Z7_CRC_NUM_TABLES=1
	Z7_PPMD_SUPPORT)
target_compile_options(rover-grub PRIVATE
	-include "${CMAKE_CURRENT_SOURCE_DIR}/grub/rover/config.h"
	-Wall -Wextra -Werror
	-Wno-unused-parameter
	-Wno-unused-function
	-Wno-sign-compare
	-Wno-missing-field-initializers
	-Wno-unknown-pragmas
	-Wno-comment
	$<$<C_COMPILER_ID:GNU>:-Wno-maybe-uninitialized>
	-Wno-format
	-Wno-parentheses
	-Wno-type-limits
	$<$<C_COMPILER_ID:Clang>:-Wno-tautological-constant-out-of-range-compare>
	-Wno-unused-const-variable
	-Wno-pointer-sign
	-Wno-unused-but-set-variable
	-Wno-unused-variable
	-Wno-implicit-fallthrough)

if(ROVER_FUZZ)
	target_compile_definitions(rover-grub PRIVATE ROVER_FUZZ=1)
	target_compile_options(rover-grub PRIVATE ${ROVER_FUZZ_FLAGS} -fsanitize=fuzzer-no-link)
	if(ROVER_FUZZ_SANITIZERS)
		# GRUB_AS_LIST() and RT_UOFFSETOF() take &((T *) 0)->field; real NULL
		# loads still fault and ASan already covers object bounds.
		target_compile_options(rover-grub PRIVATE -fno-sanitize=null,object-size)
	endif()
	target_link_options(rover-grub INTERFACE ${ROVER_FUZZ_FLAGS})

	add_executable(fs_fuzz fuzz/fs_fuzz.c)
	target_compile_options(fs_fuzz PRIVATE -Wall -Wextra -Werror ${ROVER_FUZZ_FLAGS} -fsanitize=fuzzer)
	target_link_options(fs_fuzz PRIVATE -fsanitize=fuzzer)
	target_link_libraries(fs_fuzz PRIVATE rover-grub)
	return()
endif()

include(CTest)

add_executable(LinuxRover
	LinuxRover/main.cpp
	common/fusefs.cpp
	common/extract_core.cpp)
target_include_directories(LinuxRover PRIVATE
	"${CMAKE_CURRENT_SOURCE_DIR}/common"
	"${CMAKE_CURRENT_SOURCE_DIR}/FsRover"
	"${CMAKE_CURRENT_SOURCE_DIR}/grub/rover")
target_compile_options(LinuxRover PRIVATE -Wall -Wextra -Werror)
target_link_libraries(LinuxRover PRIVATE rover-plugins rover-grub PkgConfig::FUSE3 pthread)

install(TARGETS LinuxRover RUNTIME DESTINATION bin)

# GTK 4 GUI; skipped quietly where the development package is absent,
# unless ROVER_GTK_REQUIRED asks for a hard failure (CI, AppImage builds).
option(ROVER_GTK "Build the GTK 4 GUI (GtkRover) when gtk4 is available" ON)
option(ROVER_GTK_REQUIRED "Fail when GtkRover, libmagic or msgfmt is unavailable" OFF)
if(ROVER_GTK_REQUIRED)
	set(GTKROVER_REQUIRED REQUIRED)
else()
	set(GTKROVER_REQUIRED)
endif()
if(ROVER_GTK)
	pkg_check_modules(GTK4 ${GTKROVER_REQUIRED} IMPORTED_TARGET gtk4>=4.12)
	if(GTK4_FOUND)
		include(GNUInstallDirs)
		pkg_check_modules(LIBMAGIC ${GTKROVER_REQUIRED} IMPORTED_TARGET libmagic)
		find_program(GLIB_COMPILE_RESOURCES glib-compile-resources REQUIRED)
		find_program(MSGFMT msgfmt ${GTKROVER_REQUIRED})
		# Paths relative to the binary, so a relocated install (AppImage)
		# finds its own data before the configured prefix.
		file(RELATIVE_PATH GTKROVER_LOCALEDIR_REL "${CMAKE_INSTALL_FULL_BINDIR}"
			"${CMAKE_INSTALL_FULL_LOCALEDIR}")
		file(RELATIVE_PATH GTKROVER_DATADIR_REL "${CMAKE_INSTALL_FULL_BINDIR}"
			"${CMAKE_INSTALL_FULL_DATADIR}")

		# md4c is third-party C; build it without the project's -Werror.
		add_library(rover-md4c STATIC FsRover/md4c/md4c.c FsRover/md4c/entity.c)
		# BLAKE2sp/BLAKE3 for the checksum list; also third-party C (blake3.h
		# carries MSVC-only pragmas), so likewise outside -Werror.
		add_library(rover-blake STATIC
			FsRover/blake2/blake2s-ref.c
			FsRover/blake2/blake2sp-ref.c
			FsRover/blake3/blake3.c
			FsRover/blake3_glue.c)
		target_compile_options(rover-blake PRIVATE -Wno-unknown-pragmas)

		set(GTKROVER_RESOURCES "${CMAKE_CURRENT_BINARY_DIR}/gtkrover-resources.c")
		add_custom_command(OUTPUT "${GTKROVER_RESOURCES}"
			COMMAND "${GLIB_COMPILE_RESOURCES}" --generate-source
				--sourcedir "${CMAKE_CURRENT_SOURCE_DIR}"
				--target "${GTKROVER_RESOURCES}"
				"${CMAKE_CURRENT_SOURCE_DIR}/GtkRover/gtkrover.gresource.xml"
			DEPENDS GtkRover/gtkrover.gresource.xml FsRover/help.md
				GtkRover/io.github.a1ive.FsRover.png
			VERBATIM)

		add_executable(GtkRover
			GtkRover/main.cpp
			GtkRover/inspect.cpp
			GtkRover/bitmapview.cpp
			GtkRover/window.cpp
			GtkRover/row.cpp
			GtkRover/backend.cpp
			GtkRover/cryptodlg.cpp
			GtkRover/propsdlg.cpp
			GtkRover/hexview.cpp
			GtkRover/textview.cpp
			GtkRover/imageview.cpp
			GtkRover/mdview.cpp
			GtkRover/mapview.cpp
			GtkRover/lostdlg.cpp
			GtkRover/mount.cpp
			GtkRover/hostdisk.cpp
			GtkRover/game.cpp
			common/extract_core.cpp
			common/fusefs.cpp
			common/natural_sort.cpp
			common/rover_game.cpp
			"${GTKROVER_RESOURCES}")
		target_include_directories(GtkRover PRIVATE
			"${CMAKE_CURRENT_SOURCE_DIR}/common"
			"${CMAKE_CURRENT_SOURCE_DIR}/grub/rover")
		target_compile_definitions(GtkRover PRIVATE
			GETTEXT_PACKAGE="fsrover"
			ROVER_LOCALEDIR="${CMAKE_INSTALL_FULL_LOCALEDIR}"
			ROVER_LOCALEDIR_REL="${GTKROVER_LOCALEDIR_REL}"
			ROVER_DATADIR_REL="${GTKROVER_DATADIR_REL}"
			GDK_VERSION_MIN_REQUIRED=GDK_VERSION_4_12
			GDK_VERSION_MAX_ALLOWED=GDK_VERSION_4_12)
		set_source_files_properties("${GTKROVER_RESOURCES}" PROPERTIES COMPILE_OPTIONS -w)
		target_compile_options(GtkRover PRIVATE -Wall -Wextra -Werror)
		target_link_libraries(GtkRover PRIVATE rover-plugins rover-grub rover-md4c rover-blake PkgConfig::GTK4
			PkgConfig::FUSE3 pthread)
		if(LIBMAGIC_FOUND)
			target_compile_definitions(GtkRover PRIVATE HAVE_LIBMAGIC=1)
			target_link_libraries(GtkRover PRIVATE PkgConfig::LIBMAGIC)
		else()
			message(STATUS "libmagic not found; GtkRover shows no content descriptions")
		endif()
		install(TARGETS GtkRover RUNTIME DESTINATION bin)
		install(FILES GtkRover/io.github.a1ive.FsRover.desktop
			DESTINATION "${CMAKE_INSTALL_DATADIR}/applications")
		install(FILES GtkRover/io.github.a1ive.FsRover.png
			DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/256x256/apps")

		# Translations: po/<lang>.po -> locale/<lang>/LC_MESSAGES/fsrover.mo next
		# to the binary (found there when run uninstalled) and installed.
		if(MSGFMT)
			file(GLOB GTKROVER_PO "${CMAKE_CURRENT_SOURCE_DIR}/GtkRover/po/*.po")
			set(GTKROVER_MO)
			foreach(PO IN LISTS GTKROVER_PO)
				get_filename_component(LANG "${PO}" NAME_WE)
				set(MO "${CMAKE_CURRENT_BINARY_DIR}/locale/${LANG}/LC_MESSAGES/fsrover.mo")
				add_custom_command(OUTPUT "${MO}"
					COMMAND "${CMAKE_COMMAND}" -E make_directory
						"${CMAKE_CURRENT_BINARY_DIR}/locale/${LANG}/LC_MESSAGES"
					COMMAND "${MSGFMT}" --check -o "${MO}" "${PO}"
					DEPENDS "${PO}"
					VERBATIM)
				list(APPEND GTKROVER_MO "${MO}")
				install(FILES "${MO}" DESTINATION "${CMAKE_INSTALL_LOCALEDIR}/${LANG}/LC_MESSAGES")
			endforeach()
			add_custom_target(gtkrover-translations DEPENDS ${GTKROVER_MO})
			add_dependencies(GtkRover gtkrover-translations)
		endif()
	else()
		message(STATUS "gtk4 >= 4.12 not found; GtkRover is not built")
	endif()
endif()

include(common/plugin/build.cmake)

if(BUILD_TESTING)
	find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
	add_executable(product_probe tests/product_probe.cpp tests/fusefs_probe.cpp tests/readlink_probe.cpp tests/filemap_probe.c tests/printf_probe.c tests/strtol_probe.c
		common/extract_core.cpp common/fusefs.cpp)
	set_property(SOURCE tests/filemap_probe.c tests/printf_probe.c tests/strtol_probe.c APPEND PROPERTY COMPILE_OPTIONS
		-include "${CMAKE_CURRENT_SOURCE_DIR}/grub/rover/config.h")
	target_compile_options(product_probe PRIVATE -Wall -Wextra -Werror)
	target_link_libraries(product_probe PRIVATE rover-grub pthread)
	add_test(NAME product-regression
		COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/run_product.py"
			--cli $<TARGET_FILE:LinuxRover> --probe $<TARGET_FILE:product_probe>
			--output "${CMAKE_CURRENT_BINARY_DIR}/product-tests")
	set_tests_properties(product-regression PROPERTIES TIMEOUT 300)
	if(TARGET font)
		add_executable(font_check tests/plugin/font_linux.cpp GtkRover/backend.cpp)
		target_compile_options(font_check PRIVATE -Wall -Wextra -Werror)
		target_link_libraries(font_check PRIVATE rover-plugins rover-grub PkgConfig::GTK4 pthread)
		add_test(NAME plugin-font
			COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/plugin/font_linux.py"
				$<TARGET_FILE:font_check>)
		set_tests_properties(plugin-font PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
	endif()
	if(TARGET entropy)
		add_subdirectory(tests/plugin/abi)
		add_library(parser_fixture MODULE tests/plugin/parser_fixture.cpp)
		add_executable(parser_check tests/plugin/parser_check.cpp)
		target_compile_options(parser_fixture PRIVATE -Wall -Wextra -Werror)
		target_compile_options(parser_check PRIVATE -Wall -Wextra -Werror)
		target_link_libraries(parser_check PRIVATE rover-plugins pthread)
		add_test(NAME plugin-isolation COMMAND parser_check $<TARGET_FILE:parser_fixture>)
		set_tests_properties(plugin-isolation PROPERTIES TIMEOUT 60)
		set(cert_gtk_args)
		if(TARGET GtkRover)
			add_executable(cert_gtk_check tests/plugin/cert_gtk.cpp GtkRover/backend.cpp)
			target_compile_options(cert_gtk_check PRIVATE -Wall -Wextra -Werror)
			target_link_libraries(cert_gtk_check PRIVATE rover-plugins rover-grub PkgConfig::GTK4 pthread)
			set(cert_gtk_args --gtk $<TARGET_FILE:cert_gtk_check>)
		endif()
		add_test(NAME plugin-cert
			COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/plugin/cert.py"
				$<TARGET_FILE:LinuxRover> ${cert_gtk_args})
		set_tests_properties(plugin-cert PROPERTIES TIMEOUT 90)
		add_test(NAME plugin-inspection
			COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/plugin/inspect_cli.py"
				$<TARGET_FILE:LinuxRover>)
	endif()
	add_test(NAME fmod-regression
		COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/fmod.py"
			--cli $<TARGET_FILE:LinuxRover>)
endif()

# SPDX-License-Identifier: GPL-3.0-or-later
# Keep both frontends on the same reviewed, build-pinned packages.
option(ROVER_BUNDLE_SMART "Build the Linux x64 SMART DeviceTool (requires submodule)" OFF)
option(ROVER_BUNDLE_FLASHID "Build the Linux x64 SSD Flash ID DeviceTool" OFF)
set(ROVER_PLUGIN_DIR "${CMAKE_CURRENT_BINARY_DIR}/plugins")
set(packages)
set(modules)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
	foreach(name entropy pe exif)
		add_library(${name} MODULE plugins/${name}/${name}.c)
		target_include_directories(${name} PRIVATE sdk)
		target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)
		target_link_options(${name} PRIVATE -Wl,--no-undefined)
		set_target_properties(${name} PROPERTIES PREFIX "" C_VISIBILITY_PRESET hidden
			LIBRARY_OUTPUT_DIRECTORY "${ROVER_PLUGIN_DIR}/${name}")
		set(template "${CMAKE_CURRENT_SOURCE_DIR}/plugins/${name}/plugin.json.in")
		set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${template}")
		file(READ "${template}" json)
		string(REPLACE "windows-@ARCH@" "linux-x64" json "${json}")
		string(REPLACE ".dll\"" ".so\"" json "${json}")
		file(CONFIGURE OUTPUT "${ROVER_PLUGIN_DIR}/${name}/plugin.json" CONTENT "${json}" @ONLY)
		list(APPEND packages ${name})
		list(APPEND modules ${name})
	endforeach()
	target_link_libraries(entropy PRIVATE m)
elseif(ROVER_BUNDLE_SMART OR ROVER_BUNDLE_FLASHID)
	message(FATAL_ERROR "Device packages require Linux x86-64")
endif()
if(ROVER_BUNDLE_SMART)
	add_subdirectory(plugins/smart smart-build)
	list(APPEND packages smart)
	list(APPEND modules smart)
	install(FILES plugins/smart/third_party/smartmontools/COPYING
		plugins/smart/third_party/smartmontools/doc/AUTHORS
		plugins/smart/third_party/BSD_LICENSE plugins/smart/third_party/Linux-syscall-note
		DESTINATION share/licenses/fsrover/smartmontools)
endif()
if(ROVER_BUNDLE_FLASHID)
	add_subdirectory(plugins/flashid flash-build)
	list(APPEND packages flashid)
	list(APPEND modules flash_plugin)
	install(FILES plugins/flashid/LICENSE DESTINATION share/licenses/fsrover/flashid)
endif()
set(inputs)
foreach(name IN LISTS packages)
	set(dir "${ROVER_PLUGIN_DIR}/${name}")
	list(APPEND inputs "${dir}/plugin.json" "${dir}/${name}.so")
	# Preserve the exact hashed bytes even on installation with --strip.
	install(FILES "${dir}/plugin.json" "${dir}/${name}.so" DESTINATION bin/plugins/${name} COMPONENT RoverPlugins)
endforeach()
set(hashes "${CMAKE_CURRENT_BINARY_DIR}/bundled_plugins.inc")
add_custom_command(OUTPUT "${hashes}"
	COMMAND "${CMAKE_COMMAND}" "-Dpackages=${packages}" "-Droot=${ROVER_PLUGIN_DIR}"
		"-Doutput=${hashes}" -P "${CMAKE_CURRENT_LIST_DIR}/hash.cmake"
	DEPENDS ${modules} ${inputs} "${CMAKE_CURRENT_LIST_DIR}/hash.cmake" VERBATIM)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
add_library(rover-plugins STATIC common/plugin/inspect.cpp common/plugin/linux_block.cpp
	common/plugin/isolation.cpp common/plugin/parser.cpp
	common/plugin/manifest.cpp common/plugin/report.cpp "${hashes}")
target_include_directories(rover-plugins PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
target_compile_options(rover-plugins PRIVATE -Wall -Wextra -Werror)
target_link_libraries(rover-plugins PRIVATE rover-grub OpenSSL::Crypto ${CMAKE_DL_LIBS})

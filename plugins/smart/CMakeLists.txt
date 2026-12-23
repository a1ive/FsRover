cmake_minimum_required(VERSION 3.21)
project(RoverSmart LANGUAGES CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
	message(FATAL_ERROR "The checked-in Linux configuration targets x86-64")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(vendor "${CMAKE_CURRENT_SOURCE_DIR}/third_party/smartmontools")
if(NOT EXISTS "${vendor}/.git")
	message(FATAL_ERROR "Run git submodule update --init -- plugins/smart/third_party/smartmontools from the repository root")
endif()
find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
set(patched "${CMAKE_CURRENT_BINARY_DIR}/patched")
add_custom_target(prepare_smartmon
	COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/prepare.py" "${patched}"
	BYPRODUCTS "${patched}/lib/knowndrives.cpp" "${patched}/lib/os_win32.cpp"
		"${patched}/include/smartmon/knowndrives.h" "${patched}/drivedb/drivedb.h"
	VERBATIM)

set(sources
	append_sprintf.cpp
	atacmdnames.cpp
	atacmds.cpp
	dev_areca.cpp
	dev_ata_cmd_set.cpp
	dev_intelliprop.cpp
	dev_interface.cpp
	dev_jmb39x_raid.cpp
	dev_parse_debug.cpp
	farmcmds.cpp
	hexdump.cpp
	json.cpp
	nvmecmds.cpp
	scsiata.cpp
	scsicmds.cpp
	scsinvme.cpp
	utility.cpp
	os_linux.cpp)
list(TRANSFORM sources PREPEND "${vendor}/lib/")
add_library(smartmon STATIC ${sources} "${patched}/lib/knowndrives.cpp")
add_dependencies(smartmon prepare_smartmon)
set_target_properties(smartmon PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_include_directories(smartmon PUBLIC config/linux config "${patched}/include" "${vendor}/include"
	PRIVATE "${patched}/drivedb" "${vendor}/lib")
target_compile_definitions(smartmon PRIVATE HAVE_CONFIG_H)
target_compile_options(smartmon PRIVATE -ffunction-sections -fdata-sections)

if(NOT DEFINED ROVER_PLUGIN_DIR)
	set(ROVER_PLUGIN_DIR "${CMAKE_CURRENT_BINARY_DIR}/plugins")
endif()
set(package "${ROVER_PLUGIN_DIR}/smart")
set(SMART_TARGET linux-x64)
set(SMART_MODULE smart.so)
set(SMART_MINOR 2)
configure_file(plugin.json.in "${package}/plugin.json" @ONLY)
set(protocols report.cpp ata.cpp nvme.cpp scsi.cpp)
add_library(smart MODULE plugin.cpp device.cpp ${protocols} ../../common/plugin/linux_block.cpp)
set_target_properties(smart PROPERTIES PREFIX "" LIBRARY_OUTPUT_DIRECTORY "${package}"
	LINK_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/exports.map")
target_compile_options(smart PRIVATE -Wall -Wextra -Werror)
target_include_directories(smart PRIVATE ../../sdk)
target_link_libraries(smart PRIVATE smartmon)
target_link_options(smart PRIVATE -Wl,--no-undefined -Wl,--gc-sections
	"-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map")

include(CTest)
if(BUILD_TESTING)
	add_executable(smartcheck ../../tests/plugin/smart/smartcheck.cpp)
	target_include_directories(smartcheck PRIVATE ../../sdk)
	target_compile_options(smartcheck PRIVATE -Wall -Wextra -Werror)
	target_link_libraries(smartcheck PRIVATE ${CMAKE_DL_LIBS})
	add_dependencies(smartcheck smart)
	add_test(NAME smartcheck COMMAND smartcheck)

	add_executable(smartdb ../../tests/plugin/smart/database.cpp ../../tests/plugin/smart/protocols.cpp
		../../tests/plugin/smart/bridges.cpp ${protocols} ../../common/plugin/report.cpp)
	target_include_directories(smartdb PRIVATE ../../sdk)
	target_link_libraries(smartdb PRIVATE smartmon)
	target_compile_options(smartdb PRIVATE -Wall -Wextra -Werror)
	add_test(NAME smartdb COMMAND smartdb)

	add_executable(device_host ../../tests/plugin/smart/device_host.cpp ../../common/plugin/linux_block.cpp)
	target_compile_options(device_host PRIVATE -Wall -Wextra -Werror)
	target_link_libraries(device_host PRIVATE ${CMAKE_DL_LIBS})
	add_dependencies(device_host smart)
	add_test(NAME device_host COMMAND device_host)
	set_tests_properties(smartcheck device_host PROPERTIES WORKING_DIRECTORY "${ROVER_PLUGIN_DIR}/..")
endif()

# @author Soo Han, Kim (princeb612.kr@gmail.com)
# @desc
# Revision History
# Date         Name                Description
#

file (GLOB FILEGROUP_SDK_HEADER_BASE
    ${PROJECT_SOURCE_DIR}/sdk/base/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/basic/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/encoding/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/encoding/detail/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/encoding/lowlevel/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/graph/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/nostd/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/pattern/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/stream/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/stream/lowlevel/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/string/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/system/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/base/unittest/*.hpp
)

file (GLOB FILEGROUP_SDK_SOURCE_BASE
    ${PROJECT_SOURCE_DIR}/sdk/base/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/basic/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/encoding/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/encoding/detail/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/encoding/lowlevel/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/nostd/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/pattern/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/stream/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/stream/lowlevel/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/string/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/system/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/unittest/*.cpp
)

file (GLOB FILEGROUP_SDK_SOURCE_BASE_LINUX
    ${PROJECT_SOURCE_DIR}/sdk/base/system/linux/*.cpp
)

file (GLOB FILEGROUP_SDK_SOURCE_BASE_WIN32
    ${PROJECT_SOURCE_DIR}/sdk/base/stream/windows/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/string/windows/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/system/windows/*.cpp
)

file (GLOB FILEGROUP_SDK_SOURCE_BASE_WIN32_UNICODE
    ${PROJECT_SOURCE_DIR}/sdk/base/basic/unicode/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/stream/unicode/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/string/unicode/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/base/system/windows/unicode/*.cpp
)

set_source_files_properties(${FILEGROUP_SDK_SOURCE_BASE_WIN32_UNICODE} PROPERTIES SKIP_PRECOMPILE_HEADERS ON)

if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set (FILEGROUP_SDK_BASE ${FILEGROUP_SDK_HEADER_BASE} ${FILEGROUP_SDK_SOURCE_BASE} ${FILEGROUP_SDK_SOURCE_BASE_LINUX})
    set (PLATFORM_LIB_SDK_BASE dl)
elseif (WIN32)
    set (FILEGROUP_SDK_BASE ${FILEGROUP_SDK_HEADER_BASE} ${FILEGROUP_SDK_SOURCE_BASE} ${FILEGROUP_SDK_SOURCE_BASE_WIN32} ${FILEGROUP_SDK_SOURCE_BASE_WIN32_UNICODE})
    set (PLATFORM_LIB_SDK_BASE ws2_32)
endif ()

if(NOT ${CMAKE_VERSION} VERSION_LESS "3.8.0")
source_group(TREE "${CMAKE_CURRENT_SOURCE_DIR}" FILES ${FILEGROUP_SDK_BASE})
endif ()

if (SUPPORT_STATIC GREATER 0)
    makelib(${PROJECT_SDK_MODULE_BASE} STATIC FILEGROUP_SDK_BASE FILEGROUP_SDK_HEADER_BASE PLATFORM_LIB_SDK_BASE)
endif ()

if (SUPPORT_SHARED GREATER 0)
    configure_file(
        ${PROJECT_SOURCE_DIR}/sdk/base/resource.rc.in
        ${PROJECT_BINARY_DIR}/sdk/base/resource.rc
        @ONLY
    )
    set (FILEGROUP_SDK_BASE ${FILEGROUP_SDK_BASE} ${PROJECT_BINARY_DIR}/sdk/base/resource.rc)
    makelib(${PROJECT_SDK_MODULE_BASE} SHARED FILEGROUP_SDK_BASE FILEGROUP_SDK_HEADER_BASE PLATFORM_LIB_SDK_BASE)
    set_target_properties(${PROJECT_SDK_MODULE_BASE}-shared PROPERTIES COMPILE_DEFINITIONS "SUPPORT_SHARED=1;HOTPLACE_BASE_SHARED=1")
endif ()

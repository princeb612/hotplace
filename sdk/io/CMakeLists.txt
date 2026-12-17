# @author Soo Han, Kim (princeb612.kr@gmail.com)
# @desc
# Revision History
# Date         Name                Description
#

file (GLOB FILEGROUP_SDK_HEADER_IO
    ${PROJECT_SOURCE_DIR}/sdk/io/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/advisor/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/builtin/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/constraints/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/infobjclass/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/parameterized/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/structural/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/visitor/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/runtime/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/compiler/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/loader/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/basic/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/cbor/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/parser/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/parser/resource/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/parser/tools/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/stream/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/string/*.hpp
    ${PROJECT_SOURCE_DIR}/sdk/io/system/*.hpp
)

file (GLOB FILEGROUP_SDK_SOURCE_IO
    ${PROJECT_SOURCE_DIR}/sdk/io/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/advisor/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/builtin/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/constraints/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/infobjclass/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/semantic/parameterized/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/structural/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/basic/visitor/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/runtime/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/compiler/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/loader/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/basic/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/cbor/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/parser/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/parser/resource/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/parser/tools/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/string/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/stream/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/system/*.cpp
)

file (GLOB FILEGROUP_SDK_SOURCE_IO_RESOURCE
    ${PROJECT_SOURCE_DIR}/sdk/io/asn.1/resource/table/*.cpp
)

file (GLOB FILEGROUP_SDK_SOURCE_IO_LINUX
    ${PROJECT_SOURCE_DIR}/sdk/io/stream/linux/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/system/linux/*.cpp
)

file (GLOB FILEGROUP_SDK_SOURCE_IO_WIN32
    ${PROJECT_SOURCE_DIR}/sdk/io/basic/windows/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/stream/windows/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/string/windows/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/system/windows/*.cpp
)

file (GLOB FILEGROUP_SDK_SOURCE_IO_WIN32_UNICODE
    ${PROJECT_SOURCE_DIR}/sdk/io/stream/unicode/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/string/unicode/*.cpp
    ${PROJECT_SOURCE_DIR}/sdk/io/system/windows/unicode/*.cpp
)

set_source_files_properties(${FILEGROUP_SDK_SOURCE_IO_WIN32_UNICODE} PROPERTIES SKIP_PRECOMPILE_HEADERS ON)
if ("${CMAKE_CXX_COMPILER_ID}" STREQUAL "GNU")
set_source_files_properties(${FILEGROUP_SDK_SOURCE_IO_RESOURCE} PROPERTIES COMPILE_FLAGS "-g0 -O1 -Wa,-mbig-obj")
endif ()

if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set (FILEGROUP_SDK_IO ${FILEGROUP_SDK_HEADER_IO} ${FILEGROUP_SDK_SOURCE_IO} ${FILEGROUP_SDK_SOURCE_IO_RESOURCE} ${FILEGROUP_SDK_SOURCE_IO_LINUX})
    set (PLATFORM_LIB_SDK_IO z)
elseif (WIN32)
    set (FILEGROUP_SDK_IO ${FILEGROUP_SDK_HEADER_IO} ${FILEGROUP_SDK_SOURCE_IO} ${FILEGROUP_SDK_SOURCE_IO_RESOURCE} ${FILEGROUP_SDK_SOURCE_IO_WIN32} ${FILEGROUP_SDK_SOURCE_IO_WIN32_UNICODE})
    if ("${CMAKE_CXX_COMPILER_ID}" STREQUAL "GNU")
        set (PLATFORM_LIB_SDK_IO ws2_32 z)
    elseif ("${CMAKE_CXX_COMPILER_ID}" STREQUAL "MSVC")
        if (SUPPORT_DEBUG)
            set (PLATFORM_LIB_SDK_IO ws2_32 zd)
        else (1)
            set (PLATFORM_LIB_SDK_IO ws2_32 z)
        endif ()
    endif ()
endif ()

if (PROJECT_SDK_USE_STD_REGEX EQUAL 0)
set (PLATFORM_LIB_SDK_IO ${PLATFORM_LIB_SDK_IO} pcre)
endif ()

if(NOT ${CMAKE_VERSION} VERSION_LESS "3.8.0")
source_group(TREE "${CMAKE_CURRENT_SOURCE_DIR}" FILES ${FILEGROUP_SDK_IO})
endif ()

if (SUPPORT_STATIC GREATER 0)
    set (PROJECT_SDK_MODULE_DEPENDENCIES_IO_STATIC ${PROJECT_SDK_MODULE_BASE}-static)
    makelibdep(${PROJECT_SDK_MODULE_IO} STATIC FILEGROUP_SDK_IO FILEGROUP_SDK_HEADER_IO PROJECT_SDK_MODULE_DEPENDENCIES_IO_STATIC PLATFORM_LIB_SDK_IO)
endif ()

if (SUPPORT_SHARED GREATER 0)
    configure_file(
        ${PROJECT_SOURCE_DIR}/sdk/io/resource.rc.in
        ${PROJECT_BINARY_DIR}/sdk/io/resource.rc
        @ONLY
    )
    set (FILEGROUP_SDK_IO ${FILEGROUP_SDK_IO} ${PROJECT_BINARY_DIR}/sdk/io/resource.rc)
    set (PROJECT_SDK_MODULE_DEPENDENCIES_IO_SHARED ${PROJECT_SDK_MODULE_BASE}-shared)
    makelibdep(${PROJECT_SDK_MODULE_IO} SHARED FILEGROUP_SDK_IO FILEGROUP_SDK_HEADER_IO PROJECT_SDK_MODULE_DEPENDENCIES_IO_SHARED PLATFORM_LIB_SDK_IO)
    set_target_properties(${PROJECT_SDK_MODULE_IO}-shared PROPERTIES COMPILE_DEFINITIONS "SUPPORT_SHARED=1;HOTPLACE_IO_SHARED=1")
endif ()

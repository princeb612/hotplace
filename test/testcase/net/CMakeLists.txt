# @author Soo Han, Kim (princeb612.kr@gmail.com)
# @desc
# Revision History
# Date         Name                Description
#

set (module net)
file (GLOB SOURCE_FILES
    *.cpp
    basic/*.cpp
    hpack/*.cpp
    http/*.cpp
    gpt/*.cpp
    gpt/http/*.cpp
    gpt/http1/*.cpp
    gpt/http2/*.cpp
    gpt/hpack/*.cpp
    gpt/session/*.cpp
    qpack/*.cpp
)
# Linux-only tests
file (GLOB SOURCE_FILES_LINUX
    gpt/linux/*.cpp
)
# Windows-only tests
file (GLOB SOURCE_FILES_WINDOWS
    gpt/windows/*.cpp
)
file (GLOB HEADER_FILES *.hpp ${PROJECT_SOURCE_DIR}/*.hpp gpt/*.hpp gpt/http/*.hpp gpt/http1/*.hpp gpt/http2/*.hpp gpt/hpack/*.hpp)

file (GLOB DATA_FILES
    *.yml
    basic/*.yml
    hpack/*.yml
    http/*.yml
)

if (CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set (SOURCE_FILES ${SOURCE_FILES} ${SOURCE_FILES_LINUX})
    set (PLATFORM_LIB_SDK_BASE dl)
elseif (WIN32)
    set (SOURCE_FILES ${SOURCE_FILES} ${SOURCE_FILES_WINDOWS})
    set (PLATFORM_LIB_SDK_BASE ws2_32)
endif ()

if(NOT ${CMAKE_VERSION} VERSION_LESS "3.8.0")
source_group(TREE "${CMAKE_CURRENT_SOURCE_DIR}" FILES ${SOURCE_FILES})
endif ()

file (COPY ${DATA_FILES} DESTINATION ${PROJECT_BINARY_DIR}/test/testcase/${module}/)

if (WIN32)
    set (SOURCE_FILES ${SOURCE_FILES} ${PROJECT_BINARY_DIR}/test/testcase/${module}/resource.rc)
endif ()
maketest (${module} SOURCE_FILES HEADER_FILES PROJECT_SDK_MODULE_DEPENDENCIES PROJECT_SDK_PLATFORM_DEPENDENCIES 1)

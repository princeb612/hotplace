# @author Soo Han, Kim (princeb612.kr@gmail.com)
# @desc
# Revision History
# Date         Name                Description
#

set (module tls)
file (GLOB SOURCE_FILES
    *.cpp
    gpt/certificate/*.cpp
    gpt/common/*.cpp
    gpt/handshake/*.cpp
    gpt/interoperability/*.cpp
    gpt/key_schedule/*.cpp
    gpt/negotiation/*.cpp
    gpt/post_handshake/*.cpp
    gpt/record/*.cpp
    gpt/renegotiation/*.cpp
    gpt/transport/*.cpp
)
file (GLOB HEADER_FILES
    *.hpp
    gpt/certificate/*.hpp
    gpt/common/*.hpp
    gpt/handshake/*.hpp
    gpt/interoperability/*.hpp
    gpt/key_schedule/*.hpp
    gpt/negotiation/*.hpp
    gpt/post_handshake/*.hpp
    gpt/record/*.hpp
    gpt/renegotiation/*.hpp
    gpt/transport/*.hpp
)

file (GLOB DATA_FILES *.yml)
file (COPY ${DATA_FILES} DESTINATION ${PROJECT_BINARY_DIR}/test/testcase/${module}/)

include_directories (
    ${PROJECT_SOURCE_DIR}/test/testcase/tls
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/certificate
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/common
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/handshake
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/interoperability
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/key_schedule
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/negotiation
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/post_handshake
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/record
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/renegotiation
    ${PROJECT_SOURCE_DIR}/test/testcase/tls/gpt/transport
)

if (WIN32)
    set (SOURCE_FILES ${SOURCE_FILES} ${PROJECT_BINARY_DIR}/test/testcase/${module}/resource.rc)
endif ()
maketest (${module} SOURCE_FILES HEADER_FILES PROJECT_SDK_MODULE_DEPENDENCIES PROJECT_SDK_PLATFORM_DEPENDENCIES 1)

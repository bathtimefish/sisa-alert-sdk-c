cmake_minimum_required(VERSION 3.16)
project(sisa_alert_sdk VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)

add_library(sisa_alert_sdk src/sisa_alert_sdk.c)
target_include_directories(sisa_alert_sdk PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>)
target_link_libraries(sisa_alert_sdk PUBLIC CURL::libcurl OpenSSL::Crypto)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(sisa_alert_sdk PRIVATE -Wall -Wextra)
endif()

# Standalone build: examples and tests on. As a subproject (add_subdirectory / FetchContent): off.
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    set(SISA_ALERT_SDK_STANDALONE ON)
else()
    set(SISA_ALERT_SDK_STANDALONE OFF)
endif()
option(SISA_ALERT_SDK_BUILD_EXAMPLES "Build example programs" ${SISA_ALERT_SDK_STANDALONE})
option(SISA_ALERT_SDK_BUILD_TESTS "Build tests (POSIX only)" ${SISA_ALERT_SDK_STANDALONE})

if(SISA_ALERT_SDK_BUILD_EXAMPLES)
    add_executable(send_alert_example examples/send_alert.c)
    target_link_libraries(send_alert_example PRIVATE sisa_alert_sdk)
endif()

if(SISA_ALERT_SDK_BUILD_TESTS AND UNIX)
    enable_testing()
    find_package(Threads REQUIRED)
    add_executable(test_client tests/test_client.c)
    target_link_libraries(test_client PRIVATE sisa_alert_sdk Threads::Threads)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_client PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME client COMMAND test_client)
endif()

include(GNUInstallDirs)
install(TARGETS sisa_alert_sdk ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES include/sisa_alert_sdk.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

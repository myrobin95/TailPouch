cmake_minimum_required(VERSION 3.25)

# The full version drives the UI and resource strings. CMake and PE numeric fields use its core.
set(TAILPOUCH_VERSION "0.1.0-dev.1")
set(version_number "(0|[1-9][0-9]*)")
set(version_pattern "^(${version_number}[.]${version_number}[.]${version_number})(-dev[.][1-9][0-9]*)?$")
if(NOT TAILPOUCH_VERSION MATCHES "${version_pattern}")
    message(FATAL_ERROR "TailPouch version must use X.Y.Z or X.Y.Z-dev.N")
endif()
set(tailpouch_version_core "${CMAKE_MATCH_1}")
set(tailpouch_version_flags "0x0L")
if(CMAKE_MATCH_5)
    set(tailpouch_version_flags "VS_FF_PRERELEASE")
endif()
project(TailPouch VERSION "${tailpouch_version_core}" LANGUAGES C CXX RC)
foreach(component IN ITEMS "${PROJECT_VERSION_MAJOR}" "${PROJECT_VERSION_MINOR}" "${PROJECT_VERSION_PATCH}")
    if(component GREATER 65535)
        message(FATAL_ERROR "Each TailPouch version component must fit a 16-bit Windows resource field")
    endif()
endforeach()
message(STATUS "TailPouch version: ${TAILPOUCH_VERSION}")

set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
include(CTest)

include(FetchContent)
function(add_legacy_websocket_dependency)
    set(BUILD_TESTING OFF)
    set(BUILD_CURL_EXE OFF)
    set(BUILD_SHARED_LIBS OFF)
    set(BUILD_STATIC_LIBS ON)
    set(BUILD_EXAMPLES OFF)
    set(BUILD_LIBCURL_DOCS OFF)
    set(BUILD_MISC_DOCS OFF)
    set(CURL_DISABLE_INSTALL ON)
    set(CURL_TARGET_WINDOWS_VERSION "0x0601" CACHE STRING "Minimum Windows version for libcurl")
    set(CURL_USE_SCHANNEL ON)
    set(CURL_USE_OPENSSL OFF)
    set(CURL_USE_LIBPSL OFF)
    set(CURL_USE_LIBSSH2 OFF)
    set(USE_NGHTTP2 OFF)
    set(USE_LIBIDN2 OFF)
    set(ENABLE_UNIX_SOCKETS OFF)
    foreach(codec ZLIB BROTLI ZSTD)
        set(CURL_${codec} "OFF" CACHE STRING "Disable optional libcurl decompressor" FORCE)
    endforeach()
    foreach(protocol DICT FILE FTP GOPHER IMAP IPFS LDAP LDAPS MQTT POP3 RTSP SMTP TELNET TFTP)
        set(CURL_DISABLE_${protocol} ON)
    endforeach()
    foreach(feature ALTSVC COOKIES DOH HSTS MIME NETRC)
        set(CURL_DISABLE_${feature} ON)
    endforeach()
    FetchContent_Declare(curl
        URL https://codeload.github.com/curl/curl/tar.gz/3163ec065643ba20709f190111f42c3e1fe95273
        URL_HASH SHA256=9DC0B74994D293D99DD57EC46193B8C9017298B8BC2481D026EF5A2B5EDEB759
        DOWNLOAD_EXTRACT_TIMESTAMP FALSE
    )
    FetchContent_MakeAvailable(curl)
endfunction()
add_legacy_websocket_dependency()
FetchContent_GetProperties(curl SOURCE_DIR curl_license_directory)

set(CRYPTO_DIR third_party/microlink/wireguard/crypto/refc)
add_library(native_protocol STATIC
    third_party/microlink/ml_noise.c
    third_party/microlink/ml_h2.c
    third_party/microlink/nacl_box.c
    ${CRYPTO_DIR}/blake2s.c
    ${CRYPTO_DIR}/chacha20.c
    ${CRYPTO_DIR}/chacha20poly1305.c
    ${CRYPTO_DIR}/poly1305-donna.c
    ${CRYPTO_DIR}/x25519.c
    src/crypto_platform.c
    third_party/cjson/cJSON.c
    src/random.c
)
target_include_directories(native_protocol PUBLIC src ${CRYPTO_DIR} third_party/cjson third_party/microlink)
target_compile_definitions(native_protocol PRIVATE _CRT_SECURE_NO_WARNINGS)
target_compile_options(native_protocol PRIVATE /utf-8)

set(WIREGUARD third_party/microlink/wireguard)
set(LWIP third_party/lwip)
set(LWIP_CORE ${LWIP}/src/core)
add_library(native_network STATIC
    ${WIREGUARD}/wireguard.c
    ${WIREGUARD}/wireguardif.c
    ${WIREGUARD}/wireguard-filter.c
    ${LWIP_CORE}/def.c
    ${LWIP_CORE}/inet_chksum.c
    ${LWIP_CORE}/init.c
    ${LWIP_CORE}/ip.c
    ${LWIP_CORE}/mem.c
    ${LWIP_CORE}/memp.c
    ${LWIP_CORE}/netif.c
    ${LWIP_CORE}/pbuf.c
    ${LWIP_CORE}/stats.c
    ${LWIP_CORE}/tcp.c
    ${LWIP_CORE}/tcp_in.c
    ${LWIP_CORE}/tcp_out.c
    ${LWIP_CORE}/timeouts.c
    ${LWIP_CORE}/udp.c
    ${LWIP_CORE}/ipv4/ip4.c
    ${LWIP_CORE}/ipv4/ip4_addr.c
    src/network_platform.c
)
target_include_directories(native_network PUBLIC src ${WIREGUARD} ${LWIP} ${LWIP}/src/include)
target_compile_definitions(native_network PRIVATE _CRT_SECURE_NO_WARNINGS _WIN32_WINNT=0x0601 WINVER=0x0601)
target_compile_options(native_network PRIVATE /utf-8)
target_link_libraries(native_network PUBLIC native_protocol)

add_executable(TailPouch WIN32
    src/main.cpp
    src/port_mapping_ids.h
    src/port_mappings.cpp
    src/port_mappings.h
    src/control.cpp
    src/transport.cpp
    src/legacy_websocket.cpp
    src/legacy_websocket.h
    src/state.cpp
    src/tunnel.cpp
    src/relay.cpp
    src/ipv4_packet.cpp
    src/ipv4_packet.h
    src/system_tunnel.cpp
    src/system_tunnel.h
    third_party/wintun/wintun.h
)
target_include_directories(TailPouch PRIVATE third_party/wintun)
set(wintun_resource "")
if(CMAKE_VS_PLATFORM_NAME STREQUAL "x64" OR CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
    set(wintun_library "${CMAKE_CURRENT_SOURCE_DIR}/third_party/wintun/wintun.dll")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${wintun_library}")
    file(SHA256 "${wintun_library}" wintun_hash)
    if(NOT wintun_hash STREQUAL "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce")
        message(FATAL_ERROR "The bundled Wintun 0.14.1 DLL does not match the upstream release")
    endif()
    set(wintun_resource "102 RCDATA \"${wintun_library}\"")
endif()
set(LICENSE_FILES
    LICENSE
    third_party/microlink/LICENSE
    third_party/microlink/wireguard/LICENSE
    third_party/microlink/wireguard/crypto/refc/x25519-license.txt
    third_party/lwip/COPYING
    third_party/cjson/LICENSE
    third_party/wintun/LICENSE.txt
)
set(LICENSE_TEXT "")
foreach(license_file IN LISTS LICENSE_FILES)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${license_file}")
    file(READ "${CMAKE_CURRENT_SOURCE_DIR}/${license_file}" license_content)
    string(APPEND LICENSE_TEXT "${license_file}\r\n\r\n${license_content}\r\n\r\n")
endforeach()
file(READ "${curl_license_directory}/COPYING" curl_license)
string(APPEND LICENSE_TEXT "curl/COPYING\r\n\r\n${curl_license}\r\n")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/THIRD-PARTY.txt" "${LICENSE_TEXT}")
configure_file(src/resources.rc.in resources.rc @ONLY)
target_sources(TailPouch PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/resources.rc")
target_compile_features(TailPouch PRIVATE cxx_std_20)
target_compile_definitions(TailPouch PRIVATE
    UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX CURL_STATICLIB _WIN32_WINNT=0x0601 WINVER=0x0601
    "TAILPOUCH_VERSION=L\"${TAILPOUCH_VERSION}\""
)
target_compile_options(TailPouch PRIVATE /W4 /utf-8 /permissive- /EHsc)
set(HEADSCALE_DEFAULT_SERVER "" CACHE STRING "Default HTTPS Headscale origin")
if(HEADSCALE_DEFAULT_SERVER)
    if(NOT HEADSCALE_DEFAULT_SERVER MATCHES "^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$")
        message(FATAL_ERROR "HEADSCALE_DEFAULT_SERVER must be an HTTPS origin")
    endif()
    target_compile_definitions(TailPouch PRIVATE
        "PORTABLE_HEADSCALE_DEFAULT_SERVER=L\"${HEADSCALE_DEFAULT_SERVER}\"")
endif()
target_link_options(TailPouch PRIVATE
    /SUBSYSTEM:WINDOWS,6.01
    /MANIFESTUAC:"level='asInvoker' uiAccess='false'"
)
target_link_libraries(TailPouch PRIVATE
    native_network CURL::libcurl winhttp crypt32 bcrypt shell32 advapi32 user32 gdi32 ole32 ws2_32 comctl32 iphlpapi
)
if(BUILD_TESTING)
    target_compile_definitions(TailPouch PRIVATE PORTABLE_HEADSCALE_TEST_BUILD)
    add_test(NAME native-self-test COMMAND TailPouch --self-test)
    add_test(NAME native-settings-test COMMAND TailPouch --settings-test)
    add_test(NAME native-system-packet-test COMMAND TailPouch --system-packet-test)
    add_test(NAME native-port-mappings-test COMMAND TailPouch --port-mappings-test)
    set_tests_properties(native-settings-test native-port-mappings-test PROPERTIES TIMEOUT 15)
endif()

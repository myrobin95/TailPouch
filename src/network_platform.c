#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include "microlink_internal.h"
#include "wireguard-platform.h"

uint32_t wireguard_sys_now(void)
{
    return GetTickCount();
}

uint32_t sys_now(void)
{
    return wireguard_sys_now();
}

unsigned int lwip_port_rand(void)
{
    unsigned int value;
    esp_fill_random(&value, sizeof(value));
    return value;
}

void lwip_win32_platform_diag(const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    vfprintf(stderr, format, arguments);
    va_end(arguments);
}

void wireguard_random_bytes(void *buffer, size_t length)
{
    esp_fill_random(buffer, length);
}

void wireguard_tai64n_now(uint8_t *destination)
{
    typedef VOID (WINAPI *PreciseFileTime)(LPFILETIME);
    const PreciseFileTime precise_time =
        (PreciseFileTime)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetSystemTimePreciseAsFileTime");
    FILETIME now;
    if (precise_time) {
        precise_time(&now);
    } else {
        // Windows 7 still provides the UTC timestamp needed for the WireGuard handshake.
        GetSystemTimeAsFileTime(&now);
    }
    const uint64_t filetime = ((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime;
    const uint64_t unixTicks = filetime - UINT64_C(116444736000000000);
    const uint64_t taiSeconds = unixTicks / 10000000 + UINT64_C(0x400000000000000a);
    const uint32_t nanoseconds = (uint32_t)(unixTicks % 10000000) * 100;

    // WireGuard handshake timestamps encode big-endian TAI seconds and nanoseconds.
    for (unsigned position = 0; position < 8; ++position) {
        destination[position] = (uint8_t)(taiSeconds >> ((7 - position) * 8));
    }
    for (unsigned position = 0; position < 4; ++position) {
        destination[8 + position] = (uint8_t)(nanoseconds >> ((3 - position) * 8));
    }
}

bool wireguard_is_under_load(void)
{
    return false;
}

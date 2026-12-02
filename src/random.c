#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <limits.h>
#include <stdlib.h>
#include "microlink_internal.h"

void esp_fill_random(void *buffer, size_t length)
{
    // Continuing with uninitialized key material would compromise node identity.
    if (length > ULONG_MAX ||
        BCryptGenRandom(NULL, buffer, (ULONG)length, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        abort();
    }
}

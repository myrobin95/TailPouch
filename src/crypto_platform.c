#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdbool.h>
#include <stdint.h>

void crypto_zero(void *destination, size_t length)
{
    SecureZeroMemory(destination, length);
}

bool crypto_equal(const void *left, const void *right, size_t length)
{
    const uint8_t *leftBytes = left;
    const uint8_t *rightBytes = right;
    uint8_t difference = 0;
    for (size_t position = 0; position < length; ++position) {
        difference |= leftBytes[position] ^ rightBytes[position];
    }
    return difference == 0;
}

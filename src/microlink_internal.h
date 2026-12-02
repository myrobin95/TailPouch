#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ML_CTRL_PROTOCOL_VER 131
#define ML_NOISE_HASH_LEN 32
#define ML_NOISE_KEY_LEN 32
#define ML_H2_BUFFER_SIZE (256 * 1024)
#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERR_INVALID_MAC -2

typedef int esp_err_t;

typedef struct {
    uint8_t h[32];
    uint8_t ck[32];
    uint8_t local_static_private[32];
    uint8_t local_static_public[32];
    uint8_t local_ephemeral_private[32];
    uint8_t local_ephemeral_public[32];
    uint8_t remote_static_public[32];
    uint8_t tx_key[32];
    uint8_t rx_key[32];
    uint64_t tx_nonce;
    uint64_t rx_nonce;
    bool handshake_complete;
} ml_noise_state_t;

void ml_noise_init(ml_noise_state_t *, const uint8_t *, const uint8_t *, const uint8_t *);
esp_err_t ml_noise_write_msg1(ml_noise_state_t *, uint8_t *, size_t *);
esp_err_t ml_noise_read_msg2(ml_noise_state_t *, const uint8_t *, size_t);
esp_err_t ml_noise_encrypt(const uint8_t *, uint64_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
esp_err_t ml_noise_decrypt(const uint8_t *, uint64_t, const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);

int ml_h2_build_preface(uint8_t *, size_t);
int ml_h2_build_settings_ack(uint8_t *, size_t);
int ml_h2_build_window_update(uint8_t *, size_t, uint32_t, uint32_t);
int ml_h2_build_headers_frame(uint8_t *, size_t, const char *, const char *,
                              const char *, const char *, uint32_t, bool, bool);
int ml_h2_build_data_frame(uint8_t *, size_t, const uint8_t *, size_t, uint32_t, bool);

void esp_fill_random(void *, size_t);

#ifdef __cplusplus
}
#endif

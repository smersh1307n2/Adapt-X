#ifndef ADAPTX_NOISE_PEER_TABLE_H
#define ADAPTX_NOISE_PEER_TABLE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ADAPTX_NOISE_PEER_TABLE_CAPACITY 8u

typedef struct {
    uint64_t last_seen_ms;
    uint8_t used;
} adaptx_noise_peer_table_entry_t;

typedef struct {
    adaptx_noise_peer_table_entry_t entries[ADAPTX_NOISE_PEER_TABLE_CAPACITY];
} adaptx_noise_peer_table_t;

void adaptx_noise_peer_table_init(adaptx_noise_peer_table_t *table);
/* Returns a free slot first, otherwise the oldest slot not set in protected_mask. */
int adaptx_noise_peer_table_acquire(adaptx_noise_peer_table_t *table,
                                    uint64_t now_ms,
                                    uint32_t protected_mask);
int adaptx_noise_peer_table_touch(adaptx_noise_peer_table_t *table,
                                  uint32_t slot, uint64_t now_ms);
int adaptx_noise_peer_table_release(adaptx_noise_peer_table_t *table,
                                    uint32_t slot);

/* One table per WASM module instance; native adapters should own an explicit table. */
#ifndef ADAPTX_PLATFORM_ESP32
void adaptx_noise_peer_table_default_init(void);
int adaptx_noise_peer_table_default_acquire(uint64_t now_ms, uint32_t protected_mask);
int adaptx_noise_peer_table_default_touch(uint32_t slot, uint64_t now_ms);
int adaptx_noise_peer_table_default_release(uint32_t slot);
#endif /* !ADAPTX_PLATFORM_ESP32 */

#ifdef __cplusplus
}
#endif
#endif

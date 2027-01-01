#include "adapt_x_noise_peer_table.h"

#include <string.h>

#ifndef ADAPTX_PLATFORM_ESP32
static adaptx_noise_peer_table_t s_default_peer_table;
#endif

void adaptx_noise_peer_table_init(adaptx_noise_peer_table_t *table) {
    if (table) memset(table, 0, sizeof(*table));
}

int adaptx_noise_peer_table_acquire(adaptx_noise_peer_table_t *table,
                                    uint64_t now_ms,
                                    uint32_t protected_mask) {
    if (!table) return -1;

    for (uint32_t i = 0; i < ADAPTX_NOISE_PEER_TABLE_CAPACITY; ++i) {
        if (!table->entries[i].used) {
            table->entries[i].used = 1;
            table->entries[i].last_seen_ms = now_ms;
            return (int)i;
        }
    }

    int oldest_slot = -1;
    uint64_t oldest_age = 0;
    for (uint32_t i = 0; i < ADAPTX_NOISE_PEER_TABLE_CAPACITY; ++i) {
        if ((protected_mask & (UINT32_C(1) << i)) != 0) continue;
        uint64_t last_seen = table->entries[i].last_seen_ms;
        uint64_t age = now_ms >= last_seen ? now_ms - last_seen : 0;
        if (oldest_slot < 0 || age > oldest_age) {
            oldest_slot = (int)i;
            oldest_age = age;
        }
    }

    if (oldest_slot < 0) return -1;
    table->entries[oldest_slot].used = 1;
    table->entries[oldest_slot].last_seen_ms = now_ms;
    return oldest_slot;
}

int adaptx_noise_peer_table_touch(adaptx_noise_peer_table_t *table,
                                  uint32_t slot, uint64_t now_ms) {
    if (!table || slot >= ADAPTX_NOISE_PEER_TABLE_CAPACITY || !table->entries[slot].used)
        return 0;
    table->entries[slot].last_seen_ms = now_ms;
    return 1;
}

int adaptx_noise_peer_table_release(adaptx_noise_peer_table_t *table,
                                    uint32_t slot) {
    if (!table || slot >= ADAPTX_NOISE_PEER_TABLE_CAPACITY || !table->entries[slot].used)
        return 0;
    memset(&table->entries[slot], 0, sizeof(table->entries[slot]));
    return 1;
}

#ifndef ADAPTX_PLATFORM_ESP32
void adaptx_noise_peer_table_default_init(void) {
    adaptx_noise_peer_table_init(&s_default_peer_table);
}

int adaptx_noise_peer_table_default_acquire(uint64_t now_ms, uint32_t protected_mask) {
    return adaptx_noise_peer_table_acquire(&s_default_peer_table, now_ms, protected_mask);
}

int adaptx_noise_peer_table_default_touch(uint32_t slot, uint64_t now_ms) {
    return adaptx_noise_peer_table_touch(&s_default_peer_table, slot, now_ms);
}

int adaptx_noise_peer_table_default_release(uint32_t slot) {
    return adaptx_noise_peer_table_release(&s_default_peer_table, slot);
}
#endif /* !ADAPTX_PLATFORM_ESP32 */

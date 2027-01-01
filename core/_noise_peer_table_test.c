#include "adapt_x_noise_peer_table.h"

#include <assert.h>
#include <stdint.h>

int main(void) {
    adaptx_noise_peer_table_t table;
    adaptx_noise_peer_table_init(&table);

    for (uint32_t i = 0; i < ADAPTX_NOISE_PEER_TABLE_CAPACITY; ++i)
        assert(adaptx_noise_peer_table_acquire(&table, 100u + i, 0) == (int)i);

    assert(adaptx_noise_peer_table_acquire(&table, 200u, 0xFFu) == -1);
    assert(adaptx_noise_peer_table_touch(&table, 5u, 300u));
    assert(!adaptx_noise_peer_table_touch(&table, 8u, 301u));

    /* The oldest eligible entry wins; protected sessions are never displaced. */
    uint32_t protected_mask = 0xFFu & ~(UINT32_C(1) << 3) & ~(UINT32_C(1) << 5);
    assert(adaptx_noise_peer_table_acquire(&table, 400u, protected_mask) == 3);
    assert(table.entries[3].last_seen_ms == 400u);

    /* Touching an idle peer moves it behind older idle peers. */
    assert(adaptx_noise_peer_table_touch(&table, 2u, 450u));
    protected_mask = 0xFFu & ~(UINT32_C(1) << 2) & ~(UINT32_C(1) << 5);
    assert(adaptx_noise_peer_table_acquire(&table, 500u, protected_mask) == 5);

    assert(adaptx_noise_peer_table_release(&table, 4u));
    assert(!adaptx_noise_peer_table_release(&table, 4u));
    assert(adaptx_noise_peer_table_acquire(&table, 600u, 0xFFu) == 4);

    adaptx_noise_peer_table_init(&table);
    for (uint32_t i = 0; i < ADAPTX_NOISE_PEER_TABLE_CAPACITY; ++i)
        assert(!table.entries[i].used && table.entries[i].last_seen_ms == 0);

    return 0;
}

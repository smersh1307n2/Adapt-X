#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "adapt_x.h"

int main(void) {
    /* Test 8: CLZ bucket stats & targeted probe generation */
    adaptx_neighbor_table_t tbl;
    adaptx_nb_init(&tbl, 0);
    adaptx_holo_t self = { 0x8000000000000000ULL, 0x0000000000000001ULL };
    adaptx_nb_set_self_holo(&tbl, self);

    for (uint8_t b = 0; b < 6; b++) {
        adaptx_holo_t p = adaptx_nb_make_bucket_probe(self, b);
        adaptx_holo_t d = ADAPTX_HOLO_XOR(self, p);
        assert(__builtin_clzll(d.hi) == b);
        adaptx_nb_add(&tbl, p, (uint64_t)(100 + b), 20, 10, 0, 0, 1);
    }
    adaptx_nb_bucket_stats_t bs;
    adaptx_nb_bucket_stats(&tbl, &bs);
    assert(bs.top20_covered == 6);
    assert(bs.first_empty_top20 == 6);
    printf("PASS Test 8: CLZ bucket stats (covered=%u, first_empty=%u)\n",
           bs.top20_covered, bs.first_empty_top20);

    /* Test 9: Zero-alloc iterative Kademlia lookup frontier (alpha=3, K=8) */
    adaptx_lookup_t lkp;
    adaptx_holo_t target = { 0xF000000000000000ULL, 0ULL };
    adaptx_lookup_init(&lkp, target, 4);
    uint8_t addr[6] = {1, 2, 3, 4, 0x23, 0x28};

    adaptx_holo_t far_h  = { 0x1000000000000000ULL, 0ULL };
    adaptx_holo_t mid_h  = { 0xE000000000000000ULL, 0ULL };
    adaptx_holo_t near_h = { 0xF000000000000001ULL, 0ULL };
    adaptx_lookup_add_candidate(&lkp, far_h, 1, addr, 6);
    adaptx_lookup_add_candidate(&lkp, mid_h, 2, addr, 6);
    adaptx_lookup_add_candidate(&lkp, near_h, 3, addr, 6);
    assert(lkp.entries[0].node_id_lo == 3);
    uint8_t batch[ADAPTX_LOOKUP_ALPHA];
    uint8_t n = adaptx_lookup_next_queries(&lkp, 2, batch);
    assert(n == 2 && batch[0] == 0 && batch[1] == 1);
    adaptx_lookup_mark_failed(&lkp, 0);
    adaptx_lookup_mark_queried(&lkp, 1);
    int32_t best = adaptx_lookup_best(&lkp);
    assert(best == 1 && lkp.entries[best].node_id_lo == 2);
    assert(!adaptx_lookup_is_done(&lkp));
    printf("PASS Test 9: Iterative Kademlia lookup frontier (alpha=3, K=8, failover OK)\n");
    return 0;
}

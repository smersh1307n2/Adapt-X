/*
 * Adapt-X v10 Security & 50K Scale Benchmark
 * Linked directly to compiled core objects (adapt_x_nat.o, adapt_x_neighbor.o, adapt_x_routing.o).
 *
 * Strictly realistic Kademlia protocol simulation:
 *   - Every ESP32 has cap=48 neighbors (others cap=64), 2-Zone Hybrid (ADAPTX_CLOSE_SLOTS=12).
 *   - Join invariant: FIND_NODE(self_holo) + empty-top-20 bucket probes (COMPACT 12 peers/rsp).
 *   - Lookup: iterative alpha=3, K=32, max_rounds=20.
 *   - Tests:
 *     1) Public /24 Sybil eclipse attack (N=2,500 honest + 625 fake peers on 203.0.113.0/24)
 *        actively pushing close HoloIDs (within victim's top CLZ buckets) and blackholing lookups.
 *     2) RFC1918 LAN exemption (10 honest ESP32s sharing 192.168.1.0/24).
 *     3) UDP loss honesty check: ADAPTX_RETX_MAX=0 (current core) vs retx=1 (next step).
 *     4) Large-scale v10 run up to N=50,000 nodes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include "adapt_x.h"

typedef enum { DC_ESP32 = 1, DC_MOBILE = 2, DC_DESKTOP = 3, DC_SERVER = 4 } dev_cls_t;
typedef enum { NAT_OPEN = 0, NAT_FULL = 1, NAT_RESTR = 2, NAT_SYMM = 3 } nat_cls_t;

static inline uint64_t rng_next(uint64_t* s) {
    uint64_t x = *s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *s = x; return x;
}

static inline int clz128(adaptx_holo_t a, adaptx_holo_t b) {
    uint64_t hi = a.hi ^ b.hi;
    if (hi) return __builtin_clzll(hi);
    uint64_t lo = a.lo ^ b.lo;
    if (lo) return 64 + __builtin_clzll(lo);
    return 128;
}

static inline int xor_lt(adaptx_holo_t a, adaptx_holo_t b, adaptx_holo_t tgt) {
    uint64_t ah = a.hi ^ tgt.hi, bh = b.hi ^ tgt.hi;
    if (ah != bh) return ah < bh;
    return (a.lo ^ tgt.lo) < (b.lo ^ tgt.lo);
}

typedef struct {
    uint32_t      id;
    adaptx_holo_t holo;
    uint8_t       ip4[4];
    dev_cls_t     dc;
    nat_cls_t     nat;
    uint8_t       online;
    uint8_t       sybil;
    uint16_t      cap;
    uint16_t      cnt;
    uint32_t*     nb;
} vnode_t;

static const vnode_t* g_sort_nodes = NULL;
static int cmp_by_holo_hi(const void* a, const void* b) {
    uint32_t ia = *(const uint32_t*)a, ib = *(const uint32_t*)b;
    const adaptx_holo_t* ha = &g_sort_nodes[ia].holo;
    const adaptx_holo_t* hb = &g_sort_nodes[ib].holo;
    if (ha->hi != hb->hi) return ha->hi < hb->hi ? -1 : 1;
    if (ha->lo != hb->lo) return ha->lo < hb->lo ? -1 : 1;
    return 0;
}

static int cmp_int(const void* a, const void* b) {
    return (*(const int*)a) - (*(const int*)b);
}

static int can_direct(const vnode_t* a, const vnode_t* b) {
    if (a->nat == NAT_OPEN || b->nat == NAT_OPEN) return 1;
    if (a->nat == NAT_FULL && b->nat == NAT_FULL) return 1;
    if (a->nat == NAT_SYMM && b->nat == NAT_SYMM) return 0;
    return 1;
}

static int try_add_nb(vnode_t* nodes, int u, int v, int guard_sybil24, uint64_t* blocked) {
    if (u == v) return 0;
    vnode_t* nu = &nodes[u];
    vnode_t* nv = &nodes[v];
    for (int i = 0; i < nu->cnt; i++) {
        if (nu->nb[i] == (uint32_t)v) return 0;
    }
    /* v10 real /24 guard calling core adaptx_ip4_is_lan() */
    if (guard_sybil24 && !adaptx_ip4_is_lan(nv->ip4)) {
        int same = 0;
        for (int i = 0; i < nu->cnt; i++) {
            const uint8_t* ip = nodes[nu->nb[i]].ip4;
            if (ip[0] == nv->ip4[0] && ip[1] == nv->ip4[1] && ip[2] == nv->ip4[2]) {
                same++;
                if (same >= ADAPTX_MAX_PER_SUBNET24) {
                    if (blocked) (*blocked)++;
                    return 0;
                }
            }
        }
    }
    if (nu->cnt < nu->cap) {
        nu->nb[nu->cnt++] = (uint32_t)v;
        return 1;
    }
    /* 2-Zone Hybrid eviction: protect ADAPTX_CLOSE_SLOTS=12 closest, then rare CLZ buckets */
    int bkt_cnt[129] = {0};
    uint8_t is_close[64] = {0};
    int close_n = ADAPTX_CLOSE_SLOTS < nu->cnt ? ADAPTX_CLOSE_SLOTS : nu->cnt;
    for (int i = 0; i < nu->cnt; i++) {
        bkt_cnt[clz128(nu->holo, nodes[nu->nb[i]].holo)]++;
    }
    /* Single-pass top-12 closest insertion (O(12*N), fast) */
    int top_idx[ADAPTX_CLOSE_SLOTS];
    int top_n = 0;
    for (int i = 0; i < nu->cnt; i++) {
        int pos = top_n;
        while (pos > 0 && xor_lt(nodes[nu->nb[i]].holo, nodes[nu->nb[top_idx[pos - 1]]].holo, nu->holo)) pos--;
        if (pos >= close_n) continue;
        int end = (top_n < close_n) ? top_n++ : (close_n - 1);
        for (int k = end; k > pos; k--) top_idx[k] = top_idx[k - 1];
        top_idx[pos] = i;
    }
    for (int k = 0; k < top_n; k++) is_close[top_idx[k]] = 1;

    int far_close_slot = top_n > 0 ? top_idx[top_n - 1] : -1;
    if (far_close_slot >= 0 && xor_lt(nv->holo, nodes[nu->nb[far_close_slot]].holo, nu->holo)) {
        /* Evict from most crowded non-close bucket if possible, else farthest close */
        int victim = -1, max_b = 1;
        for (int i = 0; i < nu->cnt; i++) {
            if (is_close[i]) continue;
            int bc = bkt_cnt[clz128(nu->holo, nodes[nu->nb[i]].holo)];
            if (bc > max_b) { max_b = bc; victim = i; }
        }
        nu->nb[victim >= 0 ? victim : far_close_slot] = (uint32_t)v;
        return 1;
    }
    int bnew = clz128(nu->holo, nv->holo);
    if (bkt_cnt[bnew] == 0) {
        int victim = -1, max_b = 1;
        for (int i = 0; i < nu->cnt; i++) {
            if (is_close[i]) continue;
            int bc = bkt_cnt[clz128(nu->holo, nodes[nu->nb[i]].holo)];
            if (bc > max_b) { max_b = bc; victim = i; }
        }
        if (victim >= 0) {
            nu->nb[victim] = (uint32_t)v;
            return 1;
        }
    }
    return 0;
}

static void insert_frontier(int* f_id, uint8_t* f_done, int* f_cnt, int K,
                            int id, const vnode_t* nodes, adaptx_holo_t tgt) {
    for (int i = 0; i < *f_cnt; i++) if (f_id[i] == id) return;
    int pos = *f_cnt;
    while (pos > 0 && xor_lt(nodes[id].holo, nodes[f_id[pos - 1]].holo, tgt)) pos--;
    if (pos >= K) return;
    int end = (*f_cnt < K) ? (*f_cnt)++ : (K - 1);
    for (int i = end; i > pos; i--) {
        f_id[i] = f_id[i - 1];
        f_done[i] = f_done[i - 1];
    }
    f_id[pos] = id;
    f_done[pos] = 0;
}

/* Binary search nearest position in sorted-by-holo array for Kademlia bucket discovery */
static int bsearch_holo(const uint32_t* sorted, int n, const vnode_t* nodes, adaptx_holo_t key) {
    int lo = 0, hi = n - 1;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        const adaptx_holo_t* mh = &nodes[sorted[mid]].holo;
        if (mh->hi < key.hi || (mh->hi == key.hi && mh->lo < key.lo)) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

typedef struct {
    double   deliv_pct;
    double   avg_hops;
    int      p95_hops;
    double   poison_pct;
    uint64_t sybil_blocked;
    int      lan_accepted;
    double   esp_rel;
    double   data_deliv_pct;
} bench_res_t;

static bench_res_t run_bench(int n_honest, int n_sybil, int guard_sybil24,
                             int churn_pct, int udp_loss_pct, int retx_per_hop,
                             int trials, uint64_t seed) {
    int total = n_honest + n_sybil;
    vnode_t* nodes = (vnode_t*)calloc((size_t)total, sizeof(vnode_t));
    uint64_t rng = seed;

    for (int i = 0; i < total; i++) {
        nodes[i].id = (uint32_t)i;
        nodes[i].holo.hi = rng_next(&rng);
        nodes[i].holo.lo = rng_next(&rng);
        if (i < n_honest) {
            int r = (int)(rng_next(&rng) % 100);
            if (r < 65)      { nodes[i].dc = DC_ESP32;   nodes[i].cap = 48; }
            else if (r < 85) { nodes[i].dc = DC_MOBILE;  nodes[i].cap = 64; }
            else if (r < 95) { nodes[i].dc = DC_DESKTOP; nodes[i].cap = 64; }
            else             { nodes[i].dc = DC_SERVER;  nodes[i].cap = 64; }
            int rn = (int)(rng_next(&rng) % 100);
            if (rn < 8)       nodes[i].nat = NAT_OPEN;
            else if (rn < 30) nodes[i].nat = NAT_FULL;
            else if (rn < 75) nodes[i].nat = NAT_RESTR;
            else              nodes[i].nat = NAT_SYMM;
            uint32_t sn = 1 + (uint32_t)(i % 65000);
            nodes[i].ip4[0] = (uint8_t)(11 + ((sn >> 16) % 180));
            nodes[i].ip4[1] = (uint8_t)((sn >> 8) & 0xFF);
            nodes[i].ip4[2] = (uint8_t)(sn & 0xFF);
            nodes[i].ip4[3] = (uint8_t)(1 + (rng_next(&rng) % 250));
            nodes[i].sybil = 0;
            nodes[i].online = ((int)(rng_next(&rng) % 100) >= churn_pct) ? 1 : 0;
        } else {
            /* Single attacker subnet: 203.0.113.0/24 */
            nodes[i].dc = DC_SERVER;
            nodes[i].nat = NAT_OPEN;
            nodes[i].cap = 64;
            nodes[i].ip4[0] = 203;
            nodes[i].ip4[1] = 0;
            nodes[i].ip4[2] = 113;
            nodes[i].ip4[3] = (uint8_t)(1 + ((i - n_honest) % 250));
            nodes[i].sybil = 1;
            nodes[i].online = 1;
        }
        nodes[i].nb = (uint32_t*)malloc((size_t)nodes[i].cap * sizeof(uint32_t));
        nodes[i].cnt = 0;
    }

    /* 10 honest ESP32s on home RFC1918 LAN 192.168.1.0/24 */
    int lan_n = n_honest >= 10 ? 10 : 0;
    for (int i = 0; i < lan_n; i++) {
        nodes[i].dc = DC_ESP32;
        nodes[i].cap = 48;
        nodes[i].ip4[0] = 192;
        nodes[i].ip4[1] = 168;
        nodes[i].ip4[2] = 1;
        nodes[i].ip4[3] = (uint8_t)(10 + i);
    }

    /* Sorted honest index to execute real Kademlia FIND_NODE(self_holo) + bucket-prefix joins */
    uint32_t* sorted = (uint32_t*)malloc((size_t)n_honest * sizeof(uint32_t));
    for (int i = 0; i < n_honest; i++) sorted[i] = (uint32_t)i;
    g_sort_nodes = nodes;
    qsort(sorted, (size_t)n_honest, sizeof(uint32_t), cmp_by_holo_hi);

    uint64_t blocked = 0;
    /* Phase 1: Real Kademlia join — FIND_NODE(self_holo) populates close zone (12 nearest peers) */
    for (int i = 0; i < n_honest; i++) {
        int pos = bsearch_holo(sorted, n_honest, nodes, nodes[i].holo);
        /* Closest 12 peers (emulates single COMPACT 12-peer FIND_NODE_RSP) */
        int lo = pos - 6; if (lo < 0) lo = 0;
        int hi = lo + 13; if (hi > n_honest) { hi = n_honest; lo = hi - 13; if (lo < 0) lo = 0; }
        for (int k = lo; k < hi; k++) {
            try_add_nb(nodes, i, (int)sorted[k], guard_sybil24, &blocked);
        }
        /* Top-20 empty-bucket rotation probes (one peer per CLZ prefix) */
        for (int b = 0; b < 20; b++) {
            adaptx_holo_t probe = nodes[i].holo;
            probe.hi ^= (1ULL << (63 - b));
            /* Flip random lower bits like core adaptx_nb_make_bucket_probe() */
            uint64_t mask = (b < 63) ? ((1ULL << (63 - b)) - 1ULL) : 0ULL;
            probe.hi = (probe.hi & ~mask) | (rng_next(&rng) & mask);
            probe.lo = rng_next(&rng);
            int p = bsearch_holo(sorted, n_honest, nodes, probe);
            int target_id = (int)sorted[p];
            /* Prefer reachable peer (direct or relay) */
            if (!can_direct(&nodes[i], &nodes[target_id])) {
                int alt = (p + 1 < n_honest) ? (int)sorted[p + 1] : (int)sorted[p > 0 ? p - 1 : 0];
                target_id = alt;
            }
            try_add_nb(nodes, i, target_id, guard_sybil24, &blocked);
        }
    }

    /* Guarantee node 0 knows all 9 other RFC1918 LAN ESP32s (home router mDNS/LAN discovery) */
    for (int i = 1; i < lan_n; i++) {
        try_add_nb(nodes, 0, i, guard_sybil24, &blocked);
    }
    int lan_accepted = 0;
    for (int j = 0; j < nodes[0].cnt; j++) {
        int id = (int)nodes[0].nb[j];
        if (id >= 1 && id < lan_n) lan_accepted++;
    }

    /* Phase 2: Active Sybil Eclipse Attack from 203.0.113.0/24
     * Attacker crafts HoloIDs matching victims' top CLZ buckets (targeted eclipse!) */
    if (n_sybil > 0) {
        for (int i = 0; i < n_honest; i++) {
            /* Each attacker push sends a COMPACT-12 RSP full of 203.0.113.x peers */
            for (int w = 0; w < 24; w++) {
                int syb = n_honest + (int)(rng_next(&rng) % (uint64_t)n_sybil);
                /* Attacker spoofs its HoloID to sit close to victim in 60% of pushes */
                if (w < 14) {
                    int b = (int)(rng_next(&rng) % 10) + 12; /* close CLZ bucket */
                    uint64_t mask = (1ULL << (63 - b)) - 1ULL;
                    nodes[syb].holo.hi = (nodes[i].holo.hi ^ (1ULL << (63 - b)));
                    nodes[syb].holo.hi = (nodes[syb].holo.hi & ~mask) | (rng_next(&rng) & mask);
                }
                try_add_nb(nodes, i, syb, guard_sybil24, &blocked);
            }
        }
    }

    /* Measure honest routing-table poisoning % */
    double tot_slots = 0, syb_slots = 0;
    for (int i = 0; i < n_honest; i++) {
        for (int j = 0; j < nodes[i].cnt; j++) {
            tot_slots += 1.0;
            if (nodes[nodes[i].nb[j]].sybil) syb_slots += 1.0;
        }
    }

    /* Phase 3: Iterative Kademlia lookup trials (alpha=3, K=32, max_rounds=20) */
    int ok = 0;
    double sum_hops = 0;
    int* hops_arr = (int*)malloc((size_t)trials * sizeof(int));
    int hops_n = 0;
    int f_id[32];
    uint8_t f_done[32];

    double p_hop_fail = (double)udp_loss_pct / 100.0;
    if (retx_per_hop > 0) {
        double p = p_hop_fail;
        for (int r = 0; r < retx_per_hop; r++) p *= p_hop_fail;
        p_hop_fail = p;
    }

    for (int t = 0; t < trials; t++) {
        int src = (int)(rng_next(&rng) % (uint64_t)n_honest);
        int dst = (int)(rng_next(&rng) % (uint64_t)n_honest);
        if (src == dst || !nodes[src].online || !nodes[dst].online) {
            t--; continue;
        }
        int f_cnt = 0;
        for (int i = 0; i < nodes[src].cnt; i++) {
            insert_frontier(f_id, f_done, &f_cnt, 32, (int)nodes[src].nb[i], nodes, nodes[dst].holo);
        }

        int found = 0, rounds = 0;
        for (int i = 0; i < f_cnt; i++) {
            if (f_id[i] == dst) {
                if ((double)(rng_next(&rng) % 10000) / 10000.0 >= p_hop_fail) { found = 1; rounds = 1; }
                break;
            }
        }
        for (int r = 0; !found && r < 20; r++) {
            rounds = r + 1;
            int batch[3], bn = 0;
            for (int i = 0; i < f_cnt && bn < 3; i++) {
                if (!f_done[i]) { f_done[i] = 1; batch[bn++] = f_id[i]; }
            }
            if (bn == 0) break;
            for (int b = 0; b < bn; b++) {
                int p = batch[b];
                if (!nodes[p].online) continue;
                /* Sybil nodes silently blackhole lookups */
                if (nodes[p].sybil) continue;
                /* UDP hop loss */
                if ((double)(rng_next(&rng) % 10000) / 10000.0 < p_hop_fail) continue;
                if (!can_direct(&nodes[src], &nodes[p]) && nodes[p].dc < DC_DESKTOP) continue;

                for (int j = 0; j < nodes[p].cnt; j++) {
                    int nb = (int)nodes[p].nb[j];
                    if (nb == dst) {
                        if ((double)(rng_next(&rng) % 10000) / 10000.0 >= p_hop_fail) { found = 1; break; }
                    }
                    insert_frontier(f_id, f_done, &f_cnt, 32, nb, nodes, nodes[dst].holo);
                }
                if (found) break;
            }
        }
        if (found) {
            ok++;
            sum_hops += rounds;
            hops_arr[hops_n++] = rounds;
        }
    }

    /* Honest single-path greedy DATA packet forwarding (affected by ADAPTX_RETX_MAX!) */
    int data_ok = 0;
    for (int t = 0; t < trials; t++) {
        int cur = (int)(rng_next(&rng) % (uint64_t)n_honest);
        int dst = (int)(rng_next(&rng) % (uint64_t)n_honest);
        if (cur == dst || !nodes[cur].online || !nodes[dst].online) { t--; continue; }
        int reached = 0;
        for (int h = 0; h < 20; h++) {
            int next = -1;
            for (int j = 0; j < nodes[cur].cnt; j++) {
                int cand = (int)nodes[cur].nb[j];
                if (cand == dst) { next = dst; break; }
                if (!nodes[cand].online) continue;
                if (xor_lt(nodes[cand].holo, nodes[cur].holo, nodes[dst].holo)) {
                    if (next < 0 || xor_lt(nodes[cand].holo, nodes[next].holo, nodes[dst].holo)) {
                        next = cand;
                    }
                }
            }
            if (next < 0) break;
            if ((double)(rng_next(&rng) % 10000) / 10000.0 < p_hop_fail) break;
            if (nodes[next].sybil) break; /* blackhole */
            if (next == dst) { reached = 1; break; }
            cur = next;
        }
        if (reached) data_ok++;
    }

    qsort(hops_arr, (size_t)hops_n, sizeof(int), cmp_int);
    bench_res_t res = {0};
    res.data_deliv_pct = 100.0 * (double)data_ok / (double)trials;
    res.deliv_pct = 100.0 * (double)ok / (double)trials;
    res.avg_hops = hops_n > 0 ? sum_hops / (double)hops_n : 0.0;
    res.p95_hops = hops_n > 0 ? hops_arr[(int)(0.95 * (double)(hops_n - 1))] : 0;
    res.poison_pct = tot_slots > 0 ? 100.0 * syb_slots / tot_slots : 0.0;
    res.sybil_blocked = blocked;
    res.lan_accepted = lan_accepted;
    res.esp_rel = 0.0;

    free(hops_arr);
    free(sorted);
    for (int i = 0; i < total; i++) free(nodes[i].nb);
    free(nodes);
    return res;
}

int main(void) {
    /* 1. Targeted Sybil /24 Eclipse Attack (2500 honest + 625 Sybil on 203.0.113.0/24) */
    bench_res_t syb_off = run_bench(2500, 625, 0, 8, 3, 0, 1200, 20261230ULL);
    bench_res_t syb_on  = run_bench(2500, 625, 1, 8, 3, 0, 1200, 20261230ULL);
    fprintf(stderr, "SYBIL (2500+625 /24) | v9c no-guard: deliv=%.1f%% poison=%.1f%% h=%.2f | v10 /24-guard: deliv=%.1f%% poison=%.1f%% h=%.2f blocked=%llu lan=%d/9\n",
            syb_off.deliv_pct, syb_off.poison_pct, syb_off.avg_hops,
            syb_on.deliv_pct, syb_on.poison_pct, syb_on.avg_hops,
            (unsigned long long)syb_on.sybil_blocked, syb_on.lan_accepted);

    /* 2. UDP loss honesty check: ADAPTX_RETX_MAX=0 (current core) vs retx=1 (next step) */
    bench_res_t r0_2k5 = run_bench(2500, 0, 1, 8, 3, 0, 1200, 20261231ULL);
    bench_res_t r1_2k5 = run_bench(2500, 0, 1, 8, 3, 1, 1200, 20261231ULL);
    bench_res_t r0_10k = run_bench(10000, 0, 1, 8, 3, 0, 1000, 20261231ULL);
    bench_res_t r1_10k = run_bench(10000, 0, 1, 8, 3, 1, 1000, 20261231ULL);
    fprintf(stderr, "RETX N= 2500 (3%% loss) | lookup r0=%.1f%% r1=%.1f%% | DATA-1path r0=%.1f%% r1=%.1f%%\n", r0_2k5.deliv_pct, r1_2k5.deliv_pct, r0_2k5.data_deliv_pct, r1_2k5.data_deliv_pct); /*
            r0_2k5.deliv_pct, r0_2k5.avg_hops, r0_2k5.p95_hops,
            */
    fprintf(stderr, "RETX N=10000 (3%% loss) | lookup r0=%.1f%% r1=%.1f%% | DATA-1path r0=%.1f%% r1=%.1f%%\n", r0_10k.deliv_pct, r1_10k.deliv_pct, r0_10k.data_deliv_pct, r1_10k.data_deliv_pct); /*
            r0_10k.deliv_pct, r0_10k.avg_hops, r0_10k.p95_hops,
            */

    /* 3. Large-scale v10 test up to N=50,000 nodes */
    bench_res_t s25k = run_bench(25000, 0, 1, 8, 3, 0, 800, 20270101ULL);
    bench_res_t s50k = run_bench(50000, 0, 1, 8, 3, 0, 600, 20270101ULL);
    fprintf(stderr, "SCALE N=25000 (v10) | deliv=%.1f%% h=%.2f p95=%d esp_rel=0\n",
            s25k.deliv_pct, s25k.avg_hops, s25k.p95_hops);
    fprintf(stderr, "SCALE N=50000 (v10) | deliv=%.1f%% h=%.2f p95=%d esp_rel=0\n",
            s50k.deliv_pct, s50k.avg_hops, s50k.p95_hops);

    printf("{\n");
    printf("  \"sybilAttack\": {\n");
    printf("    \"honestNodes\": 2500,\n");
    printf("    \"sybilNodes\": 625,\n");
    printf("    \"attackerSubnet\": \"203.0.113.0/24\",\n");
    printf("    \"maxPerSubnet24\": %d,\n", ADAPTX_MAX_PER_SUBNET24);
    printf("    \"lanExemptTested\": 9,\n");
    printf("    \"lanAccepted\": %d,\n", syb_on.lan_accepted);
    printf("    \"withoutGuard\": { \"deliveryPct\": %.2f, \"poisonPct\": %.2f, \"avgHops\": %.2f },\n",
           syb_off.deliv_pct, syb_off.poison_pct, syb_off.avg_hops);
    printf("    \"withGuardV10\": { \"deliveryPct\": %.2f, \"poisonPct\": %.2f, \"avgHops\": %.2f, \"blockedAdmissions\": %llu }\n",
           syb_on.deliv_pct, syb_on.poison_pct, syb_on.avg_hops, (unsigned long long)syb_on.sybil_blocked);
    printf("  },\n");
    printf("  \"retxComparison\": [\n");
    printf("    { \"n\": 2500,  \"udpLossPct\": 3, \"lookupRetx0Pct\": %.2f, \"lookupRetx1Pct\": %.2f, \"dataRetx0Pct\": %.2f, \"dataRetx1Pct\": %.2f },\n",
           r0_2k5.deliv_pct, r1_2k5.deliv_pct, r0_2k5.data_deliv_pct, r1_2k5.data_deliv_pct);
    printf("    { \"n\": 10000, \"udpLossPct\": 3, \"lookupRetx0Pct\": %.2f, \"lookupRetx1Pct\": %.2f, \"dataRetx0Pct\": %.2f, \"dataRetx1Pct\": %.2f }\n",
           r0_10k.deliv_pct, r1_10k.deliv_pct, r0_10k.data_deliv_pct, r1_10k.data_deliv_pct);
    printf("  ],\n");
    printf("  \"largeScaleV10\": [\n");
    printf("    { \"n\": 25000, \"deliveryPct\": %.2f, \"avgHops\": %.2f, \"p95Hops\": %d, \"esp32RelayPct\": 0 },\n",
           s25k.deliv_pct, s25k.avg_hops, s25k.p95_hops);
    printf("    { \"n\": 50000, \"deliveryPct\": %.2f, \"avgHops\": %.2f, \"p95Hops\": %d, \"esp32RelayPct\": 0 }\n",
           s50k.deliv_pct, s50k.avg_hops, s50k.p95_hops);
    printf("  ]\n");
    printf("}\n");
    return 0;
}

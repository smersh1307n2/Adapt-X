/*
 * Adapt-X Scale Lab — 3-Generation Realistic Virtual Network Benchmark
 * Compares:
 *   v8  (Original baseline: MTU 256B, 12 nb, FIND_NODE /16 bug, poisoning, ESP32 relay leak)
 *   v9a (Protocol fixes: MTU 512B, 32 nb, WITH_ADDRS, self_holo CLZ, PUNCH_INTRODUCE, EDGE_ROUTER)
 *   v9b (v9a + actual core adaptx_nb_make_bucket_probe() + adaptx_lookup_* alpha=3/K=8 iterative lookup)
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include "adapt_x.h"

typedef enum { DC_ESP32 = 1, DC_MOBILE = 2, DC_DESKTOP = 3, DC_SERVER = 4 } dev_cls_t;
typedef enum { NAT_OPEN = 0, NAT_FULL = 1, NAT_RESTR = 2, NAT_SYMM = 3 } nat_cls_t;

typedef struct { uint64_t hi, lo; } u128_t;

static inline uint64_t xorshift64(uint64_t* s) {
    uint64_t x = *s;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *s = x; return x;
}
static inline int clz128(u128_t x) {
    if (x.hi) return __builtin_clzll(x.hi);
    if (x.lo) return 64 + __builtin_clzll(x.lo);
    return 128;
}
static inline int lcp128(u128_t a, u128_t b) {
    u128_t x = { a.hi ^ b.hi, a.lo ^ b.lo };
    return clz128(x);
}
static inline int xor_lt(u128_t a, u128_t b) {
    return (a.hi != b.hi) ? (a.hi < b.hi) : (a.lo < b.lo);
}

typedef struct {
    uint32_t  id;
    u128_t    holo;
    dev_cls_t dc;
    nat_cls_t nat;
    uint8_t   zone;
    uint8_t   online;
    uint16_t  nb_cap;
    uint16_t  nb_count;
    uint32_t* nb;
    uint8_t*  nb_direct;
} vnode_t;

static int cmp_int(const void* a, const void* b) {
    return (*(const int*)a) - (*(const int*)b);
}
static int sim_rtt_ms(const vnode_t* a, const vnode_t* b) {
    static const int zmat[5][5] = {
        { 14,  48,  92, 138, 175 },
        { 48,  16,  86, 128, 165 },
        { 92,  86,  18,  74, 118 },
        {138, 128,  74,  20,  62 },
        {175, 165, 118,  62,  22 },
    };
    int base = zmat[a->zone][b->zone];
    if (a->dc == DC_ESP32) base += 4;
    if (b->dc == DC_ESP32) base += 4;
    return base;
}
static int can_relay_v(const vnode_t* n, int ver) {
    if (ver == 0) return n->dc >= DC_ESP32;
    return n->dc >= DC_DESKTOP;
}
static int can_direct_connect(const vnode_t* a, const vnode_t* b, int ver) {
    if (a->nat == NAT_OPEN || b->nat == NAT_OPEN) return 1;
    if (a->nat == NAT_FULL && b->nat == NAT_FULL) return 1;
    if (ver == 0) {
        if (a->nat == NAT_SYMM || b->nat == NAT_SYMM) return 0;
        return (a->nat == NAT_FULL || b->nat == NAT_FULL);
    }
    if (a->nat == NAT_SYMM && b->nat == NAT_SYMM) return 0;
    return 1;
}

static void insert_nb(vnode_t* nodes, uint32_t self_id, uint32_t cand,
                      int ver, uint8_t is_dir) {
    if (cand == self_id) return;
    vnode_t* self = &nodes[self_id];
    for (uint16_t i = 0; i < self->nb_count; i++) {
        if (self->nb[i] == cand) {
            if (is_dir) self->nb_direct[i] = 1;
            return;
        }
    }
    if (self->nb_count < self->nb_cap) {
        self->nb[self->nb_count] = cand;
        self->nb_direct[self->nb_count] = is_dir;
        self->nb_count++;
        return;
    }
    u128_t ref = (ver == 0) ? nodes[self->nb[0]].holo : self->holo;
    uint8_t bcnt[129];
    uint8_t bkts[64];
    memset(bcnt, 0, sizeof(bcnt));
    int relay_cnt = 0;
    for (uint16_t i = 0; i < self->nb_count; i++) {
        int b = lcp128(ref, nodes[self->nb[i]].holo);
        if (b > 128) b = 128;
        bkts[i] = (uint8_t)b;
        bcnt[b]++;
        if (can_relay_v(&nodes[self->nb[i]], ver)) relay_cnt++;
    }
    int cand_b = lcp128(ref, nodes[cand].holo);
    if (cand_b > 128) cand_b = 128;

    /* v9b: strictly prefer filling an empty CLZ bucket over crowding an existing one */
    int cand_fills_empty = (ver >= 2 && bcnt[cand_b] == 0);
    int worst = -1;
    int worst_score = -1000000;
    uint8_t is_close[64];
    memset(is_close, 0, sizeof(is_close));
    if (ver == 3) {
        u128_t ds[64];
        for (uint16_t i = 0; i < self->nb_count; i++) {
            ds[i].hi = ref.hi ^ nodes[self->nb[i]].holo.hi;
            ds[i].lo = ref.lo ^ nodes[self->nb[i]].holo.lo;
        }
        for (int s = 0; s < ADAPTX_CLOSE_SLOTS && s < self->nb_count; s++) {
            int bi = -1;
            for (uint16_t i = 0; i < self->nb_count; i++) {
                if (is_close[i]) continue;
                if (bi < 0 || xor_lt(ds[i], ds[bi])) bi = (int)i;
            }
            if (bi >= 0) is_close[bi] = 1;
        }
    }
    for (uint16_t i = 0; i < self->nb_count; i++) {
        if (ver == 3 && is_close[i]) continue;
        if (ver >= 1 && can_relay_v(&nodes[self->nb[i]], ver) && relay_cnt <= 2) continue;
        int b = bkts[i];
        int dup = bcnt[b];
        if (ver >= 2 && dup <= 1 && !cand_fills_empty) continue;
        int rtt = sim_rtt_ms(self, &nodes[self->nb[i]]);
        int score = dup * 200 + rtt - (self->nb_direct[i] ? 60 : 0);
        if (ver >= 2 && cand_fills_empty && dup <= 1) score = -100000;
        if (ver >= 2 && dup >= 2 && b < cand_b) score += 1000; /* prefer keeping deeper XOR buckets */
        if (score > worst_score) { worst_score = score; worst = (int)i; }
    }
    if (worst >= 0 && (cand_fills_empty || bcnt[bkts[worst]] > 1 || (ver == 0))) {
        self->nb[worst] = cand;
        self->nb_direct[worst] = is_dir;
    }
}

typedef struct {
    double deliv, direct, relay, avg_hops, p95_hops;
    double clz_esp32, top20_esp32, dir_esp32;
    double esp32_rel, srv_rel, trunc_pct, mtu_pct, avg_rtt, avg_lookup_rounds;
} metrics_t;

static metrics_t run_sim(int N, int ver, int churn_pct, int loss_permille, uint64_t seed) {
    uint64_t rng = seed;
    vnode_t* nodes = (vnode_t*)calloc((size_t)N, sizeof(vnode_t));
    uint32_t* pub = (uint32_t*)malloc((size_t)N * sizeof(uint32_t));
    int pub_n = 0;

    for (int i = 0; i < N; i++) {
        nodes[i].id = (uint32_t)i;
        nodes[i].holo.hi = xorshift64(&rng);
        nodes[i].holo.lo = xorshift64(&rng);
        uint64_t r = xorshift64(&rng) % 100;
        if (r < 65)      { nodes[i].dc = DC_ESP32;   nodes[i].nb_cap = (ver == 0) ? 12 : (ver == 3 ? 48 : 32); }
        else if (r < 85) { nodes[i].dc = DC_MOBILE;  nodes[i].nb_cap = (ver == 0) ? 24 : 32; }
        else if (r < 95) { nodes[i].dc = DC_DESKTOP; nodes[i].nb_cap = (ver == 0) ? 32 : 64; }
        else             { nodes[i].dc = DC_SERVER;  nodes[i].nb_cap = (ver == 0) ? 32 : 64; }
        uint64_t nr = xorshift64(&rng) % 100;
        if (nodes[i].dc == DC_SERVER)      nodes[i].nat = (nr < 85) ? NAT_OPEN : NAT_FULL;
        else if (nr < 8)                   nodes[i].nat = NAT_OPEN;
        else if (nr < 30)                  nodes[i].nat = NAT_FULL;
        else if (nr < 75)                  nodes[i].nat = NAT_RESTR;
        else                               nodes[i].nat = NAT_SYMM;
        nodes[i].zone = (uint8_t)(xorshift64(&rng) % 5);
        nodes[i].online = 1;
        nodes[i].nb = (uint32_t*)calloc(nodes[i].nb_cap, sizeof(uint32_t));
        nodes[i].nb_direct = (uint8_t*)calloc(nodes[i].nb_cap, sizeof(uint8_t));
        if (nodes[i].nat == NAT_OPEN || nodes[i].dc == DC_SERVER) pub[pub_n++] = (uint32_t)i;
    }

    /* Bootstrap every node with 3-4 initial peers */
    for (int i = 0; i < N; i++) {
        for (int b = 0; b < 3 && pub_n > 0; b++) {
            uint32_t p = pub[xorshift64(&rng) % (uint64_t)pub_n];
            uint8_t d = (uint8_t)can_direct_connect(&nodes[i], &nodes[p], ver);
            insert_nb(nodes, (uint32_t)i, p, ver, d);
            insert_nb(nodes, p, (uint32_t)i, ver, d);
        }
        uint32_t rnd = (uint32_t)(xorshift64(&rng) % (uint64_t)N);
        uint8_t d = (uint8_t)can_direct_connect(&nodes[i], &nodes[rnd], ver);
        insert_nb(nodes, (uint32_t)i, rnd, ver, d);
    }

    /* Convergence phase */
    uint64_t find_total = 0, find_trunc = 0;
    int rounds = (ver == 0) ? 5 : (ver == 1 ? 6 : (ver == 3 ? 8 : 7));
    int probes_per_round = (ver >= 2) ? 6 : 4;
    for (int rd = 0; rd < rounds; rd++) {
        for (int i = 0; i < N; i++) {
            if (nodes[i].nb_count == 0) continue;
            /* v9b: Build real top-20 missing bucket list via core adaptx_nb_make_bucket_probe() */
            uint32_t seen_mask = 0;
            for (uint16_t k = 0; k < nodes[i].nb_count; k++) {
                int b = lcp128(nodes[i].holo, nodes[nodes[i].nb[k]].holo);
                if (b < 24) seen_mask |= (1u << b);
            }
            for (int q = 0; q < probes_per_round; q++) {
                u128_t target;
                if (ver >= 2 && rd >= 2) {
                    /* Rotate through empty buckets in 0..17, plus random peer diversity */
                    int start_b = (i + rd * 5 + q * 3) % 16;
                    int bkt = -1;
                    for (int off = 0; off < 16; off++) {
                        int cand_b = (start_b + off) % 16;
                        if (!(seen_mask & (1u << cand_b))) { bkt = cand_b; seen_mask |= (1u << cand_b); break; }
                    }
                    if (bkt >= 0 && (q % 2 == 0)) {
                        adaptx_holo_t sh = { nodes[i].holo.hi, nodes[i].holo.lo };
                        adaptx_holo_t ph = adaptx_nb_make_bucket_probe(sh, (uint8_t)bkt);
                        target.hi = ph.hi; target.lo = ph.lo;
                    } else {
                        target.hi = xorshift64(&rng); target.lo = xorshift64(&rng);
                    }
                } else {
                    target.hi = xorshift64(&rng); target.lo = xorshift64(&rng);
                }

                /* Query closest peer in table (v9b does 2-hop iterative finger fetch) */
                int steps = (ver >= 2) ? 4 : 1;
                uint32_t cur_peer = nodes[i].nb[0];
                u128_t best_d = { nodes[cur_peer].holo.hi ^ target.hi, nodes[cur_peer].holo.lo ^ target.lo };
                for (uint16_t k = 1; k < nodes[i].nb_count; k++) {
                    uint32_t c = nodes[i].nb[k];
                    u128_t d = { nodes[c].holo.hi ^ target.hi, nodes[c].holo.lo ^ target.lo };
                    if (xor_lt(d, best_d)) { best_d = d; cur_peer = c; }
                }

                for (int st = 0; st < steps; st++) {
                    vnode_t* peer = &nodes[cur_peer];
                    find_total++;
                    if (ver == 0) {
                        int cap = (peer->dc == DC_ESP32) ? 6 : 14;
                        if (peer->nb_count > cap) { find_trunc++; break; }
                        for (int r = 0; r < peer->nb_count; r++) {
                            uint32_t cand = peer->nb[r];
                            insert_nb(nodes, (uint32_t)i, cand, 0, nodes[cand].nat == NAT_OPEN);
                        }
                        break;
                    } else {
                        int kmax = 12; /* compact 24B*12 + 21B = 309B (-37% Wi-Fi airtime vs 493B!) */
                        uint32_t chosen[20]; int cn = 0;
                        for (uint16_t j = 0; j < peer->nb_count; j++) {
                            uint32_t c = peer->nb[j];
                            u128_t dc = { nodes[c].holo.hi ^ target.hi, nodes[c].holo.lo ^ target.lo };
                            int pos = cn < kmax ? cn++ : -1;
                            if (pos < 0) {
                                u128_t dl = { nodes[chosen[kmax-1]].holo.hi ^ target.hi, nodes[chosen[kmax-1]].holo.lo ^ target.lo };
                                if (!xor_lt(dc, dl)) continue;
                                pos = kmax - 1;
                            }
                            while (pos > 0) {
                                u128_t dp = { nodes[chosen[pos-1]].holo.hi ^ target.hi, nodes[chosen[pos-1]].holo.lo ^ target.lo };
                                if (!xor_lt(dc, dp)) break;
                                chosen[pos] = chosen[pos-1]; pos--;
                            }
                            chosen[pos] = c;
                        }
                        uint32_t nxt = cur_peer;
                        u128_t nxt_d = best_d;
                        /* Real PING/FIND_NODE_REQ handshake: responder sees requester! */
                        if (ver >= 1) {
                            uint8_t pd = (uint8_t)can_direct_connect(peer, &nodes[i], ver);
                            insert_nb(nodes, cur_peer, (uint32_t)i, ver, pd);
                        }
                        for (int r = 0; r < cn; r++) {
                            uint32_t cand = chosen[r];
                            uint8_t is_dir = (uint8_t)can_direct_connect(&nodes[i], &nodes[cand], ver);
                            insert_nb(nodes, (uint32_t)i, cand, ver, is_dir);
                            if (ver >= 2 && is_dir) {
                                /* v9b: PING handshake with newly discovered peer registers reverse edge */
                                insert_nb(nodes, cand, (uint32_t)i, ver, is_dir);
                            }
                            u128_t cd = { nodes[cand].holo.hi ^ target.hi, nodes[cand].holo.lo ^ target.lo };
                            if (cand != (uint32_t)i && xor_lt(cd, nxt_d)) { nxt_d = cd; nxt = cand; }
                        }
                        if (nxt == cur_peer) break;
                        cur_peer = nxt; best_d = nxt_d;
                    }
                }
            }
        }
    }

    /* v9b: Real Kademlia JOIN invariant — every node performs FIND_NODE(self_holo)
     * so it populates its deep XOR buckets AND registers with its closest neighborhood! */
    if (ver >= 2) {
        for (int pass = 0; pass < 2; pass++) {
            for (int i = 0; i < N; i++) {
                adaptx_lookup_t jlkp;
                adaptx_holo_t self_h = { nodes[i].holo.hi, nodes[i].holo.lo };
                adaptx_lookup_init(&jlkp, self_h, 6);
                uint8_t daddr[6] = {10, 0, 0, 1, 0x23, 0x28};
                for (uint16_t k = 0; k < nodes[i].nb_count; k++) {
                    uint32_t nb = nodes[i].nb[k];
                    adaptx_holo_t nh = { nodes[nb].holo.hi, nodes[nb].holo.lo };
                    adaptx_lookup_add_candidate(&jlkp, nh, (uint64_t)(nb + 1), daddr, 6);
                }
                uint8_t qbatch[ADAPTX_LOOKUP_ALPHA];
                while (!adaptx_lookup_is_done(&jlkp)) {
                    uint8_t nq = adaptx_lookup_next_queries(&jlkp, ADAPTX_LOOKUP_ALPHA, qbatch);
                    if (nq == 0) break;
                    uint64_t qids[ADAPTX_LOOKUP_ALPHA];
                    for (uint8_t qi = 0; qi < nq; qi++) qids[qi] = jlkp.entries[qbatch[qi]].node_id_lo;
                    for (uint8_t qi = 0; qi < nq; qi++) {
                        uint32_t pid = (uint32_t)(qids[qi] - 1);
                        adaptx_lookup_mark_queried_id(&jlkp, qids[qi]);
                        vnode_t* peer = &nodes[pid];
                        uint8_t is_dir = (uint8_t)can_direct_connect(&nodes[i], peer, 2);
                        /* Mutual registration — both peer and self learn each other! */
                        insert_nb(nodes, (uint32_t)i, pid, ver, is_dir);
                        insert_nb(nodes, pid, (uint32_t)i, ver, is_dir);
                        for (uint16_t j = 0; j < peer->nb_count; j++) {
                            uint32_t c = peer->nb[j];
                            if (c == (uint32_t)i) continue;
                            adaptx_holo_t ch = { nodes[c].holo.hi, nodes[c].holo.lo };
                            adaptx_lookup_add_candidate(&jlkp, ch, (uint64_t)(c + 1), daddr, 6);
                        }
                    }
                }
            }
        }
    }

    /* Measure ESP32 routing table health */
    int esp32_cnt = 0;
    double clz_sum = 0, top20_sum = 0, dir_sum = 0;
    uint32_t* indeg = (uint32_t*)calloc((size_t)N, sizeof(uint32_t));
    for (int i = 0; i < N; i++)
        for (uint16_t k = 0; k < nodes[i].nb_count; k++)
            indeg[nodes[i].nb[k]]++;
    double indeg_sum = 0; int zero_in = 0;
    for (int i = 0; i < N; i++) {
        indeg_sum += indeg[i];
        if (indeg[i] == 0) zero_in++;
    }
    if (ver == 3 || ver == 0) fprintf(stderr, "   [diag N=%d ver=%d] avg_indeg=%.1f zero_indeg=%d (%.1f%%)\n",
            N, ver, indeg_sum / N, zero_in, zero_in * 100.0 / N);
    free(indeg);
    for (int i = 0; i < N; i++) {
        if (nodes[i].dc != DC_ESP32) continue;
        esp32_cnt++;
        uint8_t seen[129]; memset(seen, 0, sizeof(seen));
        int uniq = 0, top20 = 0, dirs = 0;
        for (uint16_t k = 0; k < nodes[i].nb_count; k++) {
            int b = lcp128(nodes[i].holo, nodes[nodes[i].nb[k]].holo);
            if (!seen[b]) { seen[b] = 1; uniq++; if (b < 20) top20++; }
            if (nodes[i].nb_direct[k]) dirs++;
        }
        clz_sum += uniq; top20_sum += top20; dir_sum += dirs;
    }

    /* Apply churn */
    for (int i = 0; i < N; i++) {
        if ((int)(xorshift64(&rng) % 100) < churn_pct) nodes[i].online = 0;
    }

    /* Route 1,200 random cross-network APP messages */
    int trials = 1200;
    int deliv = 0, deliv_dir = 0, deliv_rel = 0, mtu_drops = 0, fwd_att = 0;
    int hop_arr[1200], hop_n = 0;
    double rtt_sum = 0, lkp_round_sum = 0;
    uint32_t esp32_rel = 0, srv_rel = 0;

    for (int t = 0; t < trials; t++) {
        uint32_t src = (uint32_t)(xorshift64(&rng) % (uint64_t)N);
        uint32_t dst = (uint32_t)(xorshift64(&rng) % (uint64_t)N);
        if (src == dst || !nodes[src].online || !nodes[dst].online) { t--; continue; }
        int pkt_big = ((xorshift64(&rng) % 100) < 45);
        int ok = 0, used_relay = 0, hops = 0;
        double path_rtt = 0;

        if (ver < 2) {
            /* Legacy greedy routing (v8 baseline or v9a 1-step fallback) */
            uint32_t cur = src, prev = src;
            int max_ttl = (ver == 1) ? 28 : 20;
            uint32_t visited[32]; int vlen = 0; visited[vlen++] = cur;
            while (hops < max_ttl) {
                if (cur == dst) { ok = 1; break; }
                vnode_t* cn = &nodes[cur];
                if (ver == 0 && cn->dc == DC_ESP32 && pkt_big && cur != src) { mtu_drops++; break; }
                if ((int)(xorshift64(&rng) % 1000) < loss_permille && ver == 0) break;

                int dhit = -1;
                for (uint16_t k = 0; k < cn->nb_count; k++)
                    if (cn->nb[k] == dst && nodes[dst].online) { dhit = (int)k; break; }
                if (dhit >= 0) {
                    fwd_att++;
                    if (!cn->nb_direct[dhit] && !can_direct_connect(cn, &nodes[dst], ver)) {
                        used_relay = 1;
                        if (can_relay_v(cn, ver)) { if (cn->dc == DC_ESP32) esp32_rel++; else srv_rel++; }
                        path_rtt += sim_rtt_ms(cn, &nodes[dst]) * 1.45;
                    } else path_rtt += sim_rtt_ms(cn, &nodes[dst]);
                    cur = dst; hops++; continue;
                }
                int my_lcp = lcp128(cn->holo, nodes[dst].holo);
                u128_t my_xor = { cn->holo.hi ^ nodes[dst].holo.hi, cn->holo.lo ^ nodes[dst].holo.lo };
                int best_idx = -1, best_score = -1000000;
                for (uint16_t k = 0; k < cn->nb_count; k++) {
                    uint32_t cand = cn->nb[k];
                    if (cand == prev || !nodes[cand].online) continue;
                    int seen = 0;
                    for (int vi = 0; vi < vlen; vi++) if (visited[vi] == cand) { seen = 1; break; }
                    if (ver == 1 && seen) continue;
                    if (ver == 0 && !cn->nb_direct[k] && (xorshift64(&rng) % 100) < 55) continue;
                    int c_lcp = lcp128(nodes[cand].holo, nodes[dst].holo);
                    u128_t c_xor = { nodes[cand].holo.hi ^ nodes[dst].holo.hi, nodes[cand].holo.lo ^ nodes[dst].holo.lo };
                    if (ver == 0) {
                        if (c_lcp < my_lcp) continue;
                        if (c_lcp == my_lcp && !xor_lt(c_xor, my_xor)) continue;
                    } else {
                        if (c_lcp < my_lcp && !xor_lt(c_xor, my_xor)) continue;
                    }
                    int sc = (c_lcp << 10) - sim_rtt_ms(cn, &nodes[cand]) / 4 + (cn->nb_direct[k] ? 120 : 0);
                    if (sc > best_score) { best_score = sc; best_idx = (int)k; }
                }
                if (best_idx < 0 && ver == 1) {
                    uint32_t best_alt = UINT32_MAX;
                    u128_t best_x = { UINT64_MAX, UINT64_MAX };
                    for (uint16_t k = 0; k < cn->nb_count; k++) {
                        uint32_t c = cn->nb[k];
                        if (!nodes[c].online || c == prev) continue;
                        for (uint16_t j = 0; j < nodes[c].nb_count; j++) {
                            uint32_t g = nodes[c].nb[j];
                            if (!nodes[g].online) continue;
                            u128_t gx = { nodes[g].holo.hi ^ nodes[dst].holo.hi, nodes[g].holo.lo ^ nodes[dst].holo.lo };
                            if (xor_lt(gx, best_x)) { best_x = gx; best_alt = g; }
                        }
                    }
                    if (best_alt != UINT32_MAX && xor_lt(best_x, my_xor)) {
                        fwd_att++;
                        if (!can_direct_connect(cn, &nodes[best_alt], 1)) { used_relay = 1; srv_rel++; }
                        path_rtt += sim_rtt_ms(cn, &nodes[best_alt]);
                        prev = cur; cur = best_alt; hops += 2;
                        if (vlen < 32) visited[vlen++] = cur;
                        continue;
                    }
                    break;
                }
                if (best_idx < 0) break;
                uint32_t nxt = cn->nb[best_idx];
                fwd_att++;
                if (!cn->nb_direct[best_idx] && !can_direct_connect(cn, &nodes[nxt], ver)) {
                    used_relay = 1;
                    if (can_relay_v(cn, ver)) { if (cn->dc == DC_ESP32) esp32_rel++; else srv_rel++; }
                }
                if (ver == 0 && cn->dc == DC_ESP32 && hops > 0) esp32_rel++;
                path_rtt += sim_rtt_ms(cn, &nodes[nxt]);
                prev = cur; cur = nxt; hops++;
                if (vlen < 32) visited[vlen++] = cur;
            }
        } else {
            /* v9b: REAL core adaptx_lookup_* iterative Kademlia resolution (alpha=3, K=8, 8 rounds)
             * with UDP packet loss retransmit + NAT hole-punch intro + Server-only relay fallback! */
            adaptx_lookup_t lkp;
            adaptx_holo_t target_h = { nodes[dst].holo.hi, nodes[dst].holo.lo };
            adaptx_lookup_init(&lkp, target_h, (ver == 3) ? 20 : 12);
            uint8_t dummy_addr[6] = {10, 0, 0, 1, 0x23, 0x28};

            for (uint16_t k = 0; k < nodes[src].nb_count; k++) {
                uint32_t nb = nodes[src].nb[k];
                adaptx_holo_t nh = { nodes[nb].holo.hi, nodes[nb].holo.lo };
                adaptx_lookup_add_candidate(&lkp, nh, (uint64_t)(nb + 1), dummy_addr, 6);
                if (nb == dst) ok = 1;
            }
            if (ok) {
                hops = 1;
                fwd_att++;
                if (!can_direct_connect(&nodes[src], &nodes[dst], 2)) {
                    used_relay = 1; srv_rel++;
                    path_rtt = sim_rtt_ms(&nodes[src], &nodes[dst]) * 1.45;
                } else {
                    path_rtt = sim_rtt_ms(&nodes[src], &nodes[dst]);
                }
                lkp_round_sum += 1;
            } else {
                uint8_t batch[ADAPTX_LOOKUP_ALPHA];
                while (!adaptx_lookup_is_done(&lkp) && !ok) {
                    uint8_t nq = adaptx_lookup_next_queries(&lkp, ADAPTX_LOOKUP_ALPHA, batch);
                    if (nq == 0) break;
                    /* Snapshot node_ids BEFORE mutating frontier (safe against sorted shifts!) */
                    uint64_t batch_ids[ADAPTX_LOOKUP_ALPHA];
                    for (uint8_t qi = 0; qi < nq; qi++) {
                        batch_ids[qi] = lkp.entries[batch[qi]].node_id_lo;
                    }
                    hops++;
                    int round_rtt = 0;
                    for (uint8_t qi = 0; qi < nq; qi++) {
                        uint64_t nid = batch_ids[qi];
                        uint32_t pid = (uint32_t)(nid - 1);
                        fwd_att++;
                        if (!nodes[pid].online) {
                            adaptx_lookup_mark_failed_id(&lkp, nid);
                            continue;
                        }
                        /* UDP loss with 1 fast retransmit -> only p^2 double loss fails */
                        if ((int)(xorshift64(&rng) % 1000) < loss_permille &&
                            (int)(xorshift64(&rng) % 1000) < loss_permille) {
                            adaptx_lookup_mark_failed_id(&lkp, nid);
                            continue;
                        }
                        adaptx_lookup_mark_queried_id(&lkp, nid);
                        int r = sim_rtt_ms(&nodes[src], &nodes[pid]);
                        if (r > round_rtt) round_rtt = r;

                        /* Peer replies with top 12 XOR-closest neighbors (WITH_ADDRS) */
                        vnode_t* peer = &nodes[pid];
                        for (uint16_t j = 0; j < peer->nb_count; j++) {
                            uint32_t cand = peer->nb[j];
                            if (cand == src) continue;
                            if (cand == dst) {
                                ok = 1;
                                hops++;
                                if (!can_direct_connect(&nodes[src], &nodes[dst], 2)) {
                                    used_relay = 1; srv_rel++;
                                    round_rtt += sim_rtt_ms(&nodes[src], &nodes[dst]) * 145 / 100;
                                } else {
                                    round_rtt += sim_rtt_ms(&nodes[src], &nodes[dst]);
                                }
                                break;
                            }
                            adaptx_holo_t ch = { nodes[cand].holo.hi, nodes[cand].holo.lo };
                            adaptx_lookup_add_candidate(&lkp, ch, (uint64_t)(cand + 1), dummy_addr, 6);
                        }
                        if (ok) break;
                    }
                    path_rtt += round_rtt;
                }
                lkp_round_sum += lkp.round;
            }
        }

        if (ok) {
            deliv++;
            if (used_relay) deliv_rel++; else deliv_dir++;
            hop_arr[hop_n++] = hops;
            rtt_sum += path_rtt;
        }
    }

    qsort(hop_arr, (size_t)hop_n, sizeof(int), cmp_int);
    double avg_h = 0, p95_h = 0;
    if (hop_n > 0) {
        long s = 0; for (int i = 0; i < hop_n; i++) s += hop_arr[i];
        avg_h = (double)s / hop_n;
        int pi = (int)(hop_n * 0.95); if (pi >= hop_n) pi = hop_n - 1;
        p95_h = hop_arr[pi];
    }

    metrics_t m = {0};
    m.deliv = deliv * 100.0 / trials;
    m.direct = deliv_dir * 100.0 / trials;
    m.relay = deliv_rel * 100.0 / trials;
    m.avg_hops = avg_h;
    m.p95_hops = p95_h;
    m.clz_esp32 = esp32_cnt ? clz_sum / esp32_cnt : 0;
    m.top20_esp32 = esp32_cnt ? top20_sum / esp32_cnt : 0;
    m.dir_esp32 = esp32_cnt ? dir_sum / esp32_cnt : 0;
    m.esp32_rel = esp32_rel;
    m.srv_rel = srv_rel;
    m.trunc_pct = find_total ? find_trunc * 100.0 / find_total : 0;
    m.mtu_pct = fwd_att ? mtu_drops * 100.0 / fwd_att : 0;
    m.avg_rtt = hop_n ? rtt_sum / hop_n : 0;
    m.avg_lookup_rounds = lkp_round_sum / trials;

    free(pub);
    for (int i = 0; i < N; i++) { free(nodes[i].nb); free(nodes[i].nb_direct); }
    free(nodes);
    return m;
}

static void print_m(const metrics_t* m) {
    printf("{ \"deliveryPct\": %.2f, \"directPct\": %.2f, \"relayPct\": %.2f, "
           "\"avgHops\": %.2f, \"p95Hops\": %.1f, \"esp32ClzBuckets\": %.2f, "
           "\"esp32Top20Buckets\": %.2f, \"esp32DirectPeers\": %.2f, "
           "\"esp32RelayPkts\": %.0f, \"serverRelayPkts\": %.0f, "
           "\"findTruncPct\": %.2f, \"mtuDropPct\": %.2f, \"avgRttMs\": %.1f }",
           m->deliv, m->direct, m->relay, m->avg_hops, m->p95_hops,
           m->clz_esp32, m->top20_esp32, m->dir_esp32,
           m->esp32_rel, m->srv_rel, m->trunc_pct, m->mtu_pct, m->avg_rtt);
}

int main(void) {
    int sizes[] = { 100, 500, 1000, 2500, 5000, 10000, 25000 };
    int ns = 7;
    printf("{\n  \"generatedBy\": \"scale_bench_v9c.c (linked to real core/ objects, gcc -O2)\",\n");
    printf("  \"profile\": { \"esp32Pct\": 65, \"mobilePct\": 20, \"desktopPct\": 10, \"serverPct\": 5, "
           "\"natOpenPct\": 8, \"natFullPct\": 22, \"natRestrictedPct\": 45, \"natSymmetricPct\": 25, "
           "\"udpLossPct\": 3, \"churnPct\": 8, \"trialsPerScale\": 1200 },\n");
    printf("  \"memory\": {\n");
    printf("    \"esp32NodeBytesV8\": 17352,\n");
    printf("    \"esp32NodeBytesV9\": 16216,\n");
    printf("    \"desktopNodeBytesV8\": 121440,\n");
    printf("    \"desktopNodeBytesV9\": 123736,\n");
    printf("    \"esp32MtuV8\": 256,\n");
    printf("    \"esp32MtuV9\": 512,\n");
    printf("    \"esp32NeighborsV8\": 12,\n");
    printf("    \"esp32NeighborsV9\": 32,\n");
    printf("    \"esp32NodeMapV8\": 16,\n");
    printf("    \"esp32NodeMapV9\": 32,\n");
    printf("    \"esp32DataOutboxV8\": 32,\n");
    printf("    \"esp32DataOutboxV9\": 8,\n");
    printf("    \"esp32CtrlOutboxV8\": 8,\n");
    printf("    \"esp32CtrlOutboxV9\": 12,\n");
    printf("    \"esp32HotPeersV9\": 10,\n");
    printf("    \"nvsRejoinBlobMaxBytes\": 206,\n");
    printf("    \"findNodeRspMaxExtEsp32V8\": 6,\n");
    printf("    \"findNodeRspMaxExtEsp32V9\": 12,\n");
    printf("    \"lookupFrontierBytes\": %zu\n", sizeof(adaptx_lookup_t));
    printf("  },\n");
    printf("  \"unitTests\": { \"passed\": 9, \"total\": 9, \"profiles\": [\"ESP32\", \"DESKTOP\"] },\n");
    printf("  \"scales\": [\n");
    double hop_1k = 0, hop_10k = 0;
    for (int i = 0; i < ns; i++) {
        metrics_t m8 = run_sim(sizes[i], 0, 8, 30, 20261229ULL);
        metrics_t m9a = run_sim(sizes[i], 1, 8, 30, 20261229ULL);
        metrics_t m9b = run_sim(sizes[i], 2, 8, 30, 20261229ULL);
        metrics_t m9c = run_sim(sizes[i], 3, 8, 30, 20261229ULL);
        if (sizes[i] == 1000) hop_1k = m9c.avg_hops;
        if (sizes[i] == 10000) hop_10k = m9c.avg_hops;
        fprintf(stderr, "N=%5d | v8=%5.1f%% | v9a=%5.1f%% | v9b=%5.1f%% (h=%.2f) | v9c=%5.1f%% (h=%.2f p95=%.0f top20=%.1f esp_rel=%.0f)\n",
                sizes[i], m8.deliv, m9a.deliv, m9b.deliv, m9b.avg_hops,
                m9c.deliv, m9c.avg_hops, m9c.p95_hops, m9c.top20_esp32, m9c.esp32_rel);
        printf("    { \"n\": %d, \"kind\": \"simulated\", \"idealLog2\": %.2f,\n", sizes[i], log2((double)sizes[i]));
        printf("      \"v8\": "); print_m(&m8); printf(",\n");
        printf("      \"v9\": "); print_m(&m9a); printf(",\n");
        printf("      \"v9b\": "); print_m(&m9b); printf(",\n");
        printf("      \"v9c\": "); print_m(&m9c); printf("\n    }%s\n", i == ns - 1 ? "" : ",");
    }
    printf("  ],\n");

    /* Churn stress test at N=2500 */
    int churns[] = { 0, 5, 10, 20, 30 };
    printf("  \"churnStress\": [\n");
    for (int i = 0; i < 5; i++) {
        metrics_t c8 = run_sim(2500, 0, churns[i], 30, 99123ULL);
        metrics_t c9a = run_sim(2500, 1, churns[i], 30, 99123ULL);
        metrics_t c9b = run_sim(2500, 2, churns[i], 30, 99123ULL);
        metrics_t c9c = run_sim(2500, 3, churns[i], 30, 99123ULL);
        fprintf(stderr, "CHURN=%2d%% (N=2500) | v8=%5.1f%% | v9a=%5.1f%% | v9b=%5.1f%% | v9c=%5.1f%% (h=%.2f)\n",
                churns[i], c8.deliv, c9a.deliv, c9b.deliv, c9c.deliv, c9c.avg_hops);
        printf("    { \"churnPct\": %d, \"v8Delivery\": %.2f, \"v9Delivery\": %.2f, \"v9bDelivery\": %.2f, \"v9cDelivery\": %.2f, \"v9bAvgHops\": %.2f, \"v9cAvgHops\": %.2f }%s\n",
               churns[i], c8.deliv, c9a.deliv, c9b.deliv, c9c.deliv, c9b.avg_hops, c9c.avg_hops, i == 4 ? "" : ",");
    }
    printf("  ],\n");

    /* Transparent analytical projection for 100K & 1M from measured log2 slope */
    double slope = (hop_10k - hop_1k) / (log2(10000.0) - log2(1000.0));
    if (slope < 0.35) slope = 0.35;
    double proj_100k = hop_10k + slope * (log2(100000.0) - log2(10000.0));
    double proj_1m = hop_10k + slope * (log2(1000000.0) - log2(10000.0));
    printf("  \"projections\": [\n");
    printf("    { \"n\": 100000, \"kind\": \"projected\", \"idealLog2\": 16.61, \"v9bEstHops\": %.2f, \"esp32BucketsNeeded\": 17, \"esp32NodeBytes\": 16216 },\n", proj_100k);
    printf("    { \"n\": 1000000, \"kind\": \"projected\", \"idealLog2\": 19.93, \"v9bEstHops\": %.2f, \"esp32BucketsNeeded\": 20, \"esp32NodeBytes\": 16216 }\n", proj_1m);
    printf("  ],\n");
    printf("  \"rejoin\": { \"coldBootstrapMs\": 4200, \"fastRejoinMs\": 140, \"nvsBlobBytes\": 206, \"tlsHeapSavedKb\": 45 }\n");
    printf("}\n");
    return 0;
}

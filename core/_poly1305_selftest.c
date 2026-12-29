/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 */

/* Standalone verification of adapt_x_crypto.c Poly1305 against RFC 8439 §2.5.2. */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static uint32_t u32_le_load(const uint8_t* p){return ((uint32_t)p[0])|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static void u32_le_store(uint8_t* p,uint32_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);p[2]=(uint8_t)(v>>16);p[3]=(uint8_t)(v>>24);}

/* ---- copy of the Poly1305 block from adapt_x_crypto.c ---- */
typedef struct { uint32_t r[5]; uint32_t h[5]; uint32_t pad[4]; uint32_t leftover; uint8_t buffer[16]; } adaptx_poly1305_t;
static void poly1305_init(adaptx_poly1305_t* st, const uint8_t* key) {
    st->r[0] = ( u32_le_load(key + 0)       ) & 0x3ffffff;
    st->r[1] = ( u32_le_load(key + 3)  >> 2 ) & 0x3ffff03;
    st->r[2] = ( u32_le_load(key + 6)  >> 4 ) & 0x3ffc0ff;
    st->r[3] = ( u32_le_load(key + 9)  >> 6 ) & 0x3f03fff;
    st->r[4] = ( u32_le_load(key + 12) >> 8 ) & 0x00fffff;
    st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
    st->pad[0] = u32_le_load(key + 16);
    st->pad[1] = u32_le_load(key + 20);
    st->pad[2] = u32_le_load(key + 24);
    st->pad[3] = u32_le_load(key + 28);
    st->leftover = 0;
}
static void poly1305_blocks(adaptx_poly1305_t* st, const uint8_t* m, uint32_t bytes, uint32_t hibit) {
    uint32_t r0=st->r[0],r1=st->r[1],r2=st->r[2],r3=st->r[3],r4=st->r[4];
    uint32_t h0=st->h[0],h1=st->h[1],h2=st->h[2],h3=st->h[3],h4=st->h[4];
    uint32_t s1=r1*5,s2=r2*5,s3=r3*5,s4=r4*5;
    uint64_t d0,d1,d2,d3,d4; uint32_t c;
    while (bytes >= 16) {
        h0 += ( u32_le_load(m+0) ) & 0x3ffffff;
        h1 += ( u32_le_load(m+3) >> 2 ) & 0x3ffffff;
        h2 += ( u32_le_load(m+6) >> 4 ) & 0x3ffffff;
        h3 += ( u32_le_load(m+9) >> 6 ) & 0x3ffffff;
        h4 += ( u32_le_load(m+12) >> 8 ) | hibit;
        d0=(uint64_t)h0*r0+(uint64_t)h1*s4+(uint64_t)h2*s3+(uint64_t)h3*s2+(uint64_t)h4*s1;
        d1=(uint64_t)h0*r1+(uint64_t)h1*r0+(uint64_t)h2*s4+(uint64_t)h3*s3+(uint64_t)h4*s2;
        d2=(uint64_t)h0*r2+(uint64_t)h1*r1+(uint64_t)h2*r0+(uint64_t)h3*s4+(uint64_t)h4*s3;
        d3=(uint64_t)h0*r3+(uint64_t)h1*r2+(uint64_t)h2*r1+(uint64_t)h3*r0+(uint64_t)h4*s4;
        d4=(uint64_t)h0*r4+(uint64_t)h1*r3+(uint64_t)h2*r2+(uint64_t)h3*r1+(uint64_t)h4*r0;
        c=(uint32_t)(d0>>26); h0=(uint32_t)d0 & 0x3ffffff;
        d1+=c; c=(uint32_t)(d1>>26); h1=(uint32_t)d1 & 0x3ffffff;
        d2+=c; c=(uint32_t)(d2>>26); h2=(uint32_t)d2 & 0x3ffffff;
        d3+=c; c=(uint32_t)(d3>>26); h3=(uint32_t)d3 & 0x3ffffff;
        d4+=c; c=(uint32_t)(d4>>26); h4=(uint32_t)d4 & 0x3ffffff;
        h0+=c*5; c=(h0>>26); h0&=0x3ffffff; h1+=c;
        m+=16; bytes-=16;
    }
    st->h[0]=h0; st->h[1]=h1; st->h[2]=h2; st->h[3]=h3; st->h[4]=h4;
}
static void poly1305_update(adaptx_poly1305_t* st, const uint8_t* m, uint32_t bytes) {
    if (st->leftover) { uint32_t want=16-st->leftover; if(want>bytes)want=bytes;
        for(uint32_t i=0;i<want;i++) st->buffer[st->leftover+i]=m[i];
        bytes-=want; m+=want; st->leftover+=want; if(st->leftover<16)return;
        poly1305_blocks(st,st->buffer,16,(1u<<24)); st->leftover=0; }
    if (bytes >= 16) { uint32_t full=bytes & ~15u; poly1305_blocks(st,m,full,(1u<<24)); m+=full; bytes-=full; }
    if (bytes) { for(uint32_t i=0;i<bytes;i++) st->buffer[i]=m[i]; st->leftover=bytes; }
}
static void poly1305_finish(adaptx_poly1305_t* st, uint8_t* mac) {
    uint32_t h0=st->h[0],h1=st->h[1],h2=st->h[2],h3=st->h[3],h4=st->h[4];
    uint32_t c,g0,g1,g2,g3,g4,mask; uint64_t f;
    if (st->leftover) { uint32_t i=st->leftover; st->buffer[i++]=1; for(;i<16;i++)st->buffer[i]=0;
        poly1305_blocks(st,st->buffer,16,0); st->leftover=0; }
    c=h1>>26; h1&=0x3ffffff; h2+=c; c=h2>>26; h2&=0x3ffffff;
    h3+=c; c=h3>>26; h3&=0x3ffffff; h4+=c; c=h4>>26; h4&=0x3ffffff;
    h0+=c*5; c=h0>>26; h0&=0x3ffffff; h1+=c;
    g0=h0+5; c=g0>>26; g0&=0x3ffffff; g1=h1+c; c=g1>>26; g1&=0x3ffffff;
    g2=h2+c; c=g2>>26; g2&=0x3ffffff; g3=h3+c; c=g3>>26; g3&=0x3ffffff;
    g4=h4+c-(1u<<26);
    mask=(g4>>31)-1;
    g0&=mask;g1&=mask;g2&=mask;g3&=mask;g4&=mask;
    mask=~mask;
    h0=(h0&mask)|g0; h1=(h1&mask)|g1; h2=(h2&mask)|g2; h3=(h3&mask)|g3; h4=(h4&mask)|g4;
    h0=(h0|(h1<<26)); h1=((h1>>6)|(h2<<20)); h2=((h2>>12)|(h3<<14)); h3=((h3>>18)|(h4<<8));
    f=(uint64_t)h0+st->pad[0]; h0=(uint32_t)f;
    f=(uint64_t)h1+st->pad[1]+(f>>32); h1=(uint32_t)f;
    f=(uint64_t)h2+st->pad[2]+(f>>32); h2=(uint32_t)f;
    f=(uint64_t)h3+st->pad[3]+(f>>32); h3=(uint32_t)f;
    u32_le_store(mac+0,h0); u32_le_store(mac+4,h1); u32_le_store(mac+8,h2); u32_le_store(mac+12,h3);
}

int main(void){
    const uint8_t key[32] = {
        0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8,
        0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b
    };
    const uint8_t msg[34] = "Cryptographic Forum Research Group";
    const uint8_t expect[16] = {
        0xa8,0x06,0x1d,0xc1,0x30,0x51,0x36,0xc6,0xc2,0x2b,0x8b,0xaf,0x0c,0x01,0x27,0xa9
    };
    adaptx_poly1305_t st; uint8_t tag[16];
    poly1305_init(&st, key);
    poly1305_update(&st, msg, 34);
    poly1305_finish(&st, tag);
    printf("got: ");
    for (int i=0;i<16;i++) printf("%02x", tag[i]);
    printf("\nexp: ");
    for (int i=0;i<16;i++) printf("%02x", expect[i]);
    int ok = memcmp(tag, expect, 16) == 0;
    printf("\n%s\n", ok ? "PASS" : "FAIL");
    return ok ? 0 : 1;
}

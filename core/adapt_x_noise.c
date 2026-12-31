/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: Copyright (c) 2026 Smersh
 *
 * Noise IK: Noise_IK_25519_ChaChaPoly_SHA256.
 * Included by adapt_x_node.c after adapt_x_x25519.c and adapt_x_aead.c.
 * No heap allocation. ESP-IDF uses mbedTLS SHA-256; WASM uses the compact
 * portable SHA-256 implementation below.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#if defined(ADAPTX_PLATFORM_ESP32)
#include "mbedtls/sha256.h"
#endif

#define AX_NOISE_ROLE_INITIATOR 1u
#define AX_NOISE_ROLE_RESPONDER 2u
#define AX_NOISE_PHASE_STARTED  1u
#define AX_NOISE_PHASE_DONE     2u
#define AX_NOISE_STATIC_CIPHER  48u
#define AX_NOISE_M1_FIXED       96u
#define AX_NOISE_M2_FIXED       48u

#if !defined(ADAPTX_PLATFORM_ESP32)
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    uint32_t datalen;
} ax_sha256_ctx_t;

static const uint32_t ax_sha256_k[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static uint32_t ax_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void ax_sha256_transform(ax_sha256_ctx_t* ctx, const uint8_t data[64]) {
    uint32_t w[64], a,b,c,d,e,f,g,h;
    for (uint32_t i = 0; i < 16; i++) {
        uint32_t j = i * 4u;
        w[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j+1] << 16) |
               ((uint32_t)data[j+2] << 8) | data[j+3];
    }
    for (uint32_t i = 16; i < 64; i++) {
        uint32_t s0 = ax_rotr32(w[i-15],7) ^ ax_rotr32(w[i-15],18) ^ (w[i-15] >> 3);
        uint32_t s1 = ax_rotr32(w[i-2],17) ^ ax_rotr32(w[i-2],19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];
    for (uint32_t i = 0; i < 64; i++) {
        uint32_t s1 = ax_rotr32(e,6) ^ ax_rotr32(e,11) ^ ax_rotr32(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + ax_sha256_k[i] + w[i];
        uint32_t s0 = ax_rotr32(a,2) ^ ax_rotr32(a,13) ^ ax_rotr32(a,22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
    memset(w,0,sizeof(w));
}

static void ax_sha256_init(ax_sha256_ctx_t* ctx) {
    static const uint32_t initial[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    memcpy(ctx->state,initial,sizeof(initial));
    ctx->bitlen=0;
    ctx->datalen=0;
}

static void ax_sha256_update(ax_sha256_ctx_t* ctx,const uint8_t* data,size_t len) {
    if (!data || len == 0) return;
    for (size_t i=0;i<len;i++) {
        ctx->data[ctx->datalen++]=data[i];
        if (ctx->datalen==64) {
            ax_sha256_transform(ctx,ctx->data);
            ctx->bitlen+=512;
            ctx->datalen=0;
        }
    }
}

static void ax_sha256_final(ax_sha256_ctx_t* ctx,uint8_t out[32]) {
    uint32_t i=ctx->datalen;
    ctx->data[i++]=0x80;
    if (i>56) {
        while(i<64) ctx->data[i++]=0;
        ax_sha256_transform(ctx,ctx->data);
        memset(ctx->data,0,56);
    } else {
        while(i<56) ctx->data[i++]=0;
    }
    ctx->bitlen+=(uint64_t)ctx->datalen*8u;
    for (i=0;i<8;i++) ctx->data[63u-i]=(uint8_t)(ctx->bitlen>>(8u*i));
    ax_sha256_transform(ctx,ctx->data);
    for (i=0;i<8;i++) {
        out[i*4]=(uint8_t)(ctx->state[i]>>24);
        out[i*4+1]=(uint8_t)(ctx->state[i]>>16);
        out[i*4+2]=(uint8_t)(ctx->state[i]>>8);
        out[i*4+3]=(uint8_t)ctx->state[i];
    }
    memset(ctx,0,sizeof(*ctx));
}
#endif

static int ax_sha256_parts(const uint8_t* a,size_t an,
                           const uint8_t* b,size_t bn,
                           const uint8_t* c,size_t cn,uint8_t out[32]) {
#if defined(ADAPTX_PLATFORM_ESP32)
    mbedtls_sha256_context ctx;
    int rc=0;
    mbedtls_sha256_init(&ctx);
    if((rc=mbedtls_sha256_starts(&ctx,0))!=0) goto done;
    if(an && (rc=mbedtls_sha256_update(&ctx,a,an))!=0) goto done;
    if(bn && (rc=mbedtls_sha256_update(&ctx,b,bn))!=0) goto done;
    if(cn && (rc=mbedtls_sha256_update(&ctx,c,cn))!=0) goto done;
    rc=mbedtls_sha256_finish(&ctx,out);
done:
    mbedtls_sha256_free(&ctx);
    return rc;
#else
    ax_sha256_ctx_t ctx;
    ax_sha256_init(&ctx);
    ax_sha256_update(&ctx,a,an);
    ax_sha256_update(&ctx,b,bn);
    ax_sha256_update(&ctx,c,cn);
    ax_sha256_final(&ctx,out);
    return 0;
#endif
}

static int ax_hmac_sha256(const uint8_t* key,size_t key_len,
                          const uint8_t* msg,size_t msg_len,uint8_t out[32]) {
    uint8_t k0[64]={0},ipad[64],opad[64],inner[32];
    int rc=0;
    if(key_len>64) {
        if((rc=ax_sha256_parts(key,key_len,NULL,0,NULL,0,k0))!=0) goto done;
    } else if(key_len) {
        memcpy(k0,key,key_len);
    }
    for(size_t i=0;i<64;i++) {
        ipad[i]=(uint8_t)(k0[i]^0x36);
        opad[i]=(uint8_t)(k0[i]^0x5c);
    }
    if((rc=ax_sha256_parts(ipad,64,msg,msg_len,NULL,0,inner))!=0) goto done;
    rc=ax_sha256_parts(opad,64,inner,32,NULL,0,out);
done:
    memset(k0,0,sizeof(k0)); memset(ipad,0,sizeof(ipad));
    memset(opad,0,sizeof(opad)); memset(inner,0,sizeof(inner));
    return rc;
}

static int ax_hkdf2(const uint8_t salt[32],const uint8_t* ikm,size_t ikm_len,
                    uint8_t out1[32],uint8_t out2[32]) {
    uint8_t prk[32],t1[32],buf[33];
    int rc=ax_hmac_sha256(salt,32,ikm,ikm_len,prk);
    if(rc) goto done;
    buf[0]=1;
    if((rc=ax_hmac_sha256(prk,32,buf,1,t1))!=0) goto done;
    memcpy(out1,t1,32);
    memcpy(buf,t1,32); buf[32]=2;
    rc=ax_hmac_sha256(prk,32,buf,sizeof(buf),out2);
done:
    memset(prk,0,sizeof(prk)); memset(t1,0,sizeof(t1)); memset(buf,0,sizeof(buf));
    return rc;
}

static void ax_noise_wipe(void* p,size_t n) {
    volatile uint8_t* v=(volatile uint8_t*)p;
    while(n--) *v++=0;
}

static int ax_noise_mix_hash(adaptx_noise_ik_state_t* s,const uint8_t* data,size_t len) {
    uint8_t h[32];
    int rc=ax_sha256_parts(s->h,32,data,len,NULL,0,h);
    if(rc==0) memcpy(s->h,h,32);
    ax_noise_wipe(h,sizeof(h));
    return rc;
}

static int ax_noise_mix_key(adaptx_noise_ik_state_t* s,const uint8_t* ikm,size_t len) {
    uint8_t ck[32],key[32];
    int rc=ax_hkdf2(s->ck,ikm,len,ck,key);
    if(rc==0) {
        memcpy(s->ck,ck,32); memcpy(s->key,key,32);
        s->nonce=0; s->has_key=1;
    }
    ax_noise_wipe(ck,sizeof(ck)); ax_noise_wipe(key,sizeof(key));
    return rc;
}

static int ax_noise_sym_init(adaptx_noise_ik_state_t* s,const uint8_t responder_static_pub[32]) {
    static const uint8_t name[]="Noise_IK_25519_ChaChaPoly_SHA256";
    memset(s,0,sizeof(*s));
    if(sizeof(name)-1>32) {
        if(ax_sha256_parts(name,sizeof(name)-1,NULL,0,NULL,0,s->h)!=0) return -1;
    } else {
        memcpy(s->h,name,sizeof(name)-1);
    }
    memcpy(s->ck,s->h,32);
    if(ax_noise_mix_hash(s,NULL,0)!=0) return -1;
    return ax_noise_mix_hash(s,responder_static_pub,32);
}

static int ax_noise_encrypt_hash(adaptx_noise_ik_state_t* s,
                                 const uint8_t* plain,size_t plain_len,
                                 uint8_t* out,size_t out_max,size_t* out_len) {
    int32_t n;
    if(!out || !out_len || (plain_len && !plain)) return -1;
    if(s->has_key) {
        if(out_max<plain_len+16u) return -1;
        if(plain_len) memcpy(out,plain,plain_len);
        n=adaptx_aead_encrypt_raw(s->key,s->nonce,s->h,32,out,(uint16_t)plain_len,(uint16_t)out_max);
        if(n<0) return -1;
        s->nonce++;
        *out_len=(size_t)n;
    } else {
        if(out_max<plain_len) return -1;
        if(plain_len) memcpy(out,plain,plain_len);
        *out_len=plain_len;
    }
    return ax_noise_mix_hash(s,out,*out_len);
}

static int ax_noise_decrypt_hash(adaptx_noise_ik_state_t* s,
                                 const uint8_t* cipher,size_t cipher_len,
                                 uint8_t* out,size_t out_max,size_t* out_len) {
    int32_t n;
    if(!cipher || !out || !out_len) return -1;
    if(s->has_key) {
        uint8_t temp[ADAPTX_MAX_PACKET];
        if(cipher_len<16u || cipher_len>sizeof(temp)) return -1;
        memcpy(temp,cipher,cipher_len);
        n=adaptx_aead_decrypt_raw(s->key,s->nonce,s->h,32,temp,(uint16_t)cipher_len);
        if(n<0 || (size_t)n>out_max) {
            ax_noise_wipe(temp,sizeof(temp));
            return -1;
        }
        if(n) memcpy(out,temp,(size_t)n);
        ax_noise_wipe(temp,sizeof(temp));
        s->nonce++;
        *out_len=(size_t)n;
    } else {
        if(cipher_len>out_max) return -1;
        if(cipher_len) memcpy(out,cipher,cipher_len);
        *out_len=cipher_len;
    }
    return ax_noise_mix_hash(s,cipher,cipher_len);
}

static int ax_noise_split(adaptx_noise_ik_state_t* s,uint8_t k1[32],uint8_t k2[32]) {
    return ax_hkdf2(s->ck,NULL,0,k1,k2);
}

static int ax_noise_dh(uint8_t out[32],const uint8_t priv[32],const uint8_t pub[32]) {
    return adaptx_x25519_shared(out,priv,pub);
}

static void ax_noise_finish_wipe(adaptx_noise_ik_state_t* s) {
    ax_noise_wipe(s->local_static_priv,sizeof(s->local_static_priv));
    ax_noise_wipe(s->local_ephemeral_priv,sizeof(s->local_ephemeral_priv));
    ax_noise_wipe(s->key,sizeof(s->key));
    ax_noise_wipe(s->ck,sizeof(s->ck));
    s->has_key=0;
}

int32_t adaptx_noise_ik_initiator_start(
    adaptx_noise_ik_state_t* state,
    const uint8_t local_static_priv[32], const uint8_t local_static_pub[32],
    const uint8_t responder_static_pub[32], const uint8_t ephemeral_priv[32],
    const uint8_t* payload, uint16_t payload_len,
    uint8_t* message1, uint16_t message1_max) {
    uint8_t ephemeral_pub[32],dh[32];
    size_t enc_len=0;
    int rc;
    if(!state || !local_static_priv || !local_static_pub || !responder_static_pub ||
       !ephemeral_priv || !message1 || (payload_len && !payload) ||
       (uint32_t)payload_len+AX_NOISE_M1_FIXED>message1_max) return -1;
    if((rc=ax_noise_sym_init(state,responder_static_pub))!=0) return rc;
    if((rc=adaptx_x25519_public(ephemeral_pub,ephemeral_priv))!=0) goto fail;
    if((rc=ax_noise_mix_hash(state,ephemeral_pub,32))!=0) goto fail;
    if((rc=ax_noise_dh(dh,ephemeral_priv,responder_static_pub))!=0 ||
       (rc=ax_noise_mix_key(state,dh,32))!=0) goto fail;
    memcpy(message1,ephemeral_pub,32);
    if((rc=ax_noise_encrypt_hash(state,local_static_pub,32,message1+32,
                                 (size_t)message1_max-32,&enc_len))!=0) goto fail;
    if(enc_len!=AX_NOISE_STATIC_CIPHER) { rc=-2; goto fail; }
    if((rc=ax_noise_dh(dh,local_static_priv,responder_static_pub))!=0 ||
       (rc=ax_noise_mix_key(state,dh,32))!=0) goto fail;
    if((rc=ax_noise_encrypt_hash(state,payload,payload_len,message1+80,
                                 (size_t)message1_max-80,&enc_len))!=0) goto fail;
    memcpy(state->local_static_priv,local_static_priv,32);
    memcpy(state->local_ephemeral_priv,ephemeral_priv,32);
    memcpy(state->remote_static_pub,responder_static_pub,32);
    state->role=AX_NOISE_ROLE_INITIATOR;
    state->phase=AX_NOISE_PHASE_STARTED;
    ax_noise_wipe(ephemeral_pub,sizeof(ephemeral_pub));
    ax_noise_wipe(dh,sizeof(dh));
    return (int32_t)(80u+enc_len);
fail:
    ax_noise_wipe(ephemeral_pub,sizeof(ephemeral_pub));
    ax_noise_wipe(dh,sizeof(dh));
    ax_noise_wipe(state,sizeof(*state));
    return rc ? rc : -1;
}

int32_t adaptx_noise_ik_responder_respond(
    adaptx_noise_ik_state_t* state,
    const uint8_t responder_static_priv[32], const uint8_t responder_static_pub[32],
    const uint8_t ephemeral_priv[32],
    const uint8_t* message1, uint16_t message1_len,
    const uint8_t* payload, uint16_t payload_len,
    uint8_t* message2, uint16_t message2_max,
    uint8_t peer_static_pub[32],
    uint8_t* peer_payload, uint16_t peer_payload_max, uint16_t* peer_payload_len,
    uint8_t tx_key[32], uint8_t rx_key[32], uint8_t handshake_hash[32]) {
    uint8_t ephemeral_pub[32],dh[32],k1[32],k2[32],dec_static[32],dec_payload[ADAPTX_MAX_PACKET];
    size_t n=0,peer_n=0;
    int rc;
    if(!state || !responder_static_priv || !responder_static_pub || !ephemeral_priv ||
       !message1 || !message2 || !peer_static_pub || !peer_payload_len ||
       message1_len>ADAPTX_MAX_PACKET || message2_max>ADAPTX_MAX_PACKET ||
       !tx_key || !rx_key || !handshake_hash || (payload_len && !payload) ||
       message1_len<AX_NOISE_M1_FIXED || message2_max<AX_NOISE_M2_FIXED) return -1;
    if((rc=ax_noise_sym_init(state,responder_static_pub))!=0) goto fail;
    if((rc=ax_noise_mix_hash(state,message1,32))!=0) goto fail;
    if((rc=ax_noise_dh(dh,responder_static_priv,message1))!=0 ||
       (rc=ax_noise_mix_key(state,dh,32))!=0) goto fail;
    if((rc=ax_noise_decrypt_hash(state,message1+32,AX_NOISE_STATIC_CIPHER,
                                 dec_static,sizeof(dec_static),&n))!=0 || n!=32) { rc=-17; goto fail; }
    if((rc=ax_noise_dh(dh,responder_static_priv,dec_static))!=0 ||
       (rc=ax_noise_mix_key(state,dh,32))!=0) goto fail;
    if((rc=ax_noise_decrypt_hash(state,message1+80,(size_t)message1_len-80u,
                                 dec_payload,sizeof(dec_payload),&peer_n))!=0) { rc=-18; goto fail; }
    if(peer_n>peer_payload_max || (peer_n && !peer_payload)) { rc=-19; goto fail; }
    if(peer_n) memcpy(peer_payload,dec_payload,peer_n);
    *peer_payload_len=(uint16_t)peer_n;
    memcpy(peer_static_pub,dec_static,32);

    if((rc=adaptx_x25519_public(ephemeral_pub,ephemeral_priv))!=0) goto fail;
    if((rc=ax_noise_mix_hash(state,ephemeral_pub,32))!=0) goto fail;
    if((rc=ax_noise_dh(dh,ephemeral_priv,message1))!=0 ||
       (rc=ax_noise_mix_key(state,dh,32))!=0) goto fail;
    if((rc=ax_noise_dh(dh,ephemeral_priv,dec_static))!=0 ||
       (rc=ax_noise_mix_key(state,dh,32))!=0) goto fail;
    if((rc=ax_noise_encrypt_hash(state,payload,payload_len,message2+32,
                                 (size_t)message2_max-32,&n))!=0) goto fail;
    memcpy(message2,ephemeral_pub,32);
    if((rc=ax_noise_split(state,k1,k2))!=0) goto fail;
    memcpy(tx_key,k2,32); memcpy(rx_key,k1,32);
    memcpy(handshake_hash,state->h,32);
    state->role=AX_NOISE_ROLE_RESPONDER;
    state->phase=AX_NOISE_PHASE_DONE;
    ax_noise_finish_wipe(state);
    ax_noise_wipe(ephemeral_pub,sizeof(ephemeral_pub)); ax_noise_wipe(dh,sizeof(dh));
    ax_noise_wipe(k1,sizeof(k1)); ax_noise_wipe(k2,sizeof(k2)); ax_noise_wipe(dec_static,sizeof(dec_static)); ax_noise_wipe(dec_payload,sizeof(dec_payload));
    return (int32_t)(32u+n);
fail:
    ax_noise_wipe(state,sizeof(*state)); ax_noise_wipe(ephemeral_pub,sizeof(ephemeral_pub));
    ax_noise_wipe(dh,sizeof(dh)); ax_noise_wipe(k1,sizeof(k1)); ax_noise_wipe(k2,sizeof(k2));
    ax_noise_wipe(dec_static,sizeof(dec_static));
    ax_noise_wipe(dec_payload,sizeof(dec_payload));
    return rc ? rc : -1;
}

int32_t adaptx_noise_ik_initiator_finish(
    adaptx_noise_ik_state_t* state,
    const uint8_t* message2, uint16_t message2_len,
    uint8_t* peer_payload, uint16_t peer_payload_max, uint16_t* peer_payload_len,
    uint8_t tx_key[32], uint8_t rx_key[32], uint8_t handshake_hash[32]) {
    uint8_t dh[32],k1[32],k2[32],dec_payload[ADAPTX_MAX_PACKET];
    size_t n=0;
    int rc;
    if(!state || state->role!=AX_NOISE_ROLE_INITIATOR || state->phase!=AX_NOISE_PHASE_STARTED ||
       !message2 || message2_len<AX_NOISE_M2_FIXED || message2_len>ADAPTX_MAX_PACKET || !peer_payload_len ||
       !tx_key || !rx_key || !handshake_hash) return -1;
    if((rc=ax_noise_mix_hash(state,message2,32))!=0) goto fail;
    if((rc=ax_noise_dh(dh,state->local_ephemeral_priv,message2))!=0 ||
       (rc=ax_noise_mix_key(state,dh,32))!=0) goto fail;
    if((rc=ax_noise_dh(dh,state->local_static_priv,message2))!=0 ||
       (rc=ax_noise_mix_key(state,dh,32))!=0) goto fail;
    if((rc=ax_noise_decrypt_hash(state,message2+32,(size_t)message2_len-32u,
                                 dec_payload,sizeof(dec_payload),&n))!=0) goto fail;
    if(n>peer_payload_max || (n && !peer_payload)) { rc=-19; goto fail; }
    if(n) memcpy(peer_payload,dec_payload,n);
    *peer_payload_len=(uint16_t)n;
    if((rc=ax_noise_split(state,k1,k2))!=0) goto fail;
    memcpy(tx_key,k1,32); memcpy(rx_key,k2,32);
    memcpy(handshake_hash,state->h,32);
    state->phase=AX_NOISE_PHASE_DONE;
    ax_noise_finish_wipe(state);
    ax_noise_wipe(dh,sizeof(dh)); ax_noise_wipe(k1,sizeof(k1)); ax_noise_wipe(k2,sizeof(k2));
    ax_noise_wipe(dec_payload,sizeof(dec_payload));
    return (int32_t)n;
fail:
    ax_noise_wipe(dh,sizeof(dh)); ax_noise_wipe(k1,sizeof(k1)); ax_noise_wipe(k2,sizeof(k2));
    ax_noise_wipe(dec_payload,sizeof(dec_payload));
    ax_noise_wipe(state,sizeof(*state));
    return rc ? rc : -1;
}

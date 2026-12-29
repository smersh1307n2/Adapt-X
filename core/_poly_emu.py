# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: Copyright (c) 2026 Smersh

def load32(b, off):
    return b[off] | (b[off+1]<<8) | (b[off+2]<<16) | (b[off+3]<<24)

key = bytes.fromhex('85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b')
msg = b'Cryptographic Forum Research Group'

r0 = load32(key,0) & 0x3ffffff
r1 = (load32(key,3) >> 2) & 0x3ffff03
r2 = (load32(key,6) >> 4) & 0x3ffc0ff
r3 = (load32(key,9) >> 6) & 0x3f03fff
r4 = (load32(key,12) >> 8) & 0x00fffff

s1=r1*5; s2=r2*5; s3=r3*5; s4=r4*5
h0=h1=h2=h3=h4=0
M=0x3ffffff

def blocks(data, hibit):
    global h0,h1,h2,h3,h4
    i=0
    while len(data)-i >= 16:
        m=data[i:i+16]
        h0 += load32(m,0) & M
        h1 += (load32(m,3)>>2) & M
        h2 += (load32(m,6)>>4) & M
        h3 += (load32(m,9)>>6) & M
        h4 += (load32(m,12)>>8) | hibit
        d0 = h0*r0 + h1*s4 + h2*s3 + h3*s2 + h4*s1
        d1 = h0*r1 + h1*r0 + h2*s4 + h3*s3 + h4*s2
        d2 = h0*r2 + h1*r1 + h2*r0 + h3*s4 + h4*s3
        d3 = h0*r3 + h1*r2 + h2*r1 + h3*r0 + h4*s4
        d4 = h0*r4 + h1*r3 + h2*r2 + h3*r1 + h4*r0
        c = d0 >> 26; h0 = d0 & M
        d1 += c; c = d1 >> 26; h1 = d1 & M
        d2 += c; c = d2 >> 26; h2 = d2 & M
        d3 += c; c = d3 >> 26; h3 = d3 & M
        d4 += c; c = d4 >> 26; h4 = d4 & M
        h0 += c*5; c = h0>>26; h0 &= M; h1 += c
        i += 16

full = (len(msg)//16)*16
blocks(msg[:full], 1<<24)
if len(msg) > full:
    rem = msg[full:]
    part = rem + b'\x01' + b'\x00'*(15-len(rem))
    blocks(part, 0)

# finish
c=h1>>26; h1&=M; h2+=c; c=h2>>26; h2&=M; h3+=c; c=h3>>26; h3&=M; h4+=c; c=h4>>26; h4&=M
h0+=c*5; c=h0>>26; h0&=M; h1+=c
g0=h0+5; c=g0>>26; g0&=M
g1=h1+c; c=g1>>26; g1&=M
g2=h2+c; c=g2>>26; g2&=M
g3=h3+c; c=g3>>26; g3&=M
g4=h4+c-(1<<26)
mask=((g4>>31)-1) & 0xffffffff
g0&=mask; g1&=mask; g2&=mask; g3&=mask; g4&=mask
mask=(~mask)&0xffffffff
h0=(h0&mask)|g0; h1=(h1&mask)|g1; h2=(h2&mask)|g2; h3=(h3&mask)|g3; h4=(h4&mask)|g4
h0=(h0|(h1<<26))&0xffffffff
h1=((h1>>6)|(h2<<20))&0xffffffff
h2=((h2>>12)|(h3<<14))&0xffffffff
h3=((h3>>18)|(h4<<8))&0xffffffff
pad0=load32(key,16); pad1=load32(key,20); pad2=load32(key,24); pad3=load32(key,28)
f=h0+pad0; h0=f&0xffffffff
f=h1+pad1+(f>>32); h1=f&0xffffffff
f=h2+pad2+(f>>32); h2=f&0xffffffff
f=h3+pad3+(f>>32); h3=f&0xffffffff
def st(v):
    return bytes([v&255,(v>>8)&255,(v>>16)&255,(v>>24)&255])
tag = st(h0)+st(h1)+st(h2)+st(h3)
print('emu tag:', tag.hex())
print('expected: a8061dc1305136c6c22b8baf0c0127a9')
print('MATCH' if tag.hex()=='a8061dc1305136c6c22b8baf0c0127a9' else 'MISMATCH')

/* SPDX-License-Identifier: Apache-2.0 */
#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

/* Fail closed, no deterministic fallback. All pointers are caller-owned. */
intptr_t nq_secure_random(void *output, size_t n) {
    if ((!output && n) || n>INTPTR_MAX) return -1;
    size_t off=0;
    while(off<n) {
        int chunk=n-off>INT_MAX?INT_MAX:(int)(n-off);
        if(RAND_bytes((unsigned char*)output+off,chunk)!=1) {
            OPENSSL_cleanse(output,n); return -2;
        }
        off+=(size_t)chunk;
    }
    return (intptr_t)n;
}
intptr_t nq_provider_sha256(void *input, size_t n, void *output, size_t cap) {
    if ((!input && n) || !output || cap<32) return -1;
    unsigned int written=0;
    if(EVP_Digest(input,n,output,&written,EVP_sha256(),NULL)!=1 || written!=32) {
        OPENSSL_cleanse(output,32);return -2;
    }
    return 32;
}
intptr_t nq_provider_hmac256(void *key, size_t k, void *input, size_t n, void *output, size_t cap) {
    if ((!key && k)||(!input && n)||!output||cap<32||k>INT_MAX) return -1;
    unsigned char empty=0; unsigned int written=0;
    if(!HMAC(EVP_sha256(),k?key:&empty,(int)k,input,n,output,&written)||written!=32) {
        OPENSSL_cleanse(output,32);return -2;
    }
    return 32;
}
int32_t nq_provider_equal(void *a,void *b,size_t n) {
    if(!n) return 1;
    if(!a||!b) return 0;
    return CRYPTO_memcmp(a,b,n)==0;
}
void nq_provider_cleanse(void *p,size_t n) { if(p&&n) OPENSSL_cleanse(p,n); }

/*
 * ssleay_rand_compat.c
 * Standalone reimplementation of OpenSSL 1.0.2 SSLeay PRNG
 * matching Windows 32-bit Bitcoin-Qt (2009-2012) behavior.
 *
 * Compiled with PURIFY=1 to skip hashing the output buffer (uninitialized stack),
 * which makes the PRNG deterministic for the same seed.
 *
 * Key differences from Linux OpenSSL:
 * - long is 4 bytes on Windows 32-bit -> use int32_t
 * - GETPID_IS_MEANINGLESS on Windows -> exclude PID from hash
 * - PURIFY mode -> exclude buf from hash (deterministic output)
 * - No RAND_poll() on failed entropy -> state stays zeroed until RAND_seed
 *
 * Usage: LD_PRELOAD=./libssleay_rand.so ./weak_scanner ...
 */

#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <openssl/sha.h>

/* ==================== SSLeay PRNG State ==================== */

#define STATE_SIZE       1023
#define MD_DIGEST_LENGTH SHA_DIGEST_LENGTH  /* 20 bytes */

static size_t state_num = 0, state_index = 0;
static unsigned char state[STATE_SIZE + MD_DIGEST_LENGTH];
static unsigned char md[MD_DIGEST_LENGTH];
static int32_t md_count[2] = { 0, 0 };  /* int32_t to match Windows 32-bit long */
static double entropy = 0;
static int initialized = 0;

/* ==================== SHA1 helper ==================== */

static void do_sha1(const unsigned char *data, size_t len, unsigned char out[20]) {
    SHA1(data, len, out);
}

/* ==================== RAND_seed ==================== */

void RAND_seed(const void *buf, int num)
{
    int i, j, k, st_idx;
    int32_t md_c[2];
    unsigned char local_md[MD_DIGEST_LENGTH];

    if (num <= 0) return;

    st_idx = state_index;
    md_c[0] = md_count[0];
    md_c[1] = md_count[1];
    memcpy(local_md, md, sizeof(md));

    state_index += num;
    if (state_index >= STATE_SIZE) {
        state_index %= STATE_SIZE;
        state_num = STATE_SIZE;
    } else if (state_num < STATE_SIZE) {
        if (state_index > state_num)
            state_num = state_index;
    }

    md_count[1] += (num / MD_DIGEST_LENGTH) + (num % MD_DIGEST_LENGTH > 0);

    for (i = 0; i < num; i += MD_DIGEST_LENGTH) {
        unsigned char hash_input[20 + 1023 + 20 + 8];
        size_t pos = 0;

        j = (num - i);
        if (j > MD_DIGEST_LENGTH) j = MD_DIGEST_LENGTH;

        memcpy(hash_input + pos, local_md, MD_DIGEST_LENGTH);
        pos += MD_DIGEST_LENGTH;

        k = (st_idx + j) - STATE_SIZE;
        if (k > 0) {
            memcpy(hash_input + pos, &state[st_idx], j - k);
            pos += j - k;
            memcpy(hash_input + pos, &state[0], k);
            pos += k;
        } else {
            memcpy(hash_input + pos, &state[st_idx], j);
            pos += j;
        }

        memcpy(hash_input + pos, buf, j);
        pos += j;

        memcpy(hash_input + pos, md_c, sizeof(md_c));
        pos += sizeof(md_c);

        do_sha1(hash_input, pos, local_md);
        md_c[1]++;

        buf = (const char *)buf + j;

        for (k = 0; k < j; k++) {
            state[st_idx++] ^= local_md[k];
            if (st_idx >= STATE_SIZE)
                st_idx = 0;
        }
    }

    for (k = 0; k < (int)sizeof(md); k++) {
        md[k] ^= local_md[k];
    }
    if (entropy < 256) /* ENTROPY_NEEDED */
        entropy += (double)num;

    initialized = 1;
}

/* ==================== RAND_bytes (PURIFY mode - no buf hash) ==================== */

int RAND_bytes(unsigned char *buf, int num)
{
    int i, j, k;
    size_t num_ceil, st_idx, st_num;
    int32_t md_c[2];
    unsigned char local_md[MD_DIGEST_LENGTH];

    if (num <= 0) return 1;

    num_ceil = (1 + (num - 1) / (MD_DIGEST_LENGTH / 2)) * (MD_DIGEST_LENGTH / 2);

    st_idx = state_index;
    st_num = (state_num > 0) ? state_num : STATE_SIZE;

    md_c[0] = md_count[0];
    md_c[1] = md_count[1];
    memcpy(local_md, md, sizeof(md));

    state_index += num_ceil;
    if (state_index > st_num)
        state_index %= st_num;

    md_count[0] += 1;

    while (num > 0) {
        unsigned char hash_input[20 + 8 + 10];  /* NO buf - PURIFY mode */
        size_t pos = 0;

        j = (num >= MD_DIGEST_LENGTH / 2) ? MD_DIGEST_LENGTH / 2 : num;
        num -= j;

        /* local_md */
        memcpy(hash_input + pos, local_md, MD_DIGEST_LENGTH);
        pos += MD_DIGEST_LENGTH;

        /* md_c (8 bytes: two int32_t) */
        memcpy(hash_input + pos, md_c, sizeof(md_c));
        pos += sizeof(md_c);

        /* PURIFY: skip buf hash - makes output deterministic */

        /* state[st_idx..st_idx+10] */
        k = (st_idx + MD_DIGEST_LENGTH / 2) - st_num;
        if (k > 0) {
            memcpy(hash_input + pos, &state[st_idx], MD_DIGEST_LENGTH / 2 - k);
            pos += MD_DIGEST_LENGTH / 2 - k;
            memcpy(hash_input + pos, &state[0], k);
            pos += k;
        } else {
            memcpy(hash_input + pos, &state[st_idx], MD_DIGEST_LENGTH / 2);
            pos += MD_DIGEST_LENGTH / 2;
        }

        do_sha1(hash_input, pos, local_md);

        for (i = 0; i < MD_DIGEST_LENGTH / 2; i++) {
            state[st_idx++] ^= local_md[i];
            if (st_idx >= st_num)
                st_idx = 0;
            if (i < j)
                *(buf++) = local_md[i + MD_DIGEST_LENGTH / 2];
        }
    }

    /* Final: hash = SHA1(md_c || local_md || md) -> update md */
    {
        unsigned char final_buf[8 + 20 + 20];
        memcpy(final_buf, md_c, sizeof(md_c));
        memcpy(final_buf + sizeof(md_c), local_md, MD_DIGEST_LENGTH);
        memcpy(final_buf + sizeof(md_c) + MD_DIGEST_LENGTH, md, MD_DIGEST_LENGTH);
        do_sha1(final_buf, sizeof(md_c) + MD_DIGEST_LENGTH * 2, md);
    }

    return 1;
}

/* ==================== Stubs ==================== */

void RAND_cleanup(void)
{
    memset(state, 0, sizeof(state));
    state_num = 0;
    state_index = 0;
    memset(md, 0, sizeof(md));
    md_count[0] = 0;
    md_count[1] = 0;
    entropy = 0;
    initialized = 0;
}

int RAND_pseudo_bytes(unsigned char *buf, int num)
{
    return RAND_bytes(buf, num);
}

int RAND_status(void)
{
    return initialized ? 1 : 0;
}

void RAND_add(const void *buf, int num, double add_entropy)
{
    RAND_seed(buf, num);
}

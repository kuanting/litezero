/*
 * lz_bench.c -- on-target micro-benchmark for the LiteZero AKE primitives.
 *
 * Times every cryptographic primitive the LiteZero handshake uses (P-384
 * ECDSA / ECDH, HKDF-SHA384, HMAC-SHA384, SHA-384, AES-256-GCM) plus two
 * composites, `drone_stage` and `user_stage`, that reproduce the exact
 * primitive mix of one handshake on each side (README.md has the breakdown).
 *
 * Build:  make                                   (see Makefile / README.md)
 * Run:    ./lz_bench --n 1000 --csv results.csv --meta meta.json
 *         ./lz_bench --loop 2000                 (driven by power-sample.sh)
 *
 * OpenSSL 3.0 high-level EVP API only: EVP_PKEY_Q_keygen, EVP_DigestSign /
 * EVP_DigestVerify, EVP_PKEY_derive, EVP_KDF "HKDF", EVP_MAC "HMAC" and
 * EVP_CIPHER_CTX with AES-256-GCM.  No deprecated low-level calls.
 * Single file, C11 + POSIX/Linux (clock_gettime, getrusage, uname, /proc).
 *
 * Timing policy: each timed region is one complete call as a handshake
 * implementation would issue it, including allocation / initialisation /
 * teardown of the per-call OpenSSL context.  Keys, signatures, ciphertexts
 * and input buffers are generated once in fixture_init() before timing.  The
 * algorithm implementations are fetched once at start-up, as a real program
 * does, so the per-call provider lookup of the OpenSSL 3 legacy accessors
 * (EVP_sha384(), EVP_aes_256_gcm()) is not part of the measurement.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "lz_bench requires OpenSSL 3.0 or newer (EVP_KDF / EVP_MAC / EVP_PKEY_Q_keygen)"
#endif

/* Sizes that model the LiteZero handshake messages. */
#define TOKEN_LEN      544   /* cloud-signed authorisation token, bytes      */
#define TRANSCRIPT_LEN 872   /* handshake transcript hashed by both parties  */
#define SIG_MAX        112   /* DER ECDSA-P384 signature is at most 104 bytes */
#define HLEN           48    /* SHA-384 output; also the HMAC key length     */
#define ZLEN           48    /* P-384 x-coordinate / scalar                  */
#define MASTER_LEN     (32 + HLEN)  /* K_s || K_m                            */
#define INFO_LEN       (18 + HLEN)  /* "litezero/v1/master" || transcript    */
#define MACMSG_LEN     (HLEN + 8)   /* transcript || label (at most 8 bytes) */
#define GCM_IV         12
#define GCM_TAG        16
#define AAD_LEN        32
#define EXIT_USAGE     1
#define EXIT_OPENSSL   2

/* ---- errors: any OpenSSL failure is fatal with a clear message ---------- */
static void die(const char *msg)
{
    fprintf(stderr, "lz_bench: %s\n", msg);
    exit(EXIT_USAGE);
}

static void die_ssl(const char *what)
{
    fprintf(stderr, "lz_bench: OpenSSL error in %s\n", what);
    ERR_print_errors_fp(stderr);
    exit(EXIT_OPENSSL);
}

/* ---- clock --------------------------------------------------------------- */
static uint64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
        perror("lz_bench: clock_gettime(CLOCK_MONOTONIC_RAW)");
        exit(EXIT_USAGE);
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---- fetched algorithm implementations (fetched once, see header) ------- */
static EVP_MD     *g_sha384;   /* "SHA384"      */
static EVP_CIPHER *g_aes_gcm;  /* "AES-256-GCM" */
static EVP_KDF    *g_hkdf;     /* "HKDF"        */
static EVP_MAC    *g_hmac;     /* "HMAC"        */

static void algos_fetch(void)
{
    g_sha384  = EVP_MD_fetch(NULL, "SHA384", NULL);
    g_aes_gcm = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    g_hkdf    = EVP_KDF_fetch(NULL, "HKDF", NULL);
    g_hmac    = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!g_sha384 || !g_aes_gcm || !g_hkdf || !g_hmac)
        die_ssl("fetching SHA384 / AES-256-GCM / HKDF / HMAC");
}

static void algos_free(void)
{
    EVP_MD_free(g_sha384);
    EVP_CIPHER_free(g_aes_gcm);
    EVP_KDF_free(g_hkdf);
    EVP_MAC_free(g_hmac);
}

/* ---- primitive operations ------------------------------------------------
 * Each is one complete call (context alloc + init + compute + free) and is
 * shared by the single-op and the composite benchmarks. */

/* P-384 key pair; used for both ECDSA and ECDH (same curve, same cost). */
static EVP_PKEY *p384_keygen(void)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    if (!k)
        die_ssl("EVP_PKEY_Q_keygen(EC, P-384)");
    return k;
}

/* ECDSA-P384 with SHA-384 over msg; returns the DER signature length. */
static size_t ecdsa_sign(EVP_PKEY *key, const uint8_t *msg, size_t msglen,
                         uint8_t sig[SIG_MAX])
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    size_t siglen = SIG_MAX;
    if (!c)
        die_ssl("EVP_MD_CTX_new");
    if (EVP_DigestSignInit(c, NULL, g_sha384, NULL, key) != 1 ||
        EVP_DigestSign(c, sig, &siglen, msg, msglen) != 1)
        die_ssl("EVP_DigestSign (ECDSA-P384/SHA-384)");
    EVP_MD_CTX_free(c);
    return siglen;
}

static void ecdsa_verify(EVP_PKEY *key, const uint8_t *msg, size_t msglen,
                         const uint8_t *sig, size_t siglen)
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int r;
    if (!c)
        die_ssl("EVP_MD_CTX_new");
    if (EVP_DigestVerifyInit(c, NULL, g_sha384, NULL, key) != 1)
        die_ssl("EVP_DigestVerifyInit");
    r = EVP_DigestVerify(c, sig, siglen, msg, msglen);
    EVP_MD_CTX_free(c);
    if (r != 1)
        die_ssl("EVP_DigestVerify (signature did not verify)");
}

/* ECDH: out = priv * peer_pub (48-byte x-coordinate), one scalar
 * multiplication, preceded by the on-curve check of the peer point
 * (EVP_PKEY_public_check_quick) that a handshake must perform.
 * With full != 0 the peer is instead handed to EVP_PKEY_derive_set_peer(),
 * whose OpenSSL 3.0 default is a *full* public-key check that costs a second
 * scalar multiplication; `ecdh_derive_fullcheck` reports that stock cost. */
static void ecdh_derive_ex(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t out[ZLEN], int full)
{
    EVP_PKEY_CTX *c;
    size_t outlen = ZLEN;
    if (!full) {
        EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
        if (!pc || EVP_PKEY_public_check_quick(pc) != 1)
            die_ssl("EVP_PKEY_public_check_quick (peer point not on curve)");
        EVP_PKEY_CTX_free(pc);
    }
    c = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);
    if (!c)
        die_ssl("EVP_PKEY_CTX_new_from_pkey");
    if (EVP_PKEY_derive_init(c) != 1 ||
        EVP_PKEY_derive_set_peer_ex(c, peer, full) != 1 ||
        EVP_PKEY_derive(c, out, &outlen) != 1 || outlen != ZLEN)
        die_ssl("EVP_PKEY_derive (ECDH-P384)");
    EVP_PKEY_CTX_free(c);
}
#define ecdh_derive(priv, peer, out) ecdh_derive_ex((priv), (peer), (out), 0)

/* HKDF-SHA384 extract+expand (RFC 5869).  saltlen == 0 means "no salt",
 * which RFC 5869 defines as a zero salt of HashLen bytes. */
static void hkdf_sha384(const uint8_t *ikm, size_t ikmlen,
                        const uint8_t *salt, size_t saltlen,
                        const uint8_t *info, size_t infolen,
                        uint8_t *out, size_t outlen)
{
    EVP_KDF_CTX *c = EVP_KDF_CTX_new(g_hkdf);
    OSSL_PARAM p[5];
    int i = 0;
    if (!c)
        die_ssl("EVP_KDF_CTX_new(HKDF)");
    p[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA384", 0);
    p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikmlen);
    if (saltlen > 0)
        p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, saltlen);
    p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, infolen);
    p[i] = OSSL_PARAM_construct_end();
    if (EVP_KDF_derive(c, out, outlen, p) != 1)
        die_ssl("EVP_KDF_derive (HKDF-SHA384)");
    EVP_KDF_CTX_free(c);
}

static void hmac_sha384(const uint8_t *key, size_t keylen,
                        const uint8_t *msg, size_t msglen, uint8_t out[HLEN])
{
    EVP_MAC_CTX *c = EVP_MAC_CTX_new(g_hmac);
    OSSL_PARAM p[2];
    size_t outl = 0;
    if (!c)
        die_ssl("EVP_MAC_CTX_new(HMAC)");
    p[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char *)"SHA384", 0);
    p[1] = OSSL_PARAM_construct_end();
    if (EVP_MAC_init(c, key, keylen, p) != 1 ||
        EVP_MAC_update(c, msg, msglen) != 1 ||
        EVP_MAC_final(c, out, &outl, HLEN) != 1 || outl != HLEN)
        die_ssl("EVP_MAC (HMAC-SHA384)");
    EVP_MAC_CTX_free(c);
}

static void sha384(const uint8_t *msg, size_t msglen, uint8_t out[HLEN])
{
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    unsigned int outl = 0;
    if (!c)
        die_ssl("EVP_MD_CTX_new");
    if (EVP_DigestInit_ex(c, g_sha384, NULL) != 1 ||
        EVP_DigestUpdate(c, msg, msglen) != 1 ||
        EVP_DigestFinal_ex(c, out, &outl) != 1 || outl != HLEN)
        die_ssl("EVP_Digest (SHA-384)");
    EVP_MD_CTX_free(c);
}

/* AES-256-GCM seal.  A 12-byte IV is the GCM default, so key and IV can be
 * given in a single Init call without an explicit SET_IVLEN control. */
static void gcm_seal(const uint8_t key[32], const uint8_t iv[GCM_IV],
                     const uint8_t *aad, size_t aadlen,
                     const uint8_t *pt, size_t ptlen,
                     uint8_t *ct, uint8_t tag[GCM_TAG])
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len = 0, fin = 0;
    if (!c)
        die_ssl("EVP_CIPHER_CTX_new");
    if (EVP_EncryptInit_ex(c, g_aes_gcm, NULL, key, iv) != 1 ||
        EVP_EncryptUpdate(c, NULL, &len, aad, (int)aadlen) != 1 ||
        EVP_EncryptUpdate(c, ct, &len, pt, (int)ptlen) != 1 ||
        EVP_EncryptFinal_ex(c, ct + len, &fin) != 1 ||
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, GCM_TAG, tag) != 1)
        die_ssl("AES-256-GCM seal");
    EVP_CIPHER_CTX_free(c);
}

/* AES-256-GCM open.  The fixtures are always consistent, so a tag mismatch
 * can only mean a bug and is treated as fatal. */
static void gcm_open(const uint8_t key[32], const uint8_t iv[GCM_IV],
                     const uint8_t *aad, size_t aadlen,
                     const uint8_t *ct, size_t ctlen, const uint8_t tag[GCM_TAG],
                     uint8_t *pt)
{
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int len = 0, fin = 0;
    if (!c)
        die_ssl("EVP_CIPHER_CTX_new");
    if (EVP_DecryptInit_ex(c, g_aes_gcm, NULL, key, iv) != 1 ||
        EVP_DecryptUpdate(c, NULL, &len, aad, (int)aadlen) != 1 ||
        EVP_DecryptUpdate(c, pt, &len, ct, (int)ctlen) != 1 ||
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, GCM_TAG, (void *)tag) != 1 ||
        EVP_DecryptFinal_ex(c, pt + len, &fin) != 1)
        die_ssl("AES-256-GCM open (tag mismatch or error)");
    EVP_CIPHER_CTX_free(c);
}

/* ---- fixture: all keys, signatures, ciphertexts and inputs, built once --- */
static struct {
    EVP_PKEY *sign_key;    /* long-term ECDSA key (cloud / user signer)       */
    EVP_PKEY *static_key;  /* long-term ECDH key  (d_D on the drone)          */
    EVP_PKEY *peer_key;    /* peer ephemeral (only its public half is used)   */

    uint8_t token[TOKEN_LEN];            /* cloud token, signed below        */
    uint8_t token_sig[SIG_MAX];  size_t token_sig_len;
    uint8_t digest[HLEN];                /* 48-byte message for sign/verify  */
    uint8_t digest_sig[SIG_MAX]; size_t digest_sig_len;
    uint8_t transcript[TRANSCRIPT_LEN];  /* hashed by both parties           */
    uint8_t msg512[512];                 /* sha384_512B input                */

    uint8_t ikm96[2 * ZLEN], salt32[32], info[INFO_LEN]; /* hkdf_80B (master) */
    uint8_t ikm32[32], info20[20];               /* hkdf_32B (subkey)        */
    uint8_t mac_key[HLEN], mac_msg[MACMSG_LEN];  /* hmac_sha384              */

    uint8_t aes_key[32], iv[GCM_IV], aad[AAD_LEN];
    uint8_t pt16[16],   ct16[16],   tag16[GCM_TAG];
    uint8_t pt1k[1024], ct1k[1024], tag1k[GCM_TAG];

    /* puf_unseal_sw: K2 wrapped under K_wrap, then the scalar wrapped under K2 */
    uint8_t kwrap[32], k2[32], k2_iv[GCM_IV], k2_ct[32], k2_tag[GCM_TAG];
    uint8_t scalar[ZLEN], sc_iv[GCM_IV], sc_ct[ZLEN], sc_tag[GCM_TAG];
} F;

/* Scratch output buffers shared by the single-op benchmarks. */
static uint8_t S_buf[1024 + 64], S_sig[SIG_MAX], S_tag[GCM_TAG];

static void rnd(void *buf, size_t len)
{
    if (RAND_bytes((unsigned char *)buf, (int)len) != 1)
        die_ssl("RAND_bytes");
}

static void fixture_init(void)
{
    uint8_t tmp[ZLEN];

    algos_fetch();
    F.sign_key   = p384_keygen();
    F.static_key = p384_keygen();
    F.peer_key   = p384_keygen();

    rnd(F.token, sizeof F.token);           rnd(F.digest, sizeof F.digest);
    rnd(F.transcript, sizeof F.transcript); rnd(F.msg512, sizeof F.msg512);
    rnd(F.ikm96, sizeof F.ikm96); rnd(F.salt32, 32); rnd(F.info, INFO_LEN);
    rnd(F.ikm32, 32);   rnd(F.info20, 20);
    rnd(F.mac_key, HLEN); rnd(F.mac_msg, MACMSG_LEN);
    rnd(F.aes_key, 32); rnd(F.iv, GCM_IV);  rnd(F.aad, AAD_LEN);
    rnd(F.pt16, 16);    rnd(F.pt1k, 1024);
    rnd(F.kwrap, 32);   rnd(F.k2, 32);      rnd(F.k2_iv, GCM_IV);
    rnd(F.scalar, ZLEN);  rnd(F.sc_iv, GCM_IV);

    F.token_sig_len  = ecdsa_sign(F.sign_key, F.token, TOKEN_LEN, F.token_sig);
    F.digest_sig_len = ecdsa_sign(F.sign_key, F.digest, HLEN, F.digest_sig);
    gcm_seal(F.aes_key, F.iv, F.aad, AAD_LEN, F.pt16, 16, F.ct16, F.tag16);
    gcm_seal(F.aes_key, F.iv, F.aad, AAD_LEN, F.pt1k, 1024, F.ct1k, F.tag1k);
    gcm_seal(F.kwrap, F.k2_iv, F.aad, AAD_LEN, F.k2, 32, F.k2_ct, F.k2_tag);
    gcm_seal(F.k2, F.sc_iv, F.aad, AAD_LEN, F.scalar, ZLEN, F.sc_ct, F.sc_tag);

    /* Self-test: every fixture must round-trip before anything is timed. */
    ecdsa_verify(F.sign_key, F.token, TOKEN_LEN, F.token_sig, F.token_sig_len);
    ecdsa_verify(F.sign_key, F.digest, HLEN, F.digest_sig, F.digest_sig_len);
    gcm_open(F.kwrap, F.k2_iv, F.aad, AAD_LEN, F.k2_ct, 32, F.k2_tag, tmp);
    if (memcmp(tmp, F.k2, 32) != 0)
        die("self-test failed: puf_unseal_sw stage 1 plaintext mismatch");
    gcm_open(F.k2, F.sc_iv, F.aad, AAD_LEN, F.sc_ct, ZLEN, F.sc_tag, tmp);
    if (memcmp(tmp, F.scalar, ZLEN) != 0)
        die("self-test failed: puf_unseal_sw stage 2 plaintext mismatch");
    gcm_open(F.aes_key, F.iv, F.aad, AAD_LEN, F.ct1k, 1024, F.tag1k, S_buf);
    if (memcmp(S_buf, F.pt1k, 1024) != 0)
        die("self-test failed: AES-GCM 1KB plaintext mismatch");
}

static void fixture_free(void)
{
    EVP_PKEY_free(F.sign_key);
    EVP_PKEY_free(F.static_key);
    EVP_PKEY_free(F.peer_key);
    algos_free();
}

/* ---- single-op benchmarks: one iteration each --------------------------- */
static void b_ecdsa_sign(void)    { ecdsa_sign(F.sign_key, F.digest, HLEN, S_sig); }
static void b_ecdsa_verify(void)  { ecdsa_verify(F.sign_key, F.digest, HLEN, F.digest_sig, F.digest_sig_len); }
static void b_ecdh_keygen(void)   { EVP_PKEY_free(p384_keygen()); }
static void b_ecdh_derive(void)   { ecdh_derive(F.static_key, F.peer_key, S_buf); }
static void b_ecdh_derive_fc(void){ ecdh_derive_ex(F.static_key, F.peer_key, S_buf, 1); }
static void b_hkdf_80B(void)      { hkdf_sha384(F.ikm96, 2 * ZLEN, F.salt32, 32, F.info, INFO_LEN, S_buf, MASTER_LEN); }
static void b_hkdf_32B(void)      { hkdf_sha384(F.ikm32, 32, NULL, 0, F.info20, 20, S_buf, 32); }
static void b_hmac_sha384(void)   { hmac_sha384(F.mac_key, HLEN, F.mac_msg, MACMSG_LEN, S_buf); }
static void b_sha384_512B(void)   { sha384(F.msg512, 512, S_buf); }
static void b_gcm_seal_16B(void)  { gcm_seal(F.aes_key, F.iv, F.aad, AAD_LEN, F.pt16, 16, S_buf, S_tag); }
static void b_gcm_open_16B(void)  { gcm_open(F.aes_key, F.iv, F.aad, AAD_LEN, F.ct16, 16, F.tag16, S_buf); }
static void b_gcm_seal_1KB(void)  { gcm_seal(F.aes_key, F.iv, F.aad, AAD_LEN, F.pt1k, 1024, S_buf, S_tag); }
static void b_gcm_open_1KB(void)  { gcm_open(F.aes_key, F.iv, F.aad, AAD_LEN, F.ct1k, 1024, F.tag1k, S_buf); }

/* Software half of the PUF-anchored key unwrap: open the wrapping key, then
 * open the scalar under it.  The PUF regeneration itself runs inside the
 * ZynqMP CSU and is NOT measurable from Linux user space (see README). */
static void b_puf_unseal_sw(void)
{
    uint8_t k2[32];
    gcm_open(F.kwrap, F.k2_iv, F.aad, AAD_LEN, F.k2_ct, 32, F.k2_tag, k2);
    gcm_open(k2, F.sc_iv, F.aad, AAD_LEN, F.sc_ct, ZLEN, F.sc_tag, S_buf);
    OPENSSL_cleanse(k2, sizeof k2);
}

/* ---- composite stages (exact primitive mix of one handshake per side) --- */

/* Shared tail of both stages: transcript hash H; master HKDF (80 B) over
 * Z1||Z2 with salt nonceU||nonceD and info label||H; two 32-byte subkeys
 * (empty salt); the two finished MACs HMAC(km, H||label). */
static void key_schedule(const uint8_t z[2 * ZLEN])
{
    uint8_t h[HLEN], info[INFO_LEN], master[MASTER_LEN], k1[32], k2[32], mm[MACMSG_LEN], mac[HLEN];

    sha384(F.transcript, TRANSCRIPT_LEN, h);
    memcpy(info, F.info, 18);  memcpy(info + 18, h, HLEN);
    hkdf_sha384(z, 2 * ZLEN, F.salt32, 32, info, INFO_LEN, master, MASTER_LEN); /* master */
    hkdf_sha384(master, 32, NULL, 0, F.info20, 20, k1, 32);          /* k_u2d  */
    hkdf_sha384(master, 32, NULL, 0, F.info20, 20, k2, 32);          /* k_d2u  */
    memcpy(mm, h, HLEN);  memcpy(mm + HLEN, F.mac_msg, 8);
    hmac_sha384(master + 32, HLEN, mm, MACMSG_LEN, mac);                       /* tau_D  */
    hmac_sha384(master + 32, HLEN, mm, MACMSG_LEN, mac);                       /* tau_U  */
    OPENSSL_cleanse(master, sizeof master);
    OPENSSL_cleanse(k1, sizeof k1);
    OPENSSL_cleanse(k2, sizeof k2);
}

/* drone_stage = 1 ECDSA verify (544-B token) + 1 ECDSA verify (48-B digest)
 *             + 2 AES-GCM opens (32 B and 48 B, software half of the PUF unwrap)
 *             + 1 ECDH keygen + 2 ECDH derives (Z1 = e_D*E_U, Z2 = d_D*E_U)
 *             + 1 SHA-384 (872 B) + 3 HKDF + 2 HMAC-SHA384 */
static void b_drone_stage(void)
{
    uint8_t k2[32], d[ZLEN], z[2 * ZLEN];
    EVP_PKEY *eph;

    ecdsa_verify(F.sign_key, F.token, TOKEN_LEN, F.token_sig, F.token_sig_len);
    ecdsa_verify(F.sign_key, F.digest, HLEN, F.digest_sig, F.digest_sig_len);
    gcm_open(F.kwrap, F.k2_iv, F.aad, AAD_LEN, F.k2_ct, 32, F.k2_tag, k2);
    gcm_open(k2, F.sc_iv, F.aad, AAD_LEN, F.sc_ct, ZLEN, F.sc_tag, d);
    eph = p384_keygen();
    ecdh_derive(eph, F.peer_key, z);
    ecdh_derive(F.static_key, F.peer_key, z + ZLEN);
    EVP_PKEY_free(eph);
    key_schedule(z);
    OPENSSL_cleanse(k2, sizeof k2);
    OPENSSL_cleanse(d, sizeof d);
    OPENSSL_cleanse(z, sizeof z);
}

/* user_stage = 2 ECDSA signs (48-B digests: cloud request, hello PoP)
 *            + 1 ECDSA verify (544-B token, sigma_C)
 *            + 1 ECDH keygen + 2 ECDH derives (e_U*E_D, e_U*D_D)
 *            + 1 SHA-384 (872 B) + 3 HKDF + 2 HMAC-SHA384 */
static void b_user_stage(void)
{
    uint8_t sig[SIG_MAX], z[2 * ZLEN];
    EVP_PKEY *eph;

    ecdsa_sign(F.sign_key, F.digest, HLEN, sig);
    ecdsa_verify(F.sign_key, F.token, TOKEN_LEN, F.token_sig, F.token_sig_len);
    eph = p384_keygen();
    ecdsa_sign(F.sign_key, F.digest, HLEN, sig);
    ecdh_derive(eph, F.peer_key, z);
    ecdh_derive(eph, F.static_key, z + ZLEN);
    EVP_PKEY_free(eph);
    key_schedule(z);
    OPENSSL_cleanse(z, sizeof z);
}

/* ---- the same handshake cut at its message boundaries ---------------------
 * Six stages in protocol order; together they hold the primitives of the cloud,
 * user, and drone for one authorized handshake (no PUF regeneration, parsing,
 * policy, caches, or transport). */
static void schedule_to(const uint8_t z[2 * ZLEN], uint8_t h[HLEN], uint8_t km[HLEN])
{
    uint8_t info[INFO_LEN], master[MASTER_LEN], k1[32], k2[32];
    sha384(F.transcript, TRANSCRIPT_LEN, h);
    memcpy(info, F.info, 18);  memcpy(info + 18, h, HLEN);
    hkdf_sha384(z, 2 * ZLEN, F.salt32, 32, info, INFO_LEN, master, MASTER_LEN);
    hkdf_sha384(master, 32, NULL, 0, F.info20, 20, k1, 32);
    hkdf_sha384(master, 32, NULL, 0, F.info20, 20, k2, 32);
    memcpy(km, master + 32, HLEN);
    OPENSSL_cleanse(master, sizeof master);
    OPENSSL_cleanse(k1, sizeof k1);
    OPENSSL_cleanse(k2, sizeof k2);
}
static void finished_mac(const uint8_t km[HLEN], const uint8_t h[HLEN], uint8_t mac[HLEN])
{
    uint8_t mm[MACMSG_LEN];
    memcpy(mm, h, HLEN);  memcpy(mm + HLEN, F.mac_msg, 8);
    hmac_sha384(km, HLEN, mm, MACMSG_LEN, mac);
}
static volatile int g_sink;

/* U1: ephemeral key generation + signature on the authorization request */
static void b_st_user_request(void)
{
    uint8_t sig[SIG_MAX];
    EVP_PKEY_free(p384_keygen());
    ecdsa_sign(F.sign_key, F.digest, HLEN, sig);
}
/* C: verify the request, sign the token */
static void b_st_cloud(void)
{
    uint8_t sig[SIG_MAX];
    ecdsa_verify(F.sign_key, F.digest, HLEN, F.digest_sig, F.digest_sig_len);
    ecdsa_sign(F.sign_key, F.token, TOKEN_LEN, sig);
}
/* U2: verify the token signature, sign the hello */
static void b_st_user_hello(void)
{
    uint8_t sig[SIG_MAX];
    ecdsa_verify(F.sign_key, F.token, TOKEN_LEN, F.token_sig, F.token_sig_len);
    ecdsa_sign(F.sign_key, F.digest, HLEN, sig);
}
/* D1: two signature checks, two GCM opens, keygen, two ECDH, schedule, tau_D */
static void b_st_drone_hello(void)
{
    uint8_t k2[32], d[ZLEN], z[2 * ZLEN], h[HLEN], km[HLEN], mac[HLEN];
    EVP_PKEY *eph;
    ecdsa_verify(F.sign_key, F.token, TOKEN_LEN, F.token_sig, F.token_sig_len);
    ecdsa_verify(F.sign_key, F.digest, HLEN, F.digest_sig, F.digest_sig_len);
    gcm_open(F.kwrap, F.k2_iv, F.aad, AAD_LEN, F.k2_ct, 32, F.k2_tag, k2);
    gcm_open(k2, F.sc_iv, F.aad, AAD_LEN, F.sc_ct, ZLEN, F.sc_tag, d);
    eph = p384_keygen();
    ecdh_derive(eph, F.peer_key, z);
    ecdh_derive(F.static_key, F.peer_key, z + ZLEN);
    EVP_PKEY_free(eph);
    schedule_to(z, h, km);
    finished_mac(km, h, mac);
    OPENSSL_cleanse(k2, sizeof k2);  OPENSSL_cleanse(d, sizeof d);
    OPENSSL_cleanse(z, sizeof z);    OPENSSL_cleanse(km, sizeof km);
}
/* U3: two ECDH, schedule, check tau_D, compute tau_U */
static void b_st_user_finish(void)
{
    uint8_t z[2 * ZLEN], h[HLEN], km[HLEN], mac[HLEN];
    ecdh_derive(F.static_key, F.peer_key, z);
    ecdh_derive(F.static_key, F.sign_key, z + ZLEN);
    schedule_to(z, h, km);
    finished_mac(km, h, mac);
    g_sink = CRYPTO_memcmp(mac, F.digest, HLEN);
    finished_mac(km, h, mac);
    OPENSSL_cleanse(z, sizeof z);  OPENSSL_cleanse(km, sizeof km);
}
/* D2: check tau_U (the directional keys were derived in D1) */
static void b_st_drone_ack(void)
{
    uint8_t mac[HLEN];
    finished_mac(F.mac_key, F.digest, mac);
    g_sink = CRYPTO_memcmp(mac, F.digest, HLEN);
}

static const struct { const char *name; void (*fn)(void); } BENCHES[] = {
    { "ecdsa_sign",            b_ecdsa_sign     },
    { "ecdsa_verify",          b_ecdsa_verify   },
    { "ecdh_keygen",           b_ecdh_keygen    },
    { "ecdh_derive",           b_ecdh_derive    },
    { "ecdh_derive_fullcheck", b_ecdh_derive_fc },
    { "hkdf_80B",              b_hkdf_80B       },
    { "hkdf_32B",              b_hkdf_32B       },
    { "hmac_sha384",           b_hmac_sha384    },
    { "sha384_512B",           b_sha384_512B    },
    { "aes_gcm_seal_16B",      b_gcm_seal_16B   },
    { "aes_gcm_open_16B",      b_gcm_open_16B   },
    { "aes_gcm_seal_1KB",      b_gcm_seal_1KB   },
    { "aes_gcm_open_1KB",      b_gcm_open_1KB   },
    { "puf_unseal_sw",         b_puf_unseal_sw  },
    { "drone_stage",           b_drone_stage    },
    { "user_stage",            b_user_stage     },
    { "st1_user_request",      b_st_user_request },
    { "st2_cloud",             b_st_cloud        },
    { "st3_user_hello",        b_st_user_hello   },
    { "st4_drone_hello",       b_st_drone_hello  },
    { "st5_user_finish",       b_st_user_finish  },
    { "st6_drone_ack",         b_st_drone_ack    },
};
#define N_BENCHES ((int)(sizeof BENCHES / sizeof BENCHES[0]))

/* ---- timing loop and statistics ----------------------------------------- */
static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* Nearest-rank percentile on a sorted array (p in percent). */
static double pct(const double *sorted, int n, int p)
{
    int k = (p * n + 99) / 100;
    if (k < 1) k = 1;
    if (k > n) k = n;
    return sorted[k - 1];
}

static void run_bench(const char *name, void (*fn)(void), int n, int warmup, FILE *csv)
{
    double *s = malloc((size_t)n * sizeof *s);
    double sum = 0.0, sq = 0.0, mean, sd;
    int i;
    if (!s)
        die("out of memory");
    for (i = 0; i < warmup; i++)
        fn();
    for (i = 0; i < n; i++) {
        uint64_t t0 = now_ns();
        fn();
        s[i] = (double)(now_ns() - t0) / 1000.0;   /* microseconds */
    }
    for (i = 0; i < n; i++)
        sum += s[i];
    mean = sum / n;
    for (i = 0; i < n; i++)
        sq += (s[i] - mean) * (s[i] - mean);
    sd = n > 1 ? sqrt(sq / (n - 1)) : 0.0;      /* sample standard deviation */
    qsort(s, (size_t)n, sizeof *s, cmp_double);
    fprintf(csv, "%s,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f\n", name, n, mean, sd,
            pct(s, n, 50), pct(s, n, 95), pct(s, n, 99), s[0], s[n - 1]);
    fflush(csv);
    free(s);
}

/* ---- metadata ------------------------------------------------------------ */
#define META_MAX 24
static struct { const char *key; char val[512]; int literal; } g_meta[META_MAX];
static int g_meta_n;

/* literal != 0 means val is emitted unquoted in JSON (number or null). */
static void meta_add(const char *key, const char *val, int literal)
{
    if (g_meta_n >= META_MAX)
        die("too many metadata entries");
    g_meta[g_meta_n].key = key;
    g_meta[g_meta_n].literal = literal;
    snprintf(g_meta[g_meta_n].val, sizeof g_meta[0].val, "%s", val);
    g_meta_n++;
}

/* Negative numbers mean "unknown" and are emitted as null. */
static void meta_num(const char *key, long long val)
{
    char buf[32];
    snprintf(buf, sizeof buf, "%lld", val);
    meta_add(key, val < 0 ? "null" : buf, 1);
}

static void json_string(FILE *f, const char *s)
{
    fputc('"', f);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '"':  fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f);  break;
        case '\r': fputs("\\r", f);  break;
        case '\t': fputs("\\t", f);  break;
        default:
            if (c < 0x20) fprintf(f, "\\u%04x", c);
            else          fputc(c, f);
        }
    }
    fputc('"', f);
}

static void meta_emit(FILE *f, int json)
{
    int i;
    if (json) fputs("{\n", f);
    for (i = 0; i < g_meta_n; i++) {
        if (json) {
            fputs("  ", f);
            json_string(f, g_meta[i].key);
            fputs(": ", f);
            if (g_meta[i].literal) fputs(g_meta[i].val, f);
            else                   json_string(f, g_meta[i].val);
            fputs(i + 1 < g_meta_n ? ",\n" : "\n", f);
        } else {
            fprintf(f, "%s: %s\n", g_meta[i].key, g_meta[i].val);
        }
    }
    if (json) fputs("}\n", f);
    fflush(f);
}

/* First line of a small text file, newline stripped; 0 if unreadable/empty. */
static int read_first_line(const char *path, char *out, size_t outsz)
{
    FILE *f = fopen(path, "r");
    out[0] = '\0';
    if (!f)
        return 0;
    if (fgets(out, (int)outsz, f))
        out[strcspn(out, "\r\n")] = '\0';
    fclose(f);
    return out[0] != '\0';
}

/* ARM "CPU part" codes seen on Zynq UltraScale+ and similar SoCs. */
static const char *arm_part_name(const char *hex)
{
    switch (strtol(hex, NULL, 16)) {
    case 0xd03: return "Cortex-A53";
    case 0xd05: return "Cortex-A55";
    case 0xd07: return "Cortex-A57";
    case 0xd08: return "Cortex-A72";
    default:    return NULL;
    }
}

/* cpu_model: first "model name" or "CPU part" line of /proc/cpuinfo, plus the
 * first "Hardware" or "model" line if present. */
static void read_cpu_model(char *out, size_t outsz)
{
    FILE *f = fopen("/proc/cpuinfo", "r");
    char line[512], first[256] = "", second[256] = "";
    if (!f) { snprintf(out, outsz, "unknown"); return; }
    while (fgets(line, sizeof line, f)) {
        char *colon = strchr(line, ':'), *val, key[64];
        size_t klen;
        if (!colon) continue;
        klen = (size_t)(colon - line);
        while (klen > 0 && (line[klen - 1] == ' ' || line[klen - 1] == '\t')) klen--;
        if (klen >= sizeof key) continue;
        memcpy(key, line, klen); key[klen] = '\0';
        val = colon + 1;
        while (*val == ' ' || *val == '\t') val++;
        val[strcspn(val, "\r\n")] = '\0';
        if (!first[0] && (!strcmp(key, "model name") || !strcmp(key, "CPU part"))) {
            const char *nm = !strcmp(key, "CPU part") ? arm_part_name(val) : NULL;
            if (nm) snprintf(first, sizeof first, "%s: %s (%s)", key, val, nm);
            else    snprintf(first, sizeof first, "%s: %s", key, val);
        }
        if (!second[0] && (!strcmp(key, "Hardware") || !strcmp(key, "model")))
            snprintf(second, sizeof second, "%s: %s", key, val);
    }
    fclose(f);
    snprintf(out, outsz, "%s%s%s", first[0] ? first : "unknown",
             second[0] ? "; " : "", second);
}

static long long file_size(const char *path)
{
    struct stat st;
    return (path && stat(path, &st) == 0) ? (long long)st.st_size : -1;
}

/* Size of this executable, resolved through /proc/self/exe (argv[0] fallback). */
static long long binary_size(const char *argv0)
{
    char path[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", path, sizeof path - 1);
    if (n > 0) { path[n] = '\0'; return file_size(path); }
    return file_size(argv0);
}

/* Path and size of the libcrypto actually mapped into this process. */
static void libcrypto_info(char *path, size_t pathsz, long long *bytes)
{
    FILE *f = fopen("/proc/self/maps", "r");
    char line[1024];
    path[0] = '\0'; *bytes = -1;
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        char *p = strstr(line, "libcrypto");
        if (!p) continue;
        while (p > line && p[-1] != ' ') p--;          /* back up to path start */
        p[strcspn(p, "\r\n")] = '\0';
        snprintf(path, pathsz, "%s", p);
        *bytes = file_size(path);
        break;
    }
    fclose(f);
}

static void collect_meta(const char *argv0, int n, int warmup)
{
    struct utsname u;
    struct rusage ru;
    char buf[512], lib[PATH_MAX];
    long long libbytes;
    time_t t = time(NULL);
    struct tm tm;

    meta_add("openssl_version", OpenSSL_version(OPENSSL_VERSION), 0);   /* runtime */
    meta_add("openssl_header_version", OPENSSL_VERSION_TEXT, 0);         /* compile */
    if (uname(&u) == 0)
        snprintf(buf, sizeof buf, "%s %s %s %s", u.sysname, u.release, u.version, u.machine);
    else
        snprintf(buf, sizeof buf, "unknown");
    meta_add("uname", buf, 0);
    read_cpu_model(buf, sizeof buf);
    meta_add("cpu_model", buf, 0);
    if (read_first_line("/proc/device-tree/model", buf, sizeof buf))
        meta_add("board", buf, 0);
    meta_num("nproc", (long long)sysconf(_SC_NPROCESSORS_ONLN));
    if (read_first_line("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", buf, sizeof buf))
        meta_add("cpu_governor", buf, 0);
    if (read_first_line("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", buf, sizeof buf))
        meta_num("cpu_khz", atoll(buf));
    meta_num("max_rss_kb", getrusage(RUSAGE_SELF, &ru) == 0 ? (long long)ru.ru_maxrss : -1);
    meta_num("binary_bytes", binary_size(argv0));
    libcrypto_info(lib, sizeof lib, &libbytes);
    meta_add("libcrypto_path", lib[0] ? lib : "unknown", 0);
    meta_num("libcrypto_bytes", libbytes);
#if defined(__clang__)
    meta_add("compiler", "clang " __VERSION__, 0);
#elif defined(__GNUC__)
    meta_add("compiler", "gcc " __VERSION__, 0);
#endif
    meta_add("clock", "CLOCK_MONOTONIC_RAW", 0);
    meta_num("n", n);
    meta_num("warmup", warmup);
    if (gmtime_r(&t, &tm) && strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm))
        meta_add("date_utc", buf, 0);
    else
        meta_add("date_utc", "unknown", 0);
}

/* ---- command line -------------------------------------------------------- */
static void usage(FILE *f)
{
    fputs("usage: lz_bench [--n N] [--warmup W] [--csv PATH] [--meta PATH]\n"
          "       lz_bench --loop N\n"
          "  --n N        trials per operation (default 1000)\n"
          "  --warmup W   untimed iterations before each operation (default 10)\n"
          "  --csv PATH   write the CSV table to PATH instead of stdout\n"
          "  --meta PATH  write run metadata as JSON to PATH instead of key: value\n"
          "               lines on stderr\n"
          "  --loop N     run N drone_stage iterations back to back and print only\n"
          "               {\"loop_n\":N,\"loop_seconds\":x} on stderr (power sampling)\n"
          "exit status: 0 ok, 1 usage/system error, 2 OpenSSL error\n", f);
}

static long arg_long(const char *opt, const char *s, long lo, long hi)
{
    char *end = NULL;
    long v;
    errno = 0;
    v = s ? strtol(s, &end, 10) : 0;
    if (!s || *s == '\0' || *end != '\0' || errno != 0 || v < lo || v > hi) {
        fprintf(stderr, "lz_bench: bad value for %s (expected %ld..%ld)\n", opt, lo, hi);
        exit(EXIT_USAGE);
    }
    return v;
}

static FILE *open_out(const char *path)
{
    FILE *f = fopen(path, "w");
    if (!f) {
        fprintf(stderr, "lz_bench: cannot open %s: %s\n", path, strerror(errno));
        exit(EXIT_USAGE);
    }
    return f;
}

int main(int argc, char **argv)
{
    int n = 1000, warmup = 10, loop_n = 0, i;
    const char *csv_path = NULL, *meta_path = NULL;
    FILE *csv, *meta;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i], *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if      (!strcmp(a, "--n"))      { n = (int)arg_long(a, v, 1, 10000000); i++; }
        else if (!strcmp(a, "--warmup")) { warmup = (int)arg_long(a, v, 0, 1000000); i++; }
        else if (!strcmp(a, "--loop"))   { loop_n = (int)arg_long(a, v, 1, 100000000); i++; }
        else if (!strcmp(a, "--csv"))    { if (!v) die("--csv needs a path"); csv_path = v; i++; }
        else if (!strcmp(a, "--meta"))   { if (!v) die("--meta needs a path"); meta_path = v; i++; }
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) { usage(stdout); return 0; }
        else { fprintf(stderr, "lz_bench: unknown option %s\n", a); usage(stderr); return EXIT_USAGE; }
    }

    fixture_init();

    if (loop_n > 0) {
        /* Power-sampling mode: a steady stream of drone handshakes, no I/O. */
        uint64_t t0 = now_ns();
        for (i = 0; i < loop_n; i++)
            b_drone_stage();
        fprintf(stderr, "{\"loop_n\":%d,\"loop_seconds\":%.6f}\n",
                loop_n, (double)(now_ns() - t0) / 1e9);
        fixture_free();
        return 0;
    }

    csv = csv_path ? open_out(csv_path) : stdout;
    fputs("op,n,mean_us,sd_us,p50_us,p95_us,p99_us,min_us,max_us\n", csv);
    for (i = 0; i < N_BENCHES; i++)
        run_bench(BENCHES[i].name, BENCHES[i].fn, n, warmup, csv);
    if (csv != stdout)
        fclose(csv);

    collect_meta(argv[0], n, warmup);
    meta = meta_path ? open_out(meta_path) : stderr;
    meta_emit(meta, meta_path != NULL);
    if (meta != stderr)
        fclose(meta);

    fixture_free();
    return 0;
}

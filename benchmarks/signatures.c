#define _POSIX_C_SOURCE 200809L
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static void check(int success, const char *what)
{
    if (success) return;
    fprintf(stderr, "%s failed\n", what);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static uint64_t ticks(void)
{
    struct timespec t;
    check(clock_gettime(CLOCK_MONOTONIC, &t) == 0, "monotonic clock");
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static EVP_PKEY *keygen(EVP_PKEY_CTX *generator)
{
    EVP_PKEY *key = NULL;
    check(EVP_PKEY_generate(generator, &key) > 0, "generate signing key");
    return key;
}

static void prepare(EVP_MD_CTX *context, EVP_PKEY *key, int signing, int rsa, int p256)
{
    EVP_PKEY_CTX *parameters = NULL;
    const char *digest = rsa || p256 ? "SHA256" : NULL;
    check(EVP_MD_CTX_reset(context) > 0, "reset signature context");
    int ok = signing ? EVP_DigestSignInit_ex(context, &parameters, digest, NULL, NULL, key, NULL) :
        EVP_DigestVerifyInit_ex(context, &parameters, digest, NULL, NULL, key, NULL);
    check(ok > 0, "initialize signature");
    if (rsa) {
        check(EVP_PKEY_CTX_set_rsa_padding(parameters, RSA_PKCS1_PSS_PADDING) > 0 &&
              EVP_PKEY_CTX_set_rsa_pss_saltlen(parameters, RSA_PSS_SALTLEN_DIGEST) > 0,
              "set RSA-PSS padding and salt length");
    }
}

static void row(const char *operation, int index, uint64_t elapsed, size_t size)
{
    if (index > 0)
        printf("%s,%d,%llu,%zu\n", operation, index, (unsigned long long)elapsed, size);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts(OpenSSL_version(OPENSSL_VERSION));
        return 0;
    }
    if (argc != 4) {
        fprintf(stderr, "Usage: %s ALGORITHM SAMPLES WARMUP\n", argv[0]);
        return 2;
    }
    const char *algorithm = argv[1];
    const int samples = atoi(argv[2]), warmup = atoi(argv[3]);
    check(samples > 0 && samples <= 100000 && warmup >= 0 && warmup <= 100000, "sample bounds");
    const int rsa = strcmp(algorithm, "RSA-2048") == 0 ? 2048 :
                    strcmp(algorithm, "RSA-3072") == 0 ? 3072 : 0;
    const int p256 = strcmp(algorithm, "ECDSA-P256") == 0;
    EVP_PKEY_CTX *generator = EVP_PKEY_CTX_new_from_name(NULL, rsa ? "RSA" : p256 ? "EC" : algorithm, NULL);
    check(generator && EVP_PKEY_keygen_init(generator) > 0, "initialize signing key generator");
    if (rsa)
        check(EVP_PKEY_CTX_set_rsa_keygen_bits(generator, rsa) > 0, "RSA size");
    if (p256)
        check(EVP_PKEY_CTX_set_group_name(generator, "prime256v1") > 0, "P-256");
    EVP_PKEY *key = keygen(generator);
    EVP_MD_CTX *sign = EVP_MD_CTX_new(), *verify = EVP_MD_CTX_new();
    int capacity = EVP_PKEY_get_size(key);
    check(sign && verify && capacity > 0, "signature resources");
    unsigned char *signature = OPENSSL_malloc((size_t)capacity);
    check(signature != NULL, "signature buffer");
    unsigned char message[1024] = {0};
    int spki = i2d_PUBKEY(key, NULL);
    PKCS8_PRIV_KEY_INFO *pkcs8 = EVP_PKEY2PKCS8(key);
    check(spki > 0 && pkcs8 != NULL, "export signing key sizes");
    int private_size = i2d_PKCS8_PRIV_KEY_INFO(pkcs8, NULL);
    PKCS8_PRIV_KEY_INFO_free(pkcs8);
    check(private_size > 0, "PKCS#8 size");
    printf("key_sizes,%d,%d,0,0,0\n", spki, private_size);
    for (int i = 1 - warmup; i <= samples; i++) {
        uint64_t start = ticks();
        EVP_PKEY *generated = keygen(generator);
        uint64_t elapsed = ticks() - start;
        EVP_PKEY_free(generated);
        row("keygen", i, elapsed, 0);
        const uint32_t nonce = (uint32_t)(i + warmup);
        for (size_t j = 0; j < sizeof(nonce); j++)
            message[j] = (unsigned char)(nonce >> (j * 8));
        prepare(sign, key, 1, rsa, p256);
        size_t size = (size_t)capacity;
        start = ticks();
        int ok = EVP_DigestSign(sign, signature, &size, message, sizeof(message));
        elapsed = ticks() - start;
        check(ok > 0 && size > 0, "sign message");
        row("sign", i, elapsed, size);
        prepare(verify, key, 0, rsa, p256);
        start = ticks();
        ok = EVP_DigestVerify(verify, signature, size, message, sizeof(message));
        elapsed = ticks() - start;
        check(ok == 1, "verify original message");
        row("verify", i, elapsed, size);
        if (i == samples) {
            message[sizeof(message) - 1] ^= 1;
            prepare(verify, key, 0, rsa, p256);
            check(EVP_DigestVerify(verify, signature, size, message, sizeof(message)) == 0,
                  "reject modified message");
            ERR_clear_error();
        }
    }
    struct rusage usage;
    check(getrusage(RUSAGE_SELF, &usage) == 0, "peak RSS");
    printf("peak_rss_kib,%ld\n", usage.ru_maxrss);
    OPENSSL_free(signature);
    EVP_MD_CTX_free(sign);
    EVP_MD_CTX_free(verify);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(generator);
}

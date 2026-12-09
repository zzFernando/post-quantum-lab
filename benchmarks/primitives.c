#define _POSIX_C_SOURCE 200809L
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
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
    check(EVP_PKEY_generate(generator, &key) > 0, "generate key");
    return key;
}

static EVP_PKEY_CTX *derive_context(EVP_PKEY *private, EVP_PKEY *peer)
{
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(NULL, private, NULL);
    check(context && EVP_PKEY_derive_init(context) > 0, "initialize derive");
    check(EVP_PKEY_derive_set_peer(context, peer) > 0, "set peer key");
    return context;
}

static void result(const char *operation, int index, uint64_t elapsed)
{
    if (index > 0)
        printf("%s,%d,%llu\n", operation, index, (unsigned long long)elapsed);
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

    const int p256 = strcmp(algorithm, "P-256") == 0;
    const int agreement = p256 || strcmp(algorithm, "X25519") == 0;
    EVP_PKEY_CTX *generator = EVP_PKEY_CTX_new_from_name(NULL, p256 ? "EC" : algorithm, NULL);
    check(generator && EVP_PKEY_keygen_init(generator) > 0, "initialize generator");
    if (p256) check(EVP_PKEY_CTX_set_group_name(generator, "prime256v1") > 0, "set P-256 group");

    EVP_PKEY *key = keygen(generator), *peer = agreement ? keygen(generator) : NULL;
    EVP_PKEY_CTX *forward = NULL, *reverse = NULL;
    size_t ciphertext_size = 0, secret_size = 0;
    unsigned char *ciphertext = NULL;
    if (agreement) {
        forward = derive_context(key, peer);
        reverse = derive_context(peer, key);
        check(EVP_PKEY_derive(forward, NULL, &secret_size) > 0, "derive size");
    } else {
        forward = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        reverse = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        check(forward && reverse && EVP_PKEY_encapsulate_init(forward, NULL) > 0 &&
              EVP_PKEY_decapsulate_init(reverse, NULL) > 0, "initialize KEM");
        check(EVP_PKEY_encapsulate(forward, NULL, &ciphertext_size, NULL, &secret_size) > 0,
              "KEM output sizes");
        ciphertext = OPENSSL_malloc(ciphertext_size);
        check(ciphertext != NULL, "allocate ciphertext");
    }
    unsigned char *first = OPENSSL_malloc(secret_size), *second = OPENSSL_malloc(secret_size);
    check(first && second, "allocate secret buffers");
    const int public_der = i2d_PUBKEY(key, NULL);
    PKCS8_PRIV_KEY_INFO *pkcs8 = EVP_PKEY2PKCS8(key);
    const int private_der = pkcs8 ? i2d_PKCS8_PRIV_KEY_INFO(pkcs8, NULL) : 0;
    PKCS8_PRIV_KEY_INFO_free(pkcs8);
    ERR_clear_error();
    size_t encoded_public = 0;
    unsigned char *encoded = NULL;
    encoded_public = EVP_PKEY_get1_encoded_public_key(key, &encoded);
    OPENSSL_free(encoded);
    ERR_clear_error();
    printf("key_sizes,%d,%d,%zu,%zu,%zu\n", public_der > 0 ? public_der : 0,
           private_der > 0 ? private_der : 0, encoded_public, ciphertext_size, secret_size);

    for (int i = 1 - warmup; i <= samples; i++) {
        uint64_t start = ticks();
        EVP_PKEY *generated = keygen(generator);
        uint64_t elapsed = ticks() - start;
        EVP_PKEY_free(generated);
        result("keygen", i, elapsed);
        size_t a = secret_size, b = secret_size, ct = ciphertext_size;
        if (agreement) {
            start = ticks();
            int ok = EVP_PKEY_derive(forward, first, &a);
            elapsed = ticks() - start;
            check(ok > 0 && EVP_PKEY_derive(reverse, second, &b) > 0, "derive secret");
            result("derive", i, elapsed);
        } else {
            start = ticks();
            int ok = EVP_PKEY_encapsulate(forward, ciphertext, &ct, first, &a);
            elapsed = ticks() - start;
            check(ok > 0 && ct == ciphertext_size, "encapsulate");
            result("encapsulate", i, elapsed);
            start = ticks();
            ok = EVP_PKEY_decapsulate(reverse, second, &b, ciphertext, ct);
            elapsed = ticks() - start;
            check(ok > 0, "decapsulate");
            result("decapsulate", i, elapsed);
        }
        check(a == secret_size && b == secret_size && CRYPTO_memcmp(first, second, a) == 0,
              "verify matched secrets");
    }
    struct rusage usage;
    check(getrusage(RUSAGE_SELF, &usage) == 0, "peak RSS");
    printf("peak_rss_kib,%ld\n", usage.ru_maxrss);
    OPENSSL_clear_free(first, secret_size);
    OPENSSL_clear_free(second, secret_size);
    OPENSSL_free(ciphertext);
    EVP_PKEY_CTX_free(forward);
    EVP_PKEY_CTX_free(reverse);
    EVP_PKEY_CTX_free(generator);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(key);
}

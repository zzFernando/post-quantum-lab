#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <signal.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <poll.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SUITE "TLS_AES_128_GCM_SHA256"

static void check(int ok, const char *operation)
{
    if (!ok) {
        fprintf(stderr, "%s failed\n", operation);
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
}

static double timestamp(void)
{
    struct timespec ts;
    check(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock_gettime");
    return (double)ts.tv_sec * 1000 + (double)ts.tv_nsec / 1000000;
}

static void configure_socket(int fd)
{
    struct timeval timeout = {.tv_sec = 5};
    int enabled = 1;
    check(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0,
          "receive timeout");
    check(setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0,
          "send timeout");
    check(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof(enabled)) == 0,
          "TCP_NODELAY");
}

static SSL_CTX *context(const SSL_METHOD *method, const char *group)
{
    SSL_CTX *ctx = SSL_CTX_new(method);
    check(ctx != NULL, "SSL_CTX_new");
    check(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) &&
          SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION), "TLS 1.3");
    check(SSL_CTX_set_ciphersuites(ctx, SUITE), "cipher suite");
    check(SSL_CTX_set1_groups_list(ctx, group), "TLS group");
    check(SSL_CTX_set1_sigalgs_list(ctx, "ecdsa_secp256r1_sha256"), "signature scheme");
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    return ctx;
}

static int verified(SSL *tls, const char *expected)
{
    const char *group = SSL_get0_group_name(tls);
    return group && strcasecmp(group, expected) == 0 &&
           SSL_version(tls) == TLS1_3_VERSION &&
           strcmp(SSL_get_cipher_name(tls), SUITE) == 0 &&
           !SSL_session_reused(tls);
}

static int listen_at(struct sockaddr_in *address)
{
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    socklen_t length = sizeof(*address);
    check(listener >= 0 &&
          bind(listener, (struct sockaddr *)address, length) == 0 &&
          listen(listener, 16) == 0 &&
          getsockname(listener, (struct sockaddr *)address, &length) == 0,
          "bind TLS listener");
    return listener;
}

static void serve(SSL_CTX *ctx, int listener, const char *group, int lifetime)
{
    struct pollfd ready[] = {{.fd = lifetime, .events = POLLIN},
                             {.fd = listener, .events = POLLIN}};
    for (;;) {
        check(poll(ready, 2, -1) > 0, "poll");
        if (ready[0].revents)
            return;
        int fd = accept(listener, NULL, NULL);
        check(fd >= 0, "accept");
        configure_socket(fd);
        SSL *tls = SSL_new(ctx);
        check(tls && SSL_set_fd(tls, fd), "server SSL setup");
        if (SSL_accept(tls) == 1 && verified(tls, group)) {
            /* This byte confirms the server processed the client's Finished. */
            SSL_write(tls, "K", 1);
        }
        SSL_free(tls);
        close(fd);
        ERR_clear_error();
    }
}

static uint64_t capture_clock_ns(void)
{
    struct timespec ts;
    check(clock_gettime(CLOCK_REALTIME, &ts) == 0, "capture clock");
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

struct sample {
    double connection_ms;
    double handshake_ms;
    const char *status;
    char group[64];
    int resumed;
    uint64_t capture_start_ns;
    uint64_t capture_end_ns;
    unsigned int client_port;
    uint64_t client_bytes;
    uint64_t server_bytes;
};

static struct sample measure(SSL_CTX *ctx, struct sockaddr_in address, const char *group, int wire)
{
    struct sample result = {.status = "tcp_error", .resumed = -1};
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    check(fd >= 0, "socket");
    configure_socket(fd);
    SSL *tls = SSL_new(ctx);
    check(tls && SSL_set_fd(tls, fd) && SSL_set1_host(tls, "localhost"),
          "client SSL setup");
    if (wire)
        result.capture_start_ns = capture_clock_ns();
    double start = timestamp();
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0) {
        double tcp_done = timestamp();
        int status = SSL_connect(tls);
        double tls_done = timestamp();
        result.connection_ms = tls_done - start;
        result.handshake_ms = tls_done - tcp_done;
        if (status == 1) {
            if (wire) {
                result.client_bytes = BIO_number_written(SSL_get_wbio(tls));
                result.server_bytes = BIO_number_read(SSL_get_rbio(tls));
            }
            const char *actual = SSL_get0_group_name(tls);
            if (actual)
                snprintf(result.group, sizeof(result.group), "%s", actual);
            result.resumed = SSL_session_reused(tls);
            char ack;
            if (!verified(tls, group) || SSL_get_verify_result(tls) != X509_V_OK)
                result.status = "unexpected_tls_parameters";
            else if (SSL_read(tls, &ack, 1) != 1 || ack != 'K')
                result.status = "server_handshake_unconfirmed";
            else
                result.status = "ok";
        } else {
            result.status = "tls_error";
        }
    }
    if (wire) {
        result.capture_end_ns = capture_clock_ns();
        struct sockaddr_in local = {0};
        socklen_t length = sizeof(local);
        check(getsockname(fd, (struct sockaddr *)&local, &length) == 0, "client address");
        result.client_port = ntohs(local.sin_port);
    }
    SSL_free(tls);
    close(fd);
    ERR_clear_error();
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts(OpenSSL_version(OPENSSL_VERSION));
        return OpenSSL_version_num() >= 0x30500000L ? 0 : 1;
    }
    int network = argc == 9 && strcmp(argv[6], "--network") == 0;
    if (argc != 6 && argc != 7 && !network) {
        fprintf(stderr, "Usage: %s GROUP CERT KEY WARMUP SAMPLES [SERVER_GROUP | --network NETNS SERVER_IP]\n", argv[0]);
        return 2;
    }
    check(OpenSSL_version_num() >= 0x30500000L, "OpenSSL 3.5 minimum");
    signal(SIGPIPE, SIG_IGN);
    const char *group = argv[1];
    int warmup = atoi(argv[4]);
    int count = atoi(argv[5]);
    check(warmup >= 0 && count > 0, "sample counts");
    const char *server_group = argc == 7 ? argv[6] : group;
    SSL_CTX *server = context(TLS_server_method(), server_group);
    check(SSL_CTX_set_num_tickets(server, 0), "disable TLS tickets");
    check(SSL_CTX_use_certificate_chain_file(server, argv[2]) &&
          SSL_CTX_use_PrivateKey_file(server, argv[3], SSL_FILETYPE_PEM) &&
          SSL_CTX_check_private_key(server), "server credentials");

    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int ready[2];
    int listener = -1;
    if (network) {
        check(inet_pton(AF_INET, argv[8], &address.sin_addr) == 1, "server IPv4 address");
        check(pipe(ready) == 0, "server readiness pipe");
    } else {
        listener = listen_at(&address);
    }

    SSL_CTX *client = context(TLS_client_method(), group);
    SSL_CTX_set_verify(client, SSL_VERIFY_PEER, NULL);
    check(SSL_CTX_load_verify_locations(client, argv[2], NULL), "trust lab certificate");
    struct sample *samples = calloc((size_t)count, sizeof(*samples));
    check(samples != NULL, "allocate samples");

    /* A small parent-death pipe lets the idle server exit if the client dies. */
    int lifetime[2];
    check(pipe(lifetime) == 0, "lifetime pipe");
    pid_t pid = fork();
    check(pid >= 0, "fork");
    if (pid == 0) {
        close(lifetime[1]);
        if (network) {
            close(ready[0]);
            int ns = open(argv[7], O_RDONLY | O_CLOEXEC);
            check(ns >= 0 && setns(ns, CLONE_NEWNET) == 0, "enter server network namespace");
            close(ns);
            listener = listen_at(&address);
            check(write(ready[1], &address.sin_port, sizeof(address.sin_port)) ==
                  sizeof(address.sin_port), "report server port");
            close(ready[1]);
        }
        serve(server, listener, server_group, lifetime[0]);
        _exit(0);
    }
    close(lifetime[0]);
    if (network) {
        close(ready[1]);
        check(read(ready[0], &address.sin_port, sizeof(address.sin_port)) ==
              sizeof(address.sin_port), "read server port");
        close(ready[0]);
    } else {
        close(listener);
    }
    int warmup_failed = 0;
    for (int i = 0; i < warmup; i++)
        warmup_failed += strcmp(measure(client, address, group, network).status, "ok") != 0;
    double start = timestamp();
    for (int i = 0; i < count; i++)
        samples[i] = measure(client, address, group, network);
    double elapsed = timestamp() - start;
    close(lifetime[1]);
    int server_status;
    check(waitpid(pid, &server_status, 0) == pid && server_status == 0, "server exit");
    printf("%.9f,%d\n", elapsed, warmup_failed);
    for (int i = 0; i < count; i++) {
        struct sample row = samples[i];
        printf("%s,%s,%d,%.9f,%.9f", row.status, row.group, row.resumed,
               row.connection_ms, row.handshake_ms);
        if (network)
            printf(",%u,%llu,%llu,%u,%llu,%llu", row.client_port, (unsigned long long)row.client_bytes,
                   (unsigned long long)row.server_bytes, ntohs(address.sin_port),
                   (unsigned long long)row.capture_start_ns, (unsigned long long)row.capture_end_ns);
        putchar('\n');
    }
    free(samples);
    SSL_CTX_free(client);
    SSL_CTX_free(server);
    return 0;
}

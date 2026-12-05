//test

#define _POSIX_C_SOURCE 200809L

#include "config.h"
#include "common.h"
#include "client.h"
#include "control.h"
#include "host.h"
#include "mediator.h"
#include "platform/os.h"

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile sig_atomic_t running = 1;

static void handle_signal(int sig) {
    (void)sig;
    running = 0;
}

static void setup_signals(void) {
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;

    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

static int parse_port(const char *s) {
    char *end = NULL;

    errno = 0;
    long val = strtol(s, &end, 10);

    if (errno != 0 || end == s || *end != '\0' ||
        val <= 0 || val > 65535)
        return -1;

    return (int)val;
}

static void print_usage(void) {
    printf(
        "Usage:\n"
        "  yl mediator [-p PORT]\n"
        "  yl host [MEDIATOR_IP] [-p PORT]\n"
        "  yl client <BUNDLE>\n"
        "  yl --help\n"
        "\n"
        "Defaults:\n"
        "  Mediator IP:   %s\n"
        "  Mediator port: %d\n",
        DEFAULT_MEDIATOR_IP,
        MEDIATOR_PORT
    );
}

static int cmd_host(int argc, char *argv[]) {
    const char *med_ip = DEFAULT_MEDIATOR_IP;
    int med_port = MEDIATOR_PORT;

    static const struct option long_opts[] = {
        {"port", required_argument, 0, 'p'},
        {"help", no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    optind = 1;
    int opt;

    while ((opt = getopt_long(argc, argv, "p:h",
                              long_opts, NULL)) != -1) {
        switch (opt) {
            case 'p':
                med_port = parse_port(optarg);

                if (med_port < 0) {
                    fprintf(stderr,
                            "[!] Invalid port: %s\n",
                            optarg);
                    return 1;
                }

                break;

            case 'h':
                print_usage();
                return 0;

            default:
                return 1;
        }
    }

    if (optind < argc)
        med_ip = argv[optind++];

    if (optind != argc) {
        fprintf(stderr, "[!] Too many arguments.\n");
        print_usage();
        return 1;
    }

    char out_b64[512] = {0};

    printf("[*] Starting host via mediator %s:%d...\n",
           med_ip, med_port);

    if (host_run(med_ip, med_port, out_b64,
                 sizeof(out_b64), &running) < 0) {
        fprintf(stderr, "[!] Host failed.\n");
        return 1;
    }

    return 0;
}

static int cmd_client(int argc, char *argv[]) {
    if (argc == 2 &&
        (strcmp(argv[1], "-h") == 0 ||
         strcmp(argv[1], "--help") == 0)) {
        print_usage();
        return 0;
    }

    if (argc != 2) {
        fprintf(stderr, "[!] Usage: yl client <BUNDLE>\n");
        return 1;
    }

    const char *bundle = argv[1];

    printf("[*] Connecting via bundle...\n");

    if (client_connect_bundle(bundle) < 0) {
        fprintf(stderr, "[!] Connection failed.\n");
        return 1;
    }

    printf("[+] Client tunnel is up. "
           "Press Ctrl+C to disconnect...\n");

    client_idle_loop(&running);

    printf("\n[*] Shutting down client tunnel...\n");

    control_send_disconnect("10.8.0.1", CONTROL_PORT);
    os_tunnel_down(CLIENT_CONF);

    return 0;
}

static int cmd_mediator(int argc, char *argv[]) {
    int med_port = MEDIATOR_PORT;

    static const struct option long_opts[] = {
        {"port", required_argument, 0, 'p'},
        {"help", no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    optind = 1;
    int opt;

    while ((opt = getopt_long(argc, argv, "p:h",
                              long_opts, NULL)) != -1) {
        switch (opt) {
            case 'p':
                med_port = parse_port(optarg);

                if (med_port < 0) {
                    fprintf(stderr,
                            "[!] Invalid port: %s\n",
                            optarg);
                    return 1;
                }

                break;

            case 'h':
                print_usage();
                return 0;

            default:
                return 1;
        }
    }

    if (optind != argc) {
        fprintf(stderr, "[!] Too many arguments.\n");
        print_usage();
        return 1;
    }

    printf("[*] Starting mediator on UDP port %d...\n",
           med_port);

    mediator_run(med_port);

    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    if (strcmp(argv[1], "-h") == 0 ||
        strcmp(argv[1], "--help") == 0) {
        print_usage();
        return 0;
    }

    setup_signals();

    if (strcmp(argv[1], "mediator") == 0)
        return cmd_mediator(argc - 1, argv + 1);

    if (strcmp(argv[1], "host") == 0)
        return cmd_host(argc - 1, argv + 1);

    if (strcmp(argv[1], "client") == 0)
        return cmd_client(argc - 1, argv + 1);

    fprintf(stderr, "[!] Unknown mode: %s\n\n", argv[1]);
    print_usage();

    return 1;
}

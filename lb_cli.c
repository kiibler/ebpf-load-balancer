#include <arpa/inet.h>
#include <bpf/libbpf.h>
#include <ifaddrs.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <stdio.h>
#include <unistd.h>

#define ARG_PARSE_H_IMPLEMENTATION
#include "argparse.h"
#include "common.h"
#include "lb.skel.h"

typedef enum Mode {
    PROG_ATTACH,
    PROG_DETACH
} Mode; 

int cmp_networks(struct ifaddrs *ifa, struct in_addr *target) {
    struct in_addr *src = &((struct sockaddr_in *) ifa->ifa_addr)->sin_addr;
    unsigned int mask = ((struct sockaddr_in *) ifa->ifa_netmask)->sin_addr.s_addr;

    return ((target->s_addr & mask) == (src->s_addr & mask) &&
            (target->s_addr != src->s_addr));
}

int cmp_addresses(struct ifaddrs *ifa, struct in_addr *target) {
    return target->s_addr ==
           ((struct sockaddr_in *) ifa->ifa_addr)->sin_addr.s_addr;
}

int find_ifa(int (*cmp)(struct ifaddrs *, struct in_addr *), struct in_addr *to) {
    struct ifaddrs *ifaddr, *ifa;
    if (getifaddrs(&ifaddr) == -1) return ERROR;

    int found = 0;
    for (ifa = ifaddr; ifa != NULL && !found; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL) continue;
        if (ifa->ifa_addr->sa_family != AF_INET) continue;

        if (cmp(ifa, to)) {
            found = if_nametoindex(ifa->ifa_name);
        }
    }

    freeifaddrs(ifaddr);
    return found;
}

int handle_prog_on_ifa(struct bpf_program *prog, unsigned int vip_ifindex, Mode mode) {
    char ifname[IF_NAMESIZE];
    if_indextoname(vip_ifindex, ifname);

    size_t MAX_PIN_PATH_SIZE = strlen(BASE_PIN_PATH) + strlen(bpf_program__name(prog)) + 1;
    char pin_path[MAX_PIN_PATH_SIZE];
    snprintf(pin_path, MAX_PIN_PATH_SIZE, "%s%s",
            BASE_PIN_PATH, bpf_program__name(prog));

    struct bpf_link *link = NULL;
    switch (mode) {
        case PROG_ATTACH: {
            if (!strncmp(bpf_program__name(prog), "tc_egress", 9)) {
                struct bpf_tcx_opts opts = {
                    .sz = sizeof(struct bpf_tcx_opts), .flags = 0
                };
                link = bpf_program__attach_tcx(prog, vip_ifindex, &opts);
            }
            if (!strncmp(bpf_program__name(prog), "xdp_ingress", 11)) {
                link = bpf_program__attach_xdp(prog, vip_ifindex);
            }

            if (!link) return ERROR;
            if (bpf_link__pin(link, pin_path) < 0) return ERROR;
        } break;

        case PROG_DETACH: {
            link = bpf_link__open(pin_path);
            if (!link) return ERROR;

            bpf_link__unpin(link);
        } break;
    }

    printf("%s %s %s interface %s\n",
            mode == PROG_ATTACH ? "Attached" : "Detached",
            bpf_program__name(prog),
            mode == PROG_ATTACH ? "to" : "from", ifname);

    return EXIT_SUCCESS;
}

int handle_add(struct lb *lb, char **args) {
    unsigned int container_cnt;
    bpf_map__lookup_elem(
            lb->maps.lb_conf,
            &lb->data->CNT_KEY, sizeof(unsigned int),
            &container_cnt, sizeof(unsigned int), 0);

    while (*args && container_cnt < MAX_CONTAINER_CNT) {
        struct in_addr target = {0};
        if (inet_aton(*args, &target) == 0) return ERROR;

        if (bpf_map__lookup_elem(
                    lb->maps.lookup,
                    &target.s_addr, sizeof(unsigned int),
                    &(unsigned int) {0}, sizeof(unsigned int), 0) == 0) {
            fprintf(stderr, "Container with IP %s already in load balancer backend pool\n", *args);
            args++; continue;
        }

        int ifindex = find_ifa(cmp_networks, &target);
        if (!ifindex) {
            fprintf(stderr, "Interface to container with IP %s not found\n", *args);
            args++; continue;
        }

        struct ifa interface = { .ifindex = ifindex, .ip = target.s_addr };
        bpf_map__update_elem(
                lb->maps.pool,
                &container_cnt, sizeof(unsigned int),
                &interface, sizeof(struct ifa), 0);
        bpf_map__update_elem(
                lb->maps.lookup,
                &interface.ip, sizeof(unsigned int),
                &interface.ip, sizeof(unsigned int), 0);

        container_cnt++;
        bpf_map__update_elem(
                lb->maps.lb_conf,
                &lb->data->CNT_KEY, sizeof(unsigned int),
                &container_cnt, sizeof(unsigned int), 0);

        printf("Added IP %s to load balancer backend pool\n", *args);
        args++;
    }

    while (*args) {
        printf("Container with IP %s not added to pool due to pool at max capacity\n",
                *args);
        args++;
    }

    return EXIT_SUCCESS;
}

int handle_attach(struct lb *lb, char *ip) {
    struct in_addr target = {0};
    if (inet_aton(ip, &target) == 0) return ERROR;

    if (bpf_map__lookup_elem(
                lb->maps.lookup,
                &target.s_addr, sizeof(unsigned int),
                &(unsigned int) {0}, sizeof(unsigned int), 0) == 0) {
        fprintf(stderr, "Load balancer frontend already configured with IP %s\n", ip);
        return ERROR;
    }

    int ifindex = find_ifa(cmp_addresses, &target);
    if (!ifindex) {
        fprintf(stderr, "Interface with IP %s not found\n", ip);
        return ERROR;
    }

    if (handle_prog_on_ifa(lb->progs.xdp_ingress, ifindex, PROG_ATTACH) ==
            ERROR) {
        return ERROR;
    }
    if (handle_prog_on_ifa(lb->progs.tc_egress, ifindex, PROG_ATTACH) ==
            ERROR) {
        return ERROR;
    }

    bpf_map__update_elem(
            lb->maps.lb_conf,
            &lb->bss->VIP_IP_KEY, sizeof(unsigned int),
            &target.s_addr, sizeof(unsigned int), 0);
    bpf_map__update_elem(
            lb->maps.lb_conf,
            &lb->data->VIP_IFINDEX_KEY, sizeof(unsigned int),
            &ifindex, sizeof(unsigned int), 0);
    bpf_map__update_elem(
            lb->maps.lookup,
            &target.s_addr, sizeof(unsigned int),
            &target.s_addr, sizeof(unsigned int),
            BPF_ANY);

    printf("Configured IP %s to load balancer frontend\n", ip);

    return EXIT_SUCCESS;
}

int handle_detach(struct lb *lb) {
    unsigned int vip_ifindex = 0;
    bpf_map__lookup_elem(lb->maps.lb_conf,
            &lb->data->VIP_IFINDEX_KEY, sizeof(unsigned int),
            &vip_ifindex, sizeof(unsigned int), 0);

    unsigned int vip_ip = 0;
    bpf_map__lookup_elem(lb->maps.lb_conf,
            &lb->bss->VIP_IP_KEY, sizeof(unsigned int),
            &vip_ip, sizeof(unsigned int), 0);

    if (!vip_ifindex) {
        printf("Load balancer not attached to an interface\n");
    } else {
        handle_prog_on_ifa(lb->progs.xdp_ingress, vip_ifindex, PROG_DETACH);
        handle_prog_on_ifa(lb->progs.tc_egress, vip_ifindex, PROG_DETACH);

        printf("Removed IP %s from load balancer frontend\n",
                inet_ntoa((struct in_addr) { .s_addr = vip_ip }));
    }

    unsigned int container_cnt = 0;
    bpf_map__lookup_elem(lb->maps.lb_conf,
            &lb->data->CNT_KEY, sizeof(unsigned int),
            &container_cnt, sizeof(unsigned int), 0);

    if (container_cnt == 0) {
        printf("Load balancer backend pool is empty\n");
    } else {
        printf("Containers removed from load balancer backend pool\n");
    }

    bpf_map__unpin(lb->maps.pool, bpf_map__pin_path(lb->maps.pool));
    bpf_map__unpin(lb->maps.lookup, bpf_map__pin_path(lb->maps.lookup));
    bpf_map__unpin(lb->maps.lb_conf, bpf_map__pin_path(lb->maps.lb_conf));

    return 0;
}

int main(int argc, char **argv) {
    Action action;

    if (geteuid() != 0) {
        fprintf(stderr, "Run this program as sudo\n");
        return EXIT_FAILURE;
    }

    bool help = false;
    char **args = argv + 1;

    if (argc < 2) {
        fprintf(stderr, USAGE, argv[0]);
        return EXIT_FAILURE;
    }

    action = parse_args(&args, --argc, &help);

    struct lb *lb = lb__open_and_load();
    if (!lb) action = ERROR;

    switch (action) {
        case ADD:
            if (help) usage(ADD, argv[0]);
            else action = handle_add(lb, args);
            break;
        case ATTACH:
            if (help) usage(ATTACH, argv[0]);
            else action = handle_attach(lb, *args);
            break;
        case DETACH:
            if (help) usage(DETACH, argv[0]);
            else action = handle_detach(lb);
            break;
        case ERROR:
            break;
        case UNKNOWN:
            fprintf(stderr, "Unknown argument '%s'\n", *args);
            break;
        case HELP:
            usage(action, argv[0]);
            break;
    }

    return (action == ERROR || action == UNKNOWN) ? EXIT_FAILURE: EXIT_SUCCESS;
}

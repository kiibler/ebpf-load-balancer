#ifndef ARG_PARSE_H
#define ARG_PARSE_H

#include <stdbool.h>

#define USAGE "Usage: %s [--help] {add | attach | detach}\n\n"

typedef enum Action {
    ERROR = -1,
    ADD,
    ATTACH,
    DETACH,
    HELP,
    UNKNOWN,
} Action;

static char *HELP_TABLE[] = {
    [ADD]       = "Usage: %s [--help] add {IP [IP ...]}\n"
                  "     IP      address of the load balancer backend container\n\n",
    [ATTACH]    = "Usage: %s [--help] attach {IP}\n"
                  "     IP      address of the load balancer frontend interface\n\n",
    [DETACH]    = "Usage: %s [--help] detach\n"
                  "\n",
    [HELP]      = "Usage: %s [--help] {add | attach | detach}\n\n"
                  "     add     add a container to the load balancer backend pool\n"
                  "     attach  attach load balancer frontend to an interface\n"
                  "     detach  detach load balancer frontend and backend from all interfaces\n"
                  "\n"
                  "     --help  show this help message\n\n"
};

void usage(Action, char *);
Action parse_ip_address(char ***, int *, Action);
Action parse_action(char ***, int *, bool *);
Action parse_args(char ***args, int, bool *);

#ifdef ARG_PARSE_H_IMPLEMENTATION

void usage(Action action, char *args) {
    fprintf(stderr, HELP_TABLE[action], args);
}

Action parse_ip_address(char ***args, int *argc, Action action) {
    if (inet_aton(**args, (struct in_addr *){0}) == 0) {
        fprintf(stderr, "Invalid IP '%s'\n", **args);
        return ERROR;
    }

    (*argc)--; (*args)++;
    return action;
}

Action parse_action(char ***args, int *argc, bool *help) {
    Action action = UNKNOWN;

    if (!strncmp(**args, "--help", 6)) {
        *help = true;
        action = HELP;
    }

    if (!strncmp(**args, "add", 3)) action = ADD;
    if (!strncmp(**args, "attach", 6)) action = ATTACH;
    if (!strncmp(**args, "detach", 6)) action = DETACH;

    if (action != UNKNOWN) {
        (*argc)--; (*args)++;
    }

    return action;
}

Action parse_args(char ***args, int argc, bool *help) {
    Action action = parse_action(args, &argc, help);
    if (action == UNKNOWN) {
        return action;
    }

    if (action == HELP) {
        if (argc) {
            return parse_action(args, &argc, help);
        } else {
            return action;
        }
    }

    if (action == DETACH) return action;
    if (!argc) {
        fprintf(stderr, "IP address required\n");
        return ERROR;
    }

    char **tmp_args = *args;
    do {
        action = parse_ip_address(args, &argc, action);
    } while (action == ADD && argc);

    *args = tmp_args;
    return action;
}

#endif // ARG_PARSE_H_IMPLEMENTATION
#endif // ARG_PARSE_H

#ifndef COMMON_H_
#define COMMON_H_

#define BASE_PIN_PATH     "/sys/fs/bpf/"
#define MAX_CONTAINER_CNT 5

struct ifa {
    unsigned int ifindex;
    unsigned int ip;
};

#endif // COMMON_H_

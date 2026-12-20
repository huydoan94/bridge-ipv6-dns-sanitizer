#ifndef L2DNS6RW_OPTIONS_H
#define L2DNS6RW_OPTIONS_H

#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>

#include "l2dns6rw-bpf.h"

#define OPTIONS_MAX_DEVICES 16
#define DEFAULT_OBJECT_PATH "/lib/bpf/l2dns6rw.o"
#define DEFAULT_PIN_PATH "/sys/fs/bpf/l2dns6rw"

/* -r: the M and O flags a bridge advertises locally, which RAs on its ports get. */
struct options_ra {
    char bridge[IF_NAMESIZE];
    bool learn;          /* relay or hybrid mode: learned from the RAs this router sends on it */
    unsigned char flags; /* L2DNS6RW_RA_FLAG_*, unless learn */
};

struct options {
    const char *devices[OPTIONS_MAX_DEVICES];
    unsigned int device_count;
    struct in6_addr dns[L2DNS6RW_MAX_DNS_SERVERS];
    unsigned int dns_count; /* 0: each device's own ULA */
    struct options_ra ra[OPTIONS_MAX_DEVICES];
    unsigned int ra_count; /* RAs on a device whose bridge is not listed get M=0 O=0 */
    bool verbose;
    bool detach; /* detach everything and exit */
    const char *object_path;
    const char *pin_path;
};

enum options_result {
    OPTIONS_RUN,
    OPTIONS_HELP,
    OPTIONS_INVALID,
};

/* Parses argv into options; on OPTIONS_INVALID, error holds the reason. */
enum options_result options_parse(
    struct options *options,
    int argc,
    char **argv,
    char *error,
    size_t error_size
);
void options_usage(const char *program);

/* Parses BRIDGE=MxOy (x, y: 0 or 1) or BRIDGE=learn into ra; on false, error holds the reason. */
bool options_parse_ra(const char *argument, struct options_ra *ra, char *error, size_t error_size);

/* The -r entry of bridge, or NULL when bridge is empty or not listed. */
const struct options_ra *options_find_ra(const struct options *options, const char *bridge);

#endif

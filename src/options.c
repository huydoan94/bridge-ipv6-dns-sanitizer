#include "options.h"

#include <arpa/inet.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

void options_usage(const char *program)
{
    printf(
        "Usage: %s -i DEVICE [-i DEVICE]... [-d DNS_SERVER]... [-r BRIDGE=MxOy|learn]... [-v] [-o OBJECT]\n"
        "          [-p PIN_DIR]\n"
        "       %s -D [-p PIN_DIR]\n",
        program,
        program
    );
}

/* A device name the kernel can hold: length bytes of name, not empty, without '/'. */
static bool valid_device_name(const char *name, size_t length)
{
    return length > 0 && length < IF_NAMESIZE && memchr(name, '/', length) == NULL;
}

bool options_parse_ra(const char *argument, struct options_ra *ra, char *error, size_t error_size)
{
    const char *equals = strchr(argument, '=');
    const size_t length = equals == NULL ? 0 : (size_t)(equals - argument);
    const char *value = equals == NULL ? "" : equals + 1;

    memset(ra, 0, sizeof(*ra));
    if (!valid_device_name(argument, length)) {
        snprintf(error, error_size, "invalid -r '%s'; expected BRIDGE=MxOy or BRIDGE=learn", argument);
        return false;
    }
    memcpy(ra->bridge, argument, length);
    if (strcmp(value, "learn") == 0) {
        ra->learn = true;
        return true;
    }
    if (strlen(value) != 4 || value[0] != 'M' || value[2] != 'O' || (value[1] != '0' && value[1] != '1') ||
        (value[3] != '0' && value[3] != '1')) {
        snprintf(error, error_size, "invalid RA flags '%s' for %s; expected MxOy or learn", value, ra->bridge);
        return false;
    }
    ra->flags = (unsigned char)((value[1] == '1' ? L2DNS6RW_RA_FLAG_MANAGED : 0) |
                                (value[3] == '1' ? L2DNS6RW_RA_FLAG_OTHER : 0));
    return true;
}

const struct options_ra *options_find_ra(const struct options *options, const char *bridge)
{
    for (unsigned int i = 0; bridge[0] != '\0' && i < options->ra_count; i++) {
        if (strcmp(options->ra[i].bridge, bridge) == 0)
            return &options->ra[i];
    }
    return NULL;
}

/* Adds a -r entry, or replaces the one of the same bridge. */
static bool add_ra(struct options *options, const char *argument, char *error, size_t error_size)
{
    struct options_ra ra;
    unsigned int i;

    if (!options_parse_ra(argument, &ra, error, error_size))
        return false;
    for (i = 0; i < options->ra_count && strcmp(options->ra[i].bridge, ra.bridge) != 0; i++)
        ;
    if (i == OPTIONS_MAX_DEVICES) {
        snprintf(error, error_size, "too many bridges (-r); maximum is %d", OPTIONS_MAX_DEVICES);
        return false;
    }
    if (i == options->ra_count)
        options->ra_count++;
    options->ra[i] = ra;
    return true;
}

enum options_result options_parse(
    struct options *options,
    int argc,
    char **argv,
    char *error,
    size_t error_size
)
{
    int option;

    memset(options, 0, sizeof(*options));
    options->object_path = DEFAULT_OBJECT_PATH;
    options->pin_path = DEFAULT_PIN_PATH;
    optind = 1;
    opterr = 0;
    while ((option = getopt(argc, argv, "i:d:r:vo:p:Dh")) != -1) {
        switch (option) {
        case 'i':
            if (options->device_count == OPTIONS_MAX_DEVICES) {
                snprintf(error, error_size, "too many devices; maximum is %d", OPTIONS_MAX_DEVICES);
                return OPTIONS_INVALID;
            }
            if (!valid_device_name(optarg, strlen(optarg))) {
                snprintf(error, error_size, "invalid device name '%s'", optarg);
                return OPTIONS_INVALID;
            }
            options->devices[options->device_count++] = optarg;
            break;
        case 'd':
            if (options->dns_count == L2DNS6RW_MAX_DNS_SERVERS) {
                snprintf(error, error_size, "too many DNS servers; maximum is %d", L2DNS6RW_MAX_DNS_SERVERS);
                return OPTIONS_INVALID;
            }
            if (inet_pton(AF_INET6, optarg, &options->dns[options->dns_count]) != 1) {
                snprintf(error, error_size, "invalid IPv6 DNS server '%s'", optarg);
                return OPTIONS_INVALID;
            }
            options->dns_count++;
            break;
        case 'r':
            if (!add_ra(options, optarg, error, error_size))
                return OPTIONS_INVALID;
            break;
        case 'v':
            options->verbose = true;
            break;
        case 'o':
            options->object_path = optarg;
            break;
        case 'p':
            options->pin_path = optarg;
            break;
        case 'D':
            options->detach = true;
            break;
        case 'h':
            return OPTIONS_HELP;
        default:
            snprintf(error, error_size, "unknown option or missing value: -%c", optopt);
            return OPTIONS_INVALID;
        }
    }
    if (optind != argc) {
        snprintf(error, error_size, "unexpected argument '%s'", argv[optind]);
        return OPTIONS_INVALID;
    }
    if (!options->detach && options->device_count == 0) {
        snprintf(error, error_size, "at least one device (-i) is required");
        return OPTIONS_INVALID;
    }
    return OPTIONS_RUN;
}

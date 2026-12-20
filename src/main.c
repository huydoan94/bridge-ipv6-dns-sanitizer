/*
 * l2dns6rw daemon: attaches the BPF sanitizer (l2dns6rw.bpf.c) to the
 * configured devices at tcx ingress and keeps its per-device DNS list and RA
 * flags (those of the device's bridge, from -r) current. On bridges whose RA
 * flags are learned and that hold a configured device, it attaches the
 * learner at tcx egress.
 *
 * Everything is event-driven: the daemon sleeps in poll() until the kernel
 * reports a link or IPv6 address change (devices recreated, ULAs added or
 * removed) or the program reports a packet. The program and its maps are
 * pinned, so sanitizing continues while the daemon is stopped or restarting.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dns.h"
#include "events.h"
#include "log.h"
#include "netlink.h"
#include "options.h"
#include "program.h"

#ifndef PROGRAM_VERSION
#define PROGRAM_VERSION "unknown"
#endif

#define EVENT_LINE_BYTES 256

/* What the daemon last applied for one configured device. */
struct device_state {
    unsigned int ifindex;      /* attached ifindex; 0 when the device is missing */
    struct in6_addr automatic; /* automatic mode: the address in the dns map */
    bool has_automatic;
    bool reported_missing;
    bool reported_no_ula;
    struct l2dns6rw_ra_flags ra_flags; /* what the ra_flags map holds for it */
    bool has_ra_flags;                 /* false: not written since it was attached */
};

struct daemon {
    struct options options;
    struct program program;
    struct device_state devices[OPTIONS_MAX_DEVICES];
    unsigned int learners[OPTIONS_MAX_DEVICES]; /* bridges the learner was attached to, by ifindex */
    unsigned int learner_count;
};

static volatile sig_atomic_t running = 1;

static void handle_signal(int signal_number)
{
    (void)signal_number;
    running = 0;
}

static int install_signal_handlers(void)
{
    struct sigaction action;

    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGINT, &action, NULL) < 0 || sigaction(SIGTERM, &action, NULL) < 0)
        return -1;
    return 0;
}

static void log_event(const struct l2dns6rw_event *event, void *context)
{
    char device[IF_NAMESIZE], line[EVENT_LINE_BYTES];

    (void)context;
    if (if_indextoname(event->ifindex, device) == NULL)
        snprintf(device, sizeof(device), "%u", event->ifindex);
    events_format(event, device, line, sizeof(line));
    if (event->verdict == L2DNS6RW_VERDICT_CHANGED)
        log_info("%s", line);
    else
        log_error("%s", line);
}

/* Automatic mode: points device's dns entry at its own or its bridge's ULA. */
static void update_automatic_dns(
    struct daemon *daemon,
    const char *name,
    const char *master,
    struct device_state *device,
    const struct dns_snapshot *snapshot
)
{
    char text[INET6_ADDRSTRLEN];
    struct in6_addr address;
    const char *source;

    if (!dns_select(snapshot, name, master, &address, &source)) {
        /* Keep the last address: a ULA can briefly disappear during a reload. */
        if (!program_has_dns(&daemon->program, device->ifindex) && !device->reported_no_ula)
            log_error("%s: no ULA on it or its bridge; its RA and DHCPv6 replies are dropped until one appears", name);
        device->reported_no_ula = true;
        return;
    }
    device->reported_no_ula = false;
    if (device->has_automatic && memcmp(&device->automatic, &address, sizeof(address)) == 0 &&
        program_has_dns(&daemon->program, device->ifindex))
        return;
    if (program_set_dns(&daemon->program, device->ifindex, &address, 1) < 0) {
        log_error("%s: could not store its DNS address: %s", name, strerror(errno));
        return;
    }
    device->automatic = address;
    device->has_automatic = true;
    inet_ntop(AF_INET6, &address, text, sizeof(text));
    log_info("%s: DNS %s(%s)", name, text, source);
}

/* Points device's ra_flags entry at the -r flags of its bridge (master), else M=0 O=0. */
static void update_ra_flags(struct daemon *daemon, const char *name, const char *master, struct device_state *device)
{
    const struct options_ra *ra = options_find_ra(&daemon->options, master);
    struct l2dns6rw_ra_flags flags;
    const char *reason;

    memset(&flags, 0, sizeof(flags));
    if (ra != NULL && ra->learn)
        flags.bridge = if_nametoindex(master);
    else if (ra != NULL)
        flags.flags = ra->flags;
    if (device->has_ra_flags && memcmp(&device->ra_flags, &flags, sizeof(flags)) == 0)
        return;
    if (program_set_ra_flags(&daemon->program, device->ifindex, &flags) < 0) {
        log_error("%s: could not store its RA flags: %s", name, strerror(errno));
        return;
    }
    device->ra_flags = flags;
    device->has_ra_flags = true;
    if (flags.bridge != 0) {
        log_info("%s: RA flags learned from %s", name, master);
        return;
    }
    if (ra != NULL)
        reason = master;
    else if (master[0] != '\0')
        reason = "no RA flags for its bridge";
    else
        reason = "not in a bridge";
    log_info("%s: RA flags %s(%s)", name, events_ra_flags(flags.flags), reason);
}

static bool contains(const unsigned int *ifindexes, unsigned int count, unsigned int ifindex)
{
    for (unsigned int i = 0; i < count; i++) {
        if (ifindexes[i] == ifindex)
            return true;
    }
    return false;
}

/*
 * Attaches the RA flags learner to each bridge in bridges[] (names[]) that it
 * was not on at the last call, and forgets what was learned on other bridges.
 */
static void synchronize_learners(
    struct daemon *daemon,
    const unsigned int *bridges,
    char names[][IF_NAMESIZE],
    unsigned int count
)
{
    unsigned int present = 0;

    for (unsigned int i = 0; i < count; i++) {
        if (!contains(daemon->learners, daemon->learner_count, bridges[i])) {
            if (program_attach_egress(&daemon->program, names[i], bridges[i]) < 0)
                continue;
            log_info("%s: learning the RA flags this router sends on it", names[i]);
        }
        daemon->learners[present++] = bridges[i];
    }
    daemon->learner_count = present;
    program_prune_learned(&daemon->program, daemon->learners, present);
}

/* Attaches to every present device and refreshes the dns and ra_flags maps. */
static void synchronize(struct daemon *daemon)
{
    const struct options *options = &daemon->options;
    unsigned int ifindexes[OPTIONS_MAX_DEVICES], bridges[OPTIONS_MAX_DEVICES];
    char bridge_names[OPTIONS_MAX_DEVICES][IF_NAMESIZE];
    unsigned int present = 0, bridge_count = 0;
    struct dns_snapshot snapshot;
    bool have_snapshot = false;

    if (options->dns_count == 0) {
        have_snapshot = dns_snapshot_take(&snapshot) == 0;
        if (!have_snapshot)
            log_error("could not read interface addresses: %s; keeping the current DNS", strerror(errno));
    }
    for (unsigned int i = 0; i < options->device_count; i++) {
        const char *name = options->devices[i];
        struct device_state *device = &daemon->devices[i];
        const unsigned int ifindex = if_nametoindex(name);
        char master[IF_NAMESIZE] = "";

        if (ifindex == 0) {
            if (!device->reported_missing)
                log_error("%s: device not present; it is attached when it appears", name);
            device->reported_missing = true;
            device->ifindex = 0;
            continue;
        }
        device->reported_missing = false;
        if (device->ifindex != ifindex) {
            if (program_attach(&daemon->program, name, ifindex) < 0)
                continue;
            log_info("%s: sanitizing RA and DHCPv6 at ingress", name);
            device->ifindex = ifindex;
            device->has_automatic = false;
            device->has_ra_flags = false;
            if (options->dns_count > 0 &&
                program_set_dns(&daemon->program, ifindex, options->dns, options->dns_count) < 0)
                log_error("%s: could not store its DNS servers: %s", name, strerror(errno));
        }
        ifindexes[present++] = ifindex;
        dns_bridge_master(name, master);
        if (have_snapshot)
            update_automatic_dns(daemon, name, master, device, &snapshot);
        update_ra_flags(daemon, name, master, device);
        if (device->ra_flags.bridge != 0 && !contains(bridges, bridge_count, device->ra_flags.bridge)) {
            memcpy(bridge_names[bridge_count], master, sizeof(master));
            bridges[bridge_count++] = device->ra_flags.bridge;
        }
    }
    program_prune_dns(&daemon->program, ifindexes, present);
    program_prune_ra_flags(&daemon->program, ifindexes, present);
    synchronize_learners(daemon, bridges, bridge_names, bridge_count);
}

static int run(struct daemon *daemon)
{
    const char *learning[OPTIONS_MAX_DEVICES];
    unsigned int learning_count = 0;
    struct pollfd fds[2];
    int netlink;

    for (unsigned int i = 0; i < daemon->options.ra_count; i++) {
        if (daemon->options.ra[i].learn)
            learning[learning_count++] = daemon->options.ra[i].bridge;
    }

    netlink = netlink_open();
    if (netlink < 0) {
        log_error("open rtnetlink: %s", strerror(errno));
        return EXIT_FAILURE;
    }
    /* Subscribed before the first scan, so no change between them is missed. */
    program_release_others(
        &daemon->program,
        daemon->options.devices,
        daemon->options.device_count,
        learning,
        learning_count
    );
    synchronize(daemon);

    fds[0].fd = netlink;
    fds[0].events = POLLIN;
    fds[1].fd = program_events_fd(&daemon->program);
    fds[1].events = POLLIN;
    while (running) {
        /* No timeout: only a kernel notification or a signal wakes the daemon. */
        if (poll(fds, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            log_error("poll: %s", strerror(errno));
            close(netlink);
            return EXIT_FAILURE;
        }
        if (fds[1].revents & POLLIN)
            program_consume_events(&daemon->program);
        if (fds[0].revents & POLLIN) {
            const int changed = netlink_drain(netlink);

            if (changed < 0) {
                log_error("rtnetlink: %s", strerror(errno));
                close(netlink);
                return EXIT_FAILURE;
            }
            if (changed > 0)
                synchronize(daemon);
        }
    }
    close(netlink);
    return EXIT_SUCCESS;
}

static void log_counters(const struct program *program)
{
    log_info(
        "packets seen=%llu changed=%llu unchanged=%llu dropped=%llu",
        program_counter(program, L2DNS6RW_COUNTER_SEEN),
        program_counter(program, L2DNS6RW_COUNTER_CHANGED),
        program_counter(program, L2DNS6RW_COUNTER_UNCHANGED),
        program_counter(program, L2DNS6RW_COUNTER_DROPPED)
    );
}

int main(int argc, char **argv)
{
    static struct daemon daemon;
    char error[128];
    int status;

    switch (options_parse(&daemon.options, argc, argv, error, sizeof(error))) {
    case OPTIONS_HELP:
        options_usage(argv[0]);
        return EXIT_SUCCESS;
    case OPTIONS_INVALID:
        log_error("%s", error);
        options_usage(argv[0]);
        return EXIT_FAILURE;
    case OPTIONS_RUN:
        break;
    }
    if (daemon.options.detach) {
        if (program_detach_all(daemon.options.pin_path) < 0) {
            log_error("detach: %s", strerror(errno));
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }

    log_info("starting version %s", PROGRAM_VERSION);
    if (daemon.options.dns_count > 0)
        log_info("using %u configured DNS server(s)", daemon.options.dns_count);
    else
        log_info("using each device's own ULA, or its bridge's, as DNS server");
    if (install_signal_handlers() < 0) {
        log_error("install signal handlers: %s", strerror(errno));
        return EXIT_FAILURE;
    }
    if (program_open(
            &daemon.program,
            daemon.options.object_path,
            daemon.options.pin_path,
            daemon.options.verbose,
            log_event,
            NULL
        ) < 0)
        return EXIT_FAILURE;
    status = run(&daemon);
    log_counters(&daemon.program);
    log_info("stopping; the pinned program keeps sanitizing");
    program_close(&daemon.program);
    return status;
}

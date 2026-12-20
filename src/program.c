#include "program.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "log.h"

#define PROGRAM_NAME "l2dns6rw_ingress"
#define EGRESS_PROGRAM_NAME "l2dns6rw_egress"
#define LINK_PREFIX "link-"     /* pinned ingress link of a device */
#define EGRESS_PREFIX "egress-" /* pinned egress link of a bridge */
#define PIN_NAME_SIZE (sizeof(EGRESS_PREFIX) + IF_NAMESIZE)

/* The pinned links, by pin name prefix, and what releasing one does. */
static const struct {
    const char *prefix;
    const char *released; /* followed by the device name in the log */
} link_kinds[] = {
    {LINK_PREFIX, "detached from"},
    {EGRESS_PREFIX, "stopped learning RA flags on"},
};

/* The daemon's handles on the links it attached, by pin name. */
static struct {
    char name[PIN_NAME_SIZE];
    struct bpf_link *link;
} attached[L2DNS6RW_MAX_DEVICES];

static int handle_event(void *context, void *data, size_t size)
{
    const struct program *program = context;

    if (size >= sizeof(struct l2dns6rw_event))
        program->on_event(data, program->context);
    return 0;
}

static int map_fd(const struct program *program, const char *name)
{
    return bpf_object__find_map_fd_by_name(program->object, name);
}

/* Removes the pinned maps, so the next load creates them with this object's layout. */
static void unpin_maps(const char *pin_path)
{
    static const char *const names[] = {"dns", "ra_flags", "learned_flags", "settings", "counters", "events"};
    char path[PATH_MAX];

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s", pin_path, names[i]);
        unlink(path);
    }
}

static struct bpf_object *load(const char *object_path, const char *pin_path)
{
    LIBBPF_OPTS(bpf_object_open_opts, options, .pin_root_path = pin_path);
    struct bpf_object *object = bpf_object__open_file(object_path, &options);

    if (object == NULL) {
        log_error("open %s: %s", object_path, strerror(errno));
        return NULL;
    }
    if (bpf_object__load(object) == 0)
        return object;
    bpf_object__close(object);
    return NULL;
}

int program_open(
    struct program *program,
    const char *object_path,
    const char *pin_path,
    bool verbose,
    program_event_fn on_event,
    void *context
)
{
    const struct l2dns6rw_settings settings = {.verbose = verbose};
    const __u32 key = 0;

    memset(program, 0, sizeof(*program));
    program->pin_path = pin_path;
    if (mkdir(pin_path, 0700) < 0 && errno != EEXIST) {
        log_error("create %s: %s", pin_path, strerror(errno));
        return -1;
    }
    program->object = load(object_path, pin_path);
    if (program->object == NULL) {
        /* Maps pinned by an older version can have another layout. */
        log_info("could not reuse the pinned maps; recreating them");
        unpin_maps(pin_path);
        program->object = load(object_path, pin_path);
    }
    if (program->object == NULL) {
        log_error("load %s: %s", object_path, strerror(errno));
        return -1;
    }
    program->dns_fd = map_fd(program, "dns");
    program->ra_flags_fd = map_fd(program, "ra_flags");
    program->learned_fd = map_fd(program, "learned_flags");
    program->counters_fd = map_fd(program, "counters");
    if (bpf_map_update_elem(map_fd(program, "settings"), &key, &settings, BPF_ANY) < 0) {
        log_error("write settings: %s", strerror(errno));
        return -1;
    }
    program->on_event = on_event;
    program->context = context;
    program->events = ring_buffer__new(map_fd(program, "events"), handle_event, program, NULL);
    if (program->events == NULL) {
        log_error("open event buffer: %s", strerror(errno));
        return -1;
    }
    return 0;
}

/* The slot holding the link pinned as name, else a free one; -1 when all are taken. */
static int link_slot(const char *name)
{
    int free_slot = -1;

    for (int i = 0; i < L2DNS6RW_MAX_DEVICES; i++) {
        if (attached[i].link != NULL && strcmp(attached[i].name, name) == 0)
            return i;
        if (attached[i].link == NULL && free_slot < 0)
            free_slot = i;
    }
    return free_slot;
}

/* True when link is a tcx attachment of the given type on ifindex. */
static bool link_attached_to(const struct bpf_link *link, unsigned int ifindex, enum bpf_attach_type type)
{
    struct bpf_link_info info;
    __u32 length = sizeof(info);

    memset(&info, 0, sizeof(info));
    return bpf_link_get_info_by_fd(bpf_link__fd(link), &info, &length) == 0 &&
        info.type == BPF_LINK_TYPE_TCX && info.tcx.ifindex == ifindex && info.tcx.attach_type == type;
}

/* Attaches program_name to device at tcx, pinned as prefix + device. */
static int attach(
    struct program *program,
    const char *program_name,
    const char *prefix,
    const char *device,
    unsigned int ifindex
)
{
    struct bpf_program *bpf_program = bpf_object__find_program_by_name(program->object, program_name);
    char name[PIN_NAME_SIZE], path[PATH_MAX];
    enum bpf_attach_type type;
    struct bpf_link *link;
    int slot;

    snprintf(name, sizeof(name), "%s%s", prefix, device);
    slot = link_slot(name);
    if (bpf_program == NULL || slot < 0) {
        log_error("cannot attach to %s: %s", device, bpf_program == NULL ? "no program" : "too many devices");
        return -1;
    }
    type = bpf_program__expected_attach_type(bpf_program);
    snprintf(path, sizeof(path), "%s/%s", program->pin_path, name);
    bpf_link__destroy(attached[slot].link);
    attached[slot].link = NULL;
    snprintf(attached[slot].name, sizeof(attached[slot].name), "%s", name);

    /* A link pinned by an earlier run keeps working while it is replaced. */
    link = access(path, F_OK) == 0 ? bpf_link__open(path) : NULL;
    if (link != NULL) {
        if (link_attached_to(link, ifindex, type) && bpf_link__update_program(link, bpf_program) == 0) {
            attached[slot].link = link;
            return 0;
        }
        /* The device was recreated or the link is unusable: start over. */
        bpf_link__unpin(link);
        bpf_link__destroy(link);
    }
    unlink(path);
    link = bpf_program__attach_tcx(bpf_program, (int)ifindex, NULL);
    if (link == NULL) {
        log_error("attach to %s: %s", device, strerror(errno));
        return -1;
    }
    if (bpf_link__pin(link, path) < 0) {
        log_error("pin %s: %s", path, strerror(errno));
        bpf_link__destroy(link);
        return -1;
    }
    attached[slot].link = link;
    return 0;
}

int program_attach(struct program *program, const char *device, unsigned int ifindex)
{
    return attach(program, PROGRAM_NAME, LINK_PREFIX, device, ifindex);
}

int program_attach_egress(struct program *program, const char *bridge, unsigned int ifindex)
{
    return attach(program, EGRESS_PROGRAM_NAME, EGRESS_PREFIX, bridge, ifindex);
}

static bool listed(const char *name, const char *const *devices, unsigned int count)
{
    for (unsigned int i = 0; i < count; i++) {
        if (strcmp(name, devices[i]) == 0)
            return true;
    }
    return false;
}

/* The link_kinds index of the link pinned as name, else -1; *device is the name after the prefix. */
static int link_kind(const char *name, const char **device)
{
    for (int i = 0; i < (int)(sizeof(link_kinds) / sizeof(link_kinds[0])); i++) {
        const size_t length = strlen(link_kinds[i].prefix);

        if (strncmp(name, link_kinds[i].prefix, length) == 0) {
            *device = name + length;
            return i;
        }
    }
    return -1;
}

/* Unpins and closes the link pinned at path, which detaches it once unused. */
static void release_link(const char *path)
{
    struct bpf_link *link = bpf_link__open(path);

    if (link != NULL) {
        bpf_link__unpin(link);
        bpf_link__destroy(link);
    } else {
        unlink(path);
    }
}

void program_release_others(
    const struct program *program,
    const char *const *devices,
    unsigned int device_count,
    const char *const *bridges,
    unsigned int bridge_count
)
{
    DIR *directory = opendir(program->pin_path);
    struct dirent *entry;
    char path[PATH_MAX];

    if (directory == NULL)
        return;
    while ((entry = readdir(directory)) != NULL) {
        const char *device;
        const int kind = link_kind(entry->d_name, &device);

        if (kind < 0 || (kind == 0 ? listed(device, devices, device_count) : listed(device, bridges, bridge_count)))
            continue;
        log_info("%s %s, which is no longer configured", link_kinds[kind].released, device);
        snprintf(path, sizeof(path), "%s/%s", program->pin_path, entry->d_name);
        release_link(path);
    }
    closedir(directory);
}

int program_set_dns(
    const struct program *program,
    unsigned int ifindex,
    const struct in6_addr *servers,
    unsigned int count
)
{
    struct l2dns6rw_dns value;
    const __u32 key = ifindex;

    if (count == 0 || count > L2DNS6RW_MAX_DNS_SERVERS)
        return -1;
    memset(&value, 0, sizeof(value));
    value.count = count;
    for (unsigned int i = 0; i < count; i++)
        memcpy(value.servers[i], &servers[i], sizeof(value.servers[i]));
    return bpf_map_update_elem(program->dns_fd, &key, &value, BPF_ANY);
}

bool program_has_dns(const struct program *program, unsigned int ifindex)
{
    struct l2dns6rw_dns value;
    const __u32 key = ifindex;

    return bpf_map_lookup_elem(program->dns_fd, &key, &value) == 0;
}

/* Removes the entries of an ifindex-keyed map whose key is not in ifindexes[]. */
static void prune(int map, const unsigned int *ifindexes, unsigned int count)
{
    __u32 key, next, stale[L2DNS6RW_MAX_DEVICES];
    unsigned int stale_count = 0;
    __u32 *previous = NULL;

    while (bpf_map_get_next_key(map, previous, &next) == 0) {
        bool keep = false;

        for (unsigned int i = 0; i < count; i++)
            keep = keep || ifindexes[i] == next;
        if (!keep && stale_count < L2DNS6RW_MAX_DEVICES)
            stale[stale_count++] = next;
        key = next;
        previous = &key;
    }
    for (unsigned int i = 0; i < stale_count; i++)
        bpf_map_delete_elem(map, &stale[i]);
}

void program_prune_dns(const struct program *program, const unsigned int *ifindexes, unsigned int count)
{
    prune(program->dns_fd, ifindexes, count);
}

int program_set_ra_flags(const struct program *program, unsigned int ifindex, const struct l2dns6rw_ra_flags *flags)
{
    const __u32 key = ifindex;

    return bpf_map_update_elem(program->ra_flags_fd, &key, flags, BPF_ANY);
}

void program_prune_ra_flags(const struct program *program, const unsigned int *ifindexes, unsigned int count)
{
    prune(program->ra_flags_fd, ifindexes, count);
}

void program_prune_learned(const struct program *program, const unsigned int *ifindexes, unsigned int count)
{
    prune(program->learned_fd, ifindexes, count);
}

int program_events_fd(const struct program *program)
{
    return ring_buffer__epoll_fd(program->events);
}

void program_consume_events(const struct program *program)
{
    ring_buffer__consume(program->events);
}

unsigned long long program_counter(const struct program *program, unsigned int counter)
{
    const int cpus = libbpf_num_possible_cpus();
    unsigned long long total = 0;
    __u64 *values;

    if (cpus <= 0)
        return 0;
    values = calloc((size_t)cpus, sizeof(*values));
    if (values != NULL && bpf_map_lookup_elem(program->counters_fd, &counter, values) == 0) {
        for (int cpu = 0; cpu < cpus; cpu++)
            total += values[cpu];
    }
    free(values);
    return total;
}

void program_close(struct program *program)
{
    for (int i = 0; i < L2DNS6RW_MAX_DEVICES; i++) {
        /* Closing a pinned link's handle leaves it attached. */
        bpf_link__destroy(attached[i].link);
        attached[i].link = NULL;
    }
    ring_buffer__free(program->events);
    bpf_object__close(program->object);
    memset(program, 0, sizeof(*program));
}

int program_detach_all(const char *pin_path)
{
    DIR *directory = opendir(pin_path);
    struct dirent *entry;
    char path[PATH_MAX];

    if (directory == NULL)
        return errno == ENOENT ? 0 : -1;
    while ((entry = readdir(directory)) != NULL) {
        const char *device;
        int kind;

        if (entry->d_name[0] == '.')
            continue;
        snprintf(path, sizeof(path), "%s/%s", pin_path, entry->d_name);
        kind = link_kind(entry->d_name, &device);
        if (kind < 0) {
            unlink(path);
            continue;
        }
        release_link(path);
        log_info("%s %s", link_kinds[kind].released, device);
    }
    closedir(directory);
    return rmdir(pin_path) < 0 && errno != ENOENT ? -1 : 0;
}

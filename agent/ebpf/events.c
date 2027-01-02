// Fixed-width kernel helper ABI (include/uapi/linux/bpf.h). No kernel headers,
// internal structure reads, GPL-only helpers or application buffers are used.
#define SEC(name) __attribute__((section(name), used))
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

static void *(*lookup)(void *, const void *) = (void *)1;
static long (*update)(void *, const void *, const void *, u64) = (void *)2;
static long (*remove_key)(void *, const void *) = (void *)3;
static u64 (*current_ids)(void) = (void *)14;
static long (*current_comm)(void *, u32) = (void *)16;
static u64 (*current_cgroup)(void) = (void *)80;
static u64 (*boot_ns)(void) = (void *)125;
static long (*output)(void *, const void *, u64, u64) = (void *)130;

enum { ARRAY = 2, LRU_HASH = 9, RINGBUF = 27, MMAPABLE = 1 << 10 };
struct map_def { u32 type, key_size, value_size, capacity, flags; };
struct map_def SEC("maps") EVENTS = { RINGBUF, 0, 0, 1 << 22, 0 };
struct map_def SEC("maps") CREATORS = { LRU_HASH, 4, 4, 65536, 0 };
// Mapped by the sensor, which cannot make map syscalls after dropping capabilities.
struct map_def SEC("maps") LOST = { ARRAY, 4, 8, 1, MMAPABLE };

enum { EXEC = 1, EXIT = 2, CONNECT = 3, ESTABLISHED = 4, CLOSED = 5 };
struct event {
    u64 boot_ns, cgroup, attempt_ns;
    u32 pid, creator;
    u8 comm[16];
    u32 src[4], dst[4];
    u16 sport, dport, family, kind;
};
_Static_assert(sizeof(struct event) == 88, "record ABI mismatch");

// Unsettled attempts by kernel socket address, which no record contains.
struct map_def SEC("maps") PENDING = { LRU_HASH, 8, sizeof(struct event), 16384, 0 };

static __attribute__((always_inline)) int submit(struct event *e) {
    if (output(&EVENTS, e, sizeof(*e), 0)) {
        u32 index = 0;
        u64 *count = lookup(&LOST, &index);
        if (count)
            __sync_fetch_and_add(count, 1);
    }
    return 0;
}

static __attribute__((always_inline)) int emit(struct event *e) {
    // Always use the leader key, including connections initiated by a thread.
    u32 *creator = lookup(&CREATORS, &e->pid);
    if (creator)
        e->creator = *creator;
    e->boot_ns = boot_ns();
    e->cgroup = current_cgroup();
    if (e->kind == CONNECT)
        e->attempt_ns = e->boot_ns;
    current_comm(e->comm, sizeof(e->comm));
    return submit(e);
}

// sched_process_fork also fires for new threads. Retain the creating TGID,
// but expose it only after the child is observed as a process leader.
static __attribute__((always_inline)) int track(u32 child) {
    u32 creator = current_ids() >> 32;
    update(&CREATORS, &child, &creator, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int on_fork(u32 *ctx) { return track(ctx[11]); }

// Kernels with __string instead of fixed-size comm fields have a shorter header.
SEC("tracepoint/sched/sched_process_fork_short")
int on_fork_short(u32 *ctx) { return track(ctx[5]); }

SEC("tracepoint/sched/sched_process_exec")
int on_exec(void *ctx) {
    struct event e = { .kind = EXEC, .pid = current_ids() >> 32 };
    return emit(&e);
}

SEC("tracepoint/sched/sched_process_exit")
int on_exit(void *ctx) {
    u64 ids = current_ids();
    u32 tid = ids;
    if (tid == ids >> 32) {
        struct event e = { .kind = EXIT, .pid = tid };
        emit(&e);
    }
    remove_key(&CREATORS, &tid);
    return 0;
}

// Startup checks all accessed fields against tracefs before selecting this ABI.
struct state {
    u64 header, socket;
    u32 oldstate, newstate;
    u16 sport, dport, family, protocol;
    u32 src, dst, src6[4], dst6[4];
};

// Later transitions can run in softirq context on top of an unrelated task, so the
// outcome repeats the identity saved with the attempt and never reads the current one.
static __attribute__((always_inline)) int settle(u64 socket, u16 sport, u16 kind) {
    struct event *attempt = lookup(&PENDING, &socket);
    if (!attempt)
        return 0;
    struct event e = *attempt;
    remove_key(&PENDING, &socket);
    e.boot_ns = boot_ns();
    e.kind = kind;
    // Usually assigned after SYN_SENT, and already released by some closes.
    if (sport)
        e.sport = sport;
    return submit(&e);
}

SEC("tracepoint/sock/inet_sock_set_state")
int on_state(struct state *ctx) {
    if (ctx->protocol != 6)
        return 0;
    u64 socket = ctx->socket;
    if (ctx->newstate == 1)
        return settle(socket, ctx->sport, ESTABLISHED);
    if (ctx->newstate == 7)
        return settle(socket, ctx->sport, CLOSED);
    // SYN_SENT runs in the initiating task.
    if (ctx->newstate != 2)
        return 0;
    struct event e = { .kind = CONNECT, .pid = current_ids() >> 32,
                       .family = ctx->family, .sport = ctx->sport, .dport = ctx->dport };
    if (e.family == 2) {
        e.src[0] = ctx->src;
        e.dst[0] = ctx->dst;
    } else if (e.family == 10) {
        __builtin_memcpy(e.src, ctx->src6, 16);
        __builtin_memcpy(e.dst, ctx->dst6, 16);
    } else {
        return 0;
    }
    emit(&e);
    update(&PENDING, &socket, &e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "MIT-NC";

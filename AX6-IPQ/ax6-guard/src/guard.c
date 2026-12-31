// SPDX-License-Identifier: GPL-2.0-only
// Local, single-shot AX6 metadata guard. No service, shell, parser or file content reads.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__aarch64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define LOCAL_ARCH AUDIT_ARCH_AARCH64
#elif defined(__x86_64__) && !defined(__ILP32__)
#define LOCAL_ARCH AUDIT_ARCH_X86_64
#else
#error Unsupported architecture
#endif

#define META_FLAGS (O_CLOEXEC | O_PATH | O_NOFOLLOW)
#define LEN(a) (sizeof(a)/sizeof((a)[0]))
#define LOAD(field) BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, field))
#define EQ(n, yes, no) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, (n), (yes), (no))
#define RET(v) BPF_STMT(BPF_RET|BPF_K, (v))
#define ALLOW(n) EQ(SYS_##n, 0, 1), RET(SECCOMP_RET_ALLOW)
#define DENY RET(SECCOMP_RET_ERRNO | EPERM)

static int confine(void)
{
    // openat flags and write fd are kernel ints on the supported little-endian ABIs.
    static struct sock_filter code[] = {
        LOAD(arch), EQ(LOCAL_ARCH, 1, 0), RET(SECCOMP_RET_KILL_PROCESS),
        LOAD(nr), ALLOW(exit_group), ALLOW(exit), ALLOW(rt_sigreturn),
        ALLOW(close), ALLOW(fstat),
#ifdef SYS_newfstatat
        ALLOW(newfstatat),
#endif
        EQ(SYS_openat, 0, 4), LOAD(args[2]), EQ(META_FLAGS, 0, 1),
        RET(SECCOMP_RET_ALLOW), DENY,
        EQ(SYS_write, 0, 3), LOAD(args[0]), EQ(STDOUT_FILENO, 0, 1),
        RET(SECCOMP_RET_ALLOW), DENY
    };
    struct sock_fprog prog = { .len = LEN(code), .filter = code };
    return prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) ||
           prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
           prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0);
}

enum policy { SECRET, CONFIG, PUBLIC, PUBLIC_NONEMPTY, DIRECTORY };
enum state { OK, ABSENT, EXPOSED, UNSAFE, UNKNOWN };
struct target { const char *key, *path; enum policy policy; };
enum { CONFIG_INDEX, ROOT_INDEX, STATE_INDEX, REVIEW_INDEX, KEY_INDEX, CHANNEL_INDEX, PASSWORD_INDEX };
static const struct target rules[] = {
    [CONFIG_INDEX] = {"openclash", "etc/config/openclash", CONFIG},
    [ROOT_INDEX] = {"storage", "etc/ax6-openclash-transaction", DIRECTORY},
    [STATE_INDEX] = {"journal", "etc/ax6-openclash-transaction/state", CONFIG},
    [REVIEW_INDEX] = {"review", "etc/ax6-openclash-transaction/review", DIRECTORY},
    [KEY_INDEX] = {"publisher", "rom/etc/ax6-openclash-update.pub", PUBLIC_NONEMPTY},
    [CHANNEL_INDEX] = {"channel", "rom/etc/ax6-openclash-channel", PUBLIC_NONEMPTY},
    [PASSWORD_INDEX] = {"password_db", "etc/shadow", SECRET},
    {"wireless", "etc/config/wireless", SECRET},
    {"zerotier", "etc/config/zerotier", SECRET},
    {"ssh_ed25519", "etc/dropbear/dropbear_ed25519_host_key", SECRET},
    {"ssh_rsa", "etc/dropbear/dropbear_rsa_host_key", SECRET},
    {"ssh_ecdsa", "etc/dropbear/dropbear_ecdsa_host_key", SECRET},
    {"ssh_allowlist", "etc/dropbear/authorized_keys", PUBLIC},
    {"https_key", "etc/uhttpd.key", SECRET}
};

/* Extra local-only checks. Keep the exported v1 report vocabulary stable. */
static const struct target local_only[] = {
    {"shadow_backup", "etc/shadow-", SECRET},
    {"zerotier_identity", "etc/zerotier/identity.secret", SECRET},
    {"zerotier_token", "etc/zerotier/authtoken.secret", SECRET},
    {"legacy_dss", "etc/dropbear/dropbear_dss_host_key", SECRET}
};

static enum state inspect(const struct target *t)
{
    char name[96];
    const char *p = t->path;
    struct stat st;
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/", META_FLAGS, 0);
    if (fd < 0) return UNKNOWN;
    for (;;) {
        if (fstat(fd, &st)) { close(fd); return UNKNOWN; }
        if (!S_ISDIR(st.st_mode) || st.st_uid || st.st_gid || (st.st_mode & 07022)) {
            close(fd); return UNSAFE;
        }
        const char *slash = strchr(p, '/');
        size_t n = slash ? (size_t)(slash-p) : strlen(p);
        if (!n || n >= sizeof(name)) { close(fd); return UNKNOWN; }
        memcpy(name, p, n);
        name[n] = 0;
        int next = (int)syscall(SYS_openat, fd, name, META_FLAGS, 0);
        int saved = errno;
        close(fd);
        if (next < 0) return saved == ENOENT ? ABSENT : UNKNOWN;
        fd = next;
        if (!slash) break;
        p = slash+1;
    }
    int rc = fstat(fd, &st);
    close(fd);
    if (rc) return UNKNOWN;
    mode_t mode = st.st_mode & 07777;
    if (st.st_uid || st.st_gid || (mode & 07000)) return UNSAFE;
    if (t->policy == DIRECTORY)
        return !S_ISDIR(st.st_mode) ? UNSAFE : ((mode & 0077) ? EXPOSED : (mode == 0700 ? OK : UNSAFE));
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || (mode & 0111)) return UNSAFE;
    if (t->policy == PUBLIC || t->policy == PUBLIC_NONEMPTY) {
        if ((mode & 0022) || !(mode & 0400)) return UNSAFE;
        return t->policy == PUBLIC_NONEMPTY && !st.st_size ? UNSAFE : OK;
    }
    if (mode & 0077) return EXPOSED;
    if (!(mode & 0400) || !st.st_size) return UNSAFE;
    return t->policy == CONFIG && mode != 0600 ? UNSAFE : OK;
}

static void append(char *buf, size_t *len, const char *s)
{
    size_t n = strlen(s);
    if (n > 768 - *len) _exit(70);
    memcpy(buf+*len, s, n);
    *len += n;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "report") && strcmp(argv[1], "admit") &&
                      strcmp(argv[1], "secrets"))) return 64;
    if (getuid() || geteuid()) return 77;
    int gate = !strcmp(argv[1], "admit");
    int strict = !strcmp(argv[1], "secrets");
    if (clearenv() || syscall(SYS_close_range, 3U, ~0U, 0U)) return 70;
    close(0);
    close(2);
    if (confine()) return 70;
    enum state result[LEN(rules)];
    size_t count = gate ? CHANNEL_INDEX + 1 : LEN(rules);
    for (size_t i=0; i<count; ++i) result[i] = inspect(&rules[i]);
    /* Fail closed for the credential lifecycle. During recovery the OpenClash
     * conffile itself can be absent mid-install; when present, it must satisfy
     * strict 0600 root:root ownership (RT-GD-02). No dependency on journal. */
    if (strict) {
        if (result[CONFIG_INDEX] != OK && result[CONFIG_INDEX] != ABSENT) _exit(77);
        if (result[PASSWORD_INDEX] != OK) _exit(77);
        for (size_t i=PASSWORD_INDEX+1; i<LEN(rules); ++i)
            if (result[i] != OK && result[i] != ABSENT) _exit(77);
        for (size_t i=0; i<LEN(local_only); ++i) {
            enum state s = inspect(&local_only[i]);
            if (s != OK && s != ABSENT) _exit(77);
        }
        _exit(0);
    }
    if (gate) {
        _exit(result[CONFIG_INDEX] == OK &&
              (result[ROOT_INDEX] == ABSENT || result[ROOT_INDEX] == OK) &&
              result[STATE_INDEX] == ABSENT && result[REVIEW_INDEX] == ABSENT &&
              result[KEY_INDEX] == OK &&
              (result[CHANNEL_INDEX] == OK || result[CHANNEL_INDEX] == ABSENT) ? 0 : 77);
    }
    static const char *const word[] = {"ok","absent","exposed","unsafe","unknown"};
    char out[768];
    size_t len = 0;
    append(out, &len, "{\"schema\":\"ax6-guard-1\"");
    for (size_t i=0; i<count; ++i) {
        append(out, &len, ",\"");
        append(out, &len, rules[i].key);
        append(out, &len, "\":\"");
        append(out, &len, word[result[i]]);
        append(out, &len, "\"");
    }
    append(out, &len, "}\n");
    _exit(write(1, out, len) == (ssize_t)len ? 0 : 74);
}

// SPDX-License-Identifier: GPL-2.0-only
// This executable MUST NOT be setuid. procd drops identity before either
// daemon entry. Only the bounded, non-daemon subcommands can drop from UID 0.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CORE "/etc/openclash/core/clash_meta"
#define BASE "/tmp/ax6-openclash"
#define CORE_SHA "9cb3180fe12147a5d70b46c40686f692cc8e9a4d88848c8da2dcbaf5908a7eb8"
#define PROXY 51951
#define RESOLVER 51952
extern char **environ;

// Lower bound from the pinned core build (2026-10-12 03:44:14 UTC) and upper
// sanity ceiling (2100-01-01 00:00:00 UTC) against NTP rollback/future spoofing.
// Older wall dates can panic in xhttp package init, even for -v or -t.
// Not a trusted time source. Never set system time from this process.
#define CORE_BUILD_EPOCH 1791776654LL
#define CORE_MAX_SANE_EPOCH 4102444800LL
static int core_clock_ok(void)
{
    struct timespec actual;
    return clock_gettime(CLOCK_REALTIME, &actual) == 0 &&
        actual.tv_sec >= CORE_BUILD_EPOCH &&
        actual.tv_sec <= CORE_MAX_SANE_EPOCH;
}

static int match_id(unsigned expected)
{
    uid_t r, e, s;
    gid_t gr, ge, gs, extra[2];
    struct __user_cap_header_struct header = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct caps[2] = {0};
    if (getresuid(&r, &e, &s) || getresgid(&gr, &ge, &gs)) return 0;
    if (r != expected || e != expected || s != expected ||
        gr != expected || ge != expected || gs != expected) return 0;
    // The target's initgroups() can return both the primary GID and
    // its explicit /etc/group membership. No other GID is admitted.
    int n = getgroups(2, extra);
    if (n < 0 || n > 2) return 0;
    for (int i = 0; i < n; i++) if (extra[i] != expected) return 0;
    if (syscall(SYS_capget, &header, caps)) return 0;
    for (int i = 0; i < 2; i++)
        if (caps[i].effective || caps[i].permitted || caps[i].inheritable) return 0;
    return 1;
}

static int secure(const char *path, mode_t mode, unsigned uid, unsigned gid)
{
    struct stat s;
    return !lstat(path, &s) && s.st_uid == uid && s.st_gid == gid &&
        s.st_mode == mode && (S_ISDIR(s.st_mode) || s.st_nlink == 1);
}

static int descriptor_ok(int fd)
{
    struct stat s;
    return fd >= 3 && !fstat(fd, &s) && S_ISREG(s.st_mode) &&
        s.st_nlink == 1 && s.st_uid == 0 && s.st_gid == 0 &&
        ((s.st_mode & 07777) == 0755 || (s.st_mode & 07777) == 0555);
}

// Hash the open file, never an alias. Child runs with exactly the same
// unprivileged credentials as the verified core. The firmware pins BusyBox.
static int pinned(int fd)
{
    int out[2], status;
    char buf[96];
    size_t used = 0;
    if (pipe2(out, O_CLOEXEC)) return 0;
    pid_t p = fork();
    if (p < 0) return 0;
    if (p == 0) {
        if (fd == 0) {
            if (fcntl(0, F_SETFD, 0) < 0) _exit(125);
        } else if (dup2(fd, 0) < 0) {
            _exit(125);
        }
        /* P2-2: if fd 0 and fd 1 were both closed at entry, pipe2(O_CLOEXEC) may
         * assign out[1]==1; POSIX dup2(1,1) is a no-op leaving FD_CLOEXEC set. */
        if (out[1] == 1) {
            if (fcntl(1, F_SETFD, 0) < 0) _exit(125);
        } else if (dup2(out[1], 1) < 0) {
            _exit(125);
        }
        execl("/bin/busybox", "busybox", "sha256sum", (char *)NULL);
        _exit(126);
    }
    close(out[1]);
    while (used < sizeof(buf)) {
        ssize_t n = read(out[0], buf + used, sizeof(buf) - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        used += (size_t)n;
    }
    close(out[0]);
    while (waitpid(p, &status, 0) < 0) if (errno != EINTR) return 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
        used == sizeof(CORE_SHA "  -\n") - 1 &&
        !memcmp(buf, CORE_SHA "  -\n", used) && lseek(fd, 0, SEEK_SET) == 0;
}

static int tag_ok(const char *tag)
{
    if (!tag || strlen(tag) != 36) return 0;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (tag[i] != '-') return 0;
        } else if (!strchr("0123456789abcdef", tag[i])) return 0;
    }
    return 1;
}

static int profile_is_p(void)
{
    struct stat s;
    char buf[512];
    int fd = open("/etc/ax6-profile.conf", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return 0;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode) || s.st_nlink != 1 ||
        s.st_uid != 0 || s.st_gid != 0 || (s.st_mode & 0022) ||
        s.st_size <= 0 || s.st_size >= (off_t)sizeof(buf)) {
        close(fd);
        return 0;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    int is_p = 0;
    char *line = buf;
    while (*line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (!strcmp(line, "AX6_PROFILE=P")) is_p = 1;
        else if (!strcmp(line, "AX6_PROFILE=Z")) is_p = 0;
        if (!nl) break;
        line = nl + 1;
    }
    return is_p;
}

int main(int argc, char **argv)
{
    int proxy = argc == 7 && !strcmp(argv[1], "proxy") &&
        !strcmp(argv[3], "-d") && !strcmp(argv[5], "-f");
    int dns = argc == 3 && !strcmp(argv[1], "dns") &&
        !strcmp(argv[2], "/usr/libexec/ax6-guard-resolver");
    int version = argc == 2 && !strcmp(argv[1], "version");
    int check = argc == 2 && !strcmp(argv[1], "check");
    if (!(proxy || dns || version || check)) return 77;
    if ((version || check) && !geteuid() &&
        (setgroups(0, NULL) || setresgid(PROXY, PROXY, PROXY) ||
            setresuid(PROXY, PROXY, PROXY))) return 77;
    if (!match_id(dns ? RESOLVER : PROXY)) return 77;
    const struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) ||
        prctl(PR_GET_NO_NEW_PRIVS, 0L, 0L, 0L, 0L) != 1) return 78;
    umask(077);
    const char *key = proxy ? "AX6_CORE_TX" : "AX6_RESOLVER_TX";
    char tx[37], kind[16];
    if (proxy || dns) {
        const char *tag = getenv(key), *mode = getenv("AX6_GUARD_MODE");
        int mode_ok = mode && (!strcmp(mode, "proxy") || !strcmp(mode, "redirect") ||
            (proxy && !strcmp(mode, "autonomous") && profile_is_p()));
        if (!tag_ok(tag) || !mode_ok) return 79;
        memcpy(tx, tag, sizeof(tx));
        strcpy(kind, mode);
    }
    if (clearenv() ||
        ((proxy || dns) && (setenv(key, tx, 1) || setenv("AX6_GUARD_MODE", kind, 1))) ||
        setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin", 1) || chdir("/")) return 80;
    // Do not pass privileged lock, config or directory descriptors into a tool.
    if (syscall(SYS_close_range, 3U, ~0U, 0U)) return 80;
    if (dns) {
        execv(argv[2], argv + 2);
        return errno == ENOENT ? 127 : 126;
    }
    if (!core_clock_ok()) return 75;
    const char *core = CORE;
    int lab = 0;
#ifdef AX6_R9_ISOLATED
    // Compile-time only. Even the original isolated fixtures must pass the pin.
    if (proxy && !strcmp(argv[6], "/etc/guard-test.yaml") &&
        ((!strcmp(argv[2], "/suite/clash_meta") && !strcmp(argv[4], "/tmp/core")) ||
         (!strcmp(argv[2], "/usr/bin/guard-test-core") && !strcmp(argv[4], "/tmp/fused-core")))) {
        core = argv[2];
        lab = 1;
    }
#endif
    if (!lab) {
        if (!secure("/etc", S_IFDIR | 0755, 0, 0) ||
            !secure("/etc/openclash", S_IFDIR | 0755, 0, 0) ||
            !secure("/etc/openclash/core", S_IFDIR | 0755, 0, 0)) return 81;
        if (proxy && (strcmp(argv[2], CORE) || strcmp(argv[4], BASE "/runtime") ||
            strcmp(argv[6], BASE "/config.yaml"))) return 81;
        if (!version && (!secure(BASE, S_IFDIR | 0750, 0, PROXY) ||
            !secure(check ? BASE "/check" : BASE "/runtime", S_IFDIR | 0700, PROXY, PROXY) ||
            !secure(check ? BASE "/check.yaml" : BASE "/config.yaml", S_IFREG | 0640, 0, PROXY))) return 81;
    }
    if (setenv("SAFE_PATHS", lab ? "/usr/share/openclash:/etc/ssl" :
        "/usr/share/openclash:/etc/ssl:/etc/openclash/GeoSite.dat:/etc/openclash/GeoIP.dat:"
        "/etc/openclash/Country.mmdb:/etc/openclash/ASN.mmdb:"
        "/etc/openclash/rule_provider:/etc/openclash/proxy_provider:" BASE, 1)) return 80;
    int fd = open(core, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd >= 0 && fd < 3) {
        int relocated = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        close(fd);
        fd = relocated;
    }
    if (!descriptor_ok(fd) || !pinned(fd) || !descriptor_ok(fd)) return 82;
    char *ver[] = {CORE, "-v", NULL};
    char *test[] = {CORE, "-t", "-d", BASE "/check", "-f", BASE "/check.yaml", NULL};
    // argv[0] preserves the legacy pidof/ps convention. No file at this
    // alias is opened. The trusted identity is the pinned FD's inode.
    if (proxy && !lab) argv[2] = "/etc/openclash/clash";
    if (!version && !lab && chdir(check ? BASE "/check" : BASE "/runtime")) return 81;
    if (!core_clock_ok()) return 75;
    fexecve(fd, version ? ver : check ? test : argv + 2, environ);
    return errno == ENOENT ? 127 : 126;
}

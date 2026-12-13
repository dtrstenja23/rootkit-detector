/*
 * M2: A = readdir (libc), B = getdents64 (jezgra), C = sirovi ext4 (debugfs).
 * A<->B hvata userland hook, B<->C kernel hook.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include "rkd.h"

struct linux_dirent64 {
    unsigned long long d_ino;
    long long          d_off;
    unsigned short     d_reclen;
    unsigned char      d_type;
    char               d_name[];
};

static const char *dir_prefix(const char *path) {
    return strcmp(path, "/") == 0 ? "" : path;
}

static int high_view(const char *path, strset_t *out) {
    DIR *d = opendir(path);
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        strset_add(out, de->d_name);
    }
    closedir(d);
    return 0;
}

static int low_view(const char *path, strset_t *out) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return -1;
    char buf[65536];
    for (;;) {
        long nread = syscall(SYS_getdents64, fd, buf, sizeof buf);
        if (nread < 0) { close(fd); return -1; }
        if (nread == 0) break;
        for (long off = 0; off < nread; ) {
            struct linux_dirent64 *e = (struct linux_dirent64 *)(buf + off);
            if (strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0)
                strset_add(out, e->d_name);
            off += e->d_reclen;
        }
    }
    close(fd);
    return 0;
}

struct rawsrc {
    char dev[PATH_MAX];
    char fstype[64];
    char relpath[PATH_MAX];  /* putanja unutar FS-a */
};

/* mountinfo kodira razmak, tab, \ i \n kao \ooo */
static void unescape_octal(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (r[0] == '\\' && r[1] >= '0' && r[1] <= '7' && r[2] >= '0' && r[2] <= '7'
                         && r[3] >= '0' && r[3] <= '7') {
            *w++ = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
            r += 4;
        } else {
            *w++ = *r++;
        }
    }
    *w = '\0';
}

static int dev_from_sysfs(unsigned maj, unsigned min, char *out, size_t outsz) {
    char p[128], line[256];
    snprintf(p, sizeof p, "/sys/dev/block/%u:%u/uevent", maj, min);
    FILE *f = fopen(p, "r");
    if (!f) return -1;
    int ok = -1;
    while (fgets(line, sizeof line, f)) {
        if (strncmp(line, "DEVNAME=", 8) == 0) {
            line[strcspn(line, "\n")] = '\0';
            snprintf(out, outsz, "/dev/%s", line + 8);
            ok = 0;
            break;
        }
    }
    fclose(f);
    return ok;
}

static int is_blockdev(const char *p, dev_t want) {
    struct stat st;
    return stat(p, &st) == 0 && S_ISBLK(st.st_mode) && st.st_rdev == want;
}

/* 0 = ext2/3/4, 1 = drugi FS, -1 = greska */
static int find_raw_source(const char *path, struct rawsrc *rs) {
    char real[PATH_MAX];
    struct stat st;
    if (!realpath(path, real) || stat(real, &st) < 0) return -1;
    unsigned maj = major(st.st_dev), min = minor(st.st_dev);

    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return -1;

    char *line = NULL;
    size_t cap = 0;
    size_t best_len = 0;
    int found = 0;
    char root[PATH_MAX], mnt[PATH_MAX], fstype[64], source[PATH_MAX];
    char b_root[PATH_MAX] = "", b_mnt[PATH_MAX] = "", b_source[PATH_MAX] = "";

    while (getline(&line, &cap, f) > 0) {
        unsigned lmaj, lmin;
        if (sscanf(line, "%*d %*d %u:%u %4095s %4095s", &lmaj, &lmin, root, mnt) != 4) continue;
        if (lmaj != maj || lmin != min) continue;
        char *sep = strstr(line, " - ");
        if (!sep || sscanf(sep + 3, "%63s %4095s", fstype, source) != 2) continue;
        unescape_octal(root);
        unescape_octal(mnt);
        unescape_octal(source);

        size_t ml = strlen(mnt);
        int is_prefix = strcmp(mnt, "/") == 0 ||
                        (strncmp(real, mnt, ml) == 0 && (real[ml] == '/' || real[ml] == '\0'));
        if (!is_prefix || (found && ml <= best_len)) continue;

        best_len = ml;
        found = 1;
        snprintf(b_root, sizeof b_root, "%s", root);
        snprintf(b_mnt, sizeof b_mnt, "%s", mnt);
        snprintf(b_source, sizeof b_source, "%s", source);
        snprintf(rs->fstype, sizeof rs->fstype, "%s", fstype);
    }
    free(line);
    fclose(f);
    if (!found) return -1;

    if (strcmp(rs->fstype, "ext2") != 0 && strcmp(rs->fstype, "ext3") != 0 &&
        strcmp(rs->fstype, "ext4") != 0)
        return 1;

    /* root je razlicit od "/" kod bind mounta */
    const char *tail = strcmp(b_mnt, "/") == 0 ? real : real + strlen(b_mnt);
    int w;
    if (strcmp(b_root, "/") == 0)
        w = snprintf(rs->relpath, sizeof rs->relpath, "%s", tail[0] ? tail : "/");
    else
        w = snprintf(rs->relpath, sizeof rs->relpath, "%s%s", b_root, tail);
    if (w < 0 || (size_t)w >= sizeof rs->relpath) return -1;

    if (dev_from_sysfs(maj, min, rs->dev, sizeof rs->dev) == 0 && is_blockdev(rs->dev, st.st_dev))
        return 0;
    if (is_blockdev(b_source, st.st_dev)) {
        snprintf(rs->dev, sizeof rs->dev, "%s", b_source);
        return 0;
    }
    return -1;
}

/* "ls -p" redak: /inode/mode/uid/gid/ime/velicina/ */
static int parse_ls_p(char *line, const char **name) {
    if (line[0] != '/') return 0;
    if (strtoul(line + 1, NULL, 10) == 0) return 0;   /* obrisan unos */
    char *p = line + 1;
    for (int i = 0; i < 4; i++) {
        p = strchr(p, '/');
        if (!p) return 0;
        p++;
    }
    char *end = strchr(p, '/');
    if (!end || end == p) return 0;
    *end = '\0';
    *name = p;
    return 1;
}

/* -2 = putanja se ne moze sigurno proslijediti debugfs-u */
static int debugfs_list(const char *dev, const char *relpath, strset_t *out) {
    if (strpbrk(relpath, "\"\\\n")) return -2;

    char req[PATH_MAX + 16];
    snprintf(req, sizeof req, "ls -p \"%s\"", relpath);

    int pfd[2];
    if (pipe(pfd) < 0) return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(pfd[1], STDOUT_FILENO);
        int nul = open("/dev/null", O_WRONLY);
        if (nul >= 0) dup2(nul, STDERR_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        char *argv[] = { (char *)"debugfs", (char *)"-c", (char *)"-R", req, (char *)dev, NULL };
        execv("/usr/sbin/debugfs", argv);
        execv("/sbin/debugfs", argv);
        execvp("debugfs", argv);
        _exit(127);
    }

    close(pfd[1]);
    FILE *f = fdopen(pfd[0], "r");
    if (!f) {
        close(pfd[0]);
        waitpid(pid, NULL, 0);
        return -1;
    }
    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, f) > 0) {
        const char *name;
        if (!parse_ls_p(line, &name)) continue;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        strset_add(out, name);
    }
    free(line);
    fclose(f);

    int status;
    if (waitpid(pid, &status, 0) < 0) return -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return -1;
    return 0;
}

/* inace tek stvorene datoteke jos nisu na disku */
static void sync_once(void) {
    static int done = 0;
    if (!done) {
        sync();
        done = 1;
    }
}

static int raw_crossview(const char *path) {
    struct rawsrc rs;
    int r = find_raw_source(path, &rs);
    if (r < 0) {
        report_finding(SEV_WARN, "view_files",
                       "izvor C: ne mogu odrediti blok-uredaj za %s (preskacem B<->C)", path);
        return 0;
    }
    if (r > 0) {
        report_finding(SEV_INFO, "view_files",
                       "izvor C preskocen: %s je na '%s' (nije ext2/3/4) - vrijedi samo A<->B",
                       path, rs.fstype);
        return 0;
    }

    strset_t raw, lo2;
    strset_init(&raw);
    strset_init(&lo2);

    int rc = debugfs_list(rs.dev, rs.relpath, &raw);
    if (rc == -2) {
        report_finding(SEV_WARN, "view_files",
                       "izvor C: putanja '%s' sadrzi znakove koje ne mogu proslijediti debugfs-u",
                       rs.relpath);
        goto out;
    }
    if (rc < 0) {
        report_finding(SEV_WARN, "view_files",
                       "izvor C: debugfs nije uspio za %s na %s "
                       "(root? paket e2fsprogs?) - preskacem B<->C", rs.relpath, rs.dev);
        goto out;
    }

    /* ponovno nakon debugfs-a, da nova datoteka ne bude lazni ALERT */
    if (low_view(path, &lo2) < 0) {
        report_finding(SEV_WARN, "view_files", "ne mogu ponovno procitati %s", path);
        goto out;
    }

    /* debugfs na gresku cesto izade s 0 i ne ispise nista */
    if (raw.n == 0 && lo2.n > 0) {
        report_finding(SEV_WARN, "view_files",
                       "izvor C: debugfs nije vratio nijedan unos za %s na %s "
                       "(root? paket e2fsprogs?) - preskacem B<->C", rs.relpath, rs.dev);
        goto out;
    }
    printf("  izvor C: %s (%s), putanja na FS-u: %s, %zu unosa\n",
           rs.dev, rs.fstype, rs.relpath, raw.n);

    int sus = 0;
    for (size_t i = 0; i < raw.n; i++) {
        if (strset_contains(&lo2, raw.items[i])) continue;
        char full[PATH_MAX];
        struct stat st;
        int w = snprintf(full, sizeof full, "%s/%s", dir_prefix(path), raw.items[i]);
        int live = w > 0 && (size_t)w < sizeof full && lstat(full, &st) == 0;
        report_finding(SEV_ALERT, "view_files",
                       "'%s' postoji na disku (sirovi ext4) ali ga jezgra (getdents64) ne vraca "
                       "=> KERNEL hook (LKM rootkit)%s",
                       full, live ? "; lstat() ga i dalje vidi" : "");
        sus++;
    }
    for (size_t i = 0; i < lo2.n; i++) {
        if (!strset_contains(&raw, lo2.items[i]))
            report_finding(SEV_INFO, "view_files",
                           "'%s/%s' vidljiv jezgri ali ne jos na disku (vjerojatno nije flushan)",
                           dir_prefix(path), lo2.items[i]);
    }
    strset_free(&raw);
    strset_free(&lo2);
    return sus;

out:
    strset_free(&raw);
    strset_free(&lo2);
    return 0;
}

int check_file_crossview(const char *path, int use_raw) {
    report_begin("view_files", use_raw
                 ? "unakrsni pogled na datoteke (readdir / getdents64 / sirovi ext4)"
                 : "unakrsni pogled na datoteke (readdir vs getdents64)");
    printf("  direktorij: %s\n", path);

    if (use_raw) sync_once();

    strset_t hi, lo;
    strset_init(&hi);
    strset_init(&lo);

    if (high_view(path, &hi) < 0 || low_view(path, &lo) < 0) {
        report_finding(SEV_WARN, "view_files", "ne mogu procitati %s (preskacem)", path);
        strset_free(&hi);
        strset_free(&lo);
        return 0;
    }

    int sus = 0;
    for (size_t i = 0; i < lo.n; i++) {
        if (!strset_contains(&hi, lo.items[i])) {
            report_finding(SEV_ALERT, "view_files",
                           "'%s/%s' vidljiv sirovim getdents64 ali skriven u readdir "
                           "=> USERLAND hook (LD_PRELOAD/libc)",
                           dir_prefix(path), lo.items[i]);
            sus++;
        }
    }
    /* obrnuto je najcesce utrka */
    for (size_t i = 0; i < hi.n; i++) {
        if (!strset_contains(&lo, hi.items[i])) {
            report_finding(SEV_WARN, "view_files",
                           "'%s/%s' u readdir ali ne u sirovom getdents64 (moguca utrka)",
                           dir_prefix(path), hi.items[i]);
        }
    }
    strset_free(&hi);
    strset_free(&lo);

    if (use_raw) sus += raw_crossview(path);

    if (sus == 0) report_clean("view_files");
    return sus;
}

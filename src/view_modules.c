/* M3: /proc/modules vs /sys/module, taint jezgre, /dev/kmsg */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <unistd.h>
#include "rkd.h"

/* include/linux/panic.h */
#define TAINT_PROPRIETARY_MODULE 0
#define TAINT_OOT_MODULE         12
#define TAINT_UNSIGNED_MODULE    13

static int read_proc_modules(strset_t *out) {
    FILE *f = fopen("/proc/modules", "r");
    if (!f) return -1;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        char name[256];
        if (sscanf(line, "%255s", name) == 1)
            strset_add(out, name);
    }
    fclose(f);
    return 0;
}

/* builtin moduli nemaju initstate */
static int sys_module_is_dynamic(const char *name) {
    char path[512];
    snprintf(path, sizeof path, "/sys/module/%s/initstate", name);
    return access(path, F_OK) == 0;
}

static int sysfs_crossview(const strset_t *procmods, strset_t *reported) {
    DIR *d = opendir("/sys/module");
    if (!d) {
        report_finding(SEV_WARN, "view_modules", "ne mogu otvoriti /sys/module");
        return 0;
    }
    int hidden = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') continue;
        if (!sys_module_is_dynamic(de->d_name)) continue;
        if (!strset_contains(procmods, de->d_name)) {
            report_finding(SEV_ALERT, "view_modules",
                           "modul '%s' je u /sys/module ali ne u /proc/modules => skriven iz lsmod",
                           de->d_name);
            strset_add(reported, de->d_name);
            hidden++;
        }
    }
    closedir(d);
    return hidden;
}

static int visible_has_taint(const strset_t *procmods, char flag) {
    for (size_t i = 0; i < procmods->n; i++) {
        char path[512], buf[64];
        snprintf(path, sizeof path, "/sys/module/%s/taint", procmods->items[i]);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        int has = fgets(buf, sizeof buf, f) && strchr(buf, flag);
        fclose(f);
        if (has) return 1;
    }
    return 0;
}

/* taint ostaje i nakon rmmod-a, zato samo WARN */
static int taint_crossview(const strset_t *procmods) {
    FILE *f = fopen("/proc/sys/kernel/tainted", "r");
    unsigned long taint = 0;
    if (!f || fscanf(f, "%lu", &taint) != 1) {
        if (f) fclose(f);
        report_finding(SEV_WARN, "view_modules", "ne mogu procitati /proc/sys/kernel/tainted");
        return 0;
    }
    fclose(f);

    static const struct { int bit; char flag; const char *what; } T[] = {
        { TAINT_OOT_MODULE,         'O', "modul izvan stabla jezgre (out-of-tree)" },
        { TAINT_UNSIGNED_MODULE,    'E', "nepotpisan modul" },
        { TAINT_PROPRIETARY_MODULE, 'P', "vlasnicki (ne-GPL) modul" },
    };
    int unexplained = 0;
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        if (!(taint & (1ul << T[i].bit))) continue;
        if (visible_has_taint(procmods, T[i].flag)) continue;
        report_finding(SEV_WARN, "view_modules",
                       "jezgra je oznacena '%c' (%s), a nijedan modul u /proc/modules nema tu oznaku "
                       "=> skriven modul ili modul uklonjen rmmod-om", T[i].flag, T[i].what);
        unexplained = 1;
    }
    return unexplained;
}

/* jezgra ovo ispise samo za prvi takav modul nakon boota */
static int kmsg_module_name(const char *msg, char *out, size_t n) {
    static const char *pats[] = {
        ": loading out-of-tree module taints kernel",
        ": module verification failed",
        ": module license '",
        NULL
    };
    for (int i = 0; pats[i]; i++) {
        const char *p = strstr(msg, pats[i]);
        if (!p) continue;
        size_t len = (size_t)(p - msg);
        if (len == 0 || len >= n || len >= 64) return 0;
        for (size_t k = 0; k < len; k++)
            if (!isalnum((unsigned char)msg[k]) && msg[k] != '_' && msg[k] != '-') return 0;
        memcpy(out, msg, len);
        out[len] = '\0';
        return 1;
    }
    return 0;
}

static int kmsg_crossview(const strset_t *procmods, strset_t *reported, int taint_unexplained,
                          int *warned) {
    int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        report_finding(SEV_WARN, "view_modules", "ne mogu citati /dev/kmsg (%s) - pokreni kao root",
                       strerror(errno));
        return 0;
    }
    strset_t names;
    strset_init(&names);
    char rec[8192];
    for (;;) {
        ssize_t n = read(fd, rec, sizeof rec - 1);
        if (n < 0) {
            if (errno == EPIPE) continue;   /* zapis prepisan dok smo citali */
            break;
        }
        if (n == 0) break;
        rec[n] = '\0';
        char *msg = strchr(rec, ';');
        if (!msg) continue;
        msg++;
        msg[strcspn(msg, "\n")] = '\0';
        char name[64];
        if (kmsg_module_name(msg, name, sizeof name)) strset_add(&names, name);
    }
    close(fd);

    int hidden = 0;
    for (size_t i = 0; i < names.n; i++) {
        const char *m = names.items[i];
        if (strset_contains(procmods, m) || strset_contains(reported, m)) continue;
        report_finding(taint_unexplained ? SEV_ALERT : SEV_WARN, "view_modules",
                       "zapisnik jezgre biljezi ucitavanje modula '%s', a nema ga u /proc/modules "
                       "=> skriven (ili uklonjen rmmod-om)%s", m,
                       taint_unexplained ? "; taint jezgre to potvrduje" : "");
        if (taint_unexplained) hidden++;
        else *warned = 1;
    }
    strset_free(&names);
    return hidden;
}

int check_hidden_modules(void) {
    report_begin("view_modules", "skriveni kernel moduli (/proc/modules vs /sys/module, taint, kmsg)");

    strset_t procmods, reported;
    strset_init(&procmods);
    strset_init(&reported);
    if (read_proc_modules(&procmods) < 0) {
        report_finding(SEV_WARN, "view_modules", "ne mogu procitati /proc/modules");
        strset_free(&procmods);
        return 0;
    }

    int warned = 0;
    int hidden = sysfs_crossview(&procmods, &reported);
    int unexplained = taint_crossview(&procmods);
    hidden += kmsg_crossview(&procmods, &reported, unexplained, &warned);

    strset_free(&procmods);
    strset_free(&reported);
    if (hidden == 0 && !unexplained && !warned) report_clean("view_modules");
    return hidden;
}

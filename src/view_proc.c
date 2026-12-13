/* M1: readdir("/proc") vs brute-force kill(pid,0) */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <signal.h>
#include <errno.h>
#include "rkd.h"

static long read_pid_max(void) {
    FILE *f = fopen("/proc/sys/kernel/pid_max", "r");
    long v = 32768;
    if (f) {
        if (fscanf(f, "%ld", &v) != 1) v = 32768;
        fclose(f);
    }
    if (v <= 0 || v > 4194304) v = 4194304;
    return v;
}

/* EPERM = postoji, ali bez ovlasti */
static int pid_alive(long pid) {
    if (kill((pid_t)pid, 0) == 0) return 1;
    return errno == EPERM;
}

static int read_visible(unsigned char *bm, long pid_max) {
    memset(bm, 0, (size_t)pid_max / 8 + 1);
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        char *end;
        long pid = strtol(de->d_name, &end, 10);
        if (*end == '\0' && pid > 0 && pid <= pid_max)
            bm[pid / 8] |= (unsigned char)(1u << (pid % 8));
    }
    closedir(d);
    return 0;
}

static int is_set(const unsigned char *bm, long pid) {
    return (bm[pid / 8] >> (pid % 8)) & 1;
}

static long pid_tgid(long pid) {
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%ld/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    long tgid = -1;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "Tgid: %ld", &tgid) == 1) break;
    fclose(f);
    return tgid;
}

static void pid_name(long pid, char *out, size_t n) {
    char path[64];
    snprintf(path, sizeof path, "/proc/%ld/comm", pid);
    FILE *f = fopen(path, "r");
    out[0] = '\0';
    if (f) {
        if (fgets(out, (int)n, f)) out[strcspn(out, "\n")] = '\0';
        fclose(f);
    }
    if (out[0] == '\0') snprintf(out, n, "?");
}

int check_proc_crossview(void) {
    report_begin("view_proc", "unakrsni pogled na procese (/proc vs brute-force kill)");

    long pid_max = read_pid_max();
    unsigned char *visible = malloc((size_t)pid_max / 8 + 1);
    if (!visible) {
        report_finding(SEV_WARN, "view_proc", "nedovoljno memorije za bitmapu");
        return 0;
    }
    if (read_visible(visible, pid_max) < 0) {
        report_finding(SEV_WARN, "view_proc", "ne mogu otvoriti /proc");
        free(visible);
        return 0;
    }

    long *cand = NULL;
    size_t ncand = 0, capcand = 0;
    for (long pid = 2; pid <= pid_max; pid++) {
        if (is_set(visible, pid) || !pid_alive(pid)) continue;
        if (ncand == capcand) {
            capcand = capcand ? capcand * 2 : 256;
            long *nc = realloc(cand, capcand * sizeof *nc);
            if (!nc) break;
            cand = nc;
        }
        cand[ncand++] = pid;
    }

    /* drugo citanje odbacuje procese nastale u medjuvremenu */
    if (read_visible(visible, pid_max) < 0) {
        report_finding(SEV_WARN, "view_proc", "ne mogu ponovno procitati /proc");
        free(cand);
        free(visible);
        return 0;
    }

    int hidden = 0, threads = 0, transient = 0;
    for (size_t i = 0; i < ncand; i++) {
        long pid = cand[i];
        if (is_set(visible, pid) || !pid_alive(pid)) {
            transient++;
            continue;
        }
        long tgid = pid_tgid(pid);
        /* /proc lista samo procese, a kill() uspijeva i za ID niti */
        if (tgid > 0 && tgid != pid) {
            threads++;
            continue;
        }
        char name[256];
        pid_name(pid, name, sizeof name);
        if (tgid < 0)
            report_finding(SEV_ALERT, "view_proc",
                           "ziv PID %ld (%s) nema ga u /proc listi, a ni /proc/%ld/status se ne moze "
                           "procitati => skriven (i lookup u /proc je hookan)", pid, name, pid);
        else
            report_finding(SEV_ALERT, "view_proc",
                           "ziv PID %ld (%s) ne pojavljuje se u /proc listi => skriven", pid, name);
        hidden++;
    }
    printf("  provjereno PID-ova: %ld, preskoceno niti: %d, prolaznih procesa: %d\n",
           pid_max - 1, threads, transient);

    free(cand);
    free(visible);
    if (hidden == 0) report_clean("view_proc");
    return hidden;
}

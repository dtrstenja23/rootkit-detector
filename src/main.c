/* Povratni kod: 0 = nema ALERT, 1 = barem jedan ALERT, 2 = kriva uporaba. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "rkd.h"

#define DEFAULT_BASELINE "rkd-baseline.txt"
#define DEFAULT_LOGDIR   "rkd-logs"
#define MAX_DIRS         64

static void usage(const char *prog) {
    printf("Uporaba:\n");
    printf("  %s baseline [datoteka] [--ext]\n", prog);
    printf("  %s scan [--integrity <datoteka>] [--dir <putanja>]... [--no-raw]\n"
           "       [--no-proc] [--no-files] [--no-modules] [--no-preload]\n"
           "       [--ext] [--ext-timeout <s>] [--logdir <dir>]\n"
           "       [--json <datoteka>] [--label <tekst>]\n", prog);
}

static const char *optval(int argc, char **argv, int *i) {
    if (*i + 1 >= argc) {
        fprintf(stderr, "[!] opcija %s trazi vrijednost\n", argv[*i]);
        return NULL;
    }
    return argv[++*i];
}

static int cmd_baseline(int argc, char **argv) {
    const char *out = DEFAULT_BASELINE;
    int ext = 0;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--ext") == 0) ext = 1;
        else if (argv[i][0] == '-') {
            fprintf(stderr, "[!] nepoznata opcija: %s\n", argv[i]);
            usage(argv[0]);
            return 2;
        } else out = argv[i];
    }
    int rc = integrity_baseline(out) == 0 ? 0 : 1;
    if (ext && ext_rkhunter_propupd() != 0) rc = 1;
    return rc;
}

static int cmd_scan(int argc, char **argv) {
    const char *integrity_file = NULL, *json_file = NULL, *logdir = DEFAULT_LOGDIR;
    const char *dirs[MAX_DIRS];
    int ndirs = 0;
    int do_proc = 1, do_files = 1, do_modules = 1, do_raw = 1, do_preload = 1, do_ext = 0;
    int ext_timeout = EXT_TIMEOUT_DEFAULT;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--integrity") == 0) {
            if (!(integrity_file = optval(argc, argv, &i))) return 2;
        } else if (strcmp(a, "--dir") == 0) {
            const char *d = optval(argc, argv, &i);
            if (!d) return 2;
            if (ndirs < MAX_DIRS) dirs[ndirs++] = d;
            else fprintf(stderr, "[!] previse --dir (max %d), preskacem %s\n", MAX_DIRS, d);
        } else if (strcmp(a, "--json") == 0) {
            if (!(json_file = optval(argc, argv, &i))) return 2;
        } else if (strcmp(a, "--logdir") == 0) {
            if (!(logdir = optval(argc, argv, &i))) return 2;
        } else if (strcmp(a, "--label") == 0) {
            const char *l = optval(argc, argv, &i);
            if (!l) return 2;
            report_set_label(l);
        } else if (strcmp(a, "--ext-timeout") == 0) {
            const char *t = optval(argc, argv, &i);
            if (!t) return 2;
            char *end;
            long v = strtol(t, &end, 10);
            if (*end || v <= 0 || v > 86400) {
                fprintf(stderr, "[!] --ext-timeout trazi broj sekundi (1-86400)\n");
                return 2;
            }
            ext_timeout = (int)v;
        } else if (strcmp(a, "--no-raw") == 0)     do_raw = 0;
        else if (strcmp(a, "--no-preload") == 0)  do_preload = 0;
        else if (strcmp(a, "--no-proc") == 0)      do_proc = 0;
        else if (strcmp(a, "--no-files") == 0)     do_files = 0;
        else if (strcmp(a, "--no-modules") == 0)   do_modules = 0;
        else if (strcmp(a, "--ext") == 0)          do_ext = 1;
        else {
            fprintf(stderr, "[!] nepoznata opcija: %s\n", a);
            usage(argv[0]);
            return 2;
        }
    }

    if (ndirs == 0) {
        static const char *def[] = { "/", "/tmp", "/var/tmp", "/etc", "/root",
                                     "/usr/bin", "/dev", "/dev/shm" };
        for (size_t i = 0; i < sizeof def / sizeof def[0]; i++) dirs[ndirs++] = def[i];
    }

    if (do_proc)
        check_proc_crossview();
    if (do_files)
        for (int i = 0; i < ndirs; i++)
            check_file_crossview(dirs[i], do_raw);
    if (do_preload)
        check_ld_preload();
    if (do_modules)
        check_hidden_modules();
    if (integrity_file)
        integrity_verify(integrity_file);
    if (do_ext)
        run_aggregator(logdir, ext_timeout);

    report_summary();
    if (json_file && report_write_json(json_file) == 0)
        printf("  JSON izvjestaj: %s\n", json_file);

    return report_alert_count() > 0 ? 1 : 0;
}

int main(int argc, char **argv) {
    printf("rkd %s - rootkit detektor (unakrsni pogled + integritet + agregator) | projekt SIS\n",
           RKD_VERSION);

    if (geteuid() != 0)
        fprintf(stderr, "[!] Savjet: pokreni kao root za potpune rezultate "
                        "(brute-force PID-ova, debugfs, citanje binarki, chkrootkit/rkhunter/unhide).\n");

    if (argc < 2) { usage(argv[0]); return 2; }
    if (strcmp(argv[1], "baseline") == 0) return cmd_baseline(argc, argv);
    if (strcmp(argv[1], "scan") == 0)     return cmd_scan(argc, argv);

    usage(argv[0]);
    return 2;
}

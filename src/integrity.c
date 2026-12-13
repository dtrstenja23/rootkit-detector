/* M4: SHA-256 binarki vs baseline; provjera ld.so.preload */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <openssl/evp.h>
#include "rkd.h"

static const char *WATCH[] = {
    "/usr/bin/ps", "/bin/ps", "/usr/bin/top", "/bin/top", "/usr/bin/pstree",
    "/usr/bin/pgrep", "/usr/bin/kill", "/bin/kill", "/usr/bin/w", "/usr/bin/who",
    "/usr/bin/lsof",
    "/usr/bin/ls", "/bin/ls", "/usr/bin/find", "/bin/find", "/usr/bin/du",
    "/usr/bin/stat", "/usr/bin/cat", "/bin/cat", "/usr/bin/grep",
    "/usr/bin/netstat", "/bin/netstat", "/usr/bin/ss", "/usr/sbin/ss", "/bin/ss",
    "/usr/sbin/ip", "/usr/bin/ip", "/usr/sbin/ifconfig",
    "/usr/bin/kmod", "/usr/sbin/lsmod", "/sbin/lsmod", "/usr/bin/lsmod",
    "/usr/sbin/insmod", "/usr/sbin/modprobe", "/usr/bin/dmesg",
    "/usr/bin/login", "/bin/login", "/usr/sbin/sshd", "/usr/bin/sudo", "/usr/bin/su",
    "/usr/bin/passwd", "/usr/bin/bash", "/bin/bash",
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    NULL
};

static int sha256_file(const char *path, char out_hex[65]) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) { fclose(f); return -1; }
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) {
        EVP_MD_CTX_free(ctx); fclose(f); return -1;
    }

    unsigned char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0)
        EVP_DigestUpdate(ctx, buf, n);

    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    EVP_DigestFinal_ex(ctx, md, &mdlen);
    EVP_MD_CTX_free(ctx);
    fclose(f);

    for (unsigned i = 0; i < mdlen; i++)
        sprintf(out_hex + 2 * i, "%02x", md[i]);
    out_hex[2 * mdlen] = '\0';
    return 0;
}

int integrity_baseline(const char *outfile) {
    report_begin("integrity", "snimanje referentnih SHA-256 otisaka (baseline)");
    FILE *out = fopen(outfile, "w");
    if (!out) {
        report_finding(SEV_WARN, "integrity", "ne mogu pisati u %s", outfile);
        return -1;
    }
    int count = 0;
    strset_t seen;
    strset_init(&seen);
    for (int i = 0; WATCH[i]; i++) {
        char real[PATH_MAX], hex[65];
        if (!realpath(WATCH[i], real)) continue;
        if (!strset_add(&seen, real)) continue;   /* merged /usr: /bin -> /usr/bin */
        if (sha256_file(WATCH[i], hex) == 0) {
            fprintf(out, "%s  %s\n", hex, WATCH[i]);
            count++;
        }
    }
    strset_free(&seen);
    fclose(out);
    printf("  snimljeno %d otisaka u %s\n", count, outfile);
    report_finding(SEV_INFO, "integrity", "baseline spreman - cuvaj ga izvan ispitnog sustava");
    return 0;
}

int integrity_verify(const char *baselinefile) {
    report_begin("integrity", "usporedba s baseline SHA-256 otiscima");
    FILE *in = fopen(baselinefile, "r");
    if (!in) {
        report_finding(SEV_WARN, "integrity",
                       "nema baseline datoteke %s - prvo pokreni 'rkd baseline'", baselinefile);
        return 0;
    }
    int changed = 0, missing = 0, ok = 0;
    char line[1024];
    while (fgets(line, sizeof line, in)) {
        char ref[65], path[900];
        if (sscanf(line, "%64s  %899[^\n]", ref, path) != 2) continue;
        char cur[65];
        if (sha256_file(path, cur) != 0) {
            report_finding(SEV_ALERT, "integrity", "binarka nedostaje ili nedostupna: %s", path);
            missing++;
            continue;
        }
        if (strcmp(ref, cur) != 0) {
            report_finding(SEV_ALERT, "integrity", "IZMIJENJENA binarka: %s", path);
            changed++;
        } else {
            ok++;
        }
    }
    fclose(in);
    printf("  nepromijenjeno: %d, izmijenjeno: %d, nedostaje: %d\n", ok, changed, missing);
    if (changed == 0 && missing == 0) report_clean("integrity");
    return changed + missing;
}

int check_ld_preload(void) {
    report_begin("ld_preload", "userland perzistencija (/etc/ld.so.preload, LD_PRELOAD)");
    int alerts = 0, any = 0;

    FILE *f = fopen("/etc/ld.so.preload", "r");
    if (f) {
        char line[1024];
        while (fgets(line, sizeof line, f)) {
            char *s = line + strspn(line, " \t");
            s[strcspn(s, "\r\n")] = '\0';
            if (!*s || *s == '#') continue;
            for (char *save = NULL, *lib = strtok_r(s, " \t:", &save); lib;
                 lib = strtok_r(NULL, " \t:", &save)) {
                report_finding(SEV_ALERT, "ld_preload",
                               "/etc/ld.so.preload ucitava '%s' u svaki proces "
                               "=> moguc userland rootkit%s", lib,
                               access(lib, F_OK) == 0 ? "" : " (datoteka se ne vidi - i sama skrivena?)");
                alerts++;
            }
        }
        fclose(f);
        if (alerts == 0) {
            report_finding(SEV_INFO, "ld_preload", "/etc/ld.so.preload postoji, ali je prazan");
            any = 1;
        }
    }

    const char *env = getenv("LD_PRELOAD");
    if (env && *env) {
        report_finding(SEV_WARN, "ld_preload",
                       "rkd sam radi pod LD_PRELOAD=%s - libc pogled (A) moze biti lazan", env);
        any = 1;
    }

    if (alerts == 0 && !any) report_clean("ld_preload");
    return alerts;
}

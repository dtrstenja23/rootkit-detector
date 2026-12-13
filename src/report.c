#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include <time.h>
#include <sys/utsname.h>
#include "rkd.h"

typedef struct {
    severity_t sev;
    char *msg;
} finding_t;

typedef struct {
    char *module, *desc, *status;
    finding_t *f;
    size_t n, cap;
    int alerts, warns, infos;
} section_t;

static section_t *g_sec = NULL;
static size_t g_nsec = 0, g_capsec = 0;
static int g_alerts = 0, g_warns = 0;
static char *g_label = NULL;

static void *xrealloc(void *p, size_t n) {
    void *r = realloc(p, n);
    if (!r) { perror("rkd"); exit(3); }
    return r;
}

static char *xstrdup(const char *s) {
    char *r = strdup(s ? s : "");
    if (!r) { perror("rkd"); exit(3); }
    return r;
}

static const char *col(const char *code) {
    static int tty = -1;
    if (tty < 0) tty = isatty(STDOUT_FILENO);
    return tty ? code : "";
}

static section_t *new_section(const char *module, const char *desc) {
    if (g_nsec == g_capsec) {
        g_capsec = g_capsec ? g_capsec * 2 : 16;
        g_sec = xrealloc(g_sec, g_capsec * sizeof *g_sec);
    }
    section_t *s = &g_sec[g_nsec++];
    memset(s, 0, sizeof *s);
    s->module = xstrdup(module);
    s->desc   = xstrdup(desc);
    s->status = xstrdup("izvrseno");
    return s;
}

static section_t *cur_section(const char *module) {
    return g_nsec ? &g_sec[g_nsec - 1] : new_section(module, "");
}

void report_begin(const char *module, const char *desc) {
    new_section(module, desc);
    printf("\n%s=== [%s] %s ===%s\n", col("\033[1m"), module, desc, col("\033[0m"));
}

void report_clean(const char *module) {
    printf("  %s[OK]%s %s: nista sumnjivo.\n", col("\033[32m"), col("\033[0m"), module);
}

void report_set_status(const char *status) {
    section_t *s = cur_section("rkd");
    free(s->status);
    s->status = xstrdup(status);
}

void report_set_label(const char *label) {
    free(g_label);
    g_label = label ? xstrdup(label) : NULL;
}

void report_finding(severity_t sev, const char *module, const char *fmt, ...) {
    char msg[4096];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    section_t *s = cur_section(module);
    const char *tag, *c;
    switch (sev) {
        case SEV_ALERT: tag = "ALERT"; c = col("\033[31m"); g_alerts++; s->alerts++; break;
        case SEV_WARN:  tag = "WARN";  c = col("\033[33m"); g_warns++;  s->warns++;  break;
        default:        tag = "INFO";  c = col("\033[36m");             s->infos++;  break;
    }
    printf("  %s[%s]%s (%s) %s\n", c, tag, col("\033[0m"), module, msg);

    if (s->n == s->cap) {
        s->cap = s->cap ? s->cap * 2 : 8;
        s->f = xrealloc(s->f, s->cap * sizeof *s->f);
    }
    s->f[s->n].sev = sev;
    s->f[s->n].msg = xstrdup(msg);
    s->n++;
}

int report_alert_count(void) { return g_alerts; }

/* view_files ima po jednu sekciju za svaki dir - zbroji ih */
typedef struct {
    const char *module, *status;
    int alerts, warns, infos;
} agg_t;

static size_t aggregate(agg_t *out, size_t max) {
    size_t n = 0;
    for (size_t i = 0; i < g_nsec; i++) {
        size_t j;
        for (j = 0; j < n; j++)
            if (strcmp(out[j].module, g_sec[i].module) == 0) break;
        if (j == n) {
            if (n == max) continue;
            out[n].module = g_sec[i].module;
            out[n].status = g_sec[i].status;
            out[n].alerts = out[n].warns = out[n].infos = 0;
            n++;
        }
        out[j].alerts += g_sec[i].alerts;
        out[j].warns  += g_sec[i].warns;
        out[j].infos  += g_sec[i].infos;
        if (strcmp(g_sec[i].status, "izvrseno") == 0) out[j].status = g_sec[i].status;
    }
    return n;
}

void report_summary(void) {
    printf("\n%s--- Sazetak ---%s\n", col("\033[1m"), col("\033[0m"));
    if (g_label) printf("  scenarij: %s\n", g_label);
    printf("  ALERT nalaza: %d\n", g_alerts);
    printf("  WARN  nalaza: %d\n\n", g_warns);

    agg_t a[64];
    size_t n = aggregate(a, 64);
    printf("  %-14s %-11s %6s %6s\n", "izvor", "status", "ALERT", "WARN");
    for (size_t i = 0; i < n; i++) {
        const char *c = a[i].alerts ? col("\033[31m")
                      : strcmp(a[i].status, "izvrseno") ? col("\033[33m") : "";
        printf("  %s%-14s %-11s %6d %6d%s\n", c, a[i].module, a[i].status,
               a[i].alerts, a[i].warns, col("\033[0m"));
    }
    putchar('\n');

    if (g_alerts == 0)
        printf("  %sNema jakih pokazatelja skrivanja na razini korisnickog prostora.%s\n",
               col("\033[32m"), col("\033[0m"));
    else
        printf("  %sPostoje pokazatelji skrivanja - potvrdi memorijskom forenzikom (Volatility).%s\n",
               col("\033[31m"), col("\033[0m"));
}

static void json_str(FILE *f, const char *s) {
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"':  fputs("\\\"", f); break;
            case '\\': fputs("\\\\", f); break;
            case '\n': fputs("\\n", f);  break;
            case '\r': fputs("\\r", f);  break;
            case '\t': fputs("\\t", f);  break;
            default:
                if (*p < 0x20) fprintf(f, "\\u%04x", *p);
                else fputc(*p, f);
        }
    }
    fputc('"', f);
}

static const char *sev_name(severity_t s) {
    return s == SEV_ALERT ? "ALERT" : s == SEV_WARN ? "WARN" : "INFO";
}

int report_write_json(const char *path) {
    FILE *f = fopen(path, "w");
    if (!f) {
        fprintf(stderr, "[!] ne mogu pisati JSON izvjestaj u %s\n", path);
        return -1;
    }

    char ts[32] = "";
    time_t now = time(NULL);
    struct tm tm;
    if (gmtime_r(&now, &tm)) strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tm);
    struct utsname u;
    if (uname(&u) != 0) memset(&u, 0, sizeof u);

    fputs("{\n  \"tool\": \"rkd\",\n  \"version\": ", f); json_str(f, RKD_VERSION);
    fputs(",\n  \"label\": ", f);
    if (g_label) json_str(f, g_label); else fputs("null", f);
    fputs(",\n  \"timestamp\": ", f); json_str(f, ts);
    fputs(",\n  \"hostname\": ", f);  json_str(f, u.nodename);
    fputs(",\n  \"kernel\": ", f);    json_str(f, u.release);
    fprintf(f, ",\n  \"summary\": {\n    \"alerts\": %d,\n    \"warns\": %d,\n    \"by_source\": [",
            g_alerts, g_warns);

    agg_t a[64];
    size_t n = aggregate(a, 64);
    for (size_t i = 0; i < n; i++) {
        fputs(i ? ",\n      {" : "\n      {", f);
        fputs("\"source\": ", f); json_str(f, a[i].module);
        fputs(", \"status\": ", f); json_str(f, a[i].status);
        fprintf(f, ", \"alerts\": %d, \"warns\": %d, \"infos\": %d}",
                a[i].alerts, a[i].warns, a[i].infos);
    }
    fputs(n ? "\n    ]\n  },\n  \"sections\": [" : "]\n  },\n  \"sections\": [", f);

    for (size_t i = 0; i < g_nsec; i++) {
        section_t *s = &g_sec[i];
        fputs(i ? ",\n    {" : "\n    {", f);
        fputs("\n      \"source\": ", f);      json_str(f, s->module);
        fputs(",\n      \"description\": ", f); json_str(f, s->desc);
        fputs(",\n      \"status\": ", f);      json_str(f, s->status);
        fprintf(f, ",\n      \"alerts\": %d, \"warns\": %d, \"infos\": %d,\n      \"findings\": [",
                s->alerts, s->warns, s->infos);
        for (size_t k = 0; k < s->n; k++) {
            fputs(k ? ",\n        {" : "\n        {", f);
            fputs("\"severity\": ", f); json_str(f, sev_name(s->f[k].sev));
            fputs(", \"message\": ", f); json_str(f, s->f[k].msg);
            fputc('}', f);
        }
        fputs(s->n ? "\n      ]\n    }" : "]\n    }", f);
    }
    fputs(g_nsec ? "\n  ]\n}\n" : "]\n}\n", f);

    int err = ferror(f);
    if (fclose(f) != 0 || err) {
        fprintf(stderr, "[!] greska pri pisanju %s\n", path);
        return -1;
    }
    return 0;
}

void strset_init(strset_t *s) { s->items = NULL; s->n = 0; s->cap = 0; }

int strset_contains(const strset_t *s, const char *str) {
    for (size_t i = 0; i < s->n; i++)
        if (strcmp(s->items[i], str) == 0) return 1;
    return 0;
}

int strset_add(strset_t *s, const char *str) {
    if (strset_contains(s, str)) return 0;
    if (s->n == s->cap) {
        size_t ncap = s->cap ? s->cap * 2 : 16;
        char **ni = realloc(s->items, ncap * sizeof(char *));
        if (!ni) return 0;
        s->items = ni;
        s->cap = ncap;
    }
    s->items[s->n] = strdup(str);
    if (!s->items[s->n]) return 0;
    s->n++;
    return 1;
}

void strset_free(strset_t *s) {
    for (size_t i = 0; i < s->n; i++) free(s->items[i]);
    free(s->items);
    strset_init(s);
}

/*
 * Pokrece chkrootkit, rkhunter i unhide. ALERT/WARN je heuristika nad
 * izlazom; mjerodavan je sirovi log u <logdir>/<alat>.log.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include "rkd.h"

/* ne oslanja se na PATH */
static int find_tool(const char *name, char *out, size_t n) {
    static const char *dirs[] = {
        "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin", NULL
    };
    for (int i = 0; dirs[i]; i++) {
        int w = snprintf(out, n, "%s/%s", dirs[i], name);
        if (w > 0 && (size_t)w < n && access(out, X_OK) == 0) return 0;
    }
    return -1;
}

typedef struct {
    const char *module;
    char pend[2048];     /* nalaz u izgradnji (naslov + nastavci) */
    severity_t psev;
    int has;
    int skipping;
    strset_t seen;       /* unhide isti PID prijavi u vise testova */
    int count, alerts;
    int config_error;
} parse_ctx;

static void ctx_flush(parse_ctx *c) {
    if (!c->has) return;
    report_finding(c->psev, c->module, "%s", c->pend);
    c->count++;
    if (c->psev == SEV_ALERT) c->alerts++;
    c->has = 0;
}

static void ctx_start(parse_ctx *c, severity_t sev, const char *msg) {
    ctx_flush(c);
    if (!strset_add(&c->seen, msg)) {
        c->skipping = 1;
        return;
    }
    c->skipping = 0;
    snprintf(c->pend, sizeof c->pend, "%s", msg);
    c->psev = sev;
    c->has = 1;
}

/* uvuceni redak = detalj prethodnog nalaza */
static void ctx_cont(parse_ctx *c, const char *more) {
    if (!c->has || c->skipping) return;
    size_t l = strlen(c->pend);
    if (l + 4 < sizeof c->pend)
        snprintf(c->pend + l, sizeof c->pend - l, " | %s", more);
}

static const char *skip_ws(const char *s) {
    while (isspace((unsigned char)*s)) s++;
    return s;
}

static void clean_line(char *s) {
    char *r = s, *w = s;
    while (*r) {
        if (*r == '\033') {
            r++;
            if (*r == '[') {
                r++;
                while (*r && !isalpha((unsigned char)*r)) r++;
                if (*r) r++;
            }
            continue;
        }
        if (*r == '\r' || *r == '\n') { r++; continue; }
        *w++ = *r++;
    }
    *w = '\0';
    while (w > s && isspace((unsigned char)w[-1])) *--w = '\0';
}

typedef void (*parse_fn)(const char *line, parse_ctx *c);

static void parse_chkrootkit(const char *line, parse_ctx *c) {
    const char *s = skip_ws(line);
    if (!*s) { ctx_flush(c); return; }
    if (s != line && c->has) { ctx_cont(c, s); return; }

    severity_t sev = SEV_WARN;
    if ((strcasestr(s, "INFECTED") && !strcasestr(s, "not infected")) ||
        strcasestr(s, "hidden") || strcasestr(s, "LKM") ||
        (strcasestr(s, "rootkit") && strcasestr(s, "installed")))
        sev = SEV_ALERT;
    ctx_start(c, sev, s);
}

static void parse_rkhunter(const char *line, parse_ctx *c) {
    const char *s = skip_ws(line);
    if (!*s) { ctx_flush(c); return; }

    /* poznat problem Ubuntu/Mint paketa: Invalid WEB_CMD configuration option */
    if (strncasecmp(s, "Invalid ", 8) == 0 || strstr(s, "WEB_CMD")) {
        c->config_error = 1;
        ctx_start(c, SEV_WARN, s);
        return;
    }
    if (strncmp(s, "Warning: ", 9) == 0) {
        const char *m = s + 9;
        severity_t sev = SEV_WARN;
        if (strcasestr(m, "rootkit") || strcasestr(m, "LKM") ||
            strcasestr(m, "hidden process") || strcasestr(m, "properties have changed"))
            sev = SEV_ALERT;
        ctx_start(c, sev, m);
        return;
    }
    if (s != line) { ctx_cont(c, s); return; }
    ctx_start(c, SEV_INFO, s);
}

static void parse_unhide(const char *line, parse_ctx *c) {
    const char *s = skip_ws(line);
    if (!*s) { ctx_flush(c); return; }
    if (strcasestr(s, "Found HIDDEN") || strcasestr(s, "Found FAKE")) {
        ctx_start(c, SEV_ALERT, s);
        return;
    }
    if (s != line) { ctx_cont(c, s); return; }
    ctx_flush(c);
}

#define RUN_TIMEOUT (-2)
#define MAX_LINE    (1 << 20)

/* alat je u svojoj grupi procesa pa ga Ctrl+C ne bi ubio */
static volatile sig_atomic_t g_child_pgid = 0;

static void on_signal(int sig) {
    if (g_child_pgid > 0) kill(-(pid_t)g_child_pgid, SIGKILL);
    signal(sig, SIG_DFL);
    raise(sig);
}

/*
 * Vraca izlazni kod, -1 ili RUN_TIMEOUT. Na isteku se ubija cijela grupa
 * jer podprocesi drze pipe otvoren.
 */
static int run_tool(char *const argv[], const char *logpath, parse_fn fn, parse_ctx *c,
                    int timeout_sec) {
    int pfd[2];
    if (pipe(pfd) < 0) return -1;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        setpgid(0, 0);
        int nul = open("/dev/null", O_RDONLY);
        if (nul >= 0) dup2(nul, STDIN_FILENO);
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[0]);
        close(pfd[1]);
        setenv("LC_ALL", "C", 1);
        execv(argv[0], argv);
        _exit(127);
    }
    setpgid(pid, pid);   /* i iz roditelja, zbog utrke s kill(-pid) */
    close(pfd[1]);
    g_child_pgid = pid;
    void (*old_int)(int)  = signal(SIGINT, on_signal);
    void (*old_term)(int) = signal(SIGTERM, on_signal);

    FILE *log = logpath ? fopen(logpath, "w") : NULL;
    char *acc = NULL;
    size_t alen = 0, acap = 0;
    int timed_out = 0, eof = 0;
    time_t deadline = time(NULL) + (timeout_sec > 0 ? timeout_sec : EXT_TIMEOUT_DEFAULT);

    for (;;) {
        long left = (long)(deadline - time(NULL));
        if (left <= 0) {
            timed_out = 1;
            kill(-pid, SIGKILL);
            break;
        }
        struct pollfd p = { .fd = pfd[0], .events = POLLIN };
        int r = poll(&p, 1, (int)(left > 60 ? 60000 : left * 1000));
        if (r < 0 && errno != EINTR) break;
        if (r <= 0) continue;

        char buf[8192];
        ssize_t n = read(pfd[0], buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) {
            eof = 1;
            break;
        }
        if (log) fwrite(buf, 1, (size_t)n, log);

        if (alen + (size_t)n + 1 > acap) {
            size_t nc = acap ? acap * 2 : 16384;
            while (nc < alen + (size_t)n + 1) nc *= 2;
            char *na = realloc(acc, nc);
            if (!na) break;
            acc = na;
            acap = nc;
        }
        memcpy(acc + alen, buf, (size_t)n);
        alen += (size_t)n;

        size_t start = 0;
        for (size_t i = 0; i < alen; i++) {
            if (acc[i] != '\n') continue;
            acc[i] = '\0';
            clean_line(acc + start);
            fn(acc + start, c);
            start = i + 1;
        }
        memmove(acc, acc + start, alen - start);
        alen -= start;
        if (alen > MAX_LINE) alen = 0;
    }
    if (!eof && !timed_out) kill(-pid, SIGKILL);   /* inace waitpid moze visjeti */
    if (alen > 0 && !timed_out) {
        acc[alen] = '\0';
        clean_line(acc);
        fn(acc, c);
    }
    free(acc);
    close(pfd[0]);
    if (log) fclose(log);

    int st;
    pid_t w = waitpid(pid, &st, 0);
    g_child_pgid = 0;
    signal(SIGINT, old_int);
    signal(SIGTERM, old_term);
    if (w < 0) return -1;
    if (timed_out) return RUN_TIMEOUT;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

struct ext_tool {
    const char *name, *pkg, *desc;
    const char *args[8];
    parse_fn parse;
};

static const struct ext_tool TOOLS[] = {
    { "chkrootkit", "chkrootkit", "chkrootkit -q (potpisi rootkita, chkproc/lkm)",
      { "-q", NULL }, parse_chkrootkit },
    { "rkhunter", "rkhunter", "rkhunter --check (potpisi, svojstva datoteka, skriveni procesi)",
      { "--check", "--sk", "--nocolors", "--rwo", NULL }, parse_rkhunter },
    { "unhide", "unhide", "unhide sys procall (skriveni procesi)",
      { "sys", "procall", NULL }, parse_unhide },
};

static void ctx_init(parse_ctx *c, const char *module) {
    memset(c, 0, sizeof *c);
    c->module = module;
    strset_init(&c->seen);
}

static void config_hint(const char *name) {
    if (strcmp(name, "rkhunter") == 0)
        report_finding(SEV_WARN, name,
                       "rkhunter konfiguracija nije ispravna - u /etc/rkhunter.conf postavi "
                       "WEB_CMD=\"\" (poznat problem Ubuntu/Mint paketa) i ponovi");
    else
        report_finding(SEV_WARN, name, "%s: greska u konfiguraciji - vidi sirovi log", name);
    report_set_status("greska");
}

static int run_one(const struct ext_tool *t, const char *logdir, int timeout_sec) {
    report_begin(t->name, t->desc);

    char bin[PATH_MAX];
    if (find_tool(t->name, bin, sizeof bin) < 0) {
        report_finding(SEV_INFO, t->name, "%s nije instaliran (sudo apt install %s) - preskacem",
                       t->name, t->pkg);
        report_set_status("nedostupan");
        return 0;
    }

    char *argv[12];
    int k = 0;
    argv[k++] = bin;
    for (int i = 0; t->args[i] && k < 11; i++) argv[k++] = (char *)t->args[i];
    argv[k] = NULL;

    char logpath[PATH_MAX];
    const char *lp = NULL;
    if (logdir) {
        int w = snprintf(logpath, sizeof logpath, "%s/%s.log", logdir, t->name);
        if (w > 0 && (size_t)w < sizeof logpath) lp = logpath;
    }
    printf("  pokrecem %s (moze potrajati, najvise %d s)%s%s\n", bin, timeout_sec,
           lp ? " - sirovi izlaz: " : "", lp ? lp : "");

    parse_ctx c;
    ctx_init(&c, t->name);
    int st = run_tool(argv, lp, t->parse, &c, timeout_sec);
    ctx_flush(&c);
    strset_free(&c.seen);

    if (st == RUN_TIMEOUT) {
        report_finding(SEV_WARN, t->name, "%s prekinut nakon %d s (nalazi do tog trenutka su gore) "
                       "- povecaj --ext-timeout", t->name, timeout_sec);
        report_set_status("timeout");
        return c.alerts;
    }
    if (st < 0 || st == 126 || st == 127) {
        report_finding(SEV_WARN, t->name, "%s se nije mogao pokrenuti (izlazni kod %d)", t->name, st);
        report_set_status("greska");
        return c.alerts;
    }
    if (c.config_error) config_hint(t->name);
    if (c.count == 0) report_clean(t->name);
    return c.alerts;
}

int run_aggregator(const char *logdir, int timeout_sec) {
    if (timeout_sec <= 0) timeout_sec = EXT_TIMEOUT_DEFAULT;
    if (logdir && mkdir(logdir, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "[!] ne mogu stvoriti %s - sirovi izlazi alata se nece spremati\n", logdir);
        logdir = NULL;
    }
    int alerts = 0;
    for (size_t i = 0; i < sizeof TOOLS / sizeof TOOLS[0]; i++)
        alerts += run_one(&TOOLS[i], logdir, timeout_sec);
    return alerts;
}

int ext_rkhunter_propupd(void) {
    report_begin("rkhunter", "rkhunter --propupd (baseline svojstava datoteka)");
    char bin[PATH_MAX];
    if (find_tool("rkhunter", bin, sizeof bin) < 0) {
        report_finding(SEV_INFO, "rkhunter", "rkhunter nije instaliran (sudo apt install rkhunter) - preskacem");
        report_set_status("nedostupan");
        return 0;
    }
    char *argv[] = { bin, (char *)"--propupd", (char *)"--nocolors", NULL };
    printf("  pokrecem %s --propupd\n", bin);

    parse_ctx c;
    ctx_init(&c, "rkhunter");
    int st = run_tool(argv, NULL, parse_rkhunter, &c, EXT_TIMEOUT_DEFAULT);
    ctx_flush(&c);
    strset_free(&c.seen);

    if (c.config_error) {
        config_hint("rkhunter");
        return -1;
    }
    if (st != 0) {
        report_finding(SEV_WARN, "rkhunter", "rkhunter --propupd nije uspio (izlazni kod %d)", st);
        report_set_status("greska");
        return -1;
    }
    report_finding(SEV_INFO, "rkhunter",
                   "baza svojstava datoteka azurirana (/var/lib/rkhunter/db/rkhunter.dat)");
    return 0;
}

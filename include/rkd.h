#ifndef RKD_H
#define RKD_H

#include <stddef.h>

#define RKD_VERSION "1.0"

typedef enum {
    SEV_INFO,
    SEV_WARN,
    SEV_ALERT
} severity_t;

void report_begin(const char *module, const char *desc);
void report_finding(severity_t sev, const char *module, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
void report_clean(const char *module);
void report_set_status(const char *status);
void report_set_label(const char *label);
int  report_alert_count(void);
void report_summary(void);
int  report_write_json(const char *path);

typedef struct {
    char **items;
    size_t n, cap;
} strset_t;

void strset_init(strset_t *s);
int  strset_add(strset_t *s, const char *str);     /* 1 = dodano, 0 = duplikat */
int  strset_contains(const strset_t *s, const char *str);
void strset_free(strset_t *s);

/* provjere vracaju broj ALERT nalaza */
int check_proc_crossview(void);
int check_file_crossview(const char *path, int use_raw);
int check_hidden_modules(void);
int integrity_baseline(const char *outfile);
int integrity_verify(const char *baselinefile);
int check_ld_preload(void);

#define EXT_TIMEOUT_DEFAULT 1800

void run_aggregator(const char *logdir, int timeout_sec);
int ext_rkhunter_propupd(void);

#endif

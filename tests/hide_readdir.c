/* Testni LD_PRELOAD hook: skriva imena "rkd_hidden_*" iz readdir(). Vidi README. */
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <string.h>

#define HIDE_PREFIX "rkd_hidden_"

static int hidden(const char *name) {
    return strncmp(name, HIDE_PREFIX, sizeof HIDE_PREFIX - 1) == 0;
}

struct dirent *readdir(DIR *d) {
    static struct dirent *(*real)(DIR *);
    if (!real) real = (struct dirent *(*)(DIR *))dlsym(RTLD_NEXT, "readdir");
    struct dirent *e;
    while ((e = real(d)) != NULL && hidden(e->d_name))
        ;
    return e;
}

struct dirent64 *readdir64(DIR *d) {
    static struct dirent64 *(*real)(DIR *);
    if (!real) real = (struct dirent64 *(*)(DIR *))dlsym(RTLD_NEXT, "readdir64");
    struct dirent64 *e;
    while ((e = real(d)) != NULL && hidden(e->d_name))
        ;
    return e;
}

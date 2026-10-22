/*
 * connect-check-gui.c — GUI с in-process движком (без spawn CLI/probe-*).
 *   Windows: Nuklear + GDI+
 *   macOS/Linux: Nuklear + GLFW/OpenGL2
 *
 *   make -f Makefile.gui
 */

#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <stdint.h>

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  include <wchar.h>
#  include <process.h>
#  include <shellapi.h>
#  include <direct.h>
#  define getcwd _getcwd
#else
#  include <unistd.h>
#  include <pthread.h>
#  include <signal.h>
#  include <limits.h>
#  include <locale.h>
#  ifdef __APPLE__
#    include <mach-o/dyld.h>
#  endif
#  ifdef __linux__
#    include <dirent.h>
#    include <dlfcn.h>
#    include <sys/stat.h>
#  endif
#  define GL_SILENCE_DEPRECATION
#  include <GLFW/glfw3.h>
#endif

#define NK_INCLUDE_FIXED_TYPES
#define NK_INCLUDE_STANDARD_IO
#define NK_INCLUDE_STANDARD_VARARGS
#define NK_INCLUDE_DEFAULT_ALLOCATOR
#ifdef _WIN32
#  define NK_IMPLEMENTATION
#  define NK_GDIP_IMPLEMENTATION
#  include "nuklear.h"
#  include "nuklear_gdip.h"
#else
#  define NK_INCLUDE_VERTEX_BUFFER_OUTPUT
#  define NK_INCLUDE_FONT_BAKING
#  define NK_INCLUDE_DEFAULT_FONT
#  define NK_IMPLEMENTATION
#  define NK_GLFW_GL2_IMPLEMENTATION
#  include "nuklear.h"
#  include "nuklear_glfw_gl2.h"
#endif
#include "version.h"
#include "selfupdate.h"
#include "cc_engine.h"
#ifndef _WIN32
#  include "icons/icon_rgba.h"
#endif

#ifdef _WIN32
#  define IDI_APPICON 101
#endif

#define LOG_LINE    768
#define PATH_MAX_G  1024
#define MAX_LOG     400
#define MAX_EVQ     512
#define MAX_STAGES  40
#define MAX_PROBE_W 6
#define TAB_DIAG    0
#define TAB_PROBES  1
#define TAB_URL     2
#define TAB_COUNT   3
#define STAGE_PANEL_H_DEFAULT 280
#define STAGE_PANEL_H_MIN     160
#define LOG_H_FLOOR           220
#define LOG_H_FLOOR_MIN       180

typedef struct {
    char lines[MAX_LOG][LOG_LINE];
    int n;
    int scroll_bottom;
} LogBuf;

typedef enum {
    ST_PENDING = 0,
    ST_RUNNING,
    ST_DONE,
    ST_SKIPPED
} StageState;

typedef struct {
    char title[CC_STAGE_TITLE_LEN];
    StageState state;
    int enabled;
} StageItem;

typedef enum {
    EV_LOG = 0,
    EV_PROGRESS,
    EV_STAGE,
    EV_CHECK,
    EV_FINDING,
    EV_DONE,
    EV_STATUS
} EvKind;

typedef struct {
    EvKind kind;
    char a[PATH_MAX_G]; /* пути отчёта / длинные строки */
    char b[256];
    char c[512];
    int i1, i2, i3;
} Ev;

static char g_workdir[PATH_MAX_G];
static char g_resources[PATH_MAX_G];
static LogBuf g_logs[TAB_COUNT];
static int g_log_prog_idx[TAB_COUNT] = { -1, -1, -1 };
static char g_status[128] = "Готово";

static int opt_yes = 1, opt_no_open;
static int g_stage_on[MAX_STAGES];
static int g_stage_on_n;
static char opt_outdir[PATH_MAX_G] = "reports";

static int probe_on[5] = {1, 0, 0, 0, 0};
static const char *probe_labels[] = {
    "Captive / DNS / DoT / DoH", "QUIC / UDP 443", "Battle.net", "MQTT / MQTTS", "Видео РФ"
};
static const CcProbeKind probe_kinds[] = {
    CC_PROBE_CAPTIVE, CC_PROBE_QUIC, CC_PROBE_BATTLENET, CC_PROBE_MQTT, CC_PROBE_VIDEO
};
static int probe_interval = 120, probe_rounds;

static char url_buf[512] = "https://ya.ru/";
static int url_interval = 5, url_rounds, url_follow;

static int g_tab; /* 0 diagnose, 1 probes, 2 url */

static int g_update_ready;
static UpdateInfo g_update;
static char g_update_err[256];
static char g_update_banner[192];

/* engine UI state */
static StageItem g_stages[MAX_STAGES];
static int g_stage_n;
static int g_ui_ok, g_ui_warn, g_ui_fail;
static char g_report_path[PATH_MAX_G];
static volatile int g_diag_busy;
static volatile int g_probe_busy[MAX_PROBE_W];
static volatile int g_probe_cancel[MAX_PROBE_W];
static int g_stage_panel_h = STAGE_PANEL_H_DEFAULT;

static Ev g_evq[MAX_EVQ];
static int g_ev_head, g_ev_tail, g_ev_count;
#ifdef _WIN32
static CRITICAL_SECTION g_ev_lock;
static int g_ev_lock_ok;
#else
static pthread_mutex_t g_ev_lock = PTHREAD_MUTEX_INITIALIZER;
#endif

/* ---------- utils ---------- */

static void utf8_trim(char *s) {
    size_t n, i;
    if (!s || !*s) return;
    n = strlen(s);
    while (n > 0) {
        unsigned char c = (unsigned char)s[n - 1];
        if ((c & 0x80) == 0) break;
        if ((c & 0xC0) == 0xC0) {
            s[--n] = 0;
            break;
        }
        i = n;
        while (i > 0 && ((unsigned char)s[i - 1] & 0xC0) == 0x80) i--;
        if (i == 0) { s[0] = 0; return; }
        {
            unsigned char lead = (unsigned char)s[i - 1];
            int need = (lead & 0xE0) == 0xC0 ? 2
                     : (lead & 0xF0) == 0xE0 ? 3
                     : (lead & 0xF8) == 0xF0 ? 4 : 0;
            if (need && (int)(n - (i - 1)) == need) break;
            s[i - 1] = 0;
            n = i - 1;
        }
    }
}

static void sanitize_log_text(char *s) {
    char *r, *w;
    int esc = 0;
    if (!s) return;
    for (r = w = s; *r; r++) {
        unsigned char c = (unsigned char)*r;
        if (esc == 1) {
            if (c == '[') { esc = 2; continue; }
            esc = 0;
            continue;
        }
        if (esc == 2) {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                esc = 0;
            continue;
        }
        if (c == 0x1B) { esc = 1; continue; }
        if (c == '\t') { *w++ = ' '; continue; }
        if (c < 0x20 && c != 0x09) continue;
        *w++ = (char)c;
    }
    *w = 0;
    r = s;
    while (*r == ' ') r++;
    if (r != s) memmove(s, r, strlen(r) + 1);
    w = s + strlen(s);
    while (w > s && w[-1] == ' ') *--w = 0;
    utf8_trim(s);
}

static void log_format_line(char *out, size_t n, const char *prefix, const char *msg) {
    time_t t = time(NULL);
    struct tm tm;
    char ts[16];
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    strftime(ts, sizeof ts, "%H:%M:%S", &tm);
    if (prefix && prefix[0])
        snprintf(out, n, "%s [%s] %s", ts, prefix, msg ? msg : "");
    else
        snprintf(out, n, "%s %s", ts, msg ? msg : "");
    utf8_trim(out);
}

static void log_add_tab(int tab, const char *prefix, const char *msg) {
    char line[LOG_LINE];
    LogBuf *log;
    if (tab < 0 || tab >= TAB_COUNT) tab = TAB_DIAG;
    log = &g_logs[tab];
    g_log_prog_idx[tab] = -1;
    log_format_line(line, sizeof line, prefix, msg);
    if (log->n < MAX_LOG) {
        snprintf(log->lines[log->n++], LOG_LINE, "%s", line);
    } else {
        memmove(log->lines[0], log->lines[1], (MAX_LOG - 1) * LOG_LINE);
        snprintf(log->lines[MAX_LOG - 1], LOG_LINE, "%s", line);
    }
    log->scroll_bottom = 1;
}

static void log_add(const char *prefix, const char *msg) {
    log_add_tab(TAB_DIAG, prefix, msg);
}

static void log_progress_tab(int tab, const char *prefix, const char *msg) {
    char line[LOG_LINE];
    LogBuf *log;
    int *prog;
    if (tab < 0 || tab >= TAB_COUNT) tab = TAB_DIAG;
    log = &g_logs[tab];
    prog = &g_log_prog_idx[tab];
    if (!msg || !msg[0]) {
        if (*prog >= 0 && *prog == log->n - 1 && log->n > 0) {
            log->n--;
            *prog = -1;
            log->scroll_bottom = 1;
        }
        return;
    }
    log_format_line(line, sizeof line, prefix, msg);
    if (*prog >= 0 && *prog < log->n) {
        snprintf(log->lines[*prog], LOG_LINE, "%s", line);
    } else if (log->n < MAX_LOG) {
        *prog = log->n;
        snprintf(log->lines[log->n++], LOG_LINE, "%s", line);
    } else {
        memmove(log->lines[0], log->lines[1], (MAX_LOG - 1) * LOG_LINE);
        *prog = MAX_LOG - 1;
        snprintf(log->lines[MAX_LOG - 1], LOG_LINE, "%s", line);
    }
    log->scroll_bottom = 1;
}

static void path_join(char *out, size_t n, const char *a, const char *b) {
#ifdef _WIN32
    snprintf(out, n, "%s\\%s", a, b);
#else
    snprintf(out, n, "%s/%s", a, b);
#endif
}

static int file_exists(const char *p) {
#ifdef _WIN32
    DWORD a = GetFileAttributesA(p);
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
#else
    return access(p, R_OK) == 0;
#endif
}

static int path_is_dir(const char *p) {
#ifdef _WIN32
    DWORD a = GetFileAttributesA(p);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
#else
    return access(p, R_OK) == 0; /* enough for .app bundle check via exists path */
#endif
}

/* ---------- paths ---------- */

static int gui_exe_dir(char *out, size_t n) {
#ifdef _WIN32
    DWORD len = GetModuleFileNameA(NULL, out, (DWORD)n);
    char *slash;
    if (!len || len >= n) return 0;
    slash = strrchr(out, '\\');
    if (!slash) return 0;
    *slash = 0;
    return 1;
#else
    char buf[PATH_MAX_G] = "", real[PATH_MAX_G];
    char *slash;
#  ifdef __APPLE__
    uint32_t sz = sizeof buf;
    if (_NSGetExecutablePath(buf, &sz) != 0) return 0;
#  else
    {
        ssize_t r = readlink("/proc/self/exe", buf, sizeof buf - 1);
        if (r <= 0) return 0;
        buf[r] = 0;
    }
#  endif
    if (realpath(buf, real))
        snprintf(buf, sizeof buf, "%s", real);
    slash = strrchr(buf, '/');
    if (!slash) return 0;
    *slash = 0;
    snprintf(out, n, "%s", buf);
    return 1;
#endif
}

static int package_root_from_gui(char *out, size_t n) {
    char exedir[PATH_MAX_G], up[PATH_MAX_G], real[PATH_MAX_G];
    if (!gui_exe_dir(exedir, sizeof exedir)) return 0;

#ifdef __APPLE__
    {
        size_t len = strlen(exedir);
        if (len > 15 && strcmp(exedir + len - 15, "/Contents/MacOS") == 0) {
            snprintf(up, sizeof up, "%s/../../..", exedir);
            if (realpath(up, real)) {
                snprintf(out, n, "%s", real);
                return 1;
            }
        }
    }
#endif
    snprintf(out, n, "%s", exedir);
    return 1;
}

static void resolve_resources(void) {
    char try[PATH_MAX_G], exedir[PATH_MAX_G], real[PATH_MAX_G];
    g_resources[0] = 0;
#ifdef __APPLE__
    /* Правильное место данных в .app — Contents/Resources (не MacOS/: ломает codesign). */
    if (gui_exe_dir(exedir, sizeof exedir)) {
        size_t len = strlen(exedir);
        if (len > 15 && strcmp(exedir + len - 15, "/Contents/MacOS") == 0) {
            snprintf(try, sizeof try, "%.*s/Contents/Resources/resources.conf",
                     (int)(len - 15), exedir);
            if (realpath(try, real))
                snprintf(try, sizeof try, "%s", real);
            if (file_exists(try)) {
                snprintf(g_resources, sizeof g_resources, "%s", try);
                return;
            }
        }
    }
#endif
    if (g_workdir[0]) {
        path_join(try, sizeof try, g_workdir, "resources.conf");
        if (file_exists(try)) {
            snprintf(g_resources, sizeof g_resources, "%s", try);
            return;
        }
    }
    if (gui_exe_dir(exedir, sizeof exedir)) {
        path_join(try, sizeof try, exedir, "resources.conf");
        if (file_exists(try)) {
            snprintf(g_resources, sizeof g_resources, "%s", try);
            return;
        }
    }
}

static int path_is_absolute(const char *p) {
    if (!p || !p[0]) return 0;
#ifdef _WIN32
    if (p[0] == '\\' || p[0] == '/') return 1;
    return (p[1] == ':' && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')));
#else
    return p[0] == '/';
#endif
}

static int resolve_pkg(void) {
    g_workdir[0] = 0;
    g_resources[0] = 0;
    if (!package_root_from_gui(g_workdir, sizeof g_workdir))
        return 0;
    resolve_resources();
    /* Абсолютный каталог отчётов по умолчанию — рядом с пакетом */
    if (!path_is_absolute(opt_outdir) && g_workdir[0] && strcmp(opt_outdir, "reports") == 0) {
        char abs[PATH_MAX_G];
        path_join(abs, sizeof abs, g_workdir, "reports");
        snprintf(opt_outdir, sizeof opt_outdir, "%s", abs);
    }
    return 1;
}

/* Только системные TTF (кириллица). Бандл DejaVu в пакет не кладём. */
#define FONT_CAND_MAX 24

static int font_cand_add(char out[][PATH_MAX_G], int *n, int max, const char *path) {
    int i;
    if (!path || !path[0] || !file_exists(path) || *n >= max) return 0;
    for (i = 0; i < *n; i++) {
        if (strcmp(out[i], path) == 0) return 0;
    }
    snprintf(out[*n], PATH_MAX_G, "%s", path);
    (*n)++;
    return 1;
}

#ifdef __linux__
static int font_name_score(const char *name) {
    static const char *prefer[] = {
        "DejaVuSans.ttf", "NotoSans-Regular.ttf", "LiberationSans-Regular.ttf",
        "FreeSans.ttf", "Ubuntu-R.ttf", "UbuntuSans-Regular.ttf",
        "PTSans-Regular.ttf", "PTSans.ttf", NULL
    };
    size_t n;
    int i;
    if (!name) return 0;
    for (i = 0; prefer[i]; i++) {
        if (strcmp(name, prefer[i]) == 0) return 3;
        if (strstr(name, prefer[i])) return 2;
    }
    n = strlen(name);
    if (n > 4 && (strcmp(name + n - 4, ".ttf") == 0 || strcmp(name + n - 4, ".TTF") == 0)) {
        if (strstr(name, "Sans") && strstr(name, "Regular") && !strstr(name, "Mono"))
            return 1;
    }
    return 0;
}

static void scan_font_tree(const char *dir, int depth, char out[][PATH_MAX_G], int *n, int max) {
    DIR *d;
    struct dirent *e;
    if (depth < 0 || !dir || *n >= max) return;
    d = opendir(dir);
    if (!d) return;
    while ((e = readdir(d))) {
        char full[PATH_MAX_G];
        struct stat st;
        if (e->d_name[0] == '.') continue;
        snprintf(full, sizeof full, "%s/%s", dir, e->d_name);
        if (stat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            scan_font_tree(full, depth - 1, out, n, max);
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;
        if (font_name_score(e->d_name) > 0)
            font_cand_add(out, n, max, full);
    }
    closedir(d);
}

/* fontconfig с кириллицей в cmap — без -lfontconfig (dlopen). */
static int find_font_fontconfig(char *out, size_t n) {
    void *h;
    void *pat = NULL, *match = NULL, *cs = NULL;
    unsigned char *file = NULL;
    int result = 0, ok = 0, i;
    static const char *families[] = {
        "DejaVu Sans", "Noto Sans", "Liberation Sans", "FreeSans",
        "Ubuntu", "PT Sans", "sans-serif", NULL
    };
    int (*fc_init)(void);
    void *(*fc_pattern_create)(void);
    int (*fc_pattern_add_string)(void *, const char *, const unsigned char *);
    void *(*fc_charset_create)(void);
    int (*fc_charset_add_char)(void *, unsigned int);
    int (*fc_pattern_add_charset)(void *, const char *, const void *);
    void (*fc_charset_destroy)(void *);
    void (*fc_config_substitute)(void *, void *, int);
    void (*fc_default_substitute)(void *);
    void *(*fc_font_match)(void *, void *, int *);
    int (*fc_pattern_get_string)(const void *, const char *, int, unsigned char **);
    void (*fc_pattern_destroy)(void *);

    h = dlopen("libfontconfig.so.1", RTLD_LAZY);
    if (!h) return 0;
    fc_init = (int (*)(void))dlsym(h, "FcInit");
    fc_pattern_create = (void *(*)(void))dlsym(h, "FcPatternCreate");
    fc_pattern_add_string = (int (*)(void *, const char *, const unsigned char *))dlsym(h, "FcPatternAddString");
    fc_charset_create = (void *(*)(void))dlsym(h, "FcCharSetCreate");
    fc_charset_add_char = (int (*)(void *, unsigned int))dlsym(h, "FcCharSetAddChar");
    fc_pattern_add_charset = (int (*)(void *, const char *, const void *))dlsym(h, "FcPatternAddCharSet");
    fc_charset_destroy = (void (*)(void *))dlsym(h, "FcCharSetDestroy");
    fc_config_substitute = (void (*)(void *, void *, int))dlsym(h, "FcConfigSubstitute");
    fc_default_substitute = (void (*)(void *))dlsym(h, "FcDefaultSubstitute");
    fc_font_match = (void *(*)(void *, void *, int *))dlsym(h, "FcFontMatch");
    fc_pattern_get_string = (int (*)(const void *, const char *, int, unsigned char **))dlsym(h, "FcPatternGetString");
    fc_pattern_destroy = (void (*)(void *))dlsym(h, "FcPatternDestroy");
    if (!fc_init || !fc_pattern_create || !fc_pattern_add_string || !fc_charset_create ||
        !fc_charset_add_char || !fc_pattern_add_charset || !fc_charset_destroy ||
        !fc_config_substitute || !fc_default_substitute || !fc_font_match ||
        !fc_pattern_get_string || !fc_pattern_destroy)
        goto done;
    if (!fc_init()) goto done;

    for (i = 0; families[i]; i++) {
        pat = fc_pattern_create();
        if (!pat) break;
        fc_pattern_add_string(pat, "family", (const unsigned char *)families[i]);
        fc_pattern_add_string(pat, "fontformat", (const unsigned char *)"TrueType");
        cs = fc_charset_create();
        if (cs) {
            fc_charset_add_char(cs, 0x0410); /* А */
            fc_pattern_add_charset(pat, "charset", cs);
            fc_charset_destroy(cs);
            cs = NULL;
        }
        fc_config_substitute(NULL, pat, 0); /* FcMatchPattern */
        fc_default_substitute(pat);
        match = fc_font_match(NULL, pat, &result);
        fc_pattern_destroy(pat);
        pat = NULL;
        if (!match) continue;
        file = NULL;
        /* FcResultMatch == 0 */
        if (fc_pattern_get_string(match, "file", 0, &file) == 0 && file && file[0]) {
            snprintf(out, n, "%s", (const char *)file);
            ok = 1;
        }
        fc_pattern_destroy(match);
        match = NULL;
        if (ok) break;
    }
done:
    dlclose(h);
    return ok;
}
#endif

static int collect_fonts(char out[][PATH_MAX_G], int max) {
    int n = 0;
#ifdef _WIN32
    (void)out; (void)max;
    return 0;
#elif defined(__APPLE__)
    const char *paths[] = {
        "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
        "/Library/Fonts/Arial Unicode.ttf",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/Library/Fonts/Arial.ttf",
        "/System/Library/Fonts/Supplemental/Helvetica.ttf",
        "/System/Library/Fonts/Supplemental/Verdana.ttf",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
        "/Library/Fonts/Courier New.ttf",
        "/System/Library/Fonts/Supplemental/Andale Mono.ttf",
        NULL
    };
    int i;
    for (i = 0; paths[i]; i++)
        font_cand_add(out, &n, max, paths[i]);
#else
    {
        char fc[PATH_MAX_G];
        const char *home;
        char userdir[PATH_MAX_G];
        const char *paths[] = {
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
            "/usr/share/fonts/ttf/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
            "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/opentype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/google-noto-sans-fonts/NotoSans-Regular.ttf",
            "/usr/share/fonts/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
            "/usr/share/fonts/gnu-free/FreeSans.ttf",
            "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
            "/usr/share/fonts/truetype/ubuntu/UbuntuSans-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
            "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
            NULL
        };
        int i;
        if (find_font_fontconfig(fc, sizeof fc))
            font_cand_add(out, &n, max, fc);
        for (i = 0; paths[i]; i++)
            font_cand_add(out, &n, max, paths[i]);
        scan_font_tree("/usr/share/fonts", 4, out, &n, max);
        scan_font_tree("/usr/local/share/fonts", 3, out, &n, max);
        home = getenv("HOME");
        if (home && home[0]) {
            snprintf(userdir, sizeof userdir, "%s/.local/share/fonts", home);
            scan_font_tree(userdir, 3, out, &n, max);
            snprintf(userdir, sizeof userdir, "%s/.fonts", home);
            scan_font_tree(userdir, 3, out, &n, max);
        }
    }
#endif
    return n;
}

/* ---------- event queue (worker → UI) ---------- */

static void ev_lock(void) {
#ifdef _WIN32
    if (g_ev_lock_ok) EnterCriticalSection(&g_ev_lock);
#else
    pthread_mutex_lock(&g_ev_lock);
#endif
}

static void ev_unlock(void) {
#ifdef _WIN32
    if (g_ev_lock_ok) LeaveCriticalSection(&g_ev_lock);
#else
    pthread_mutex_unlock(&g_ev_lock);
#endif
}

static void ev_push(const Ev *e) {
    ev_lock();
    if (g_ev_count >= MAX_EVQ) {
        /* drop oldest */
        g_ev_head = (g_ev_head + 1) % MAX_EVQ;
        g_ev_count--;
    }
    g_evq[g_ev_tail] = *e;
    g_ev_tail = (g_ev_tail + 1) % MAX_EVQ;
    g_ev_count++;
    ev_unlock();
}

static int ev_pop(Ev *out) {
    int ok = 0;
    ev_lock();
    if (g_ev_count > 0) {
        *out = g_evq[g_ev_head];
        g_ev_head = (g_ev_head + 1) % MAX_EVQ;
        g_ev_count--;
        ok = 1;
    }
    ev_unlock();
    return ok;
}

static void ev_log_tab(int tab, const char *prefix, const char *msg) {
    Ev e;
    memset(&e, 0, sizeof e);
    e.kind = EV_LOG;
    e.i3 = tab;
    snprintf(e.a, sizeof e.a, "%s", prefix ? prefix : "");
    snprintf(e.b, sizeof e.b, "%s", msg ? msg : "");
    ev_push(&e);
}

static void ev_log(const char *prefix, const char *msg) {
    ev_log_tab(TAB_DIAG, prefix, msg);
}

static void ev_status(const char *msg) {
    Ev e;
    memset(&e, 0, sizeof e);
    e.kind = EV_STATUS;
    snprintf(e.a, sizeof e.a, "%s", msg ? msg : "");
    ev_push(&e);
}

/* ---------- engine callbacks ---------- */

static void cb_on_log(void *ud, const char *line) {
    char buf[LOG_LINE];
    (void)ud;
    snprintf(buf, sizeof buf, "%s", line ? line : "");
    sanitize_log_text(buf);
    if (buf[0]) ev_log("engine", buf);
}

static void cb_on_progress(void *ud, const char *msg, int cur, int total) {
    Ev e;
    (void)ud;
    memset(&e, 0, sizeof e);
    e.kind = EV_PROGRESS;
    if (msg && msg[0]) {
        if (total > 0)
            snprintf(e.a, sizeof e.a, "%s (%d/%d)", msg, cur, total);
        else
            snprintf(e.a, sizeof e.a, "%s", msg);
    }
    e.i1 = cur;
    e.i2 = total;
    ev_push(&e);
}

static void cb_on_stage(void *ud, const char *title, const char *desc) {
    Ev e;
    (void)ud;
    memset(&e, 0, sizeof e);
    e.kind = EV_STAGE;
    snprintf(e.a, sizeof e.a, "%s", title ? title : "");
    snprintf(e.b, sizeof e.b, "%s", desc ? desc : "");
    ev_push(&e);
}

static void cb_on_check(void *ud, const char *cat, const char *name,
                        const char *status, const char *detail) {
    Ev e;
    (void)ud;
    memset(&e, 0, sizeof e);
    e.kind = EV_CHECK;
    snprintf(e.a, sizeof e.a, "%s", cat ? cat : "");
    snprintf(e.b, sizeof e.b, "%s", name ? name : "");
    snprintf(e.c, sizeof e.c, "%s%s%s",
             status ? status : "",
             (detail && detail[0]) ? " — " : "",
             detail ? detail : "");
    if (status && (strcmp(status, "fail") == 0 || strcmp(status, "FAIL") == 0))
        e.i1 = 2;
    else if (status && (strcmp(status, "warn") == 0 || strcmp(status, "WARN") == 0 ||
                        strcmp(status, "attention") == 0))
        e.i1 = 1;
    else
        e.i1 = 0;
    ev_push(&e);
}

static void cb_on_finding(void *ud, const char *level, const char *title, const char *text) {
    Ev e;
    (void)ud;
    memset(&e, 0, sizeof e);
    e.kind = EV_FINDING;
    snprintf(e.a, sizeof e.a, "%s", level ? level : "");
    snprintf(e.b, sizeof e.b, "%s", title ? title : "");
    snprintf(e.c, sizeof e.c, "%s", text ? text : "");
    ev_push(&e);
}

static void cb_on_done(void *ud, const char *report_path, int ok_n, int warn_n, int fail_n) {
    Ev e;
    (void)ud;
    memset(&e, 0, sizeof e);
    e.kind = EV_DONE;
    snprintf(e.a, sizeof e.a, "%s", report_path ? report_path : "");
    e.i1 = ok_n;
    e.i2 = warn_n;
    e.i3 = fail_n;
    ev_push(&e);
}

static void stages_apply_defaults(void) {
    int n = cc_engine_stage_count();
    int i;
    if (n > MAX_STAGES) n = MAX_STAGES;
    g_stage_on_n = n;
    for (i = 0; i < n; i++)
        g_stage_on[i] = cc_engine_stage_default_on(i) ? 1 : 0;
}

static void stages_enable_all(void) {
    int i;
    for (i = 0; i < g_stage_on_n; i++)
        g_stage_on[i] = 1;
}

static void opts_fill_stages(CcOpts *opts) {
    int i, n = g_stage_on_n;
    if (!opts) return;
    if (n > CC_STAGE_MAX) n = CC_STAGE_MAX;
    opts->stage_on_n = n;
    for (i = 0; i < n; i++)
        opts->stage_on[i] = g_stage_on[i] ? 1 : 0;
}

static void stages_rebuild_plan(void) {
    CcOpts opts;
    char titles[MAX_STAGES][CC_STAGE_TITLE_LEN];
    int skipped[MAX_STAGES];
    int n, i;
    memset(&opts, 0, sizeof opts);
    if (g_stage_on_n <= 0)
        stages_apply_defaults();
    opts_fill_stages(&opts);
    n = cc_engine_stages(&opts, titles, skipped, MAX_STAGES);
    g_stage_n = 0;
    for (i = 0; i < n; i++) {
        snprintf(g_stages[i].title, sizeof g_stages[i].title, "%s", titles[i]);
        g_stages[i].enabled = (i < g_stage_on_n) ? g_stage_on[i] : !skipped[i];
        g_stages[i].state = skipped[i] ? ST_SKIPPED : ST_PENDING;
        g_stage_n++;
    }
}

static void stages_on_begin(const char *title) {
    int i, found = -1;
    if (!title || !title[0]) return;
    for (i = 0; i < g_stage_n; i++) {
        if (g_stages[i].state == ST_RUNNING)
            g_stages[i].state = ST_DONE;
        if (found < 0 && strcmp(g_stages[i].title, title) == 0)
            found = i;
    }
    if (found >= 0) {
        g_stages[found].state = ST_RUNNING;
        return;
    }
    if (g_stage_n < MAX_STAGES) {
        snprintf(g_stages[g_stage_n].title, sizeof g_stages[0].title, "%s", title);
        g_stages[g_stage_n].state = ST_RUNNING;
        g_stage_n++;
    }
}

static void stages_on_done(void) {
    int i;
    for (i = 0; i < g_stage_n; i++) {
        if (g_stages[i].state == ST_RUNNING)
            g_stages[i].state = ST_DONE;
        else if (g_stages[i].state == ST_PENDING)
            g_stages[i].state = ST_SKIPPED;
    }
}

static void drain_events(void) {
    Ev e;
    while (ev_pop(&e)) {
        switch (e.kind) {
        case EV_LOG:
            log_add_tab(e.i3, e.a, e.b);
            break;
        case EV_PROGRESS:
            if (e.a[0])
                log_progress_tab(TAB_DIAG, "engine", e.a);
            else
                log_progress_tab(TAB_DIAG, "engine", "");
            break;
        case EV_STAGE:
            stages_on_begin(e.a);
            {
                char msg[LOG_LINE];
                if (e.b[0])
                    snprintf(msg, sizeof msg, "▶ %s — %s", e.a, e.b);
                else
                    snprintf(msg, sizeof msg, "▶ %s", e.a);
                log_add("stage", msg);
            }
            snprintf(g_status, sizeof g_status, "Этап: %s", e.a[0] ? e.a : "…");
            break;
        case EV_CHECK:
            if (e.i1 == 2) {
                g_ui_fail++;
                {
                    char msg[LOG_LINE];
                    snprintf(msg, sizeof msg, "FAIL %s / %s — %s", e.a, e.b, e.c);
                    log_add("check", msg);
                }
            } else if (e.i1 == 1) {
                g_ui_warn++;
            } else {
                g_ui_ok++;
            }
            break;
        case EV_FINDING:
            {
                char msg[LOG_LINE];
                snprintf(msg, sizeof msg, "[%s] %s: %s", e.a, e.b, e.c);
                log_add("finding", msg);
            }
            break;
        case EV_DONE:
            snprintf(g_report_path, sizeof g_report_path, "%s", e.a);
            g_ui_ok = e.i1;
            g_ui_warn = e.i2;
            g_ui_fail = e.i3;
            stages_on_done();
            {
                char msg[LOG_LINE];
                snprintf(msg, sizeof msg, "готово: ok=%d warn=%d fail=%d", e.i1, e.i2, e.i3);
                log_add("engine", msg);
                if (e.a[0]) log_add("report", e.a);
            }
            snprintf(g_status, sizeof g_status, "Готово — сбоев: %d", e.i3);
            break;
        case EV_STATUS:
            snprintf(g_status, sizeof g_status, "%s", e.a);
            break;
        }
    }
}

static int any_busy(void) {
    int i;
    if (g_diag_busy) return 1;
    for (i = 0; i < MAX_PROBE_W; i++)
        if (g_probe_busy[i]) return 1;
    return 0;
}

/* ---------- workers ---------- */

#ifdef _WIN32
static unsigned __stdcall diag_thread(void *arg) {
#else
static void *diag_thread(void *arg) {
#endif
    CcOpts *opts = (CcOpts *)arg;
    CcCallbacks cb;
    int rc;
    memset(&cb, 0, sizeof cb);
    cb.on_log = cb_on_log;
    cb.on_progress = cb_on_progress;
    cb.on_stage = cb_on_stage;
    cb.on_check = cb_on_check;
    cb.on_finding = cb_on_finding;
    cb.on_done = cb_on_done;
    rc = cc_engine_run(opts, &cb);
    {
        char msg[64];
        snprintf(msg, sizeof msg, "диагностика завершена (код %d)", rc);
        ev_log("engine", msg);
    }
    g_diag_busy = 0;
    ev_status("Готово");
    free(opts);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

typedef struct {
    CcProbeKind kind;
    CcProbeOpts opts;
    int slot;
    char prefix[48];
} ProbeJob;

static void probe_log_line(void *ud, const char *line) {
    ProbeJob *job = (ProbeJob *)ud;
    char buf[LOG_LINE];
    int tab = (job->slot == 5) ? TAB_URL : TAB_PROBES;
    snprintf(buf, sizeof buf, "%s", line ? line : "");
    sanitize_log_text(buf);
    if (buf[0]) ev_log_tab(tab, job->prefix, buf);
}

#ifdef _WIN32
static unsigned __stdcall probe_thread(void *arg) {
#else
static void *probe_thread(void *arg) {
#endif
    ProbeJob *job = (ProbeJob *)arg;
    int rc = cc_probe_run(job->kind, &job->opts, probe_log_line, job, &g_probe_cancel[job->slot]);
    {
        char msg[80];
        int tab = (job->slot == 5) ? TAB_URL : TAB_PROBES;
        snprintf(msg, sizeof msg, "проба остановлена (код %d)", rc);
        ev_log_tab(tab, job->prefix, msg);
    }
    g_probe_busy[job->slot] = 0;
    free(job);
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static void run_diagnose(void) {
    CcOpts *opts;
    if (g_diag_busy) {
        log_add("engine", "диагностика уже идёт");
        return;
    }
    opts = (CcOpts *)calloc(1, sizeof *opts);
    if (!opts) return;
    opts->yes = opt_yes;
    opts->no_open = opt_no_open;
    opts_fill_stages(opts);
    snprintf(opts->outdir, sizeof opts->outdir, "%s", opt_outdir);
    if (g_resources[0])
        snprintf(opts->resources, sizeof opts->resources, "%s", g_resources);
    if (g_workdir[0])
        snprintf(opts->workdir, sizeof opts->workdir, "%s", g_workdir);

    g_ui_ok = g_ui_warn = g_ui_fail = 0;
    g_report_path[0] = 0;
    stages_rebuild_plan();
    cc_engine_clear_cancel();
    g_diag_busy = 1;
    snprintf(g_status, sizeof g_status, "Диагностика…");
    log_add("engine", "старт диагностики (in-process)");
#ifdef _WIN32
    {
        /* 8 MiB — diagnose_core + resources parser на маленьком стеке падают SIGBUS */
        uintptr_t h = _beginthreadex(NULL, 8u * 1024u * 1024u, diag_thread, opts, 0, NULL);
        if (!h) {
            g_diag_busy = 0;
            free(opts);
            log_add("engine", "не удалось запустить поток");
        } else {
            CloseHandle((HANDLE)h);
        }
    }
#else
    {
        pthread_t th;
        pthread_attr_t attr;
        size_t stack = 8u * 1024u * 1024u;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, stack);
        if (pthread_create(&th, &attr, diag_thread, opts) != 0) {
            pthread_attr_destroy(&attr);
            g_diag_busy = 0;
            free(opts);
            log_add("engine", "не удалось запустить поток");
        } else {
            pthread_attr_destroy(&attr);
            pthread_detach(th);
        }
    }
#endif
}

static void stop_diagnose(void) {
    if (!g_diag_busy) return;
    cc_engine_request_cancel();
    log_add("engine", "запрошена остановка…");
}

static void run_probe_slot(int slot, CcProbeKind kind, const CcProbeOpts *popts, const char *prefix) {
    ProbeJob *job;
    int tab = (slot == 5) ? TAB_URL : TAB_PROBES;
    if (slot < 0 || slot >= MAX_PROBE_W) return;
    if (g_probe_busy[slot]) {
        log_add_tab(tab, prefix, "уже запущена");
        return;
    }
    job = (ProbeJob *)calloc(1, sizeof *job);
    if (!job) return;
    job->kind = kind;
    job->opts = *popts;
    job->slot = slot;
    snprintf(job->prefix, sizeof job->prefix, "%s", prefix);
    g_probe_cancel[slot] = 0;
    g_probe_busy[slot] = 1;
    log_add_tab(tab, prefix, "старт (in-process)");
    snprintf(g_status, sizeof g_status, "Проба: %s", prefix);
#ifdef _WIN32
    {
        uintptr_t h = _beginthreadex(NULL, 0, probe_thread, job, 0, NULL);
        if (!h) {
            g_probe_busy[slot] = 0;
            free(job);
            log_add_tab(tab, prefix, "не удалось запустить поток");
        } else {
            CloseHandle((HANDLE)h);
        }
    }
#else
    {
        pthread_t th;
        if (pthread_create(&th, NULL, probe_thread, job) != 0) {
            g_probe_busy[slot] = 0;
            free(job);
            log_add_tab(tab, prefix, "не удалось запустить поток");
        } else {
            pthread_detach(th);
        }
    }
#endif
}

static void run_probes(void) {
    int i, started = 0;
    CcProbeOpts opts;
    memset(&opts, 0, sizeof opts);
    opts.interval_sec = probe_interval > 0 ? probe_interval : 1;
    opts.rounds = probe_rounds;
    for (i = 0; i < 5; i++) {
        if (!probe_on[i]) continue;
        run_probe_slot(i, probe_kinds[i], &opts, cc_probe_kind_name(probe_kinds[i]));
        started++;
    }
    if (!started) log_add_tab(TAB_PROBES, "probes", "ничего не запущено — отметьте пробы");
}

static void run_url(void) {
    CcProbeOpts opts;
    if (!url_buf[0]) {
        log_add_tab(TAB_URL, "url", "укажите URL");
        return;
    }
    memset(&opts, 0, sizeof opts);
    opts.interval_sec = url_interval > 0 ? url_interval : 1;
    opts.rounds = url_rounds;
    opts.follow = url_follow;
    snprintf(opts.url, sizeof opts.url, "%s", url_buf);
    run_probe_slot(5, CC_PROBE_URL, &opts, "url");
}

static void stop_probes(void) {
    int i;
    int any_probe = 0, any_url = 0;
    for (i = 0; i < MAX_PROBE_W; i++) {
        if (!g_probe_busy[i]) continue;
        g_probe_cancel[i] = 1;
        if (i == 5) any_url = 1;
        else any_probe = 1;
    }
    if (any_probe) log_add_tab(TAB_PROBES, "probes", "запрошена остановка…");
    if (any_url) log_add_tab(TAB_URL, "url", "запрошена остановка…");
}

static void stop_all(void) {
    stop_diagnose();
    stop_probes();
}

static void open_path(const char *path) {
    char abs[PATH_MAX_G];
    if (!path || !path[0]) {
        log_add("report", "нет пути к отчёту — сначала завершите диагностику");
        snprintf(g_status, sizeof g_status, "Отчёт ещё не готов");
        return;
    }
    snprintf(abs, sizeof abs, "%s", path);
#ifndef _WIN32
    if (abs[0] != '/' && g_workdir[0]) {
        char joined[PATH_MAX_G];
        path_join(joined, sizeof joined, g_workdir, abs);
        snprintf(abs, sizeof abs, "%s", joined);
    }
#else
    if (!(abs[0] && abs[1] == ':') && abs[0] != '\\' && g_workdir[0]) {
        char joined[PATH_MAX_G];
        path_join(joined, sizeof joined, g_workdir, abs);
        snprintf(abs, sizeof abs, "%s", joined);
    }
#endif
    if (!file_exists(abs)) {
        char msg[LOG_LINE];
        snprintf(msg, sizeof msg, "файл не найден: %s", abs);
        log_add("report", msg);
        snprintf(g_status, sizeof g_status, "Отчёт не найден на диске");
        return;
    }
    snprintf(g_report_path, sizeof g_report_path, "%s", abs);
#ifdef _WIN32
    if ((int)(intptr_t)ShellExecuteA(NULL, "open", abs, NULL, NULL, SW_SHOWNORMAL) <= 32) {
        log_add("report", "не удалось открыть в браузере");
        snprintf(g_status, sizeof g_status, "Не удалось открыть отчёт");
    } else {
        snprintf(g_status, sizeof g_status, "Отчёт открыт");
    }
#elif defined(__APPLE__)
    {
        char cmd[PATH_MAX_G + 64];
        snprintf(cmd, sizeof cmd, "/usr/bin/open \"%s\"", abs);
        if (system(cmd) != 0) {
            log_add("report", "open завершился с ошибкой");
            snprintf(g_status, sizeof g_status, "Не удалось открыть отчёт");
        } else {
            snprintf(g_status, sizeof g_status, "Отчёт открыт");
        }
    }
#else
    {
        char cmd[PATH_MAX_G + 64];
        snprintf(cmd, sizeof cmd, "xdg-open \"%s\" >/dev/null 2>&1 &", abs);
        if (system(cmd) != 0) {
            log_add("report", "xdg-open завершился с ошибкой");
            snprintf(g_status, sizeof g_status, "Не удалось открыть отчёт");
        } else {
            snprintf(g_status, sizeof g_status, "Отчёт открыт");
        }
    }
#endif
}

static void problems_path_from_report(const char *report, char *out, size_t n) {
    size_t len;
    if (!out || n == 0) return;
    out[0] = 0;
    if (!report || !report[0]) return;
    snprintf(out, n, "%s", report);
    len = strlen(out);
    if (len >= 5 && strcmp(out + len - 5, ".html") == 0) {
        out[len - 5] = 0;
        snprintf(out + strlen(out), n - strlen(out), "_problems.txt");
    } else {
        snprintf(out + len, n - len, "_problems.txt");
    }
}

/* Простой percent-encode для mailto (UTF-8 байты → %XX). */
static void mailto_enc(const char *in, char *out, size_t n) {
    static const char *hex = "0123456789ABCDEF";
    size_t o = 0;
    if (!out || n == 0) return;
    out[0] = 0;
    if (!in) return;
    for (; *in && o + 4 < n; in++) {
        unsigned char c = (unsigned char)*in;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out[o++] = (char)c;
        } else if (c == ' ') {
            out[o++] = '%'; out[o++] = '2'; out[o++] = '0';
        } else {
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    out[o] = 0;
}

static void report_wan_ip(const char *report, char *out, size_t n) {
    const char *base, *dot, *us;
    size_t len;
    out[0] = 0;
    if (!report || !report[0] || !out || n == 0) return;
    base = strrchr(report, '/');
#ifdef _WIN32
    {
        const char *b2 = strrchr(report, '\\');
        if (b2 && (!base || b2 > base)) base = b2;
    }
#endif
    base = base ? base + 1 : report;
    dot = strrchr(base, '.');
    len = dot ? (size_t)(dot - base) : strlen(base);
    if (len == 0 || len >= 240) return;
    {
        char tmp[256];
        if (len >= sizeof tmp) len = sizeof tmp - 1;
        memcpy(tmp, base, len);
        tmp[len] = 0;
        us = strrchr(tmp, '_');
        if (!us || !us[1]) return;
        if (strcmp(us + 1, "no-wan") == 0) return;
        snprintf(out, n, "%s", us + 1);
    }
}

static void compose_noc_mail(void) {
    char abs[PATH_MAX_G], problems[PATH_MAX_G], wan[80];
    char subj[320], body[2048];
    char esubj[960], ebody[6144], ecc[128];
    char mailto[8192];
    char cmd[PATH_MAX_G + 64];
    const char *ip;
    int opened = 0;

    if (g_ui_fail < 10) {
        log_add("mail", "письмо в НОК доступно при ≥10 сбоях");
        snprintf(g_status, sizeof g_status, "Нужно ≥10 сбоев");
        return;
    }
    if (!g_report_path[0]) {
        log_add("mail", "нет отчёта — сначала завершите диагностику");
        snprintf(g_status, sizeof g_status, "Отчёт ещё не готов");
        return;
    }
    snprintf(abs, sizeof abs, "%s", g_report_path);
#ifndef _WIN32
    if (abs[0] != '/' && g_workdir[0]) {
        char joined[PATH_MAX_G];
        path_join(joined, sizeof joined, g_workdir, abs);
        snprintf(abs, sizeof abs, "%s", joined);
    }
#else
    if (!(abs[0] && abs[1] == ':') && abs[0] != '\\' && g_workdir[0]) {
        char joined[PATH_MAX_G];
        path_join(joined, sizeof joined, g_workdir, abs);
        snprintf(abs, sizeof abs, "%s", joined);
    }
#endif
    problems_path_from_report(abs, problems, sizeof problems);
    report_wan_ip(abs, wan, sizeof wan);
    ip = wan[0] ? wan : "(внешний IP не определён)";

    snprintf(subj, sizeof subj,
             "с адреса %s недоступна значительная часть ресурсов сети интернет", ip);
    snprintf(body, sizeof body,
             "С адреса %s недоступна значительная часть ресурсов сети интернет.\n\n"
             "Сводка по проверке connect-check:\n"
             "— Сбои: %d, Внимание: %d, OK: %d\n"
             "— Файл отчёта: %s\n"
             "— Вложение (TXT сбоев): %s\n\n"
             "Во вложении — текстовый список сбойных ресурсов.\n"
             "(mailto не прикрепляет файлы автоматически — приложите TXT вручную.)\n",
             ip, g_ui_fail, g_ui_warn, g_ui_ok, abs, problems);

    mailto_enc(subj, esubj, sizeof esubj);
    mailto_enc(body, ebody, sizeof ebody);
    mailto_enc("support@on-telecom.ru", ecc, sizeof ecc);
    snprintf(mailto, sizeof mailto,
             "mailto:info@noc.gov.ru?cc=%s&subject=%s&body=%s",
             ecc, esubj, ebody);

#ifdef _WIN32
    if ((int)(intptr_t)ShellExecuteA(NULL, "open", mailto, NULL, NULL, SW_SHOWNORMAL) > 32)
        opened = 1;
#elif defined(__APPLE__)
    snprintf(cmd, sizeof cmd, "/usr/bin/open \"%s\"", mailto);
    if (system(cmd) == 0) opened = 1;
#else
    snprintf(cmd, sizeof cmd, "xdg-open \"%s\" >/dev/null 2>&1 &", mailto);
    if (system(cmd) == 0) opened = 1;
#endif

    if (opened) {
        log_add("mail", "открыта почтовая программа — приложите TXT сбоев вручную");
        log_add("mail", problems);
        snprintf(g_status, sizeof g_status, "Письмо: приложите TXT вручную");
    } else {
        log_add("mail", "не удалось открыть почтовую программу — отправьте вручную:");
        log_add("mail", "to: info@noc.gov.ru  cc: support@on-telecom.ru");
        log_add("mail", subj);
        log_add("mail", problems);
        log_add("mail", body);
        snprintf(g_status, sizeof g_status, "Почта недоступна — см. лог");
    }
}

/* ---------- self-update ---------- */

static void update_check_startup(void) {
    char err[256];
    g_update_ready = 0;
    g_update_err[0] = 0;
    g_update_banner[0] = 0;
    memset(&g_update, 0, sizeof g_update);
    if (update_check(&g_update, err, sizeof err) != 0) {
        snprintf(g_update_err, sizeof g_update_err, "%s", err);
        log_add("update", err);
        return;
    }
    if (update_semver_gt(g_update.version, CONNECT_CHECK_VERSION)) {
        g_update_ready = 1;
        snprintf(g_update_banner, sizeof g_update_banner,
                 "Доступна %s (сейчас %s)", g_update.tag, CONNECT_CHECK_VERSION);
        log_add("update", g_update_banner);
        if (g_update.html_url[0])
            log_add("update", g_update.html_url);
    } else {
        log_add("update", "версия актуальна");
    }
}

static void open_url(const char *url) {
    if (!url || !url[0]) return;
#ifdef _WIN32
    if ((int)(intptr_t)ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL) <= 32)
        log_add("update", "не открыть браузер");
#elif defined(__APPLE__)
    {
        char cmd[PATH_MAX_G + 64];
        snprintf(cmd, sizeof cmd, "/usr/bin/open \"%s\"", url);
        if (system(cmd) != 0) log_add("update", "open URL завершился с ошибкой");
    }
#else
    {
        char cmd[PATH_MAX_G + 64];
        snprintf(cmd, sizeof cmd, "xdg-open \"%s\" >/dev/null 2>&1 &", url);
        if (system(cmd) != 0) log_add("update", "xdg-open URL завершился с ошибкой");
    }
#endif
}

static void do_download_update(void) {
    char dest[PATH_MAX_G], err[256];
    if (!g_update_ready) return;
    snprintf(g_status, sizeof g_status, "Скачиваю %s…", g_update.asset_name[0] ? g_update.asset_name : g_update.tag);
    log_add("update", "скачивание архива этой ОС в «Загрузки»…");
    if (update_download_archive(&g_update, dest, sizeof dest, err, sizeof err) != 0) {
        log_add("update", err);
        snprintf(g_status, sizeof g_status, "Ошибка скачивания — открываю страницу");
        if (g_update.html_url[0])
            open_url(g_update.html_url);
        return;
    }
    log_add("update", dest);
    snprintf(g_status, sizeof g_status, "Скачано в «Загрузки»");
    open_path(dest);
}

static void do_open_release_page(void) {
    const char *u = g_update.html_url[0]
        ? g_update.html_url
        : "https://github.com/cooler58/connect-check/releases/latest";
    log_add("update", u);
    open_url(u);
}

/* ---------- UI ---------- */

static void ui_apply_theme(struct nk_context *ctx) {
    struct nk_color text = nk_rgb(228, 228, 232);
    struct nk_color dim = nk_rgb(160, 162, 170);
    struct nk_style_toggle *cb;
    if (!ctx) return;
    ctx->style.text.color = text;
    ctx->style.window.background = nk_rgb(32, 33, 38);
    ctx->style.window.fixed_background = nk_style_item_color(nk_rgb(32, 33, 38));
    ctx->style.window.padding = nk_vec2(12.0f, 10.0f);
    ctx->style.window.spacing = nk_vec2(8.0f, 6.0f);
    ctx->style.window.border = 0;
    ctx->style.button.normal = nk_style_item_color(nk_rgb(58, 60, 70));
    ctx->style.button.hover = nk_style_item_color(nk_rgb(72, 78, 92));
    ctx->style.button.active = nk_style_item_color(nk_rgb(70, 110, 170));
    ctx->style.button.text_normal = text;
    ctx->style.button.text_hover = nk_rgb(255, 255, 255);
    ctx->style.button.text_active = nk_rgb(255, 255, 255);
    ctx->style.edit.normal = nk_style_item_color(nk_rgb(48, 50, 58));
    ctx->style.edit.text_normal = text;
    cb = &ctx->style.checkbox;
    cb->normal = nk_style_item_color(nk_rgb(48, 50, 58));
    cb->hover = nk_style_item_color(nk_rgb(64, 70, 84));
    cb->active = nk_style_item_color(nk_rgb(70, 110, 170));
    cb->cursor_normal = nk_style_item_color(nk_rgb(61, 204, 138));
    cb->cursor_hover = nk_style_item_color(nk_rgb(90, 224, 154));
    cb->padding = nk_vec2(3.0f, 3.0f);
    cb->border = 1.5f;
    cb->border_color = nk_rgb(180, 184, 196);
    cb->text_normal = text;
    cb->text_hover = nk_rgb(255, 255, 255);
    cb->text_active = text;
    cb->text_background = nk_rgb(32, 33, 38);
    (void)dim;
}

/* Целое в поле ввода без кнопок ± (nk_property_* на узкой строке наползают). */
static void ui_int_field(struct nk_context *ctx, char *buf, int bufsz,
                         int *val, int minv, int maxv) {
    nk_flags f;
    int v;
    f = nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD | NK_EDIT_SIG_ENTER,
                                       buf, bufsz, nk_filter_decimal);
    if (f & (NK_EDIT_DEACTIVATED | NK_EDIT_COMMITED | NK_EDIT_ACTIVE)) {
        v = atoi(buf);
        if (v < minv) v = minv;
        if (v > maxv) v = maxv;
        *val = v;
    }
    if (!(f & NK_EDIT_ACTIVE))
        snprintf(buf, (size_t)bufsz, "%d", *val);
}

static void ui_labeled_int_row(struct nk_context *ctx, const char *label,
                               char *buf, int bufsz, int *val, int minv, int maxv) {
    nk_layout_row_begin(ctx, NK_STATIC, 28, 2);
    nk_layout_row_push(ctx, 160);
    nk_label(ctx, label, NK_TEXT_LEFT);
    nk_layout_row_push(ctx, 90);
    ui_int_field(ctx, buf, bufsz, val, minv, maxv);
    nk_layout_row_end(ctx);
}

static void ui_tab_diagnose(struct nk_context *ctx) {
    int i;
    char sum[160];
    static int prev_sig = -1;
    int sig = 0;

    nk_layout_row_dynamic(ctx, 22, 1);
    nk_label(ctx, "Параметры диагностики", NK_TEXT_LEFT);
    nk_layout_row_dynamic(ctx, 28, 2);
    nk_checkbox_label(ctx, "Без вопросов", &opt_yes);
    nk_checkbox_label(ctx, "Не открывать HTML", &opt_no_open);
    nk_layout_row_begin(ctx, NK_DYNAMIC, 28, 2);
    nk_layout_row_push(ctx, 0.22f);
    nk_label(ctx, "Каталог отчётов:", NK_TEXT_LEFT);
    nk_layout_row_push(ctx, 0.78f);
    nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, opt_outdir, sizeof opt_outdir, nk_filter_default);
    nk_layout_row_end(ctx);

    nk_layout_row_dynamic(ctx, 22, 1);
    nk_label(ctx, "Этапы (по умолчанию включены; DNS-прогон — выкл.)", NK_TEXT_LEFT);
    nk_layout_row_dynamic(ctx, 28, 2);
    if (nk_button_label(ctx, "Все этапы")) {
        if (!g_diag_busy) {
            stages_enable_all();
            stages_rebuild_plan();
        }
    }
    if (nk_button_label(ctx, "По умолчанию")) {
        if (!g_diag_busy) {
            stages_apply_defaults();
            stages_rebuild_plan();
        }
    }

    for (i = 0; i < g_stage_on_n; i++)
        sig = sig * 33 + (g_stage_on[i] ? i + 1 : 0);
    if (!g_diag_busy && (prev_sig != sig || g_stage_n == 0)) {
        stages_rebuild_plan();
        prev_sig = sig;
    }

    snprintf(sum, sizeof sum, "Сбои: %d   Внимание: %d   OK: %d", g_ui_fail, g_ui_warn, g_ui_ok);
    nk_layout_row_dynamic(ctx, 24, 1);
    nk_label_colored(ctx, sum, NK_TEXT_LEFT,
                     g_ui_fail > 0 ? nk_rgb(200, 90, 80) : nk_rgb(40, 140, 60));

    nk_layout_row_dynamic(ctx, (float)g_stage_panel_h, 1);
    if (nk_group_begin(ctx, "stages", NK_WINDOW_BORDER)) {
        int cols = 2;
        if (ctx->current && ctx->current->layout)
            cols = (ctx->current->bounds.w >= 980.0f) ? 2 : 1;
        nk_layout_row_dynamic(ctx, 28, cols);
        for (i = 0; i < g_stage_n; i++) {
            char lab[160];
            const char *mark = "";
            if (g_stages[i].state == ST_RUNNING) mark = "→ ";
            else if (g_stages[i].state == ST_DONE) mark = "✓ ";
            else if (g_stages[i].state == ST_SKIPPED) mark = "⏭ ";
            snprintf(lab, sizeof lab, "%s%s", mark, g_stages[i].title);
            if (i < g_stage_on_n)
                nk_checkbox_label(ctx, lab, &g_stage_on[i]);
            else
                nk_label(ctx, lab, NK_TEXT_LEFT);
        }
        nk_group_end(ctx);
    }

    nk_layout_row_dynamic(ctx, 34, 2);
    if (nk_button_label(ctx, g_diag_busy ? "Идёт…" : "Запустить")) {
        if (!g_diag_busy) run_diagnose();
    }
    if (nk_button_label(ctx, "Остановить")) stop_diagnose();
    nk_layout_row_dynamic(ctx, 34, 2);
    if (nk_button_label(ctx, "Открыть отчёт")) open_path(g_report_path);
    if (g_ui_fail >= 10) {
        if (nk_button_label(ctx, "Письмо в НОК")) compose_noc_mail();
    } else {
        nk_label_colored(ctx, "НОК: ≥10 сбоев", NK_TEXT_CENTERED, nk_rgb(120, 120, 130));
    }
}

static void ui_tab_probes(struct nk_context *ctx) {
    int i;
    static char interval_buf[16] = "120";
    static char rounds_buf[16] = "0";

    nk_layout_row_dynamic(ctx, 22, 1);
    nk_label(ctx, "Циклические пробы (в процессе приложения)", NK_TEXT_LEFT);
    for (i = 0; i < 5; i++) {
        char lab[128];
        const char *st = g_probe_busy[i] ? " — идёт" : "";
        snprintf(lab, sizeof lab, "%s%s", probe_labels[i], st);
        nk_layout_row_dynamic(ctx, 24, 1);
        nk_checkbox_label(ctx, lab, &probe_on[i]);
    }
    ui_labeled_int_row(ctx, "Интервал, сек:", interval_buf, (int)sizeof interval_buf,
                       &probe_interval, 1, 120);
    ui_labeled_int_row(ctx, "Раунды (0 = ∞):", rounds_buf, (int)sizeof rounds_buf,
                       &probe_rounds, 0, 99999);
    nk_layout_row_dynamic(ctx, 34, 2);
    if (nk_button_label(ctx, "Старт выбранных")) run_probes();
    if (nk_button_label(ctx, "Остановить пробы")) stop_probes();
}

static void ui_tab_url(struct nk_context *ctx) {
    static char interval_buf[16] = "5";
    static char rounds_buf[16] = "0";

    nk_layout_row_dynamic(ctx, 22, 1);
    nk_label(ctx, g_probe_busy[5] ? "Проверка URL — идёт" : "Проверка URL", NK_TEXT_LEFT);
    nk_layout_row_begin(ctx, NK_DYNAMIC, 28, 2);
    nk_layout_row_push(ctx, 0.10f);
    nk_label(ctx, "URL:", NK_TEXT_LEFT);
    nk_layout_row_push(ctx, 0.90f);
    nk_edit_string_zero_terminated(ctx, NK_EDIT_FIELD, url_buf, sizeof url_buf, nk_filter_default);
    nk_layout_row_end(ctx);
    ui_labeled_int_row(ctx, "Интервал, сек:", interval_buf, (int)sizeof interval_buf,
                       &url_interval, 1, 120);
    ui_labeled_int_row(ctx, "Раунды (0 = ∞):", rounds_buf, (int)sizeof rounds_buf,
                       &url_rounds, 0, 99999);
    nk_layout_row_dynamic(ctx, 24, 1);
    nk_checkbox_label(ctx, "Следовать редиректам", &url_follow);
    nk_layout_row_dynamic(ctx, 34, 2);
    if (nk_button_label(ctx, "Старт")) run_url();
    if (nk_button_label(ctx, "Остановить")) {
        if (g_probe_busy[5]) g_probe_cancel[5] = 1;
    }
}

static void ui_frame(struct nk_context *ctx, int width, int height) {
    char hdr[PATH_MAX_G + 64];
    int log_h;
    /* Панель этапов: фиксированная высота; на низком окне — компактнее */
    g_stage_panel_h = (height < 720) ? STAGE_PANEL_H_MIN : STAGE_PANEL_H_DEFAULT;
    if (nk_begin(ctx, "Connect Check", nk_rect(0, 0, (float)width, (float)height),
                 NK_WINDOW_NO_SCROLLBAR)) {
        if (g_resources[0])
            snprintf(hdr, sizeof hdr, "Connect Check %s · пакет готов", CONNECT_CHECK_VERSION);
        else
            snprintf(hdr, sizeof hdr, "Connect Check %s · resources.conf не найден", CONNECT_CHECK_VERSION);
        nk_layout_row_dynamic(ctx, 22, 1);
        nk_label_colored(ctx, hdr, NK_TEXT_LEFT,
                         g_resources[0] ? nk_rgb(40, 140, 60) : nk_rgb(180, 120, 40));

        if (g_update_ready) {
            nk_layout_row_begin(ctx, NK_STATIC, 32, 3);
            nk_layout_row_push(ctx, (float)(width > 360 ? width - 300 : 160));
            nk_label_colored(ctx, g_update_banner, NK_TEXT_LEFT, nk_rgb(220, 170, 70));
            nk_layout_row_push(ctx, 140);
            if (nk_button_label(ctx, "Скачать архив"))
                do_download_update();
            nk_layout_row_push(ctx, 140);
            if (nk_button_label(ctx, "Страница релиза"))
                do_open_release_page();
            nk_layout_row_end(ctx);
        }

        nk_layout_row_dynamic(ctx, 28, 3);
        if (nk_button_label(ctx, g_tab == 0 ? "[ Диагностика ]" : "Диагностика")) g_tab = 0;
        if (nk_button_label(ctx, g_tab == 1 ? "[ Пробы ]" : "Пробы")) g_tab = 1;
        if (nk_button_label(ctx, g_tab == 2 ? "[ URL ]" : "URL")) g_tab = 2;

        if (g_tab == 0) ui_tab_diagnose(ctx);
        else if (g_tab == 1) ui_tab_probes(ctx);
        else ui_tab_url(ctx);

        nk_layout_row_dynamic(ctx, 32, 2);
        if (nk_button_label(ctx, "Остановить всё")) stop_all();
        if (nk_button_label(ctx, "Очистить лог")) {
            int t = g_tab;
            if (t < 0 || t >= TAB_COUNT) t = TAB_DIAG;
            g_logs[t].n = 0;
            g_log_prog_idx[t] = -1;
        }

        log_h = height - (int)ctx->current->layout->at_y - 40;
        {
            int floor = (height < 720) ? LOG_H_FLOOR_MIN : LOG_H_FLOOR;
            if (log_h < floor) log_h = floor;
        }
        nk_layout_row_dynamic(ctx, (float)log_h, 1);
        {
            char group_id[16];
            LogBuf *log;
            int tab = g_tab;
            int prog;
            if (tab < 0 || tab >= TAB_COUNT) tab = TAB_DIAG;
            log = &g_logs[tab];
            prog = g_log_prog_idx[tab];
            snprintf(group_id, sizeof group_id, "log%d", tab);
            if (nk_group_begin(ctx, group_id, NK_WINDOW_BORDER)) {
                int i;
                nk_layout_row_dynamic(ctx, 20, 1);
                for (i = 0; i < log->n; i++) {
                    const char *ln = log->lines[i];
                    if (i == prog || strstr(ln, " … "))
                        nk_label_colored(ctx, ln, NK_TEXT_LEFT, nk_rgb(140, 150, 160));
                    else if (strstr(ln, "fail") || strstr(ln, "FAIL") || strstr(ln, "ошиб") ||
                             strstr(ln, "Error"))
                        nk_label_colored(ctx, ln, NK_TEXT_LEFT, nk_rgb(200, 90, 80));
                    else
                        nk_label(ctx, ln, NK_TEXT_LEFT);
                }
                if (log->scroll_bottom)
                    log->scroll_bottom = 0;
                nk_group_end(ctx);
            }
        }

        nk_layout_row_dynamic(ctx, 22, 1);
        nk_label(ctx, g_status, NK_TEXT_LEFT);
    }
    nk_end(ctx);
}

static void gui_init_common(void) {
#ifdef _WIN32
    InitializeCriticalSection(&g_ev_lock);
    g_ev_lock_ok = 1;
#endif
    resolve_pkg();
    stages_apply_defaults();
    stages_rebuild_plan();
    log_add_tab(TAB_DIAG, "", "Connect Check GUI " CONNECT_CHECK_VERSION " — движок встроен");
    if (g_workdir[0]) log_add_tab(TAB_DIAG, "pkg", g_workdir);
    if (g_resources[0]) log_add_tab(TAB_DIAG, "resources", g_resources);
    else log_add_tab(TAB_DIAG, "resources", "resources.conf не найден — будут встроенные списки");
    log_add_tab(TAB_PROBES, "", "Лог циклических проб");
    log_add_tab(TAB_URL, "", "Лог проверки URL");
}

#ifdef _WIN32
static void win_dpi_aware(void) {
    HMODULE user32 = LoadLibraryA("user32.dll");
    if (user32) {
        typedef BOOL (WINAPI *SetDpiAwarenessContext_t)(void *);
        SetDpiAwarenessContext_t set_ctx =
            (SetDpiAwarenessContext_t)GetProcAddress(user32, "SetProcessDpiAwarenessContext");
        if (set_ctx)
            set_ctx((void *)(intptr_t)-4);
        else {
            typedef BOOL (WINAPI *SetProcessDPIAware_t)(void);
            SetProcessDPIAware_t legacy =
                (SetProcessDPIAware_t)GetProcAddress(user32, "SetProcessDPIAware");
            if (legacy) legacy();
        }
        FreeLibrary(user32);
    }
}

static LRESULT CALLBACK gui_wndproc(HWND wnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lparam;
        mm->ptMinTrackSize.x = 920;
        mm->ptMinTrackSize.y = 700;
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    if (nk_gdip_handle_event(wnd, msg, wparam, lparam))
        return 0;
    return DefWindowProcW(wnd, msg, wparam, lparam);
}

static GdipFont *win_pick_font(void) {
    /* TTF с диска — GDI+ по имени часто даёт семейство без кириллицы. */
    static const wchar_t *files[] = {
        L"segoeui.ttf", L"arial.ttf", L"tahoma.ttf", L"calibri.ttf", NULL
    };
    wchar_t windir[MAX_PATH];
    GdipFont *font = NULL;
    UINT n;
    int i;

    n = GetWindowsDirectoryW(windir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        for (i = 0; files[i]; i++) {
            wchar_t full[MAX_PATH];
            swprintf(full, MAX_PATH, L"%s\\Fonts\\%s", windir, files[i]);
            if (GetFileAttributesW(full) == INVALID_FILE_ATTRIBUTES)
                continue;
            font = nk_gdipfont_create_from_file(full, 15);
            if (font && font->handle) {
                log_add("font", "segoeui/arial from Fonts");
                return font;
            }
            if (font) {
                nk_gdipfont_del(font);
                font = NULL;
            }
        }
    }
    font = nk_gdipfont_create("Segoe UI", 15);
    if (font && font->handle) {
        log_add("font", "Segoe UI");
        return font;
    }
    log_add("font", "fallback Arial");
    return nk_gdipfont_create("Arial", 15);
}

int main(int argc, char **argv) {
    struct nk_context *ctx;
    GdipFont *font;
    WNDCLASSW wc;
    RECT rect = {0, 0, 1100, 860};
    DWORD style = WS_OVERLAPPEDWINDOW;
    DWORD exstyle = WS_EX_APPWINDOW;
    HWND wnd;
    int running = 1;
    int needs_refresh = 1;
    int width = 1100, height = 860;
    char titlea[96];
    wchar_t titlew[128];

    (void)argc;
    (void)argv;
    win_dpi_aware();
    gui_init_common();

    memset(&wc, 0, sizeof wc);
    wc.style = CS_DBLCLKS;
    wc.lpfnWndProc = gui_wndproc;
    wc.hInstance = GetModuleHandleW(0);
    wc.hIcon = LoadIconW(wc.hInstance, MAKEINTRESOURCEW(IDI_APPICON));
    if (!wc.hIcon)
        wc.hIcon = LoadIcon(NULL, IDI_APPLICATION);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.lpszClassName = L"ConnectCheckGui";
    RegisterClassW(&wc);
    AdjustWindowRectEx(&rect, style, FALSE, exstyle);
    snprintf(titlea, sizeof titlea, "Connect Check %s — диагностика сети", CONNECT_CHECK_VERSION);
    MultiByteToWideChar(CP_UTF8, 0, titlea, -1, titlew, 128);
    wnd = CreateWindowExW(exstyle, wc.lpszClassName, titlew,
                          style | WS_VISIBLE, CW_USEDEFAULT, CW_USEDEFAULT,
                          rect.right - rect.left, rect.bottom - rect.top,
                          NULL, NULL, wc.hInstance, NULL);
    if (!wnd) {
        MessageBoxA(NULL, "Не удалось создать окно.", "Connect Check", MB_OK | MB_ICONERROR);
        return 1;
    }
    if (wc.hIcon) {
        SendMessageW(wnd, WM_SETICON, ICON_BIG, (LPARAM)wc.hIcon);
        SendMessageW(wnd, WM_SETICON, ICON_SMALL, (LPARAM)wc.hIcon);
    }

    ctx = nk_gdip_init(wnd, (unsigned)width, (unsigned)height);
    font = win_pick_font();
    if (font) nk_gdip_set_font(font);
    ui_apply_theme(ctx);

    update_check_startup();

    while (running) {
        MSG msg;
        nk_input_begin(ctx);
        if (!needs_refresh) {
            if (GetMessageW(&msg, NULL, 0, 0) <= 0)
                running = 0;
            else {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            needs_refresh = 1;
        } else {
            needs_refresh = 0;
        }
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT)
                running = 0;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            needs_refresh = 1;
        }
        nk_input_end(ctx);

        {
            RECT cr;
            if (GetClientRect(wnd, &cr)) {
                width = cr.right - cr.left;
                height = cr.bottom - cr.top;
                if (width < 320) width = 320;
                if (height < 240) height = 240;
            }
        }
        drain_events();
        if (any_busy()) needs_refresh = 1;
        ui_frame(ctx, width, height);
        nk_gdip_render(NK_ANTI_ALIASING_ON, nk_rgb(30, 30, 36));
    }

    stop_all();
    while (any_busy()) {
        drain_events();
        Sleep(50);
    }
    if (font) nk_gdipfont_del(font);
    nk_gdip_shutdown();
    if (g_ev_lock_ok) DeleteCriticalSection(&g_ev_lock);
    return 0;
}

#else /* macOS / Linux — GLFW */

static void error_callback(int e, const char *d) {
    fprintf(stderr, "GLFW %d: %s\n", e, d);
}

int main(int argc, char **argv) {
    GLFWwindow *win;
    struct nk_context *ctx;
    int width = 1100, height = 860;

    (void)argc;
    (void)argv;
    signal(SIGPIPE, SIG_IGN);
    setlocale(LC_ALL, "");

    gui_init_common();

    glfwSetErrorCallback(error_callback);
    if (!glfwInit()) {
        fprintf(stderr, "glfwInit failed\n");
        return 1;
    }
    {
        char title[96];
        snprintf(title, sizeof title, "Connect Check %s — диагностика сети", CONNECT_CHECK_VERSION);
        glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 2);
        glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 1);
        win = glfwCreateWindow(width, height, title, NULL, NULL);
    }
    if (!win) {
        glfwTerminate();
        return 1;
    }
    {
        GLFWimage img;
        img.width = CC_ICON_W;
        img.height = CC_ICON_H;
        img.pixels = (unsigned char *)cc_icon_rgba;
        glfwSetWindowIcon(win, 1, &img);
    }
    glfwMakeContextCurrent(win);
    glfwSwapInterval(1);

    update_check_startup();

    ctx = nk_glfw3_init(win, NK_GLFW3_INSTALL_CALLBACKS);
    {
        struct nk_font_atlas *atlas;
        struct nk_font_config cfg;
        struct nk_font *font = NULL;
        char cands[FONT_CAND_MAX][PATH_MAX_G];
        int nc, i;
        static const nk_rune ranges[] = {
            0x0020, 0x00FF,
            0x0400, 0x052F,
            0x2010, 0x2027,
            0x2190, 0x21FF,
            0x2200, 0x22FF,
            0x2300, 0x23FF,
            0x2500, 0x25FF,
            0x2600, 0x26FF,
            0x2710, 0x27BF,
            0
        };

        cfg = nk_font_config(18.0f);
        cfg.range = ranges;
        nc = collect_fonts(cands, FONT_CAND_MAX);
        nk_glfw3_font_stash_begin(&atlas);
        for (i = 0; i < nc; i++) {
            font = nk_font_atlas_add_from_file(atlas, cands[i], 18.0f, &cfg);
            if (font) {
                log_add("font", cands[i]);
                break;
            }
        }
        if (!font)
            log_add("font", "нет TTF с кириллицей — будет ASCII fallback");
        nk_glfw3_font_stash_end();
        if (font)
            nk_style_set_font(ctx, &font->handle);
        ui_apply_theme(ctx);
    }

    while (!glfwWindowShouldClose(win)) {
        drain_events();
        glfwPollEvents();
        nk_glfw3_new_frame();
        glfwGetWindowSize(win, &width, &height);
        ui_frame(ctx, width, height);
        glViewport(0, 0, width, height);
        glClearColor(0.12f, 0.12f, 0.14f, 1);
        glClear(GL_COLOR_BUFFER_BIT);
        nk_glfw3_render(NK_ANTI_ALIASING_ON);
        glfwSwapBuffers(win);
    }

    stop_all();
    {
        int n = 0;
        while (any_busy() && n++ < 100) {
            drain_events();
#ifdef _WIN32
            Sleep(50);
#else
            usleep(50000);
#endif
        }
    }
    nk_glfw3_shutdown();
    glfwTerminate();
    return 0;
}
#endif

#include "dosjs_internal.h"

/* ---- Freestanding Memory & Budgeted Allocator ----------------------------------------------- */

void dj_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; i++) {
        d[i] = s[i];
    }
}

void dj_memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d == s || n == 0) {
        return;
    }
    if (d < s) {
        for (size_t i = 0; i < n; i++) {
            d[i] = s[i];
        }
    } else {
        for (size_t i = n; i > 0; i--) {
            d[i - 1] = s[i - 1];
        }
    }
}

void dj_memset(void *dst, int c, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    for (size_t i = 0; i < n; i++) {
        d[i] = v;
    }
}

int dj_memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    for (size_t i = 0; i < n; i++) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

size_t dj_strlen(const char *s) {
    size_t n = 0;
    if (!s) {
        return 0;
    }
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

int dj_strcmp(const char *a, const char *b) {
    if (!a || !b) {
        return (a == b) ? 0 : (a ? 1 : -1);
    }
    while (*a && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int dj_strncmp(const char *a, const char *b, size_t n) {
    if (!a || !b) {
        return (a == b) ? 0 : (a ? 1 : -1);
    }
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || a[i] == '\0') {
            return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
        }
    }
    return 0;
}

static char dj_tolower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

int dj_strcasecmp(const char *a, const char *b) {
    if (!a || !b) {
        return (a == b) ? 0 : (a ? 1 : -1);
    }
    while (*a && *b) {
        char ca = dj_tolower(*a);
        char cb = dj_tolower(*b);
        if (ca != cb) {
            return (int)(uint8_t)ca - (int)(uint8_t)cb;
        }
        a++;
        b++;
    }
    return (int)(uint8_t)dj_tolower(*a) - (int)(uint8_t)dj_tolower(*b);
}

bool dj_is_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

bool dj_is_digit(char c) {
    return c >= '0' && c <= '9';
}

bool dj_is_alpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool dj_is_ident_start(char c) {
    return dj_is_alpha(c) || c == '_' || c == '$' || ((uint8_t)c >= 0x80);
}

bool dj_is_ident_part(char c) {
    return dj_is_ident_start(c) || dj_is_digit(c);
}

void *dj_alloc(DosJsRuntime *rt, size_t n) {
    if (n == 0) {
        n = 1;
    }
    if (rt->oom || n > rt->mem_limit || rt->mem_used > rt->mem_limit - n) {
        rt->oom = true;
        return NULL;
    }
    void *p = dosjs_host_alloc(n);
    if (!p) {
        rt->oom = true;
        return NULL;
    }
    dj_memset(p, 0, n);
    rt->mem_used += n;
    return p;
}

void *dj_realloc(DosJsRuntime *rt, void *p, size_t old_n, size_t new_n) {
    if (new_n == 0) {
        dj_free(rt, p, old_n);
        return NULL;
    }
    if (!p) {
        return dj_alloc(rt, new_n);
    }
    if (new_n > old_n) {
        size_t diff = new_n - old_n;
        if (rt->oom || diff > rt->mem_limit || rt->mem_used > rt->mem_limit - diff) {
            rt->oom = true;
            return NULL;
        }
    }
    void *np = dosjs_host_realloc(p, old_n, new_n);
    if (!np) {
        rt->oom = true;
        return NULL;
    }
    if (new_n > old_n) {
        dj_memset((uint8_t *)np + old_n, 0, new_n - old_n);
        rt->mem_used += (new_n - old_n);
    } else if (old_n > new_n) {
        size_t diff = old_n - new_n;
        rt->mem_used = (rt->mem_used >= diff) ? (rt->mem_used - diff) : 0;
    }
    return np;
}

void dj_free(DosJsRuntime *rt, void *p, size_t n) {
    if (!p) {
        return;
    }
    if (n == 0) {
        n = 1;
    }
    dosjs_host_free(p, n);
    rt->mem_used = (rt->mem_used >= n) ? (rt->mem_used - n) : 0;
}

char *dj_strdup_n(DosJsRuntime *rt, const char *s, size_t n) {
    char *out = (char *)dj_alloc(rt, n + 1);
    if (!out) {
        return NULL;
    }
    if (s && n > 0) {
        dj_memcpy(out, s, n);
    }
    out[n] = '\0';
    return out;
}

char *dj_strdup(DosJsRuntime *rt, const char *s) {
    return dj_strdup_n(rt, s ? s : "", dj_strlen(s));
}

/* ---- Freestanding IEEE-754 Math & Number Formatting ----------------------------------------- */

bool dj_isnan(double v) {
    union { double d; uint64_t u; } x;
    x.d = v;
    return ((x.u & 0x7FF0000000000000ULL) == 0x7FF0000000000000ULL) &&
           ((x.u & 0x000FFFFFFFFFFFFFULL) != 0);
}

bool dj_isinf(double v) {
    union { double d; uint64_t u; } x;
    x.d = v;
    return (x.u & 0x7FFFFFFFFFFFFFFFULL) == 0x7FF0000000000000ULL;
}

double dj_trunc(double v) {
    if (dj_isnan(v) || dj_isinf(v) || v >= 4503599627370496.0 || v <= -4503599627370496.0) {
        return v;
    }
    return (double)(int64_t)v;
}

double dj_floor(double v) {
    double t = dj_trunc(v);
    if (v < t) {
        return t - 1.0;
    }
    return t;
}

double dj_ceil(double v) {
    double t = dj_trunc(v);
    if (v > t) {
        return t + 1.0;
    }
    return t;
}

double dj_fmod(double a, double b) {
    if (dj_isnan(a) || dj_isnan(b) || dj_isinf(a) || b == 0.0) {
        return 0.0 / 0.0;
    }
    if (dj_isinf(b)) {
        return a;
    }
    double q = dj_trunc(a / b);
    return a - q * b;
}

double dj_sqrt(double v) {
    if (v < 0.0 || dj_isnan(v)) {
        return 0.0 / 0.0;
    }
    if (v == 0.0 || dj_isinf(v)) {
        return v;
    }
    double x = v;
    if (x > 1.0) {
        x = v * 0.5;
    }
    for (int i = 0; i < 40; i++) {
        double next = 0.5 * (x + v / x);
        if (next == x) {
            break;
        }
        x = next;
    }
    return x;
}

double dj_pow(double base, double exp) {
    if (exp == 0.0) {
        return 1.0;
    }
    if (dj_isnan(base) || dj_isnan(exp)) {
        return 0.0 / 0.0;
    }
    double t = dj_trunc(exp);
    if (t == exp && exp >= -1024.0 && exp <= 1024.0) {
        int64_t e = (int64_t)t;
        bool neg = e < 0;
        uint64_t ue = neg ? (uint64_t)(-e) : (uint64_t)e;
        double acc = 1.0;
        double b = base;
        while (ue > 0) {
            if (ue & 1ULL) {
                acc *= b;
            }
            b *= b;
            ue >>= 1;
        }
        return neg ? (1.0 / acc) : acc;
    }
    if (base <= 0.0) {
        return (base == 0.0 && exp > 0.0) ? 0.0 : (0.0 / 0.0);
    }
    if (dj_isinf(base)) {
        if (exp > 0.0) return 1.0 / 0.0;
        if (exp < 0.0) return 0.0;
        return 1.0;
    }
    if (dj_isinf(exp)) {
        if (base == 1.0) return 0.0 / 0.0;
        if (base > 1.0) return (exp > 0.0) ? (1.0 / 0.0) : 0.0;
        return (exp > 0.0) ? 0.0 : (1.0 / 0.0);
    }
    /* Approximate exp(exp * ln(base)) via range reduction. */
    double y = base;
    int k = 0;
    while (y > 1.5) { y *= 0.5; k++; }
    while (y < 0.75) { y *= 2.0; k--; }
    double u = (y - 1.0) / (y + 1.0);
    double u2 = u * u;
    double ln_y = 2.0 * u * (1.0 + u2 * (1.0 / 3.0 + u2 * (1.0 / 5.0 + u2 * (1.0 / 7.0 + u2 * (1.0 / 9.0)))));
    double z = exp * (ln_y + (double)k * 0.6931471805599453);
    /* exp(z) via 2^m * exp(r) */
    double m_d = dj_floor(z / 0.6931471805599453 + 0.5);
    double r = z - m_d * 0.6931471805599453;
    double er = 1.0 + r * (1.0 + r * (0.5 + r * (1.0 / 6.0 + r * (1.0 / 24.0 + r * (1.0 / 120.0 + r / 720.0)))));
    int m = (int)m_d;
    if (m > 0 && m < 1020) {
        for (int i = 0; i < m; i++) er *= 2.0;
    } else if (m < 0 && m > -1020) {
        for (int i = 0; i < -m; i++) er *= 0.5;
    }
    return er;
}

double dj_sin(double x) {
    const double TWO_PI = 6.2831853071795864769;
    const double PI = 3.14159265358979323846;
    if (dj_isnan(x) || dj_isinf(x)) {
        return 0.0 / 0.0;
    }
    x = dj_fmod(x, TWO_PI);
    if (x > PI) x -= TWO_PI;
    if (x < -PI) x += TWO_PI;
    double x2 = x * x;
    return x * (1.0 - x2 * (1.0 / 6.0 - x2 * (1.0 / 120.0 - x2 * (1.0 / 5040.0 - x2 / 362880.0))));
}

double dj_cos(double x) {
    return dj_sin(x + 1.57079632679489661923);
}

int64_t dj_atoi64(const char *s, size_t len) {
    if (!s || len == 0) {
        return 0;
    }
    size_t i = 0;
    while (i < len && dj_is_space(s[i])) i++;
    bool neg = false;
    if (i < len && (s[i] == '-' || s[i] == '+')) {
        neg = (s[i] == '-');
        i++;
    }
    uint64_t acc = 0;
    while (i < len && dj_is_digit(s[i])) {
        acc = acc * 10ULL + (uint64_t)(s[i] - '0');
        i++;
    }
    return neg ? -(int64_t)acc : (int64_t)acc;
}

double dj_strtod(const char *s, size_t len, bool *ok) {
    if (ok) *ok = false;
    if (!s) return 0.0 / 0.0;
    size_t i = 0;
    while (i < len && dj_is_space(s[i])) i++;
    while (len > i && dj_is_space(s[len - 1])) len--;
    if (i == len) {
        if (ok) *ok = true;
        return 0.0;
    }
    bool neg = false;
    if (s[i] == '+' || s[i] == '-') {
        neg = (s[i] == '-');
        i++;
    }
    if (i + 8 == len && dj_strncmp(s + i, "Infinity", 8) == 0) {
        if (ok) *ok = true;
        return neg ? (-1.0 / 0.0) : (1.0 / 0.0);
    }
    /* Hex 0x... */
    if (!neg && i + 2 <= len && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        i += 2;
        if (i == len) return 0.0 / 0.0;
        double v = 0.0;
        while (i < len) {
            char c = s[i++];
            if (c == '_') continue;
            int d = -1;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
            else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
            else return 0.0 / 0.0;
            v = v * 16.0 + (double)d;
        }
        if (ok) *ok = true;
        return v;
    }
    double val = 0.0;
    bool any = false;
    while (i < len && (dj_is_digit(s[i]) || s[i] == '_')) {
        if (s[i] != '_') {
            val = val * 10.0 + (double)(s[i] - '0');
            any = true;
        }
        i++;
    }
    if (i < len && s[i] == '.') {
        i++;
        double frac = 0.1;
        while (i < len && (dj_is_digit(s[i]) || s[i] == '_')) {
            if (s[i] != '_') {
                val += (double)(s[i] - '0') * frac;
                frac *= 0.1;
                any = true;
            }
            i++;
        }
    }
    if (!any) {
        return 0.0 / 0.0;
    }
    if (i < len && (s[i] == 'e' || s[i] == 'E')) {
        i++;
        bool eneg = false;
        if (i < len && (s[i] == '+' || s[i] == '-')) {
            eneg = (s[i] == '-');
            i++;
        }
        int e = 0;
        bool eany = false;
        while (i < len && dj_is_digit(s[i])) {
            if (e < 400) e = e * 10 + (s[i] - '0');
            eany = true;
            i++;
        }
        if (!eany) return 0.0 / 0.0;
        double p10 = dj_pow(10.0, eneg ? (double)(-e) : (double)e);
        val *= p10;
    }
    if (i != len) {
        return 0.0 / 0.0;
    }
    if (ok) *ok = true;
    return neg ? -val : val;
}

size_t dj_i64toa(int64_t v, char *buf, size_t cap) {
    if (!buf || cap == 0) return 0;
    char tmp[32];
    size_t n = 0;
    bool neg = v < 0;
    uint64_t u = neg ? (uint64_t)(-(v + 1)) + 1ULL : (uint64_t)v;
    if (u == 0) {
        tmp[n++] = '0';
    } else {
        while (u > 0 && n < sizeof(tmp)) {
            tmp[n++] = (char)('0' + (u % 10ULL));
            u /= 10ULL;
        }
    }
    size_t pos = 0;
    if (neg && pos + 1 < cap) {
        buf[pos++] = '-';
    }
    while (n > 0 && pos + 1 < cap) {
        buf[pos++] = tmp[--n];
    }
    buf[pos] = '\0';
    return pos;
}

size_t dj_dtoa(double v, char *buf, size_t cap) {
    if (!buf || cap == 0) return 0;
    if (dj_isnan(v)) {
        const char *s = "NaN";
        size_t l = 3;
        if (l >= cap) l = cap - 1;
        dj_memcpy(buf, s, l);
        buf[l] = '\0';
        return l;
    }
    if (dj_isinf(v)) {
        const char *s = (v < 0.0) ? "-Infinity" : "Infinity";
        size_t l = dj_strlen(s);
        if (l >= cap) l = cap - 1;
        dj_memcpy(buf, s, l);
        buf[l] = '\0';
        return l;
    }
    if (v == 0.0) {
        if (cap > 1) {
            buf[0] = '0';
            buf[1] = '\0';
            return 1;
        }
        buf[0] = '\0';
        return 0;
    }
    double tv = dj_trunc(v);
    if (tv == v && v >= -9007199254740991.0 && v <= 9007199254740991.0) {
        return dj_i64toa((int64_t)v, buf, cap);
    }
    size_t pos = 0;
    if (v < 0.0) {
        if (pos + 1 < cap) buf[pos++] = '-';
        v = -v;
    }
    double ip = dj_floor(v);
    double fp = v - ip;
    if (ip <= 9007199254740991.0) {
        pos += dj_i64toa((int64_t)ip, buf + pos, cap - pos);
    } else {
        /* Simple scientific fallback for huge doubles. */
        int e = 0;
        double m = v;
        while (m >= 10.0 && e < 308) { m *= 0.1; e++; }
        if (pos < cap) {
            size_t mn = dj_dtoa(m, buf + pos, cap - pos);
            if (mn <= cap - pos) pos += mn; else pos = cap - 1;
        }
        if (pos + 2 < cap) { buf[pos++] = 'e'; buf[pos++] = '+'; }
        if (pos < cap) {
            size_t en = dj_i64toa((int64_t)e, buf + pos, cap - pos);
            if (en <= cap - pos) pos += en; else pos = cap - 1;
        }
        return pos;
    }
    if (fp > 1e-12 && pos + 2 < cap) {
        buf[pos++] = '.';
        int64_t scaled = (int64_t)(fp * 1000000.0 + 0.5);
        if (scaled >= 1000000) scaled = 999999;
        char fbuf[8];
        for (int k = 5; k >= 0; k--) {
            fbuf[k] = (char)('0' + (scaled % 10));
            scaled /= 10;
        }
        int flen = 6;
        while (flen > 1 && fbuf[flen - 1] == '0') flen--;
        for (int k = 0; k < flen && pos + 1 < cap; k++) {
            buf[pos++] = fbuf[k];
        }
    }
    buf[pos] = '\0';
    return pos;
}

/* ---- GC-Tracked Value / Object / Array / Env / AST Helpers ---------------------------------- */

static void dj_gc_link(DosJsRuntime *rt, DjGcHdr *hdr, uint32_t tag) {
    hdr->tag = tag;
    hdr->next = rt->gc_head;
    rt->gc_head = hdr;
}

DjVal dj_undef(void) { DjVal v; dj_memset(&v, 0, sizeof(v)); v.kind = DJ_VAL_UNDEF; return v; }
DjVal dj_null(void)  { DjVal v; dj_memset(&v, 0, sizeof(v)); v.kind = DJ_VAL_NULL;  return v; }
DjVal dj_bool(bool b){ DjVal v; dj_memset(&v, 0, sizeof(v)); v.kind = DJ_VAL_BOOL; v.u.b = b; return v; }
DjVal dj_num(double n){ DjVal v; dj_memset(&v, 0, sizeof(v)); v.kind = DJ_VAL_NUM; v.u.n = n; return v; }
DjVal dj_native(DjNativeFn fn, void *ctx) {
    DjVal v; dj_memset(&v, 0, sizeof(v));
    v.kind = DJ_VAL_NATIVE;
    v.u.nat.fn = fn;
    v.u.nat.ctx = ctx;
    return v;
}

DjVal dj_str_n(DosJsRuntime *rt, const char *s, size_t len) {
    if (!s) len = 0;
    DjStr *st = (DjStr *)dj_alloc(rt, sizeof(DjStr));
    if (!st) return dj_undef();
    st->data = dj_strdup_n(rt, s ? s : "", len);
    if (!st->data) {
        dj_free(rt, st, sizeof(DjStr));
        return dj_undef();
    }
    st->len = len;
    dj_gc_link(rt, &st->gc, DJ_GC_STR);
    DjVal v; dj_memset(&v, 0, sizeof(v));
    v.kind = DJ_VAL_STR;
    v.u.s = st;
    return v;
}

DjVal dj_str(DosJsRuntime *rt, const char *s) {
    if (!s) return dj_str_n(rt, "", 0);
    return dj_str_n(rt, s, dj_strlen(s));
}

DjObj *dj_obj_new(DosJsRuntime *rt, DjObjKind kind) {
    DjObj *o = (DjObj *)dj_alloc(rt, sizeof(DjObj));
    if (!o) return NULL;
    o->obj_kind = kind;
    o->dom_id = -1;
    o->proto = rt->obj_proto;
    dj_gc_link(rt, &o->gc, DJ_GC_OBJ);
    return o;
}

DjVal dj_obj_val(DjObj *o) {
    if (!o) return dj_null();
    DjVal v; dj_memset(&v, 0, sizeof(v));
    v.kind = DJ_VAL_OBJ;
    v.u.o = o;
    return v;
}

DjArr *dj_arr_new(DosJsRuntime *rt, size_t cap) {
    DjArr *a = (DjArr *)dj_alloc(rt, sizeof(DjArr));
    if (!a) return NULL;
    if (cap > 0) {
        a->items = (DjVal *)dj_alloc(rt, cap * sizeof(DjVal));
        if (a->items) a->cap = cap;
    }
    dj_gc_link(rt, &a->gc, DJ_GC_ARR);
    return a;
}

DjVal dj_arr_val(DjArr *a) {
    if (!a) return dj_null();
    DjVal v; dj_memset(&v, 0, sizeof(v));
    v.kind = DJ_VAL_ARR;
    v.u.a = a;
    return v;
}

void dj_arr_push(DosJsRuntime *rt, DjArr *a, DjVal v) {
    if (!a || rt->oom) return;
    if (a->len >= a->cap) {
        size_t ncap = a->cap ? a->cap * 2 : 8;
        DjVal *ni = (DjVal *)dj_realloc(rt, a->items, a->cap * sizeof(DjVal), ncap * sizeof(DjVal));
        if (!ni) return;
        a->items = ni;
        a->cap = ncap;
    }
    a->items[a->len++] = v;
}

bool dj_obj_has_own(DjObj *o, const char *key, size_t klen) {
    if (!o || !key) return false;
    for (size_t i = 0; i < o->count; i++) {
        if (o->props[i].key_len == klen && dj_memcmp(o->props[i].key, key, klen) == 0) {
            return true;
        }
    }
    return false;
}

DjVal dj_obj_get(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen) {
    int hops = 0;
    while (o && hops < 16) {
        for (size_t i = 0; i < o->count; i++) {
            if (o->props[i].key_len == klen && dj_memcmp(o->props[i].key, key, klen) == 0) {
                return o->props[i].val;
            }
        }
        o = o->proto;
        hops++;
    }
    (void)rt;
    return dj_undef();
}

DjVal dj_obj_get_s(DosJsRuntime *rt, DjObj *o, const char *key) {
    return dj_obj_get(rt, o, key, dj_strlen(key));
}

void dj_obj_set(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen, DjVal v) {
    if (!o || !key || rt->oom) return;
    for (size_t i = 0; i < o->count; i++) {
        if (o->props[i].key_len == klen && dj_memcmp(o->props[i].key, key, klen) == 0) {
            o->props[i].val = v;
            return;
        }
    }
    if (o->count >= o->cap) {
        size_t ncap = o->cap ? o->cap * 2 : 8;
        DjProp *np = (DjProp *)dj_realloc(rt, o->props, o->cap * sizeof(DjProp), ncap * sizeof(DjProp));
        if (!np) return;
        o->props = np;
        o->cap = ncap;
    }
    char *kcopy = dj_strdup_n(rt, key, klen);
    if (!kcopy) return;
    o->props[o->count].key = kcopy;
    o->props[o->count].key_len = klen;
    o->props[o->count].val = v;
    o->count++;
}

void dj_obj_set_s(DosJsRuntime *rt, DjObj *o, const char *key, DjVal v) {
    dj_obj_set(rt, o, key, dj_strlen(key), v);
}

void dj_obj_del(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen) {
    if (!o || !key) return;
    for (size_t i = 0; i < o->count; i++) {
        if (o->props[i].key_len == klen && dj_memcmp(o->props[i].key, key, klen) == 0) {
            dj_free(rt, o->props[i].key, o->props[i].key_len + 1);
            if (i + 1 < o->count) {
                o->props[i] = o->props[o->count - 1];
            }
            o->count--;
            return;
        }
    }
}

DjEnv *dj_env_new(DosJsRuntime *rt, DjEnv *parent) {
    DjEnv *e = (DjEnv *)dj_alloc(rt, sizeof(DjEnv));
    if (!e) return NULL;
    e->parent = parent;
    dj_gc_link(rt, &e->gc, DJ_GC_ENV);
    return e;
}

void dj_env_def(DosJsRuntime *rt, DjEnv *e, const char *name, size_t nlen, DjVal v, bool is_const) {
    if (!e || !name || rt->oom) return;
    for (size_t i = 0; i < e->count; i++) {
        if (e->vars[i].name_len == nlen && dj_memcmp(e->vars[i].name, name, nlen) == 0) {
            e->vars[i].val = v;
            e->vars[i].is_const = is_const;
            return;
        }
    }
    if (e->count >= e->cap) {
        size_t ncap = e->cap ? e->cap * 2 : 8;
        DjBinding *nv = (DjBinding *)dj_realloc(rt, e->vars, e->cap * sizeof(DjBinding), ncap * sizeof(DjBinding));
        if (!nv) return;
        e->vars = nv;
        e->cap = ncap;
    }
    char *nc = dj_strdup_n(rt, name, nlen);
    if (!nc) return;
    e->vars[e->count].name = nc;
    e->vars[e->count].name_len = nlen;
    e->vars[e->count].val = v;
    e->vars[e->count].is_const = is_const;
    e->count++;
}

bool dj_env_set(DosJsRuntime *rt, DjEnv *e, const char *name, size_t nlen, DjVal v) {
    DjEnv *cur = e;
    while (cur) {
        for (size_t i = 0; i < cur->count; i++) {
            if (cur->vars[i].name_len == nlen && dj_memcmp(cur->vars[i].name, name, nlen) == 0) {
                if (!cur->vars[i].is_const) {
                    cur->vars[i].val = v;
                }
                return true;
            }
        }
        cur = cur->parent;
    }
    /* Non-strict global fallback: define on global_obj and global_env. */
    dj_env_def(rt, rt->global_env, name, nlen, v, false);
    dj_obj_set(rt, rt->global_obj, name, nlen, v);
    return true;
}

bool dj_env_get(DjEnv *e, const char *name, size_t nlen, DjVal *out) {
    DjEnv *cur = e;
    while (cur) {
        for (size_t i = 0; i < cur->count; i++) {
            if (cur->vars[i].name_len == nlen && dj_memcmp(cur->vars[i].name, name, nlen) == 0) {
                if (out) *out = cur->vars[i].val;
                return true;
            }
        }
        cur = cur->parent;
    }
    return false;
}

DjNode *dj_node_new(DosJsRuntime *rt, DjNodeKind kind) {
    DjNode *n = (DjNode *)dj_alloc(rt, sizeof(DjNode));
    if (!n) return NULL;
    n->kind = kind;
    dj_gc_link(rt, &n->gc, DJ_GC_NODE);
    return n;
}

void dj_node_push(DosJsRuntime *rt, DjNode *n, DjNode *child) {
    if (!n || !child || rt->oom) return;
    if (n->list_len >= n->list_cap) {
        size_t ncap = n->list_cap ? n->list_cap * 2 : 4;
        DjNode **nl = (DjNode **)dj_realloc(rt, n->list, n->list_cap * sizeof(DjNode *), ncap * sizeof(DjNode *));
        if (!nl) return;
        n->list = nl;
        n->list_cap = ncap;
    }
    n->list[n->list_len++] = child;
}

/* ---- JS Coercions & Equality ---------------------------------------------------------------- */

bool dj_to_bool(DjVal v) {
    switch (v.kind) {
        case DJ_VAL_UNDEF:
        case DJ_VAL_NULL:
            return false;
        case DJ_VAL_BOOL:
            return v.u.b;
        case DJ_VAL_NUM:
            return v.u.n != 0.0 && !dj_isnan(v.u.n);
        case DJ_VAL_STR:
            return v.u.s != NULL && v.u.s->len > 0;
        default:
            return true;
    }
}

double dj_to_num(DjVal v) {
    switch (v.kind) {
        case DJ_VAL_UNDEF:  return 0.0 / 0.0;
        case DJ_VAL_NULL:   return 0.0;
        case DJ_VAL_BOOL:   return v.u.b ? 1.0 : 0.0;
        case DJ_VAL_NUM:    return v.u.n;
        case DJ_VAL_STR: {
            if (!v.u.s) return 0.0;
            bool ok = false;
            double d = dj_strtod(v.u.s->data, v.u.s->len, &ok);
            return ok ? d : (0.0 / 0.0);
        }
        default:
            return 0.0 / 0.0;
    }
}

DjStr *dj_to_str(DosJsRuntime *rt, DjVal v) {
    switch (v.kind) {
        case DJ_VAL_STR:
            return v.u.s;
        case DJ_VAL_UNDEF:
            return dj_str(rt, "undefined").u.s;
        case DJ_VAL_NULL:
            return dj_str(rt, "null").u.s;
        case DJ_VAL_BOOL:
            return dj_str(rt, v.u.b ? "true" : "false").u.s;
        case DJ_VAL_NUM: {
            char buf[64];
            size_t n = dj_dtoa(v.u.n, buf, sizeof(buf));
            return dj_str_n(rt, buf, n).u.s;
        }
        case DJ_VAL_ARR: {
            if (!v.u.a) return dj_str(rt, "").u.s;
            size_t cap = 64;
            size_t len = 0;
            char *out = (char *)dj_alloc(rt, cap);
            if (!out) return NULL;
            for (size_t i = 0; i < v.u.a->len; i++) {
                if (i > 0) {
                    if (len + 2 >= cap) {
                        size_t ncap = cap * 2;
                        char *no = (char *)dj_realloc(rt, out, cap, ncap);
                        if (!no) { dj_free(rt, out, cap); return NULL; }
                        out = no; cap = ncap;
                    }
                    out[len++] = ',';
                }
                DjVal item = v.u.a->items[i];
                if (item.kind != DJ_VAL_NULL && item.kind != DJ_VAL_UNDEF) {
                    DjStr *is = dj_to_str(rt, item);
                    if (is && is->len > 0) {
                        while (len + is->len + 1 >= cap) {
                            size_t ncap = cap * 2;
                            char *no = (char *)dj_realloc(rt, out, cap, ncap);
                            if (!no) { dj_free(rt, out, cap); return NULL; }
                            out = no; cap = ncap;
                        }
                        dj_memcpy(out + len, is->data, is->len);
                        len += is->len;
                    }
                }
            }
            DjVal res = dj_str_n(rt, out, len);
            dj_free(rt, out, cap);
            return res.u.s;
        }
        case DJ_VAL_FUNC:
        case DJ_VAL_NATIVE:
            return dj_str(rt, "[Function]").u.s;
        case DJ_VAL_OBJ:
            return dj_str(rt, "[object Object]").u.s;
        default:
            return dj_str(rt, "").u.s;
    }
}

bool dj_strict_eq(DjVal a, DjVal b) {
    if (a.kind != b.kind) return false;
    switch (a.kind) {
        case DJ_VAL_UNDEF:
        case DJ_VAL_NULL:
            return true;
        case DJ_VAL_BOOL:
            return a.u.b == b.u.b;
        case DJ_VAL_NUM:
            return !dj_isnan(a.u.n) && !dj_isnan(b.u.n) && a.u.n == b.u.n;
        case DJ_VAL_STR:
            if (!a.u.s || !b.u.s) return a.u.s == b.u.s;
            return a.u.s->len == b.u.s->len && dj_memcmp(a.u.s->data, b.u.s->data, a.u.s->len) == 0;
        case DJ_VAL_OBJ:
            if (a.u.o && b.u.o && a.u.o->obj_kind == DJ_OBJ_DOM_NODE && b.u.o->obj_kind == DJ_OBJ_DOM_NODE) {
                return a.u.o->dom_id == b.u.o->dom_id;
            }
            return a.u.o == b.u.o;
        case DJ_VAL_ARR:
            return a.u.a == b.u.a;
        case DJ_VAL_FUNC:
            return a.u.f == b.u.f;
        case DJ_VAL_NATIVE:
            return a.u.nat.fn == b.u.nat.fn && a.u.nat.ctx == b.u.nat.ctx;
        default:
            return false;
    }
}

bool dj_loose_eq(DjVal a, DjVal b) {
    if (a.kind == b.kind) return dj_strict_eq(a, b);
    if ((a.kind == DJ_VAL_NULL && b.kind == DJ_VAL_UNDEF) ||
        (a.kind == DJ_VAL_UNDEF && b.kind == DJ_VAL_NULL)) {
        return true;
    }
    if (a.kind == DJ_VAL_BOOL) return dj_loose_eq(dj_num(a.u.b ? 1.0 : 0.0), b);
    if (b.kind == DJ_VAL_BOOL) return dj_loose_eq(a, dj_num(b.u.b ? 1.0 : 0.0));
    if ((a.kind == DJ_VAL_NUM && b.kind == DJ_VAL_STR) ||
        (a.kind == DJ_VAL_STR && b.kind == DJ_VAL_NUM)) {
        double da = dj_to_num(a);
        double db = dj_to_num(b);
        return !dj_isnan(da) && !dj_isnan(db) && da == db;
    }
    return false;
}

void dj_set_error(DosJsRuntime *rt, const char *msg) {
    if (!rt || !msg) return;
    size_t l = dj_strlen(msg);
    if (l >= sizeof(rt->err_msg)) l = sizeof(rt->err_msg) - 1;
    dj_memcpy(rt->err_msg, msg, l);
    rt->err_msg[l] = '\0';
}

void dj_throw_str(DosJsRuntime *rt, const char *msg) {
    if (!rt) return;
    dj_set_error(rt, msg);
    rt->flow = FLOW_THROW;
    rt->flow_val = dj_str(rt, msg);
}

/* ---- Runtime Lifecycle ---------------------------------------------------------------------- */

DosJsRuntime *dosjs_create(const DosJsHostOps *ops, uint32_t step_limit, size_t mem_limit) {
    DosJsRuntime *rt = (DosJsRuntime *)dosjs_host_alloc(sizeof(DosJsRuntime));
    if (!rt) return NULL;
    dj_memset(rt, 0, sizeof(DosJsRuntime));
    if (ops) {
        rt->ops = *ops;
    }
    rt->mem_limit = mem_limit ? mem_limit : (8U << 20);
    rt->step_limit = step_limit ? step_limit : 200000U;
    rt->rng_state = 0xD05B705E12345678ULL;
    rt->scratch_cap = DJ_SCRATCH_CAP;
    rt->scratch = (char *)dj_alloc(rt, rt->scratch_cap);
    if (!rt->scratch) {
        dosjs_host_free(rt, sizeof(DosJsRuntime));
        return NULL;
    }
    rt->obj_proto = dj_obj_new(rt, DJ_OBJ_PLAIN);
    rt->arr_proto = dj_obj_new(rt, DJ_OBJ_PLAIN);
    rt->str_proto = dj_obj_new(rt, DJ_OBJ_PLAIN);
    rt->global_obj = dj_obj_new(rt, DJ_OBJ_PLAIN);
    rt->global_env = dj_env_new(rt, NULL);
    if (rt->oom) {
        dosjs_destroy(rt);
        return NULL;
    }
    dj_init_builtins(rt);
    dj_init_dom(rt);
    return rt;
}

void dosjs_destroy(DosJsRuntime *rt) {
    if (!rt) return;
    DjGcHdr *cur = rt->gc_head;
    while (cur) {
        DjGcHdr *next = cur->next;
        switch (cur->tag) {
            case DJ_GC_STR: {
                DjStr *s = (DjStr *)cur;
                dj_free(rt, s->data, s->len + 1);
                dj_free(rt, s, sizeof(DjStr));
                break;
            }
            case DJ_GC_OBJ: {
                DjObj *o = (DjObj *)cur;
                for (size_t i = 0; i < o->count; i++) {
                    dj_free(rt, o->props[i].key, o->props[i].key_len + 1);
                }
                dj_free(rt, o->props, o->cap * sizeof(DjProp));
                dj_free(rt, o, sizeof(DjObj));
                break;
            }
            case DJ_GC_ARR: {
                DjArr *a = (DjArr *)cur;
                dj_free(rt, a->items, a->cap * sizeof(DjVal));
                dj_free(rt, a, sizeof(DjArr));
                break;
            }
            case DJ_GC_FUNC: {
                DjFunc *f = (DjFunc *)cur;
                if (f->name) dj_free(rt, f->name, dj_strlen(f->name) + 1);
                for (int i = 0; i < f->param_count; i++) {
                    if (f->params && f->params[i]) dj_free(rt, f->params[i], dj_strlen(f->params[i]) + 1);
                }
                if (f->params) dj_free(rt, f->params, (size_t)f->param_count * sizeof(char *));
                if (f->defaults) dj_free(rt, f->defaults, (size_t)f->param_count * sizeof(DjNode *));
                dj_free(rt, f, sizeof(DjFunc));
                break;
            }
            case DJ_GC_ENV: {
                DjEnv *e = (DjEnv *)cur;
                for (size_t i = 0; i < e->count; i++) {
                    dj_free(rt, e->vars[i].name, e->vars[i].name_len + 1);
                }
                dj_free(rt, e->vars, e->cap * sizeof(DjBinding));
                dj_free(rt, e, sizeof(DjEnv));
                break;
            }
            case DJ_GC_NODE: {
                DjNode *n = (DjNode *)cur;
                if (n->str) dj_free(rt, n->str, n->str_len + 1);
                if (n->list) dj_free(rt, n->list, n->list_cap * sizeof(DjNode *));
                if (n->names) {
                    for (size_t i = 0; i < n->names_len; i++) {
                        if (n->names[i]) dj_free(rt, n->names[i], dj_strlen(n->names[i]) + 1);
                    }
                    dj_free(rt, n->names, n->names_len * sizeof(char *));
                }
                dj_free(rt, n, sizeof(DjNode));
                break;
            }
            default:
                break;
        }
        cur = next;
    }
    if (rt->scratch) {
        dj_free(rt, rt->scratch, rt->scratch_cap);
    }
    dosjs_host_free(rt, sizeof(DosJsRuntime));
}

void dosjs_reset_steps(DosJsRuntime *rt, uint32_t step_limit) {
    if (!rt) return;
    rt->steps = 0;
    rt->timed_out = false;
    if (step_limit > 0) {
        rt->step_limit = step_limit;
    }
    rt->flow = FLOW_NONE;
    rt->flow_val = dj_undef();
    rt->err_msg[0] = '\0';
}

uint32_t dosjs_pending_timers(const DosJsRuntime *rt) {
    if (!rt) return 0;
    uint32_t c = 0;
    for (int i = 0; i < DJ_MAX_TIMERS; i++) {
        if (rt->timers[i].active) c++;
    }
    return c;
}

#ifndef DOSJS_INTERNAL_H
#define DOSJS_INTERNAL_H

#include "dosjs.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- Constants & Safety Caps ---------------------------------------------------------------- */

#define DJ_MAX_DEPTH     96
#define DJ_MAX_ARGS      64
#define DJ_MAX_TIMERS    64
#define DJ_MAX_LISTENERS 256
#define DJ_SCRATCH_CAP   65536

/* ---- Value Types ---------------------------------------------------------------------------- */

typedef enum {
    DJ_VAL_UNDEF = 0,
    DJ_VAL_NULL,
    DJ_VAL_BOOL,
    DJ_VAL_NUM,
    DJ_VAL_STR,
    DJ_VAL_OBJ,
    DJ_VAL_ARR,
    DJ_VAL_FUNC,
    DJ_VAL_NATIVE,
} DjValKind;

typedef struct DjStr DjStr;
typedef struct DjObj DjObj;
typedef struct DjArr DjArr;
typedef struct DjFunc DjFunc;
typedef struct DjEnv DjEnv;
typedef struct DjNode DjNode;
typedef struct DjVal DjVal;

typedef DjVal (*DjNativeFn)(DosJsRuntime *rt, DjVal this_val, const DjVal *args, int argc, void *ctx);

struct DjVal {
    DjValKind kind;
    union {
        bool b;
        double n;
        DjStr *s;
        DjObj *o;
        DjArr *a;
        DjFunc *f;
        struct {
            DjNativeFn fn;
            void *ctx;
        } nat;
    } u;
};

/* Heap-tracked header so every allocation is freed cleanly on dosjs_destroy(). */
typedef struct DjGcHdr {
    struct DjGcHdr *next;
    uint32_t tag;
    uint32_t reserved;
} DjGcHdr;

#define DJ_GC_STR  1u
#define DJ_GC_OBJ  2u
#define DJ_GC_ARR  3u
#define DJ_GC_FUNC 4u
#define DJ_GC_ENV  5u
#define DJ_GC_NODE 6u

struct DjStr {
    DjGcHdr gc;
    size_t len;
    char *data;
};

typedef struct DjProp {
    char *key;
    size_t key_len;
    DjVal val;
} DjProp;

typedef enum {
    DJ_OBJ_PLAIN = 0,
    DJ_OBJ_DOM_NODE,
    DJ_OBJ_STYLE,
    DJ_OBJ_CLASSLIST,
    DJ_OBJ_LOCATION,
    DJ_OBJ_STORAGE,
    DJ_OBJ_EVENT,
    DJ_OBJ_XHR,
    DJ_OBJ_PROMISE,
    DJ_OBJ_MAP,
    DJ_OBJ_SET,
    DJ_OBJ_URL,
    DJ_OBJ_REGEXP,
} DjObjKind;

struct DjObj {
    DjGcHdr gc;
    DjObjKind obj_kind;
    int64_t dom_id;
    DjObj *proto;
    DjProp *props;
    size_t count;
    size_t cap;
};

struct DjArr {
    DjGcHdr gc;
    DjVal *items;
    size_t len;
    size_t cap;
};

struct DjFunc {
    DjGcHdr gc;
    char *name;
    char **params;
    DjNode **defaults;
    int param_count;
    bool has_rest;
    bool is_arrow;
    DjNode *body;
    DjEnv *closure;
    DjObj *proto_obj;
};

typedef struct DjBinding {
    char *name;
    size_t name_len;
    DjVal val;
    bool is_const;
} DjBinding;

struct DjEnv {
    DjGcHdr gc;
    DjEnv *parent;
    DjBinding *vars;
    size_t count;
    size_t cap;
};

/* ---- AST Node Kinds ------------------------------------------------------------------------- */

typedef enum {
    ND_NUM = 1,
    ND_STR,
    ND_BOOL,
    ND_NULL,
    ND_UNDEF,
    ND_IDENT,
    ND_THIS,
    ND_ARRAY,
    ND_OBJECT,
    ND_TEMPLATE,
    ND_UNARY,
    ND_UPDATE,
    ND_BINARY,
    ND_ASSIGN,
    ND_TERNARY,
    ND_MEMBER,
    ND_INDEX,
    ND_CALL,
    ND_NEW,
    ND_FUNC,
    ND_CLASS,
    ND_SPREAD,
    ND_BLOCK,
    ND_VAR_DECL,
    ND_EXPR_STMT,
    ND_IF,
    ND_WHILE,
    ND_DO_WHILE,
    ND_FOR,
    ND_FOR_IN,
    ND_FOR_OF,
    ND_RETURN,
    ND_BREAK,
    ND_CONTINUE,
    ND_THROW,
    ND_TRY,
    ND_SWITCH,
    ND_EMPTY,
    ND_PROGRAM,
} DjNodeKind;

typedef enum {
    OP_ADD = 1, OP_SUB, OP_MUL, OP_DIV, OP_MOD, OP_POW,
    OP_EQ, OP_NEQ, OP_SEQ, OP_SNEQ,
    OP_LT, OP_LE, OP_GT, OP_GE,
    OP_AND, OP_OR, OP_NULLISH,
    OP_BITAND, OP_BITOR, OP_BITXOR, OP_SHL, OP_SHR, OP_USHR,
    OP_IN, OP_INSTANCEOF, OP_COMMA,
    OP_NEG, OP_POS, OP_NOT, OP_BITNOT, OP_TYPEOF, OP_VOID, OP_DELETE,
    OP_INC_PRE, OP_DEC_PRE, OP_INC_POST, OP_DEC_POST,
    OP_ASSIGN, OP_ADD_EQ, OP_SUB_EQ, OP_MUL_EQ, OP_DIV_EQ, OP_MOD_EQ,
    OP_AND_EQ, OP_OR_EQ, OP_NULLISH_EQ,
} DjOp;

struct DjNode {
    DjGcHdr gc;
    DjNodeKind kind;
    DjOp op;
    bool flag;      /* optional chaining / is_const / is_let / is_arrow / computed */
    bool flag2;     /* has_rest / is_default_case / etc. */
    double num;
    char *str;
    size_t str_len;
    DjNode *a;
    DjNode *b;
    DjNode *c;
    DjNode *d;
    DjNode **list;
    size_t list_len;
    size_t list_cap;
    char **names;
    size_t names_len;
};

/* ---- Timers & Event Listeners --------------------------------------------------------------- */

typedef struct DjListener {
    int64_t node_id; /* -1 = document, -2 = window, >=0 = DOM node */
    char type[32];
    DjVal cb;
} DjListener;

typedef struct DjTimer {
    uint32_t id;
    bool active;
    bool repeat;
    int64_t fire_ms;
    int64_t interval_ms;
    DjVal cb;
} DjTimer;

/* ---- Runtime State -------------------------------------------------------------------------- */

typedef enum {
    FLOW_NONE = 0,
    FLOW_RETURN,
    FLOW_BREAK,
    FLOW_CONTINUE,
    FLOW_THROW,
} DjFlow;

struct DosJsRuntime {
    DosJsHostOps ops;
    size_t mem_used;
    size_t mem_limit;
    uint32_t steps;
    uint32_t step_limit;
    int depth;
    bool oom;
    bool timed_out;

    DjFlow flow;
    DjVal flow_val;
    char err_msg[256];

    DjGcHdr *gc_head;
    DjEnv *global_env;
    DjObj *global_obj;
    DjObj *obj_proto;
    DjObj *arr_proto;
    DjObj *str_proto;

    DjListener listeners[DJ_MAX_LISTENERS];
    size_t listener_count;

    DjTimer timers[DJ_MAX_TIMERS];
    uint32_t next_timer_id;

    uint64_t rng_state;
    char *scratch;
    size_t scratch_cap;
};

/* ---- Freestanding Memory & String Utilities (`dosjs_core.c`) -------------------------------- */

void *dj_alloc(DosJsRuntime *rt, size_t n);
void *dj_realloc(DosJsRuntime *rt, void *p, size_t old_n, size_t new_n);
void dj_free(DosJsRuntime *rt, void *p, size_t n);
char *dj_strdup_n(DosJsRuntime *rt, const char *s, size_t n);
char *dj_strdup(DosJsRuntime *rt, const char *s);

void dj_memcpy(void *dst, const void *src, size_t n);
void dj_memmove(void *dst, const void *src, size_t n);
void dj_memset(void *dst, int c, size_t n);
int dj_memcmp(const void *a, const void *b, size_t n);
size_t dj_strlen(const char *s);
int dj_strcmp(const char *a, const char *b);
int dj_strncmp(const char *a, const char *b, size_t n);
int dj_strcasecmp(const char *a, const char *b);
bool dj_is_space(char c);
bool dj_is_digit(char c);
bool dj_is_alpha(char c);
bool dj_is_ident_start(char c);
bool dj_is_ident_part(char c);

double dj_strtod(const char *s, size_t len, bool *ok);
size_t dj_dtoa(double v, char *buf, size_t cap);
size_t dj_i64toa(int64_t v, char *buf, size_t cap);
int64_t dj_atoi64(const char *s, size_t len);
bool dj_isnan(double v);
bool dj_isinf(double v);
double dj_floor(double v);
double dj_ceil(double v);
double dj_trunc(double v);
double dj_fmod(double a, double b);
double dj_sqrt(double v);
double dj_pow(double base, double exp);
double dj_sin(double x);
double dj_cos(double x);

/* ---- Value, Object, Array, Env Constructors (`dosjs_core.c`) -------------------------------- */

DjVal dj_undef(void);
DjVal dj_null(void);
DjVal dj_bool(bool b);
DjVal dj_num(double n);
DjVal dj_str_n(DosJsRuntime *rt, const char *s, size_t len);
DjVal dj_str(DosJsRuntime *rt, const char *s);
DjVal dj_native(DjNativeFn fn, void *ctx);

DjObj *dj_obj_new(DosJsRuntime *rt, DjObjKind kind);
DjVal dj_obj_val(DjObj *o);
DjArr *dj_arr_new(DosJsRuntime *rt, size_t cap);
DjVal dj_arr_val(DjArr *a);
void dj_arr_push(DosJsRuntime *rt, DjArr *a, DjVal v);

DjVal dj_obj_get(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen);
DjVal dj_obj_get_s(DosJsRuntime *rt, DjObj *o, const char *key);
bool dj_obj_has_own(DjObj *o, const char *key, size_t klen);
void dj_obj_set(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen, DjVal v);
void dj_obj_set_s(DosJsRuntime *rt, DjObj *o, const char *key, DjVal v);
void dj_obj_del(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen);

DjEnv *dj_env_new(DosJsRuntime *rt, DjEnv *parent);
void dj_env_def(DosJsRuntime *rt, DjEnv *e, const char *name, size_t nlen, DjVal v, bool is_const);
bool dj_env_set(DosJsRuntime *rt, DjEnv *e, const char *name, size_t nlen, DjVal v);
bool dj_env_get(DjEnv *e, const char *name, size_t nlen, DjVal *out);

DjNode *dj_node_new(DosJsRuntime *rt, DjNodeKind kind);
void dj_node_push(DosJsRuntime *rt, DjNode *n, DjNode *child);

bool dj_to_bool(DjVal v);
double dj_to_num(DjVal v);
DjStr *dj_to_str(DosJsRuntime *rt, DjVal v);
bool dj_strict_eq(DjVal a, DjVal b);
bool dj_loose_eq(DjVal a, DjVal b);
void dj_set_error(DosJsRuntime *rt, const char *msg);
void dj_throw_str(DosJsRuntime *rt, const char *msg);

/* ---- Parser (`dosjs_parse.c`) --------------------------------------------------------------- */

DjNode *dj_parse_program(DosJsRuntime *rt, const char *src, size_t len);

/* ---- Evaluator & Builtins (`dosjs_eval.c`) -------------------------------------------------- */

DjVal dj_eval_node(DosJsRuntime *rt, DjNode *n, DjEnv *env, DjVal this_val);
DjVal dj_call_val(DosJsRuntime *rt, DjVal callee, DjVal this_val, const DjVal *args, int argc);
DjVal dj_get_prop(DosJsRuntime *rt, DjVal target, const char *key, size_t klen);
void dj_set_prop(DosJsRuntime *rt, DjVal target, const char *key, size_t klen, DjVal val);
void dj_init_builtins(DosJsRuntime *rt);

/* ---- DOM & Browser Web APIs (`dosjs_dom.c`) ------------------------------------------------- */

void dj_init_dom(DosJsRuntime *rt);
DjObj *dj_make_dom_element(DosJsRuntime *rt, int64_t node_id);
DjVal dj_dom_get_prop(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen);
bool dj_dom_set_prop(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen, DjVal val);

#endif /* DOSJS_INTERNAL_H */

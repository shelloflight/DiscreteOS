#include "dosjs_internal.h"

/* ---- Lexer ---------------------------------------------------------------------------------- */

typedef enum {
    TK_EOF = 0,
    TK_NUM,
    TK_STR,
    TK_IDENT,
    TK_TPL_START, /* `text${ */
    TK_TPL_END,   /* `text` (no interp) or }text` */
    TK_LPAREN, TK_RPAREN, TK_LBRACE, TK_RBRACE, TK_LBRACK, TK_RBRACK,
    TK_SEMI, TK_COMMA, TK_DOT, TK_DOTDOTDOT, TK_COLON, TK_QUEST, TK_QUEST_DOT,
    TK_ARROW,
    TK_PLUS, TK_MINUS, TK_STAR, TK_STARSTAR, TK_SLASH, TK_PERCENT,
    TK_PLUSPLUS, TK_MINUSMINUS,
    TK_ASSIGN, TK_PLUS_EQ, TK_MINUS_EQ, TK_STAR_EQ, TK_SLASH_EQ, TK_MOD_EQ,
    TK_AND_EQ, TK_OR_EQ, TK_NULLISH_EQ,
    TK_EQ, TK_NEQ, TK_SEQ, TK_SNEQ,
    TK_LT, TK_LE, TK_GT, TK_GE,
    TK_AND, TK_OR, TK_NULLISH, TK_NOT,
    TK_BITAND, TK_BITOR, TK_BITXOR, TK_BITNOT,
    TK_SHL, TK_SHR, TK_USHR,
} DjTokKind;

typedef struct DjTok {
    DjTokKind kind;
    const char *start;
    size_t len;
    double num;
    char *decoded;
    size_t decoded_len;
    bool had_newline;
} DjTok;

typedef struct DjParser {
    DosJsRuntime *rt;
    const char *src;
    size_t len;
    size_t pos;
    DjTok cur;
    DjTok prev;
    int depth;
    bool err;
    bool can_regex;
} DjParser;

static bool tok_is_kw(const DjTok *t, const char *kw) {
    if (t->kind != TK_IDENT) return false;
    size_t kl = dj_strlen(kw);
    return t->len == kl && dj_memcmp(t->start, kw, kl) == 0;
}

static void skip_ws_and_comments(DjParser *p, bool *newline) {
    *newline = false;
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == '\n' || c == '\r') {
            *newline = true;
            p->pos++;
        } else if (dj_is_space(c)) {
            p->pos++;
        } else if (c == '/' && p->pos + 1 < p->len && p->src[p->pos + 1] == '/') {
            p->pos += 2;
            while (p->pos < p->len && p->src[p->pos] != '\n') p->pos++;
        } else if (c == '/' && p->pos + 1 < p->len && p->src[p->pos + 1] == '*') {
            p->pos += 2;
            while (p->pos + 1 < p->len && !(p->src[p->pos] == '*' && p->src[p->pos + 1] == '/')) {
                if (p->src[p->pos] == '\n') *newline = true;
                p->pos++;
            }
            if (p->pos + 1 < p->len) p->pos += 2;
            else p->pos = p->len;
        } else if (c == '<' && p->pos + 3 < p->len && dj_strncmp(p->src + p->pos, "<!--", 4) == 0) {
            while (p->pos < p->len && p->src[p->pos] != '\n') p->pos++;
        } else {
            break;
        }
    }
}

static char *decode_string_lit(DosJsRuntime *rt, const char *s, size_t len, size_t *out_len) {
    char *buf = (char *)dj_alloc(rt, len + 1);
    if (!buf) {
        if (out_len) *out_len = 0;
        return NULL;
    }
    size_t w = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '\\' && i + 1 < len) {
            i++;
            switch (s[i]) {
                case 'n':  buf[w++] = '\n'; break;
                case 'r':  buf[w++] = '\r'; break;
                case 't':  buf[w++] = '\t'; break;
                case '0':  buf[w++] = '\0'; break;
                case '\\': buf[w++] = '\\'; break;
                case '\'': buf[w++] = '\''; break;
                case '"':  buf[w++] = '"';  break;
                case '`':  buf[w++] = '`';  break;
                case '$':  buf[w++] = '$';  break;
                case '\n': break;
                case 'x':
                    if (i + 2 < len) {
                        uint32_t v = 0;
                        for (int k = 1; k <= 2; k++) {
                            char h = s[i + (size_t)k];
                            v <<= 4;
                            if (h >= '0' && h <= '9') v |= (uint32_t)(h - '0');
                            else if (h >= 'a' && h <= 'f') v |= (uint32_t)(10 + h - 'a');
                            else if (h >= 'A' && h <= 'F') v |= (uint32_t)(10 + h - 'A');
                        }
                        buf[w++] = (char)(v & 0xFF);
                        i += 2;
                    }
                    break;
                case 'u':
                    if (i + 4 < len && s[i + 1] != '{') {
                        uint32_t v = 0;
                        for (int k = 1; k <= 4; k++) {
                            char h = s[i + (size_t)k];
                            v <<= 4;
                            if (h >= '0' && h <= '9') v |= (uint32_t)(h - '0');
                            else if (h >= 'a' && h <= 'f') v |= (uint32_t)(10 + h - 'a');
                            else if (h >= 'A' && h <= 'F') v |= (uint32_t)(10 + h - 'A');
                        }
                        if (v < 0x80) {
                            buf[w++] = (char)v;
                        } else if (v < 0x800 && w + 1 < len) {
                            buf[w++] = (char)(0xC0 | (v >> 6));
                            buf[w++] = (char)(0x80 | (v & 0x3F));
                        } else {
                            buf[w++] = '?';
                        }
                        i += 4;
                    }
                    break;
                default:
                    buf[w++] = s[i];
                    break;
            }
        } else {
            buf[w++] = s[i];
        }
    }
    buf[w] = '\0';
    if (w != len) {
        char *exact = (char *)dj_alloc(rt, w + 1);
        if (!exact) {
            dj_free(rt, buf, len + 1);
            if (out_len) *out_len = 0;
            return NULL;
        }
        dj_memcpy(exact, buf, w + 1);
        dj_free(rt, buf, len + 1);
        buf = exact;
    }
    if (out_len) *out_len = w;
    return buf;
}

static void next_tok(DjParser *p) {
    if (p->prev.decoded) {
        dj_free(p->rt, p->prev.decoded, p->prev.decoded_len + 1);
    }
    p->prev = p->cur;
    dj_memset(&p->cur, 0, sizeof(p->cur));
    bool nl = false;
    skip_ws_and_comments(p, &nl);
    p->cur.had_newline = nl;
    if (p->pos >= p->len || p->rt->oom) {
        p->cur.kind = TK_EOF;
        return;
    }
    p->cur.start = p->src + p->pos;
    char c = p->src[p->pos];

    /* Regex literal when in expression start position. */
    if (c == '/' && p->can_regex && p->pos + 1 < p->len &&
        p->src[p->pos + 1] != '/' && p->src[p->pos + 1] != '*') {
        p->pos++;
        size_t rs = p->pos;
        bool in_class = false;
        while (p->pos < p->len) {
            char rc = p->src[p->pos++];
            if (rc == '\\' && p->pos < p->len) { p->pos++; continue; }
            if (rc == '[') in_class = true;
            else if (rc == ']') in_class = false;
            else if (rc == '/' && !in_class) break;
            else if (rc == '\n') break;
        }
        size_t rlen = (p->pos > rs) ? (p->pos - rs - 1) : 0;
        while (p->pos < p->len && dj_is_alpha(p->src[p->pos])) p->pos++;
        p->cur.kind = TK_STR;
        p->cur.decoded = dj_strdup_n(p->rt, p->src + rs, rlen);
        p->cur.decoded_len = rlen;
        p->cur.len = (size_t)((p->src + p->pos) - p->cur.start);
        p->can_regex = false;
        return;
    }

    /* String literal */
    if (c == '\'' || c == '"') {
        char q = c;
        p->pos++;
        size_t s0 = p->pos;
        while (p->pos < p->len && p->src[p->pos] != q) {
            if (p->src[p->pos] == '\\' && p->pos + 1 < p->len) p->pos += 2;
            else p->pos++;
        }
        size_t slen = p->pos - s0;
        if (p->pos < p->len && p->src[p->pos] == q) p->pos++;
        p->cur.kind = TK_STR;
        p->cur.decoded = decode_string_lit(p->rt, p->src + s0, slen, &p->cur.decoded_len);
        p->cur.len = (size_t)((p->src + p->pos) - p->cur.start);
        p->can_regex = false;
        return;
    }

    /* Template literal */
    if (c == '`') {
        p->pos++;
        size_t s0 = p->pos;
        while (p->pos < p->len && p->src[p->pos] != '`') {
            if (p->src[p->pos] == '\\' && p->pos + 1 < p->len) { p->pos += 2; continue; }
            if (p->src[p->pos] == '$' && p->pos + 1 < p->len && p->src[p->pos + 1] == '{') {
                size_t slen = p->pos - s0;
                p->pos += 2;
                p->cur.kind = TK_TPL_START;
                p->cur.decoded = decode_string_lit(p->rt, p->src + s0, slen, &p->cur.decoded_len);
                p->can_regex = true;
                return;
            }
            p->pos++;
        }
        size_t slen = p->pos - s0;
        if (p->pos < p->len && p->src[p->pos] == '`') p->pos++;
        p->cur.kind = TK_TPL_END;
        p->cur.decoded = decode_string_lit(p->rt, p->src + s0, slen, &p->cur.decoded_len);
        p->can_regex = false;
        return;
    }

    /* Number literal */
    if (dj_is_digit(c) || (c == '.' && p->pos + 1 < p->len && dj_is_digit(p->src[p->pos + 1]))) {
        size_t s0 = p->pos;
        if (c == '0' && p->pos + 1 < p->len && (p->src[p->pos + 1] == 'x' || p->src[p->pos + 1] == 'X')) {
            p->pos += 2;
            while (p->pos < p->len && (dj_is_digit(p->src[p->pos]) ||
                   (p->src[p->pos] >= 'a' && p->src[p->pos] <= 'f') ||
                   (p->src[p->pos] >= 'A' && p->src[p->pos] <= 'F') || p->src[p->pos] == '_')) {
                p->pos++;
            }
        } else {
            while (p->pos < p->len && (dj_is_digit(p->src[p->pos]) || p->src[p->pos] == '_')) p->pos++;
            if (p->pos < p->len && p->src[p->pos] == '.') {
                p->pos++;
                while (p->pos < p->len && (dj_is_digit(p->src[p->pos]) || p->src[p->pos] == '_')) p->pos++;
            }
            if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
                p->pos++;
                if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) p->pos++;
                while (p->pos < p->len && dj_is_digit(p->src[p->pos])) p->pos++;
            }
        }
        size_t num_len = p->pos - s0;
        if (p->pos < p->len && p->src[p->pos] == 'n') p->pos++; /* BigInt suffix tolerated */
        p->cur.kind = TK_NUM;
        p->cur.len = p->pos - s0;
        bool ok = false;
        p->cur.num = dj_strtod(p->src + s0, num_len, &ok);
        p->can_regex = false;
        return;
    }

    /* Identifier / Keyword */
    if (dj_is_ident_start(c)) {
        size_t s0 = p->pos;
        while (p->pos < p->len && dj_is_ident_part(p->src[p->pos])) p->pos++;
        p->cur.kind = TK_IDENT;
        p->cur.len = p->pos - s0;
        p->can_regex = tok_is_kw(&p->cur, "return") || tok_is_kw(&p->cur, "throw") ||
                       tok_is_kw(&p->cur, "typeof") || tok_is_kw(&p->cur, "in") ||
                       tok_is_kw(&p->cur, "case") || tok_is_kw(&p->cur, "else");
        return;
    }

    /* Punctuation & Operators */
    size_t rem = p->len - p->pos;
    const char *s = p->src + p->pos;
    p->can_regex = true;
    if (rem >= 3) {
        if (dj_strncmp(s, "===", 3) == 0) { p->cur.kind = TK_SEQ; p->pos += 3; return; }
        if (dj_strncmp(s, "!==", 3) == 0) { p->cur.kind = TK_SNEQ; p->pos += 3; return; }
        if (dj_strncmp(s, ">>>", 3) == 0) { p->cur.kind = TK_USHR; p->pos += 3; return; }
        if (dj_strncmp(s, "...", 3) == 0) { p->cur.kind = TK_DOTDOTDOT; p->pos += 3; return; }
        if (dj_strncmp(s, "&&=", 3) == 0) { p->cur.kind = TK_AND_EQ; p->pos += 3; return; }
        if (dj_strncmp(s, "||=", 3) == 0) { p->cur.kind = TK_OR_EQ; p->pos += 3; return; }
        if (dj_strncmp(s, "?" "?=", 3) == 0) { p->cur.kind = TK_NULLISH_EQ; p->pos += 3; return; }
    }
    if (rem >= 2) {
        if (dj_strncmp(s, "=>", 2) == 0) { p->cur.kind = TK_ARROW; p->pos += 2; return; }
        if (dj_strncmp(s, "==", 2) == 0) { p->cur.kind = TK_EQ; p->pos += 2; return; }
        if (dj_strncmp(s, "!=", 2) == 0) { p->cur.kind = TK_NEQ; p->pos += 2; return; }
        if (dj_strncmp(s, "<=", 2) == 0) { p->cur.kind = TK_LE; p->pos += 2; return; }
        if (dj_strncmp(s, ">=", 2) == 0) { p->cur.kind = TK_GE; p->pos += 2; return; }
        if (dj_strncmp(s, "&&", 2) == 0) { p->cur.kind = TK_AND; p->pos += 2; return; }
        if (dj_strncmp(s, "||", 2) == 0) { p->cur.kind = TK_OR; p->pos += 2; return; }
        if (dj_strncmp(s, "??", 2) == 0) { p->cur.kind = TK_NULLISH; p->pos += 2; return; }
        if (dj_strncmp(s, "?.", 2) == 0) { p->cur.kind = TK_QUEST_DOT; p->pos += 2; return; }
        if (dj_strncmp(s, "++", 2) == 0) { p->cur.kind = TK_PLUSPLUS; p->pos += 2; p->can_regex = false; return; }
        if (dj_strncmp(s, "--", 2) == 0) { p->cur.kind = TK_MINUSMINUS; p->pos += 2; p->can_regex = false; return; }
        if (dj_strncmp(s, "+=", 2) == 0) { p->cur.kind = TK_PLUS_EQ; p->pos += 2; return; }
        if (dj_strncmp(s, "-=", 2) == 0) { p->cur.kind = TK_MINUS_EQ; p->pos += 2; return; }
        if (dj_strncmp(s, "*=", 2) == 0) { p->cur.kind = TK_STAR_EQ; p->pos += 2; return; }
        if (dj_strncmp(s, "/=", 2) == 0) { p->cur.kind = TK_SLASH_EQ; p->pos += 2; return; }
        if (dj_strncmp(s, "%=", 2) == 0) { p->cur.kind = TK_MOD_EQ; p->pos += 2; return; }
        if (dj_strncmp(s, "**", 2) == 0) { p->cur.kind = TK_STARSTAR; p->pos += 2; return; }
        if (dj_strncmp(s, "<<", 2) == 0) { p->cur.kind = TK_SHL; p->pos += 2; return; }
        if (dj_strncmp(s, ">>", 2) == 0) { p->cur.kind = TK_SHR; p->pos += 2; return; }
    }
    p->pos++;
    switch (c) {
        case '(': p->cur.kind = TK_LPAREN; break;
        case ')': p->cur.kind = TK_RPAREN; p->can_regex = false; break;
        case '{': p->cur.kind = TK_LBRACE; break;
        case '}': p->cur.kind = TK_RBRACE; p->can_regex = false; break;
        case '[': p->cur.kind = TK_LBRACK; break;
        case ']': p->cur.kind = TK_RBRACK; p->can_regex = false; break;
        case ';': p->cur.kind = TK_SEMI; break;
        case ',': p->cur.kind = TK_COMMA; break;
        case '.': p->cur.kind = TK_DOT; break;
        case ':': p->cur.kind = TK_COLON; break;
        case '?': p->cur.kind = TK_QUEST; break;
        case '+': p->cur.kind = TK_PLUS; break;
        case '-': p->cur.kind = TK_MINUS; break;
        case '*': p->cur.kind = TK_STAR; break;
        case '/': p->cur.kind = TK_SLASH; break;
        case '%': p->cur.kind = TK_PERCENT; break;
        case '=': p->cur.kind = TK_ASSIGN; break;
        case '<': p->cur.kind = TK_LT; break;
        case '>': p->cur.kind = TK_GT; break;
        case '!': p->cur.kind = TK_NOT; break;
        case '&': p->cur.kind = TK_BITAND; break;
        case '|': p->cur.kind = TK_BITOR; break;
        case '^': p->cur.kind = TK_BITXOR; break;
        case '~': p->cur.kind = TK_BITNOT; break;
        default:  p->cur.kind = TK_EOF; break;
    }
}

static bool accept(DjParser *p, DjTokKind k) {
    if (p->cur.kind == k) { next_tok(p); return true; }
    return false;
}

static void expect_semi(DjParser *p) {
    if (p->cur.kind == TK_SEMI) next_tok(p);
}

/* ---- Forward Declarations ------------------------------------------------------------------- */

static DjNode *parse_stmt(DjParser *p);
static DjNode *parse_expr(DjParser *p);
static DjNode *parse_assign(DjParser *p);
static DjNode *parse_block(DjParser *p);

static DjNode *parse_func_expr(DjParser *p, bool is_arrow, const char *opt_name, size_t opt_len) {
    DjNode *fn = dj_node_new(p->rt, ND_FUNC);
    if (!fn) return NULL;
    fn->flag = is_arrow;
    if (opt_name && opt_len > 0) {
        fn->str = dj_strdup_n(p->rt, opt_name, opt_len);
        fn->str_len = opt_len;
    }
    char *params[DJ_MAX_ARGS];
    DjNode *defs[DJ_MAX_ARGS];
    size_t pc = 0;
    if (accept(p, TK_LPAREN)) {
        while (p->cur.kind != TK_RPAREN && p->cur.kind != TK_EOF && pc < DJ_MAX_ARGS) {
            if (accept(p, TK_DOTDOTDOT)) {
                fn->flag2 = true;
            }
            if (p->cur.kind == TK_IDENT) {
                params[pc] = dj_strdup_n(p->rt, p->cur.start, p->cur.len);
                next_tok(p);
                defs[pc] = accept(p, TK_ASSIGN) ? parse_assign(p) : NULL;
                pc++;
            } else if (p->cur.kind == TK_LBRACE || p->cur.kind == TK_LBRACK) {
                /* Skip destructured param cleanly while keeping positional slot. */
                DjTokKind open = p->cur.kind;
                DjTokKind close = (open == TK_LBRACE) ? TK_RBRACE : TK_RBRACK;
                int nest = 0;
                do {
                    if (p->cur.kind == open) nest++;
                    else if (p->cur.kind == close) nest--;
                    next_tok(p);
                } while (nest > 0 && p->cur.kind != TK_EOF);
                params[pc] = dj_strdup(p->rt, "_arg");
                defs[pc] = accept(p, TK_ASSIGN) ? parse_assign(p) : NULL;
                pc++;
            } else {
                next_tok(p);
            }
            if (!accept(p, TK_COMMA)) break;
        }
        accept(p, TK_RPAREN);
    }
    if (is_arrow) {
        accept(p, TK_ARROW);
    }
    if (pc > 0) {
        fn->names = (char **)dj_alloc(p->rt, pc * sizeof(char *));
        if (fn->names) {
            for (size_t i = 0; i < pc; i++) fn->names[i] = params[i];
            fn->names_len = pc;
        }
        for (size_t i = 0; i < pc; i++) {
            dj_node_push(p->rt, fn, defs[i] ? defs[i] : dj_node_new(p->rt, ND_EMPTY));
        }
    }
    if (p->cur.kind == TK_LBRACE) {
        fn->a = parse_block(p);
    } else if (is_arrow) {
        DjNode *ret = dj_node_new(p->rt, ND_RETURN);
        if (ret) ret->a = parse_assign(p);
        fn->a = ret;
    } else {
        fn->a = dj_node_new(p->rt, ND_EMPTY);
    }
    return fn;
}

/* Look ahead from '(' to see if this is an arrow function `(a, b) => ...`. */
static bool looks_like_arrow_params(const DjParser *p) {
    size_t i = p->pos;
    int depth = 1;
    while (i < p->len && depth > 0) {
        char c = p->src[i++];
        if (c == '(') depth++;
        else if (c == ')') depth--;
        else if (c == '\'' || c == '"' || c == '`') {
            char q = c;
            while (i < p->len && p->src[i] != q) {
                if (p->src[i] == '\\' && i + 1 < p->len) i += 2;
                else i++;
            }
            if (i < p->len) i++;
        }
    }
    while (i < p->len && dj_is_space(p->src[i])) i++;
    return (i + 1 < p->len && p->src[i] == '=' && p->src[i + 1] == '>');
}

static DjNode *parse_primary(DjParser *p) {
    if (p->depth >= DJ_MAX_DEPTH || p->rt->oom) {
        p->err = true;
        return dj_node_new(p->rt, ND_UNDEF);
    }
    p->depth++;
    DjNode *res = NULL;

    if (p->cur.kind == TK_NUM) {
        res = dj_node_new(p->rt, ND_NUM);
        if (res) res->num = p->cur.num;
        next_tok(p);
    } else if (p->cur.kind == TK_STR || p->cur.kind == TK_TPL_END) {
        res = dj_node_new(p->rt, ND_STR);
        if (res) {
            res->str = p->cur.decoded;
            res->str_len = p->cur.decoded_len;
            p->cur.decoded = NULL;
            p->cur.decoded_len = 0;
        }
        next_tok(p);
    } else if (p->cur.kind == TK_TPL_START) {
        res = dj_node_new(p->rt, ND_TEMPLATE);
        if (res) {
            DjNode *s0 = dj_node_new(p->rt, ND_STR);
            if (s0) {
                s0->str = p->cur.decoded;
                s0->str_len = p->cur.decoded_len;
                p->cur.decoded = NULL;
                p->cur.decoded_len = 0;
            }
            dj_node_push(p->rt, res, s0);
            for (;;) {
                next_tok(p);
                dj_node_push(p->rt, res, parse_expr(p));
                /* After expression, expect '}' and scan continuation of template literal. */
                if (p->cur.kind != TK_RBRACE) break;
                size_t s1 = p->pos;
                bool more = false;
                while (p->pos < p->len && p->src[p->pos] != '`') {
                    if (p->src[p->pos] == '\\' && p->pos + 1 < p->len) { p->pos += 2; continue; }
                    if (p->src[p->pos] == '$' && p->pos + 1 < p->len && p->src[p->pos + 1] == '{') {
                        more = true;
                        break;
                    }
                    p->pos++;
                }
                size_t slen = p->pos - s1;
                DjNode *sn = dj_node_new(p->rt, ND_STR);
                if (sn) sn->str = decode_string_lit(p->rt, p->src + s1, slen, &sn->str_len);
                dj_node_push(p->rt, res, sn);
                if (more) {
                    p->pos += 2;
                } else {
                    if (p->pos < p->len && p->src[p->pos] == '`') p->pos++;
                    next_tok(p);
                    break;
                }
            }
        }
    } else if (tok_is_kw(&p->cur, "true") || tok_is_kw(&p->cur, "false")) {
        res = dj_node_new(p->rt, ND_BOOL);
        if (res) res->flag = tok_is_kw(&p->cur, "true");
        next_tok(p);
    } else if (tok_is_kw(&p->cur, "null")) {
        res = dj_node_new(p->rt, ND_NULL);
        next_tok(p);
    } else if (tok_is_kw(&p->cur, "undefined")) {
        res = dj_node_new(p->rt, ND_UNDEF);
        next_tok(p);
    } else if (tok_is_kw(&p->cur, "this")) {
        res = dj_node_new(p->rt, ND_THIS);
        next_tok(p);
    } else if (tok_is_kw(&p->cur, "async")) {
        next_tok(p);
        if (tok_is_kw(&p->cur, "function")) {
            next_tok(p);
            const char *nm = NULL; size_t nl = 0;
            if (p->cur.kind == TK_IDENT) { nm = p->cur.start; nl = p->cur.len; next_tok(p); }
            res = parse_func_expr(p, false, nm, nl);
        } else if (p->cur.kind == TK_LPAREN) {
            res = parse_func_expr(p, true, NULL, 0);
        } else if (p->cur.kind == TK_IDENT) {
            char *pn = dj_strdup_n(p->rt, p->cur.start, p->cur.len);
            next_tok(p);
            accept(p, TK_ARROW);
            res = dj_node_new(p->rt, ND_FUNC);
            if (res) {
                res->flag = true;
                res->names = (char **)dj_alloc(p->rt, sizeof(char *));
                if (res->names) { res->names[0] = pn; res->names_len = 1; }
                dj_node_push(p->rt, res, dj_node_new(p->rt, ND_EMPTY));
                if (p->cur.kind == TK_LBRACE) res->a = parse_block(p);
                else { DjNode *r = dj_node_new(p->rt, ND_RETURN); if (r) r->a = parse_assign(p); res->a = r; }
            }
        } else {
            res = dj_node_new(p->rt, ND_UNDEF);
        }
    } else if (tok_is_kw(&p->cur, "function")) {
        next_tok(p);
        accept(p, TK_STAR); /* generator tolerated */
        const char *nm = NULL; size_t nl = 0;
        if (p->cur.kind == TK_IDENT) { nm = p->cur.start; nl = p->cur.len; next_tok(p); }
        res = parse_func_expr(p, false, nm, nl);
    } else if (tok_is_kw(&p->cur, "class")) {
        next_tok(p);
        res = dj_node_new(p->rt, ND_CLASS);
        if (p->cur.kind == TK_IDENT && !tok_is_kw(&p->cur, "extends")) {
            if (res) { res->str = dj_strdup_n(p->rt, p->cur.start, p->cur.len); res->str_len = p->cur.len; }
            next_tok(p);
        }
        if (tok_is_kw(&p->cur, "extends")) {
            next_tok(p);
            if (res) res->a = parse_assign(p);
        }
        if (accept(p, TK_LBRACE)) {
            while (p->cur.kind != TK_RBRACE && p->cur.kind != TK_EOF) {
                if (accept(p, TK_SEMI)) continue;
                bool is_static = false;
                if (tok_is_kw(&p->cur, "static")) { is_static = true; next_tok(p); }
                if (tok_is_kw(&p->cur, "async") || tok_is_kw(&p->cur, "get") || tok_is_kw(&p->cur, "set")) {
                    next_tok(p);
                }
                if (p->cur.kind == TK_IDENT || p->cur.kind == TK_STR) {
                    char *owned_mn = (p->cur.kind == TK_STR) ? p->cur.decoded : NULL;
                    const char *mn = owned_mn ? owned_mn : p->cur.start;
                    size_t ml = owned_mn ? p->cur.decoded_len : p->cur.len;
                    if (owned_mn) {
                        p->cur.decoded = NULL;
                        p->cur.decoded_len = 0;
                    }
                    next_tok(p);
                    if (p->cur.kind == TK_LPAREN) {
                        DjNode *m = parse_func_expr(p, false, mn, ml);
                        if (m) m->flag = is_static;
                        if (res) dj_node_push(p->rt, res, m);
                    } else if (accept(p, TK_ASSIGN)) {
                        (void)parse_assign(p);
                        expect_semi(p);
                    }
                    if (owned_mn) {
                        dj_free(p->rt, owned_mn, ml + 1);
                    }
                } else {
                    next_tok(p);
                }
            }
            accept(p, TK_RBRACE);
        }
    } else if (p->cur.kind == TK_LBRACK) {
        next_tok(p);
        res = dj_node_new(p->rt, ND_ARRAY);
        while (p->cur.kind != TK_RBRACK && p->cur.kind != TK_EOF) {
            if (p->cur.kind == TK_COMMA) {
                dj_node_push(p->rt, res, dj_node_new(p->rt, ND_UNDEF));
                next_tok(p);
                continue;
            }
            if (accept(p, TK_DOTDOTDOT)) {
                DjNode *sp = dj_node_new(p->rt, ND_SPREAD);
                if (sp) sp->a = parse_assign(p);
                dj_node_push(p->rt, res, sp);
            } else {
                dj_node_push(p->rt, res, parse_assign(p));
            }
            if (!accept(p, TK_COMMA)) break;
        }
        accept(p, TK_RBRACK);
    } else if (p->cur.kind == TK_LBRACE) {
        next_tok(p);
        res = dj_node_new(p->rt, ND_OBJECT);
        while (p->cur.kind != TK_RBRACE && p->cur.kind != TK_EOF) {
            if (accept(p, TK_DOTDOTDOT)) {
                DjNode *sp = dj_node_new(p->rt, ND_SPREAD);
                if (sp) sp->a = parse_assign(p);
                dj_node_push(p->rt, res, sp);
            } else {
                DjNode *key_nd = NULL;
                bool computed = false;
                if (accept(p, TK_LBRACK)) {
                    computed = true;
                    key_nd = parse_assign(p);
                    accept(p, TK_RBRACK);
                } else if (p->cur.kind == TK_IDENT) {
                    key_nd = dj_node_new(p->rt, ND_STR);
                    if (key_nd) { key_nd->str = dj_strdup_n(p->rt, p->cur.start, p->cur.len); key_nd->str_len = p->cur.len; }
                    next_tok(p);
                } else if (p->cur.kind == TK_STR) {
                    key_nd = dj_node_new(p->rt, ND_STR);
                    if (key_nd) {
                        key_nd->str = p->cur.decoded;
                        key_nd->str_len = p->cur.decoded_len;
                        p->cur.decoded = NULL;
                        p->cur.decoded_len = 0;
                    }
                    next_tok(p);
                } else if (p->cur.kind == TK_NUM) {
                    char nb[64];
                    size_t nl = dj_dtoa(p->cur.num, nb, sizeof(nb));
                    key_nd = dj_node_new(p->rt, ND_STR);
                    if (key_nd) { key_nd->str = dj_strdup_n(p->rt, nb, nl); key_nd->str_len = nl; }
                    next_tok(p);
                } else {
                    next_tok(p);
                    continue;
                }
                DjNode *val_nd = NULL;
                if (accept(p, TK_COLON)) {
                    val_nd = parse_assign(p);
                } else if (p->cur.kind == TK_LPAREN) {
                    val_nd = parse_func_expr(p, false, key_nd ? key_nd->str : NULL, key_nd ? key_nd->str_len : 0);
                } else if (!computed && key_nd) {
                    /* Shorthand `{ a }` -> `{ a: a }` */
                    val_nd = dj_node_new(p->rt, ND_IDENT);
                    if (val_nd) { val_nd->str = dj_strdup_n(p->rt, key_nd->str, key_nd->str_len); val_nd->str_len = key_nd->str_len; }
                }
                DjNode *pair = dj_node_new(p->rt, ND_ASSIGN);
                if (pair) { pair->a = key_nd; pair->b = val_nd; pair->flag = computed; }
                dj_node_push(p->rt, res, pair);
            }
            if (!accept(p, TK_COMMA)) break;
        }
        accept(p, TK_RBRACE);
    } else if (p->cur.kind == TK_LPAREN) {
        if (looks_like_arrow_params(p)) {
            res = parse_func_expr(p, true, NULL, 0);
        } else {
            next_tok(p);
            res = parse_expr(p);
            accept(p, TK_RPAREN);
        }
    } else if (p->cur.kind == TK_IDENT) {
        const char *id = p->cur.start;
        size_t idl = p->cur.len;
        next_tok(p);
        if (p->cur.kind == TK_ARROW) {
            next_tok(p);
            res = dj_node_new(p->rt, ND_FUNC);
            if (res) {
                res->flag = true;
                res->names = (char **)dj_alloc(p->rt, sizeof(char *));
                if (res->names) { res->names[0] = dj_strdup_n(p->rt, id, idl); res->names_len = 1; }
                dj_node_push(p->rt, res, dj_node_new(p->rt, ND_EMPTY));
                if (p->cur.kind == TK_LBRACE) res->a = parse_block(p);
                else { DjNode *r = dj_node_new(p->rt, ND_RETURN); if (r) r->a = parse_assign(p); res->a = r; }
            }
        } else {
            res = dj_node_new(p->rt, ND_IDENT);
            if (res) { res->str = dj_strdup_n(p->rt, id, idl); res->str_len = idl; }
        }
    } else {
        res = dj_node_new(p->rt, ND_UNDEF);
        if (p->cur.kind != TK_EOF && p->cur.kind != TK_RPAREN && p->cur.kind != TK_RBRACE &&
            p->cur.kind != TK_RBRACK && p->cur.kind != TK_SEMI) {
            next_tok(p);
        }
    }

    p->depth--;
    return res;
}

static DjNode *parse_postfix(DjParser *p, bool allow_call) {
    DjNode *n = parse_primary(p);
    while (!p->rt->oom) {
        if (p->cur.kind == TK_DOT || p->cur.kind == TK_QUEST_DOT) {
            bool opt = (p->cur.kind == TK_QUEST_DOT);
            next_tok(p);
            if (opt && p->cur.kind == TK_LBRACK) {
                next_tok(p);
                DjNode *idx = dj_node_new(p->rt, ND_INDEX);
                if (idx) { idx->a = n; idx->b = parse_expr(p); idx->flag = true; }
                accept(p, TK_RBRACK);
                n = idx;
                continue;
            }
            if (opt && p->cur.kind == TK_LPAREN && allow_call) {
                next_tok(p);
                DjNode *c = dj_node_new(p->rt, ND_CALL);
                if (c) { c->a = n; c->flag = true; }
                while (p->cur.kind != TK_RPAREN && p->cur.kind != TK_EOF) {
                    if (accept(p, TK_DOTDOTDOT)) {
                        DjNode *sp = dj_node_new(p->rt, ND_SPREAD);
                        if (sp) sp->a = parse_assign(p);
                        dj_node_push(p->rt, c, sp);
                    } else {
                        dj_node_push(p->rt, c, parse_assign(p));
                    }
                    if (!accept(p, TK_COMMA)) break;
                }
                accept(p, TK_RPAREN);
                n = c;
                continue;
            }
            DjNode *m = dj_node_new(p->rt, ND_MEMBER);
            if (m) {
                m->a = n;
                m->flag = opt;
                if (p->cur.kind == TK_IDENT) {
                    m->str = dj_strdup_n(p->rt, p->cur.start, p->cur.len);
                    m->str_len = p->cur.len;
                    next_tok(p);
                }
            }
            n = m;
        } else if (p->cur.kind == TK_LBRACK) {
            next_tok(p);
            DjNode *idx = dj_node_new(p->rt, ND_INDEX);
            if (idx) { idx->a = n; idx->b = parse_expr(p); }
            accept(p, TK_RBRACK);
            n = idx;
        } else if (allow_call && p->cur.kind == TK_LPAREN) {
            next_tok(p);
            DjNode *c = dj_node_new(p->rt, ND_CALL);
            if (c) c->a = n;
            while (p->cur.kind != TK_RPAREN && p->cur.kind != TK_EOF) {
                if (accept(p, TK_DOTDOTDOT)) {
                    DjNode *sp = dj_node_new(p->rt, ND_SPREAD);
                    if (sp) sp->a = parse_assign(p);
                    dj_node_push(p->rt, c, sp);
                } else {
                    dj_node_push(p->rt, c, parse_assign(p));
                }
                if (!accept(p, TK_COMMA)) break;
            }
            accept(p, TK_RPAREN);
            n = c;
        } else if (!p->cur.had_newline && (p->cur.kind == TK_PLUSPLUS || p->cur.kind == TK_MINUSMINUS)) {
            DjNode *u = dj_node_new(p->rt, ND_UPDATE);
            if (u) {
                u->op = (p->cur.kind == TK_PLUSPLUS) ? OP_INC_POST : OP_DEC_POST;
                u->a = n;
            }
            next_tok(p);
            n = u;
        } else {
            break;
        }
    }
    return n;
}

static DjNode *parse_unary(DjParser *p) {
    if (p->depth >= DJ_MAX_DEPTH || p->rt->oom) return dj_node_new(p->rt, ND_UNDEF);
    p->depth++;
    DjNode *res = NULL;
    if (tok_is_kw(&p->cur, "new")) {
        next_tok(p);
        DjNode *ctor = parse_postfix(p, false);
        res = dj_node_new(p->rt, ND_NEW);
        if (res) res->a = ctor;
        if (accept(p, TK_LPAREN)) {
            while (p->cur.kind != TK_RPAREN && p->cur.kind != TK_EOF) {
                dj_node_push(p->rt, res, parse_assign(p));
                if (!accept(p, TK_COMMA)) break;
            }
            accept(p, TK_RPAREN);
        }
        /* Allow chaining after `new Foo().bar()` */
        while (p->cur.kind == TK_DOT || p->cur.kind == TK_LBRACK || p->cur.kind == TK_LPAREN) {
            if (accept(p, TK_DOT)) {
                DjNode *m = dj_node_new(p->rt, ND_MEMBER);
                if (m && p->cur.kind == TK_IDENT) {
                    m->a = res;
                    m->str = dj_strdup_n(p->rt, p->cur.start, p->cur.len);
                    m->str_len = p->cur.len;
                    next_tok(p);
                }
                res = m;
            } else if (accept(p, TK_LBRACK)) {
                DjNode *idx = dj_node_new(p->rt, ND_INDEX);
                if (idx) { idx->a = res; idx->b = parse_expr(p); }
                accept(p, TK_RBRACK);
                res = idx;
            } else if (accept(p, TK_LPAREN)) {
                DjNode *c = dj_node_new(p->rt, ND_CALL);
                if (c) c->a = res;
                while (p->cur.kind != TK_RPAREN && p->cur.kind != TK_EOF) {
                    dj_node_push(p->rt, c, parse_assign(p));
                    if (!accept(p, TK_COMMA)) break;
                }
                accept(p, TK_RPAREN);
                res = c;
            }
        }
    } else if (p->cur.kind == TK_NOT || p->cur.kind == TK_MINUS || p->cur.kind == TK_PLUS ||
               p->cur.kind == TK_BITNOT || tok_is_kw(&p->cur, "typeof") ||
               tok_is_kw(&p->cur, "void") || tok_is_kw(&p->cur, "delete") ||
               tok_is_kw(&p->cur, "await")) {
        DjOp op = OP_POS;
        bool is_await = tok_is_kw(&p->cur, "await");
        if (p->cur.kind == TK_NOT) op = OP_NOT;
        else if (p->cur.kind == TK_MINUS) op = OP_NEG;
        else if (p->cur.kind == TK_PLUS) op = OP_POS;
        else if (p->cur.kind == TK_BITNOT) op = OP_BITNOT;
        else if (tok_is_kw(&p->cur, "typeof")) op = OP_TYPEOF;
        else if (tok_is_kw(&p->cur, "void")) op = OP_VOID;
        else if (tok_is_kw(&p->cur, "delete")) op = OP_DELETE;
        next_tok(p);
        DjNode *arg = parse_unary(p);
        if (is_await) {
            res = arg; /* Synchronous Promise unwrapping handled in eval if needed */
        } else {
            res = dj_node_new(p->rt, ND_UNARY);
            if (res) { res->op = op; res->a = arg; }
        }
    } else if (p->cur.kind == TK_PLUSPLUS || p->cur.kind == TK_MINUSMINUS) {
        DjOp op = (p->cur.kind == TK_PLUSPLUS) ? OP_INC_PRE : OP_DEC_PRE;
        next_tok(p);
        res = dj_node_new(p->rt, ND_UPDATE);
        if (res) { res->op = op; res->a = parse_unary(p); }
    } else {
        res = parse_postfix(p, true);
    }
    p->depth--;
    return res;
}

static int bin_prec(const DjTok *t, DjOp *out_op) {
    switch (t->kind) {
        case TK_NULLISH:  *out_op = OP_NULLISH; return 2;
        case TK_OR:       *out_op = OP_OR;      return 3;
        case TK_AND:      *out_op = OP_AND;     return 4;
        case TK_BITOR:    *out_op = OP_BITOR;   return 5;
        case TK_BITXOR:   *out_op = OP_BITXOR;  return 6;
        case TK_BITAND:   *out_op = OP_BITAND;  return 7;
        case TK_EQ:       *out_op = OP_EQ;      return 8;
        case TK_NEQ:      *out_op = OP_NEQ;     return 8;
        case TK_SEQ:      *out_op = OP_SEQ;     return 8;
        case TK_SNEQ:     *out_op = OP_SNEQ;    return 8;
        case TK_LT:       *out_op = OP_LT;      return 9;
        case TK_LE:       *out_op = OP_LE;      return 9;
        case TK_GT:       *out_op = OP_GT;      return 9;
        case TK_GE:       *out_op = OP_GE;      return 9;
        case TK_SHL:      *out_op = OP_SHL;     return 10;
        case TK_SHR:      *out_op = OP_SHR;     return 10;
        case TK_USHR:     *out_op = OP_USHR;    return 10;
        case TK_PLUS:     *out_op = OP_ADD;     return 11;
        case TK_MINUS:    *out_op = OP_SUB;     return 11;
        case TK_STAR:     *out_op = OP_MUL;     return 12;
        case TK_SLASH:    *out_op = OP_DIV;     return 12;
        case TK_PERCENT:  *out_op = OP_MOD;     return 12;
        case TK_STARSTAR: *out_op = OP_POW;     return 13;
        case TK_IDENT:
            if (tok_is_kw(t, "in")) { *out_op = OP_IN; return 9; }
            if (tok_is_kw(t, "instanceof")) { *out_op = OP_INSTANCEOF; return 9; }
            return 0;
        default:
            return 0;
    }
}

static DjNode *parse_bin(DjParser *p, int min_prec) {
    DjNode *left = parse_unary(p);
    while (!p->rt->oom) {
        DjOp op = OP_ADD;
        int prec = bin_prec(&p->cur, &op);
        if (prec < min_prec || prec == 0) break;
        next_tok(p);
        DjNode *right = parse_bin(p, (op == OP_POW) ? prec : (prec + 1));
        DjNode *b = dj_node_new(p->rt, ND_BINARY);
        if (b) { b->op = op; b->a = left; b->b = right; }
        left = b;
    }
    return left;
}

static DjNode *parse_assign(DjParser *p) {
    DjNode *left = parse_bin(p, 1);
    if (accept(p, TK_QUEST)) {
        DjNode *t = dj_node_new(p->rt, ND_TERNARY);
        if (t) {
            t->a = left;
            t->b = parse_assign(p);
            accept(p, TK_COLON);
            t->c = parse_assign(p);
        }
        return t;
    }
    DjOp aop = OP_ASSIGN;
    switch (p->cur.kind) {
        case TK_ASSIGN:     aop = OP_ASSIGN; break;
        case TK_PLUS_EQ:    aop = OP_ADD_EQ; break;
        case TK_MINUS_EQ:   aop = OP_SUB_EQ; break;
        case TK_STAR_EQ:    aop = OP_MUL_EQ; break;
        case TK_SLASH_EQ:   aop = OP_DIV_EQ; break;
        case TK_MOD_EQ:     aop = OP_MOD_EQ; break;
        case TK_AND_EQ:     aop = OP_AND_EQ; break;
        case TK_OR_EQ:      aop = OP_OR_EQ; break;
        case TK_NULLISH_EQ: aop = OP_NULLISH_EQ; break;
        default: return left;
    }
    next_tok(p);
    DjNode *as = dj_node_new(p->rt, ND_ASSIGN);
    if (as) { as->op = aop; as->a = left; as->b = parse_assign(p); }
    return as;
}

static DjNode *parse_expr(DjParser *p) {
    DjNode *left = parse_assign(p);
    while (accept(p, TK_COMMA)) {
        DjNode *c = dj_node_new(p->rt, ND_BINARY);
        if (c) { c->op = OP_COMMA; c->a = left; c->b = parse_assign(p); }
        left = c;
    }
    return left;
}

static DjNode *parse_block(DjParser *p) {
    DjNode *blk = dj_node_new(p->rt, ND_BLOCK);
    if (!accept(p, TK_LBRACE)) return blk;
    while (p->cur.kind != TK_RBRACE && p->cur.kind != TK_EOF && !p->rt->oom) {
        DjNode *st = parse_stmt(p);
        if (st) dj_node_push(p->rt, blk, st);
    }
    accept(p, TK_RBRACE);
    return blk;
}

static DjNode *parse_var_decl(DjParser *p, bool is_const, bool is_let) {
    DjNode *decl = dj_node_new(p->rt, ND_VAR_DECL);
    if (decl) { decl->flag = is_const; decl->flag2 = is_let; }
    for (;;) {
        if (p->cur.kind == TK_IDENT) {
            DjNode *item = dj_node_new(p->rt, ND_ASSIGN);
            if (item) {
                item->str = dj_strdup_n(p->rt, p->cur.start, p->cur.len);
                item->str_len = p->cur.len;
            }
            next_tok(p);
            if (accept(p, TK_ASSIGN)) {
                if (item) item->b = parse_assign(p);
            }
            dj_node_push(p->rt, decl, item);
        } else if (p->cur.kind == TK_LBRACE || p->cur.kind == TK_LBRACK) {
            /* Destructuring: `const { a, b: c } = expr` or `const [x, y] = expr` */
            bool is_arr = (p->cur.kind == TK_LBRACK);
            next_tok(p);
            DjNode *pat = dj_node_new(p->rt, is_arr ? ND_ARRAY : ND_OBJECT);
            while (p->cur.kind != (is_arr ? TK_RBRACK : TK_RBRACE) && p->cur.kind != TK_EOF) {
                accept(p, TK_DOTDOTDOT);
                if (p->cur.kind == TK_IDENT) {
                    DjNode *k = dj_node_new(p->rt, ND_IDENT);
                    if (k) { k->str = dj_strdup_n(p->rt, p->cur.start, p->cur.len); k->str_len = p->cur.len; }
                    next_tok(p);
                    if (!is_arr && accept(p, TK_COLON) && p->cur.kind == TK_IDENT) {
                        DjNode *alias = dj_node_new(p->rt, ND_IDENT);
                        if (alias) { alias->str = dj_strdup_n(p->rt, p->cur.start, p->cur.len); alias->str_len = p->cur.len; }
                        if (k) k->a = alias;
                        next_tok(p);
                    }
                    if (accept(p, TK_ASSIGN) && k) {
                        k->b = parse_assign(p);
                    }
                    dj_node_push(p->rt, pat, k);
                } else {
                    next_tok(p);
                }
                if (!accept(p, TK_COMMA)) break;
            }
            accept(p, is_arr ? TK_RBRACK : TK_RBRACE);
            DjNode *item = dj_node_new(p->rt, ND_ASSIGN);
            if (item) {
                item->a = pat;
                if (accept(p, TK_ASSIGN)) item->b = parse_assign(p);
            }
            dj_node_push(p->rt, decl, item);
        } else {
            break;
        }
        if (!accept(p, TK_COMMA)) break;
    }
    return decl;
}

static DjNode *parse_stmt(DjParser *p) {
    if (p->depth >= DJ_MAX_DEPTH || p->rt->oom) {
        p->err = true;
        return dj_node_new(p->rt, ND_EMPTY);
    }
    p->depth++;
    DjNode *res = NULL;

    if (accept(p, TK_SEMI)) {
        res = dj_node_new(p->rt, ND_EMPTY);
    } else if (p->cur.kind == TK_LBRACE) {
        res = parse_block(p);
    } else if (tok_is_kw(&p->cur, "var") || tok_is_kw(&p->cur, "let") || tok_is_kw(&p->cur, "const")) {
        bool is_const = tok_is_kw(&p->cur, "const");
        bool is_let = tok_is_kw(&p->cur, "let");
        next_tok(p);
        res = parse_var_decl(p, is_const, is_let);
        expect_semi(p);
    } else if (tok_is_kw(&p->cur, "import")) {
        /* Skip ES module import statements gracefully. */
        while (p->cur.kind != TK_SEMI && p->cur.kind != TK_EOF && !p->cur.had_newline) next_tok(p);
        accept(p, TK_SEMI);
        res = dj_node_new(p->rt, ND_EMPTY);
    } else if (tok_is_kw(&p->cur, "export")) {
        next_tok(p);
        if (tok_is_kw(&p->cur, "default")) next_tok(p);
        res = parse_stmt(p);
    } else if (tok_is_kw(&p->cur, "function") ||
               (tok_is_kw(&p->cur, "async") && p->pos < p->len)) {
        bool was_async = tok_is_kw(&p->cur, "async");
        if (was_async) next_tok(p);
        if (tok_is_kw(&p->cur, "function")) {
            next_tok(p);
            accept(p, TK_STAR);
            const char *nm = NULL; size_t nl = 0;
            if (p->cur.kind == TK_IDENT) { nm = p->cur.start; nl = p->cur.len; next_tok(p); }
            res = parse_func_expr(p, false, nm, nl);
        } else {
            res = dj_node_new(p->rt, ND_EXPR_STMT);
            if (res) res->a = parse_expr(p);
            expect_semi(p);
        }
    } else if (tok_is_kw(&p->cur, "if")) {
        next_tok(p);
        accept(p, TK_LPAREN);
        res = dj_node_new(p->rt, ND_IF);
        if (res) res->a = parse_expr(p);
        accept(p, TK_RPAREN);
        if (res) res->b = parse_stmt(p);
        if (tok_is_kw(&p->cur, "else")) {
            next_tok(p);
            if (res) res->c = parse_stmt(p);
        }
    } else if (tok_is_kw(&p->cur, "while")) {
        next_tok(p);
        accept(p, TK_LPAREN);
        res = dj_node_new(p->rt, ND_WHILE);
        if (res) res->a = parse_expr(p);
        accept(p, TK_RPAREN);
        if (res) res->b = parse_stmt(p);
    } else if (tok_is_kw(&p->cur, "do")) {
        next_tok(p);
        res = dj_node_new(p->rt, ND_DO_WHILE);
        if (res) res->b = parse_stmt(p);
        if (tok_is_kw(&p->cur, "while")) next_tok(p);
        accept(p, TK_LPAREN);
        if (res) res->a = parse_expr(p);
        accept(p, TK_RPAREN);
        expect_semi(p);
    } else if (tok_is_kw(&p->cur, "for")) {
        next_tok(p);
        accept(p, TK_LPAREN);
        DjNode *init = NULL;
        bool is_for_in_of = false;
        bool is_for_of = false;
        char *iter_name = NULL;
        size_t iter_len = 0;

        if (p->cur.kind != TK_SEMI) {
            if (tok_is_kw(&p->cur, "var") || tok_is_kw(&p->cur, "let") || tok_is_kw(&p->cur, "const")) {
                bool ic = tok_is_kw(&p->cur, "const");
                bool il = tok_is_kw(&p->cur, "let");
                next_tok(p);
                if (p->cur.kind == TK_IDENT) {
                    const char *nm = p->cur.start;
                    size_t nl = p->cur.len;
                    next_tok(p);
                    if (tok_is_kw(&p->cur, "in") || tok_is_kw(&p->cur, "of")) {
                        is_for_in_of = true;
                        is_for_of = tok_is_kw(&p->cur, "of");
                        iter_name = dj_strdup_n(p->rt, nm, nl);
                        iter_len = nl;
                        next_tok(p);
                    } else {
                        /* Re-build var decl starting with `nm` */
                        init = dj_node_new(p->rt, ND_VAR_DECL);
                        if (init) { init->flag = ic; init->flag2 = il; }
                        DjNode *first = dj_node_new(p->rt, ND_ASSIGN);
                        if (first) {
                            first->str = dj_strdup_n(p->rt, nm, nl);
                            first->str_len = nl;
                            if (accept(p, TK_ASSIGN)) first->b = parse_assign(p);
                        }
                        dj_node_push(p->rt, init, first);
                        while (accept(p, TK_COMMA) && p->cur.kind == TK_IDENT) {
                            DjNode *it = dj_node_new(p->rt, ND_ASSIGN);
                            if (it) { it->str = dj_strdup_n(p->rt, p->cur.start, p->cur.len); it->str_len = p->cur.len; }
                            next_tok(p);
                            if (accept(p, TK_ASSIGN) && it) it->b = parse_assign(p);
                            dj_node_push(p->rt, init, it);
                        }
                    }
                } else {
                    init = parse_var_decl(p, ic, il);
                }
            } else {
                init = parse_expr(p);
            }
        }
        if (is_for_in_of) {
            res = dj_node_new(p->rt, is_for_of ? ND_FOR_OF : ND_FOR_IN);
            if (res) {
                res->str = iter_name;
                res->str_len = iter_len;
                res->a = parse_expr(p);
            }
            accept(p, TK_RPAREN);
            if (res) res->b = parse_stmt(p);
        } else {
            accept(p, TK_SEMI);
            DjNode *cond = (p->cur.kind != TK_SEMI) ? parse_expr(p) : NULL;
            accept(p, TK_SEMI);
            DjNode *step = (p->cur.kind != TK_RPAREN) ? parse_expr(p) : NULL;
            accept(p, TK_RPAREN);
            res = dj_node_new(p->rt, ND_FOR);
            if (res) { res->a = init; res->b = cond; res->c = step; res->d = parse_stmt(p); }
        }
    } else if (tok_is_kw(&p->cur, "return")) {
        next_tok(p);
        res = dj_node_new(p->rt, ND_RETURN);
        if (p->cur.kind != TK_SEMI && p->cur.kind != TK_RBRACE && p->cur.kind != TK_EOF && !p->cur.had_newline) {
            if (res) res->a = parse_expr(p);
        }
        expect_semi(p);
    } else if (tok_is_kw(&p->cur, "break")) {
        next_tok(p);
        if (p->cur.kind == TK_IDENT && !p->cur.had_newline) next_tok(p);
        res = dj_node_new(p->rt, ND_BREAK);
        expect_semi(p);
    } else if (tok_is_kw(&p->cur, "continue")) {
        next_tok(p);
        if (p->cur.kind == TK_IDENT && !p->cur.had_newline) next_tok(p);
        res = dj_node_new(p->rt, ND_CONTINUE);
        expect_semi(p);
    } else if (tok_is_kw(&p->cur, "throw")) {
        next_tok(p);
        res = dj_node_new(p->rt, ND_THROW);
        if (res) res->a = parse_expr(p);
        expect_semi(p);
    } else if (tok_is_kw(&p->cur, "try")) {
        next_tok(p);
        res = dj_node_new(p->rt, ND_TRY);
        if (res) res->a = parse_block(p);
        if (tok_is_kw(&p->cur, "catch")) {
            next_tok(p);
            if (accept(p, TK_LPAREN)) {
                if (p->cur.kind == TK_IDENT && res) {
                    res->str = dj_strdup_n(p->rt, p->cur.start, p->cur.len);
                    res->str_len = p->cur.len;
                    next_tok(p);
                }
                accept(p, TK_RPAREN);
            }
            if (res) res->b = parse_block(p);
        }
        if (tok_is_kw(&p->cur, "finally")) {
            next_tok(p);
            if (res) res->c = parse_block(p);
        }
    } else if (tok_is_kw(&p->cur, "switch")) {
        next_tok(p);
        accept(p, TK_LPAREN);
        res = dj_node_new(p->rt, ND_SWITCH);
        if (res) res->a = parse_expr(p);
        accept(p, TK_RPAREN);
        if (accept(p, TK_LBRACE)) {
            while (p->cur.kind != TK_RBRACE && p->cur.kind != TK_EOF) {
                DjNode *clause = dj_node_new(p->rt, ND_BLOCK);
                if (tok_is_kw(&p->cur, "case")) {
                    next_tok(p);
                    if (clause) clause->a = parse_expr(p);
                    accept(p, TK_COLON);
                } else if (tok_is_kw(&p->cur, "default")) {
                    next_tok(p);
                    if (clause) clause->flag2 = true;
                    accept(p, TK_COLON);
                } else {
                    next_tok(p);
                    continue;
                }
                while (p->cur.kind != TK_RBRACE && p->cur.kind != TK_EOF &&
                       !tok_is_kw(&p->cur, "case") && !tok_is_kw(&p->cur, "default")) {
                    dj_node_push(p->rt, clause, parse_stmt(p));
                }
                dj_node_push(p->rt, res, clause);
            }
            accept(p, TK_RBRACE);
        }
    } else {
        res = dj_node_new(p->rt, ND_EXPR_STMT);
        if (res) res->a = parse_expr(p);
        expect_semi(p);
    }

    p->depth--;
    return res;
}

DjNode *dj_parse_program(DosJsRuntime *rt, const char *src, size_t len) {
    DjParser p;
    dj_memset(&p, 0, sizeof(p));
    p.rt = rt;
    p.src = src ? src : "";
    p.len = len;
    p.can_regex = true;
    next_tok(&p);

    DjNode *prog = dj_node_new(rt, ND_PROGRAM);
    if (prog) {
        while (p.cur.kind != TK_EOF && !rt->oom && !p.err) {
            size_t before = p.pos;
            DjTokKind bk = p.cur.kind;
            DjNode *st = parse_stmt(&p);
            if (st) dj_node_push(rt, prog, st);
            if (p.pos == before && p.cur.kind == bk) {
                next_tok(&p); /* Guarantee forward progress on malformed input. */
            }
        }
    }
    if (p.prev.decoded) dj_free(rt, p.prev.decoded, p.prev.decoded_len + 1);
    if (p.cur.decoded) dj_free(rt, p.cur.decoded, p.cur.decoded_len + 1);
    return prog;
}

#include "dosjs_internal.h"

/* ---- Property Access (Plain Objects, Arrays, Strings, DOM Bridges) -------------------------- */

static DjVal str_method_dispatch(DosJsRuntime *rt, DjStr *s, const char *key, size_t klen);
static DjVal arr_method_dispatch(DosJsRuntime *rt, DjArr *a, const char *key, size_t klen);

static bool parse_array_index(const char *key, size_t klen, size_t *out) {
    if (klen == 0 || klen > 10) return false;
    size_t v = 0;
    for (size_t i = 0; i < klen; i++) {
        if (!dj_is_digit(key[i])) return false;
        v = v * 10 + (size_t)(key[i] - '0');
    }
    *out = v;
    return true;
}

DjVal dj_get_prop(DosJsRuntime *rt, DjVal target, const char *key, size_t klen) {
    if (!key) return dj_undef();
    if (target.kind == DJ_VAL_STR && target.u.s) {
        if (klen == 6 && dj_memcmp(key, "length", 6) == 0) {
            return dj_num((double)target.u.s->len);
        }
        size_t idx = 0;
        if (parse_array_index(key, klen, &idx)) {
            if (idx < target.u.s->len) return dj_str_n(rt, target.u.s->data + idx, 1);
            return dj_undef();
        }
        return str_method_dispatch(rt, target.u.s, key, klen);
    }
    if (target.kind == DJ_VAL_ARR && target.u.a) {
        if (klen == 6 && dj_memcmp(key, "length", 6) == 0) {
            return dj_num((double)target.u.a->len);
        }
        size_t idx = 0;
        if (parse_array_index(key, klen, &idx)) {
            return (idx < target.u.a->len) ? target.u.a->items[idx] : dj_undef();
        }
        return arr_method_dispatch(rt, target.u.a, key, klen);
    }
    if (target.kind == DJ_VAL_OBJ && target.u.o) {
        if (target.u.o->obj_kind != DJ_OBJ_PLAIN) {
            DjVal dom_v = dj_dom_get_prop(rt, target.u.o, key, klen);
            if (dom_v.kind != DJ_VAL_UNDEF || dj_obj_has_own(target.u.o, key, klen)) {
                return (dom_v.kind != DJ_VAL_UNDEF) ? dom_v : dj_obj_get(rt, target.u.o, key, klen);
            }
        }
        return dj_obj_get(rt, target.u.o, key, klen);
    }
    if (target.kind == DJ_VAL_FUNC && target.u.f) {
        if (klen == 9 && dj_memcmp(key, "prototype", 9) == 0) {
            if (!target.u.f->proto_obj) target.u.f->proto_obj = dj_obj_new(rt, DJ_OBJ_PLAIN);
            return dj_obj_val(target.u.f->proto_obj);
        }
        if (klen == 4 && dj_memcmp(key, "name", 4) == 0) {
            return dj_str(rt, target.u.f->name ? target.u.f->name : "");
        }
    }
    return dj_undef();
}

void dj_set_prop(DosJsRuntime *rt, DjVal target, const char *key, size_t klen, DjVal val) {
    if (!key || rt->oom) return;
    if (target.kind == DJ_VAL_ARR && target.u.a) {
        size_t idx = 0;
        if (parse_array_index(key, klen, &idx)) {
            if (idx < 65536) {
                while (target.u.a->len <= idx && !rt->oom) dj_arr_push(rt, target.u.a, dj_undef());
                if (idx < target.u.a->len) target.u.a->items[idx] = val;
            }
        } else if (klen == 6 && dj_memcmp(key, "length", 6) == 0) {
            double nl = dj_to_num(val);
            if (!dj_isnan(nl) && nl >= 0.0 && (size_t)nl < target.u.a->len) {
                target.u.a->len = (size_t)nl;
            }
        }
        return;
    }
    if (target.kind == DJ_VAL_OBJ && target.u.o) {
        if (target.u.o->obj_kind != DJ_OBJ_PLAIN) {
            if (dj_dom_set_prop(rt, target.u.o, key, klen, val)) {
                return;
            }
        }
        dj_obj_set(rt, target.u.o, key, klen, val);
    } else if (target.kind == DJ_VAL_FUNC && target.u.f) {
        if (klen == 9 && dj_memcmp(key, "prototype", 9) == 0 && val.kind == DJ_VAL_OBJ) {
            target.u.f->proto_obj = val.u.o;
        }
    }
}

/* ---- Function Call & AST Evaluator ---------------------------------------------------------- */

DjVal dj_call_val(DosJsRuntime *rt, DjVal callee, DjVal this_val, const DjVal *args, int argc) {
    if (rt->oom || rt->timed_out || rt->depth >= DJ_MAX_DEPTH) {
        if (rt->depth >= DJ_MAX_DEPTH) dj_throw_str(rt, "RangeError: maximum call stack size exceeded");
        return dj_undef();
    }
    if (callee.kind == DJ_VAL_NATIVE && callee.u.nat.fn) {
        rt->depth++;
        DjVal r = callee.u.nat.fn(rt, this_val, args, argc, callee.u.nat.ctx);
        rt->depth--;
        return r;
    }
    if (callee.kind == DJ_VAL_FUNC && callee.u.f) {
        DjFunc *f = callee.u.f;
        DjEnv *call_env = dj_env_new(rt, f->closure ? f->closure : rt->global_env);
        if (!call_env) return dj_undef();
        if (f->name && f->name[0]) {
            dj_env_def(rt, call_env, f->name, dj_strlen(f->name), callee, false);
        }
        DjArr *arg_arr = dj_arr_new(rt, (size_t)(argc > 0 ? argc : 0));
        for (int i = 0; i < argc; i++) dj_arr_push(rt, arg_arr, args[i]);
        dj_env_def(rt, call_env, "arguments", 9, dj_arr_val(arg_arr), false);

        for (int i = 0; i < f->param_count; i++) {
            const char *pn = f->params ? f->params[i] : NULL;
            if (!pn) continue;
            if (f->has_rest && i == f->param_count - 1) {
                DjArr *rest = dj_arr_new(rt, (size_t)(argc > i ? (argc - i) : 0));
                for (int k = i; k < argc; k++) dj_arr_push(rt, rest, args[k]);
                dj_env_def(rt, call_env, pn, dj_strlen(pn), dj_arr_val(rest), false);
            } else {
                DjVal pv = (i < argc) ? args[i] : dj_undef();
                if (pv.kind == DJ_VAL_UNDEF && f->defaults && f->defaults[i] && f->defaults[i]->kind != ND_EMPTY) {
                    pv = dj_eval_node(rt, f->defaults[i], call_env, this_val);
                }
                dj_env_def(rt, call_env, pn, dj_strlen(pn), pv, false);
            }
        }
        rt->depth++;
        DjFlow prev_flow = rt->flow;
        DjVal prev_fval = rt->flow_val;
        rt->flow = FLOW_NONE;
        rt->flow_val = dj_undef();

        DjVal res = dj_undef();
        if (f->body) {
            (void)dj_eval_node(rt, f->body, call_env, this_val);
        }
        if (rt->flow == FLOW_RETURN) {
            res = rt->flow_val;
            rt->flow = prev_flow;
            rt->flow_val = prev_fval;
        } else if (rt->flow == FLOW_THROW) {
            /* Propagate exception upward. */
        } else {
            rt->flow = prev_flow;
            rt->flow_val = prev_fval;
        }
        rt->depth--;
        return res;
    }
    return dj_undef();
}

static DjVal eval_add(DosJsRuntime *rt, DjVal a, DjVal b) {
    if (a.kind == DJ_VAL_STR || b.kind == DJ_VAL_STR) {
        DjStr *sa = dj_to_str(rt, a);
        DjStr *sb = dj_to_str(rt, b);
        if (!sa || !sb) return dj_str(rt, "");
        size_t tot = sa->len + sb->len;
        char *buf = (char *)dj_alloc(rt, tot + 1);
        if (!buf) return dj_undef();
        dj_memcpy(buf, sa->data, sa->len);
        dj_memcpy(buf + sa->len, sb->data, sb->len);
        buf[tot] = '\0';
        DjVal out = dj_str_n(rt, buf, tot);
        dj_free(rt, buf, tot + 1);
        return out;
    }
    return dj_num(dj_to_num(a) + dj_to_num(b));
}

static DjVal apply_compound(DosJsRuntime *rt, DjOp op, DjVal cur, DjVal rhs) {
    switch (op) {
        case OP_ADD_EQ: return eval_add(rt, cur, rhs);
        case OP_SUB_EQ: return dj_num(dj_to_num(cur) - dj_to_num(rhs));
        case OP_MUL_EQ: return dj_num(dj_to_num(cur) * dj_to_num(rhs));
        case OP_DIV_EQ: return dj_num(dj_to_num(cur) / dj_to_num(rhs));
        case OP_MOD_EQ: return dj_num(dj_fmod(dj_to_num(cur), dj_to_num(rhs)));
        case OP_AND_EQ: return dj_to_bool(cur) ? rhs : cur;
        case OP_OR_EQ:  return dj_to_bool(cur) ? cur : rhs;
        case OP_NULLISH_EQ: return (cur.kind == DJ_VAL_NULL || cur.kind == DJ_VAL_UNDEF) ? rhs : cur;
        default: return rhs;
    }
}

static DjVal make_func_val(DosJsRuntime *rt, DjNode *n, DjEnv *env) {
    if (!n) return dj_undef();
    DjFunc *f = (DjFunc *)dj_alloc(rt, sizeof(DjFunc));
    if (!f) return dj_undef();
    f->gc.tag = DJ_GC_FUNC;
    f->gc.next = rt->gc_head;
    rt->gc_head = &f->gc;
    if (n->str) f->name = dj_strdup_n(rt, n->str, n->str_len);
    f->is_arrow = n->flag;
    f->has_rest = n->flag2;
    f->body = n->a;
    f->closure = env;
    if (n->names_len > 0 && n->names) {
        f->param_count = (int)n->names_len;
        f->params = (char **)dj_alloc(rt, n->names_len * sizeof(char *));
        f->defaults = (DjNode **)dj_alloc(rt, n->names_len * sizeof(DjNode *));
        for (size_t i = 0; i < n->names_len; i++) {
            if (f->params && n->names[i]) f->params[i] = dj_strdup(rt, n->names[i]);
            if (f->defaults && i < n->list_len) f->defaults[i] = n->list[i];
        }
    }
    DjVal v; dj_memset(&v, 0, sizeof(v));
    v.kind = DJ_VAL_FUNC;
    v.u.f = f;
    return v;
}

DjVal dj_eval_node(DosJsRuntime *rt, DjNode *n, DjEnv *env, DjVal this_val) {
    if (!n || rt->oom || rt->timed_out || rt->flow != FLOW_NONE) return dj_undef();
    if (++rt->steps > rt->step_limit) {
        rt->timed_out = true;
        dj_set_error(rt, "Script execution step limit exceeded");
        return dj_undef();
    }
    if (rt->depth >= DJ_MAX_DEPTH) {
        dj_throw_str(rt, "RangeError: stack depth exceeded");
        return dj_undef();
    }

    switch (n->kind) {
        case ND_EMPTY:  return dj_undef();
        case ND_NUM:    return dj_num(n->num);
        case ND_STR:    return dj_str_n(rt, n->str ? n->str : "", n->str_len);
        case ND_BOOL:   return dj_bool(n->flag);
        case ND_NULL:   return dj_null();
        case ND_UNDEF:  return dj_undef();
        case ND_THIS:   return this_val;

        case ND_IDENT: {
            if (!n->str) return dj_undef();
            DjVal v;
            if (dj_env_get(env, n->str, n->str_len, &v)) return v;
            return dj_obj_get(rt, rt->global_obj, n->str, n->str_len);
        }

        case ND_PROGRAM: {
            /* Hoist top-level function declarations first. */
            for (size_t i = 0; i < n->list_len; i++) {
                DjNode *st = n->list[i];
                if (st && st->kind == ND_FUNC && st->str && st->str_len > 0) {
                    DjVal fv = make_func_val(rt, st, env);
                    dj_env_def(rt, env, st->str, st->str_len, fv, false);
                    dj_obj_set(rt, rt->global_obj, st->str, st->str_len, fv);
                }
            }
            DjVal last = dj_undef();
            for (size_t i = 0; i < n->list_len && rt->flow == FLOW_NONE && !rt->oom && !rt->timed_out; i++) {
                last = dj_eval_node(rt, n->list[i], env, this_val);
            }
            return last;
        }

        case ND_BLOCK: {
            DjEnv *benv = dj_env_new(rt, env);
            if (!benv) return dj_undef();
            for (size_t i = 0; i < n->list_len; i++) {
                DjNode *st = n->list[i];
                if (st && st->kind == ND_FUNC && st->str && st->str_len > 0) {
                    DjVal fv = make_func_val(rt, st, benv);
                    dj_env_def(rt, benv, st->str, st->str_len, fv, false);
                }
            }
            DjVal last = dj_undef();
            for (size_t i = 0; i < n->list_len && rt->flow == FLOW_NONE && !rt->oom && !rt->timed_out; i++) {
                last = dj_eval_node(rt, n->list[i], benv, this_val);
            }
            return last;
        }

        case ND_EXPR_STMT:
            return dj_eval_node(rt, n->a, env, this_val);

        case ND_VAR_DECL: {
            for (size_t i = 0; i < n->list_len && rt->flow == FLOW_NONE; i++) {
                DjNode *it = n->list[i];
                if (!it) continue;
                DjVal init_v = it->b ? dj_eval_node(rt, it->b, env, this_val) : dj_undef();
                if (rt->flow != FLOW_NONE) break;
                if (it->str) {
                    dj_env_def(rt, env, it->str, it->str_len, init_v, n->flag);
                    if (env == rt->global_env) dj_obj_set(rt, rt->global_obj, it->str, it->str_len, init_v);
                } else if (it->a && (it->a->kind == ND_OBJECT || it->a->kind == ND_ARRAY)) {
                    for (size_t k = 0; k < it->a->list_len; k++) {
                        DjNode *pat = it->a->list[k];
                        if (!pat || !pat->str) continue;
                        DjVal pv;
                        if (it->a->kind == ND_ARRAY) {
                            char ib[24];
                            size_t il = dj_i64toa((int64_t)k, ib, sizeof(ib));
                            pv = dj_get_prop(rt, init_v, ib, il);
                        } else {
                            pv = dj_get_prop(rt, init_v, pat->str, pat->str_len);
                        }
                        if (pv.kind == DJ_VAL_UNDEF && pat->b) {
                            pv = dj_eval_node(rt, pat->b, env, this_val);
                        }
                        const char *bname = (pat->a && pat->a->str) ? pat->a->str : pat->str;
                        size_t blen = (pat->a && pat->a->str) ? pat->a->str_len : pat->str_len;
                        dj_env_def(rt, env, bname, blen, pv, n->flag);
                    }
                }
            }
            return dj_undef();
        }

        case ND_FUNC: {
            DjVal fv = make_func_val(rt, n, env);
            if (n->str && n->str_len > 0) {
                dj_env_def(rt, env, n->str, n->str_len, fv, false);
                if (env == rt->global_env) dj_obj_set(rt, rt->global_obj, n->str, n->str_len, fv);
            }
            return fv;
        }

        case ND_CLASS: {
            DjNode *ctor_nd = NULL;
            for (size_t i = 0; i < n->list_len; i++) {
                DjNode *m = n->list[i];
                if (m && m->str && dj_strcmp(m->str, "constructor") == 0) {
                    ctor_nd = m;
                    break;
                }
            }
            DjVal ctor_val;
            if (ctor_nd) {
                ctor_val = make_func_val(rt, ctor_nd, env);
            } else {
                DjNode *empty_fn = dj_node_new(rt, ND_FUNC);
                if (empty_fn) empty_fn->a = dj_node_new(rt, ND_EMPTY);
                ctor_val = make_func_val(rt, empty_fn, env);
            }
            if (ctor_val.kind == DJ_VAL_FUNC && ctor_val.u.f) {
                DjObj *proto = dj_obj_new(rt, DJ_OBJ_PLAIN);
                ctor_val.u.f->proto_obj = proto;
                if (n->a) {
                    DjVal super_v = dj_eval_node(rt, n->a, env, this_val);
                    if (super_v.kind == DJ_VAL_FUNC && super_v.u.f && super_v.u.f->proto_obj && proto) {
                        proto->proto = super_v.u.f->proto_obj;
                    }
                }
                for (size_t i = 0; i < n->list_len; i++) {
                    DjNode *m = n->list[i];
                    if (m && m != ctor_nd && m->str && proto) {
                        DjVal mv = make_func_val(rt, m, env);
                        dj_obj_set(rt, proto, m->str, m->str_len, mv);
                    }
                }
            }
            if (n->str && n->str_len > 0) {
                dj_env_def(rt, env, n->str, n->str_len, ctor_val, false);
                if (env == rt->global_env) dj_obj_set(rt, rt->global_obj, n->str, n->str_len, ctor_val);
            }
            return ctor_val;
        }

        case ND_ARRAY: {
            DjArr *a = dj_arr_new(rt, n->list_len);
            for (size_t i = 0; i < n->list_len && rt->flow == FLOW_NONE; i++) {
                DjNode *el = n->list[i];
                if (el && el->kind == ND_SPREAD) {
                    DjVal sv = dj_eval_node(rt, el->a, env, this_val);
                    if (sv.kind == DJ_VAL_ARR && sv.u.a) {
                        for (size_t k = 0; k < sv.u.a->len; k++) dj_arr_push(rt, a, sv.u.a->items[k]);
                    }
                } else {
                    dj_arr_push(rt, a, dj_eval_node(rt, el, env, this_val));
                }
            }
            return dj_arr_val(a);
        }

        case ND_OBJECT: {
            DjObj *o = dj_obj_new(rt, DJ_OBJ_PLAIN);
            for (size_t i = 0; i < n->list_len && rt->flow == FLOW_NONE; i++) {
                DjNode *it = n->list[i];
                if (!it) continue;
                if (it->kind == ND_SPREAD) {
                    DjVal sv = dj_eval_node(rt, it->a, env, this_val);
                    if (sv.kind == DJ_VAL_OBJ && sv.u.o) {
                        for (size_t k = 0; k < sv.u.o->count; k++) {
                            dj_obj_set(rt, o, sv.u.o->props[k].key, sv.u.o->props[k].key_len, sv.u.o->props[k].val);
                        }
                    }
                } else {
                    DjVal kv = dj_eval_node(rt, it->a, env, this_val);
                    DjStr *ks = dj_to_str(rt, kv);
                    DjVal vv = dj_eval_node(rt, it->b, env, this_val);
                    if (ks) dj_obj_set(rt, o, ks->data, ks->len, vv);
                }
            }
            return dj_obj_val(o);
        }

        case ND_TEMPLATE: {
            DjVal acc = dj_str(rt, "");
            for (size_t i = 0; i < n->list_len && rt->flow == FLOW_NONE; i++) {
                DjVal part = dj_eval_node(rt, n->list[i], env, this_val);
                acc = eval_add(rt, acc, part);
            }
            return acc;
        }

        case ND_UNARY: {
            if (n->op == OP_TYPEOF) {
                DjVal v = dj_undef();
                if (n->a && n->a->kind == ND_IDENT && n->a->str) {
                    if (!dj_env_get(env, n->a->str, n->a->str_len, &v)) {
                        v = dj_obj_get(rt, rt->global_obj, n->a->str, n->a->str_len);
                    }
                } else {
                    v = dj_eval_node(rt, n->a, env, this_val);
                }
                switch (v.kind) {
                    case DJ_VAL_UNDEF: return dj_str(rt, "undefined");
                    case DJ_VAL_NULL:  return dj_str(rt, "object");
                    case DJ_VAL_BOOL:  return dj_str(rt, "boolean");
                    case DJ_VAL_NUM:   return dj_str(rt, "number");
                    case DJ_VAL_STR:   return dj_str(rt, "string");
                    case DJ_VAL_FUNC:
                    case DJ_VAL_NATIVE: return dj_str(rt, "function");
                    default: return dj_str(rt, "object");
                }
            }
            if (n->op == OP_DELETE && n->a) {
                if (n->a->kind == ND_MEMBER && n->a->str) {
                    DjVal obj = dj_eval_node(rt, n->a->a, env, this_val);
                    if (obj.kind == DJ_VAL_OBJ && obj.u.o) dj_obj_del(rt, obj.u.o, n->a->str, n->a->str_len);
                } else if (n->a->kind == ND_INDEX) {
                    DjVal obj = dj_eval_node(rt, n->a->a, env, this_val);
                    DjStr *ks = dj_to_str(rt, dj_eval_node(rt, n->a->b, env, this_val));
                    if (obj.kind == DJ_VAL_OBJ && obj.u.o && ks) dj_obj_del(rt, obj.u.o, ks->data, ks->len);
                }
                return dj_bool(true);
            }
            DjVal v = dj_eval_node(rt, n->a, env, this_val);
            switch (n->op) {
                case OP_NOT:    return dj_bool(!dj_to_bool(v));
                case OP_NEG:    return dj_num(-dj_to_num(v));
                case OP_POS:    return dj_num(dj_to_num(v));
                case OP_BITNOT: return dj_num((double)(~(int32_t)(int64_t)dj_to_num(v)));
                case OP_VOID:   return dj_undef();
                default:        return v;
            }
        }

        case ND_UPDATE: {
            bool is_inc = (n->op == OP_INC_PRE || n->op == OP_INC_POST);
            bool is_pre = (n->op == OP_INC_PRE || n->op == OP_DEC_PRE);
            double delta = is_inc ? 1.0 : -1.0;
            DjVal cur = dj_eval_node(rt, n->a, env, this_val);
            double old_n = dj_to_num(cur);
            double new_n = old_n + delta;
            if (n->a && n->a->kind == ND_IDENT && n->a->str) {
                dj_env_set(rt, env, n->a->str, n->a->str_len, dj_num(new_n));
            } else if (n->a && n->a->kind == ND_MEMBER && n->a->str) {
                DjVal obj = dj_eval_node(rt, n->a->a, env, this_val);
                dj_set_prop(rt, obj, n->a->str, n->a->str_len, dj_num(new_n));
            } else if (n->a && n->a->kind == ND_INDEX) {
                DjVal obj = dj_eval_node(rt, n->a->a, env, this_val);
                DjStr *ks = dj_to_str(rt, dj_eval_node(rt, n->a->b, env, this_val));
                if (ks) dj_set_prop(rt, obj, ks->data, ks->len, dj_num(new_n));
            }
            return dj_num(is_pre ? new_n : old_n);
        }

        case ND_BINARY: {
            if (n->op == OP_AND) {
                DjVal l = dj_eval_node(rt, n->a, env, this_val);
                return dj_to_bool(l) ? dj_eval_node(rt, n->b, env, this_val) : l;
            }
            if (n->op == OP_OR) {
                DjVal l = dj_eval_node(rt, n->a, env, this_val);
                return dj_to_bool(l) ? l : dj_eval_node(rt, n->b, env, this_val);
            }
            if (n->op == OP_NULLISH) {
                DjVal l = dj_eval_node(rt, n->a, env, this_val);
                return (l.kind == DJ_VAL_NULL || l.kind == DJ_VAL_UNDEF) ? dj_eval_node(rt, n->b, env, this_val) : l;
            }
            if (n->op == OP_COMMA) {
                (void)dj_eval_node(rt, n->a, env, this_val);
                return dj_eval_node(rt, n->b, env, this_val);
            }
            DjVal l = dj_eval_node(rt, n->a, env, this_val);
            DjVal r = dj_eval_node(rt, n->b, env, this_val);
            switch (n->op) {
                case OP_ADD:  return eval_add(rt, l, r);
                case OP_SUB:  return dj_num(dj_to_num(l) - dj_to_num(r));
                case OP_MUL:  return dj_num(dj_to_num(l) * dj_to_num(r));
                case OP_DIV:  return dj_num(dj_to_num(l) / dj_to_num(r));
                case OP_MOD:  return dj_num(dj_fmod(dj_to_num(l), dj_to_num(r)));
                case OP_POW:  return dj_num(dj_pow(dj_to_num(l), dj_to_num(r)));
                case OP_SEQ:  return dj_bool(dj_strict_eq(l, r));
                case OP_SNEQ: return dj_bool(!dj_strict_eq(l, r));
                case OP_EQ:   return dj_bool(dj_loose_eq(l, r));
                case OP_NEQ:  return dj_bool(!dj_loose_eq(l, r));
                case OP_LT:
                    if (l.kind == DJ_VAL_STR && r.kind == DJ_VAL_STR && l.u.s && r.u.s)
                        return dj_bool(dj_strcmp(l.u.s->data, r.u.s->data) < 0);
                    return dj_bool(dj_to_num(l) < dj_to_num(r));
                case OP_LE:
                    if (l.kind == DJ_VAL_STR && r.kind == DJ_VAL_STR && l.u.s && r.u.s)
                        return dj_bool(dj_strcmp(l.u.s->data, r.u.s->data) <= 0);
                    return dj_bool(dj_to_num(l) <= dj_to_num(r));
                case OP_GT:
                    if (l.kind == DJ_VAL_STR && r.kind == DJ_VAL_STR && l.u.s && r.u.s)
                        return dj_bool(dj_strcmp(l.u.s->data, r.u.s->data) > 0);
                    return dj_bool(dj_to_num(l) > dj_to_num(r));
                case OP_GE:
                    if (l.kind == DJ_VAL_STR && r.kind == DJ_VAL_STR && l.u.s && r.u.s)
                        return dj_bool(dj_strcmp(l.u.s->data, r.u.s->data) >= 0);
                    return dj_bool(dj_to_num(l) >= dj_to_num(r));
                case OP_BITAND: return dj_num((double)((int32_t)(int64_t)dj_to_num(l) & (int32_t)(int64_t)dj_to_num(r)));
                case OP_BITOR:  return dj_num((double)((int32_t)(int64_t)dj_to_num(l) | (int32_t)(int64_t)dj_to_num(r)));
                case OP_BITXOR: return dj_num((double)((int32_t)(int64_t)dj_to_num(l) ^ (int32_t)(int64_t)dj_to_num(r)));
                case OP_SHL:    return dj_num((double)((int32_t)(int64_t)dj_to_num(l) << ((uint32_t)(int64_t)dj_to_num(r) & 31U)));
                case OP_SHR:    return dj_num((double)((int32_t)(int64_t)dj_to_num(l) >> ((uint32_t)(int64_t)dj_to_num(r) & 31U)));
                case OP_USHR:   return dj_num((double)((uint32_t)(int64_t)dj_to_num(l) >> ((uint32_t)(int64_t)dj_to_num(r) & 31U)));
                case OP_IN: {
                    DjStr *ks = dj_to_str(rt, l);
                    if (r.kind == DJ_VAL_OBJ && r.u.o && ks) return dj_bool(dj_obj_has_own(r.u.o, ks->data, ks->len));
                    return dj_bool(false);
                }
                case OP_INSTANCEOF:
                    if (l.kind == DJ_VAL_OBJ && l.u.o && r.kind == DJ_VAL_FUNC && r.u.f && r.u.f->proto_obj) {
                        DjObj *p = l.u.o->proto;
                        while (p) { if (p == r.u.f->proto_obj) return dj_bool(true); p = p->proto; }
                    }
                    return dj_bool(false);
                default: return dj_undef();
            }
        }

        case ND_TERNARY:
            return dj_to_bool(dj_eval_node(rt, n->a, env, this_val))
                ? dj_eval_node(rt, n->b, env, this_val)
                : dj_eval_node(rt, n->c, env, this_val);

        case ND_ASSIGN: {
            DjVal rhs = dj_eval_node(rt, n->b, env, this_val);
            if (rt->flow != FLOW_NONE || !n->a) return rhs;
            if (n->a->kind == ND_IDENT && n->a->str) {
                DjVal final_v = rhs;
                if (n->op != OP_ASSIGN) {
                    DjVal cur = dj_eval_node(rt, n->a, env, this_val);
                    final_v = apply_compound(rt, n->op, cur, rhs);
                }
                dj_env_set(rt, env, n->a->str, n->a->str_len, final_v);
                return final_v;
            }
            if (n->a->kind == ND_MEMBER && n->a->str) {
                DjVal obj = dj_eval_node(rt, n->a->a, env, this_val);
                DjVal final_v = rhs;
                if (n->op != OP_ASSIGN) {
                    DjVal cur = dj_get_prop(rt, obj, n->a->str, n->a->str_len);
                    final_v = apply_compound(rt, n->op, cur, rhs);
                }
                dj_set_prop(rt, obj, n->a->str, n->a->str_len, final_v);
                return final_v;
            }
            if (n->a->kind == ND_INDEX) {
                DjVal obj = dj_eval_node(rt, n->a->a, env, this_val);
                DjStr *ks = dj_to_str(rt, dj_eval_node(rt, n->a->b, env, this_val));
                if (!ks) return rhs;
                DjVal final_v = rhs;
                if (n->op != OP_ASSIGN) {
                    DjVal cur = dj_get_prop(rt, obj, ks->data, ks->len);
                    final_v = apply_compound(rt, n->op, cur, rhs);
                }
                dj_set_prop(rt, obj, ks->data, ks->len, final_v);
                return final_v;
            }
            return rhs;
        }

        case ND_MEMBER: {
            DjVal obj = dj_eval_node(rt, n->a, env, this_val);
            if (n->flag && (obj.kind == DJ_VAL_NULL || obj.kind == DJ_VAL_UNDEF)) return dj_undef();
            if (!n->str) return dj_undef();
            return dj_get_prop(rt, obj, n->str, n->str_len);
        }

        case ND_INDEX: {
            DjVal obj = dj_eval_node(rt, n->a, env, this_val);
            if (n->flag && (obj.kind == DJ_VAL_NULL || obj.kind == DJ_VAL_UNDEF)) return dj_undef();
            DjStr *ks = dj_to_str(rt, dj_eval_node(rt, n->b, env, this_val));
            return ks ? dj_get_prop(rt, obj, ks->data, ks->len) : dj_undef();
        }

        case ND_CALL: {
            DjVal recv = dj_obj_val(rt->global_obj);
            DjVal callee;
            if (n->a && n->a->kind == ND_MEMBER && n->a->str) {
                recv = dj_eval_node(rt, n->a->a, env, this_val);
                if ((n->flag || n->a->flag) && (recv.kind == DJ_VAL_NULL || recv.kind == DJ_VAL_UNDEF)) {
                    return dj_undef();
                }
                callee = dj_get_prop(rt, recv, n->a->str, n->a->str_len);
            } else if (n->a && n->a->kind == ND_INDEX) {
                recv = dj_eval_node(rt, n->a->a, env, this_val);
                if ((n->flag || n->a->flag) && (recv.kind == DJ_VAL_NULL || recv.kind == DJ_VAL_UNDEF)) {
                    return dj_undef();
                }
                DjStr *ks = dj_to_str(rt, dj_eval_node(rt, n->a->b, env, this_val));
                callee = ks ? dj_get_prop(rt, recv, ks->data, ks->len) : dj_undef();
            } else {
                callee = dj_eval_node(rt, n->a, env, this_val);
            }
            if (n->flag && (callee.kind == DJ_VAL_NULL || callee.kind == DJ_VAL_UNDEF)) return dj_undef();
            DjVal args[DJ_MAX_ARGS];
            int argc = 0;
            for (size_t i = 0; i < n->list_len && argc < DJ_MAX_ARGS && rt->flow == FLOW_NONE; i++) {
                DjNode *an = n->list[i];
                if (an && an->kind == ND_SPREAD) {
                    DjVal sv = dj_eval_node(rt, an->a, env, this_val);
                    if (sv.kind == DJ_VAL_ARR && sv.u.a) {
                        for (size_t k = 0; k < sv.u.a->len && argc < DJ_MAX_ARGS; k++) {
                            args[argc++] = sv.u.a->items[k];
                        }
                    }
                } else {
                    args[argc++] = dj_eval_node(rt, an, env, this_val);
                }
            }
            if (rt->flow != FLOW_NONE) return dj_undef();
            return dj_call_val(rt, callee, recv, args, argc);
        }

        case ND_NEW: {
            DjVal ctor = dj_eval_node(rt, n->a, env, this_val);
            DjVal args[DJ_MAX_ARGS];
            int argc = 0;
            for (size_t i = 0; i < n->list_len && argc < DJ_MAX_ARGS; i++) {
                args[argc++] = dj_eval_node(rt, n->list[i], env, this_val);
            }
            DjObj *inst = dj_obj_new(rt, DJ_OBJ_PLAIN);
            if (ctor.kind == DJ_VAL_FUNC && ctor.u.f && ctor.u.f->proto_obj && inst) {
                inst->proto = ctor.u.f->proto_obj;
            }
            DjVal res = dj_call_val(rt, ctor, dj_obj_val(inst), args, argc);
            return (res.kind == DJ_VAL_OBJ || res.kind == DJ_VAL_ARR) ? res : dj_obj_val(inst);
        }

        case ND_IF:
            if (dj_to_bool(dj_eval_node(rt, n->a, env, this_val))) {
                return dj_eval_node(rt, n->b, env, this_val);
            } else if (n->c) {
                return dj_eval_node(rt, n->c, env, this_val);
            }
            return dj_undef();

        case ND_WHILE:
            while (!rt->oom && !rt->timed_out && rt->flow == FLOW_NONE) {
                if (!dj_to_bool(dj_eval_node(rt, n->a, env, this_val))) break;
                (void)dj_eval_node(rt, n->b, env, this_val);
                if (rt->flow == FLOW_BREAK) { rt->flow = FLOW_NONE; break; }
                if (rt->flow == FLOW_CONTINUE) { rt->flow = FLOW_NONE; }
            }
            return dj_undef();

        case ND_DO_WHILE:
            do {
                (void)dj_eval_node(rt, n->b, env, this_val);
                if (rt->flow == FLOW_BREAK) { rt->flow = FLOW_NONE; break; }
                if (rt->flow == FLOW_CONTINUE) { rt->flow = FLOW_NONE; }
                if (rt->flow != FLOW_NONE || rt->oom || rt->timed_out) break;
            } while (dj_to_bool(dj_eval_node(rt, n->a, env, this_val)));
            return dj_undef();

        case ND_FOR: {
            DjEnv *fenv = dj_env_new(rt, env);
            if (!fenv) return dj_undef();
            if (n->a) (void)dj_eval_node(rt, n->a, fenv, this_val);
            while (!rt->oom && !rt->timed_out && rt->flow == FLOW_NONE) {
                if (n->b && !dj_to_bool(dj_eval_node(rt, n->b, fenv, this_val))) break;
                (void)dj_eval_node(rt, n->d, fenv, this_val);
                if (rt->flow == FLOW_BREAK) { rt->flow = FLOW_NONE; break; }
                if (rt->flow == FLOW_CONTINUE) { rt->flow = FLOW_NONE; }
                if (rt->flow != FLOW_NONE) break;
                if (n->c) (void)dj_eval_node(rt, n->c, fenv, this_val);
            }
            return dj_undef();
        }

        case ND_FOR_OF: {
            DjVal iter = dj_eval_node(rt, n->a, env, this_val);
            if (iter.kind == DJ_VAL_ARR && iter.u.a) {
                for (size_t i = 0; i < iter.u.a->len && !rt->oom && !rt->timed_out; i++) {
                    DjEnv *le = dj_env_new(rt, env);
                    if (le && n->str) dj_env_def(rt, le, n->str, n->str_len, iter.u.a->items[i], false);
                    (void)dj_eval_node(rt, n->b, le ? le : env, this_val);
                    if (rt->flow == FLOW_BREAK) { rt->flow = FLOW_NONE; break; }
                    if (rt->flow == FLOW_CONTINUE) { rt->flow = FLOW_NONE; }
                    if (rt->flow != FLOW_NONE) break;
                }
            }
            return dj_undef();
        }

        case ND_FOR_IN: {
            DjVal obj = dj_eval_node(rt, n->a, env, this_val);
            if (obj.kind == DJ_VAL_OBJ && obj.u.o) {
                for (size_t i = 0; i < obj.u.o->count && !rt->oom && !rt->timed_out; i++) {
                    DjEnv *le = dj_env_new(rt, env);
                    if (le && n->str) {
                        DjVal kv = dj_str_n(rt, obj.u.o->props[i].key, obj.u.o->props[i].key_len);
                        dj_env_def(rt, le, n->str, n->str_len, kv, false);
                    }
                    (void)dj_eval_node(rt, n->b, le ? le : env, this_val);
                    if (rt->flow == FLOW_BREAK) { rt->flow = FLOW_NONE; break; }
                    if (rt->flow == FLOW_CONTINUE) { rt->flow = FLOW_NONE; }
                    if (rt->flow != FLOW_NONE) break;
                }
            } else if (obj.kind == DJ_VAL_ARR && obj.u.a) {
                for (size_t i = 0; i < obj.u.a->len && !rt->oom && !rt->timed_out; i++) {
                    DjEnv *le = dj_env_new(rt, env);
                    char ib[24];
                    size_t il = dj_i64toa((int64_t)i, ib, sizeof(ib));
                    if (le && n->str) dj_env_def(rt, le, n->str, n->str_len, dj_str_n(rt, ib, il), false);
                    (void)dj_eval_node(rt, n->b, le ? le : env, this_val);
                    if (rt->flow == FLOW_BREAK) { rt->flow = FLOW_NONE; break; }
                    if (rt->flow == FLOW_CONTINUE) { rt->flow = FLOW_NONE; }
                    if (rt->flow != FLOW_NONE) break;
                }
            }
            return dj_undef();
        }

        case ND_SWITCH: {
            DjVal disc = dj_eval_node(rt, n->a, env, this_val);
            bool matched = false;
            size_t def_idx = n->list_len;
            for (size_t i = 0; i < n->list_len; i++) {
                DjNode *cl = n->list[i];
                if (!cl) continue;
                if (cl->flag2) { def_idx = i; continue; }
                if (!matched && dj_strict_eq(disc, dj_eval_node(rt, cl->a, env, this_val))) {
                    matched = true;
                }
                if (matched) {
                    for (size_t k = 0; k < cl->list_len && rt->flow == FLOW_NONE; k++) {
                        (void)dj_eval_node(rt, cl->list[k], env, this_val);
                    }
                    if (rt->flow == FLOW_BREAK) { rt->flow = FLOW_NONE; return dj_undef(); }
                    if (rt->flow != FLOW_NONE) return dj_undef();
                }
            }
            if (!matched && def_idx < n->list_len) {
                DjNode *cl = n->list[def_idx];
                for (size_t k = 0; k < cl->list_len && rt->flow == FLOW_NONE; k++) {
                    (void)dj_eval_node(rt, cl->list[k], env, this_val);
                }
                if (rt->flow == FLOW_BREAK) rt->flow = FLOW_NONE;
            }
            return dj_undef();
        }

        case ND_RETURN:
            rt->flow_val = n->a ? dj_eval_node(rt, n->a, env, this_val) : dj_undef();
            rt->flow = FLOW_RETURN;
            return rt->flow_val;

        case ND_BREAK:
            rt->flow = FLOW_BREAK;
            return dj_undef();

        case ND_CONTINUE:
            rt->flow = FLOW_CONTINUE;
            return dj_undef();

        case ND_THROW:
            rt->flow_val = n->a ? dj_eval_node(rt, n->a, env, this_val) : dj_undef();
            rt->flow = FLOW_THROW;
            return dj_undef();

        case ND_TRY: {
            (void)dj_eval_node(rt, n->a, env, this_val);
            if (rt->flow == FLOW_THROW && n->b) {
                DjVal thrown = rt->flow_val;
                rt->flow = FLOW_NONE;
                rt->flow_val = dj_undef();
                DjEnv *cenv = dj_env_new(rt, env);
                if (cenv && n->str) dj_env_def(rt, cenv, n->str, n->str_len, thrown, false);
                (void)dj_eval_node(rt, n->b, cenv ? cenv : env, this_val);
            }
            if (n->c) {
                DjFlow saved_f = rt->flow;
                DjVal saved_v = rt->flow_val;
                rt->flow = FLOW_NONE;
                (void)dj_eval_node(rt, n->c, env, this_val);
                if (rt->flow == FLOW_NONE) {
                    rt->flow = saved_f;
                    rt->flow_val = saved_v;
                }
            }
            return dj_undef();
        }

        default:
            return dj_undef();
    }
}

/* ---- String Prototype Methods --------------------------------------------------------------- */

static DjVal str_slice(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    DjStr *s = dj_to_str(rt, tv);
    if (!s) return dj_str(rt, "");
    int64_t len = (int64_t)s->len;
    int64_t a = (argc > 0) ? (int64_t)dj_to_num(args[0]) : 0;
    int64_t b = (argc > 1 && args[1].kind != DJ_VAL_UNDEF) ? (int64_t)dj_to_num(args[1]) : len;
    if (a < 0) a = (len + a < 0) ? 0 : (len + a);
    if (b < 0) b = (len + b < 0) ? 0 : (len + b);
    if (a > len) a = len;
    if (b > len) b = len;
    if (b <= a) return dj_str(rt, "");
    return dj_str_n(rt, s->data + a, (size_t)(b - a));
}

static DjVal str_indexof(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    int mode = (int)(intptr_t)ctx; /* 0=indexOf, 1=includes, 2=startsWith, 3=endsWith */
    DjStr *s = dj_to_str(rt, tv);
    DjStr *q = (argc > 0) ? dj_to_str(rt, args[0]) : NULL;
    if (!s || !q) return (mode == 0) ? dj_num(-1.0) : dj_bool(false);
    if (mode == 2) {
        return dj_bool(q->len <= s->len && dj_memcmp(s->data, q->data, q->len) == 0);
    }
    if (mode == 3) {
        return dj_bool(q->len <= s->len && dj_memcmp(s->data + (s->len - q->len), q->data, q->len) == 0);
    }
    if (q->len == 0) return (mode == 0) ? dj_num(0.0) : dj_bool(true);
    size_t start = 0;
    if (argc > 1) {
        double d = dj_to_num(args[1]);
        if (d > 0.0) start = (size_t)d;
    }
    if (q->len <= s->len) {
        for (size_t i = start; i + q->len <= s->len; i++) {
            if (dj_memcmp(s->data + i, q->data, q->len) == 0) {
                return (mode == 0) ? dj_num((double)i) : dj_bool(true);
            }
        }
    }
    return (mode == 0) ? dj_num(-1.0) : dj_bool(false);
}

static DjVal str_case(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)args; (void)argc;
    bool upper = (ctx != NULL);
    DjStr *s = dj_to_str(rt, tv);
    if (!s) return dj_str(rt, "");
    char *buf = (char *)dj_alloc(rt, s->len + 1);
    if (!buf) return dj_undef();
    for (size_t i = 0; i < s->len; i++) {
        char c = s->data[i];
        if (upper && c >= 'a' && c <= 'z') c = (char)(c - 32);
        else if (!upper && c >= 'A' && c <= 'Z') c = (char)(c + 32);
        buf[i] = c;
    }
    DjVal r = dj_str_n(rt, buf, s->len);
    dj_free(rt, buf, s->len + 1);
    return r;
}

static DjVal str_trim(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)args; (void)argc; (void)ctx;
    DjStr *s = dj_to_str(rt, tv);
    if (!s) return dj_str(rt, "");
    size_t a = 0, b = s->len;
    while (a < b && dj_is_space(s->data[a])) a++;
    while (b > a && dj_is_space(s->data[b - 1])) b--;
    return dj_str_n(rt, s->data + a, b - a);
}

static DjVal str_split(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    DjStr *s = dj_to_str(rt, tv);
    DjArr *out = dj_arr_new(rt, 8);
    if (!s || !out) return dj_arr_val(out);
    if (argc == 0 || args[0].kind == DJ_VAL_UNDEF) {
        dj_arr_push(rt, out, dj_str_n(rt, s->data, s->len));
        return dj_arr_val(out);
    }
    DjStr *sep = dj_to_str(rt, args[0]);
    if (!sep) return dj_arr_val(out);
    if (sep->len == 0) {
        for (size_t i = 0; i < s->len && i < 4096; i++) {
            dj_arr_push(rt, out, dj_str_n(rt, s->data + i, 1));
        }
        return dj_arr_val(out);
    }
    size_t pos = 0;
    while (pos <= s->len && out->len < 4096) {
        size_t found = s->len + 1;
        if (sep->len <= s->len) {
            for (size_t i = pos; i + sep->len <= s->len; i++) {
                if (dj_memcmp(s->data + i, sep->data, sep->len) == 0) { found = i; break; }
            }
        }
        if (found > s->len) {
            dj_arr_push(rt, out, dj_str_n(rt, s->data + pos, s->len - pos));
            break;
        }
        dj_arr_push(rt, out, dj_str_n(rt, s->data + pos, found - pos));
        pos = found + sep->len;
    }
    return dj_arr_val(out);
}

static DjVal str_replace(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    bool all = (ctx != NULL);
    DjStr *s = dj_to_str(rt, tv);
    if (!s || argc < 2) return s ? dj_str_n(rt, s->data, s->len) : dj_str(rt, "");
    DjStr *pat = dj_to_str(rt, args[0]);
    DjStr *rep = dj_to_str(rt, args[1]);
    if (!pat || !rep || pat->len == 0) return dj_str_n(rt, s->data, s->len);
    size_t cap = s->len + rep->len + 32;
    char *out = (char *)dj_alloc(rt, cap);
    if (!out) return dj_undef();
    size_t w = 0, i = 0;
    bool done = false;
    while (i < s->len) {
        if (!done && i + pat->len <= s->len && dj_memcmp(s->data + i, pat->data, pat->len) == 0) {
            while (w + rep->len + 1 >= cap) {
                char *no = (char *)dj_realloc(rt, out, cap, cap * 2);
                if (!no) { dj_free(rt, out, cap); return dj_undef(); }
                out = no; cap *= 2;
            }
            dj_memcpy(out + w, rep->data, rep->len);
            w += rep->len;
            i += pat->len;
            if (!all) done = true;
        } else {
            if (w + 2 >= cap) {
                char *no = (char *)dj_realloc(rt, out, cap, cap * 2);
                if (!no) { dj_free(rt, out, cap); return dj_undef(); }
                out = no; cap *= 2;
            }
            out[w++] = s->data[i++];
        }
    }
    DjVal r = dj_str_n(rt, out, w);
    dj_free(rt, out, cap);
    return r;
}

static DjVal str_char_at(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    bool code = (ctx != NULL);
    DjStr *s = dj_to_str(rt, tv);
    int64_t idx = (argc > 0) ? (int64_t)dj_to_num(args[0]) : 0;
    if (!s || idx < 0 || (size_t)idx >= s->len) return code ? dj_num(0.0 / 0.0) : dj_str(rt, "");
    return code ? dj_num((double)(uint8_t)s->data[idx]) : dj_str_n(rt, s->data + idx, 1);
}

static DjVal str_method_dispatch(DosJsRuntime *rt, DjStr *s, const char *key, size_t klen) {
    (void)rt; (void)s;
    if (klen == 5 && dj_memcmp(key, "slice", 5) == 0) return dj_native(str_slice, NULL);
    if (klen == 9 && dj_memcmp(key, "substring", 9) == 0) return dj_native(str_slice, NULL);
    if (klen == 7 && dj_memcmp(key, "indexOf", 7) == 0) return dj_native(str_indexof, (void *)0);
    if (klen == 8 && dj_memcmp(key, "includes", 8) == 0) return dj_native(str_indexof, (void *)1);
    if (klen == 10 && dj_memcmp(key, "startsWith", 10) == 0) return dj_native(str_indexof, (void *)2);
    if (klen == 8 && dj_memcmp(key, "endsWith", 8) == 0) return dj_native(str_indexof, (void *)3);
    if (klen == 11 && dj_memcmp(key, "toLowerCase", 11) == 0) return dj_native(str_case, NULL);
    if (klen == 11 && dj_memcmp(key, "toUpperCase", 11) == 0) return dj_native(str_case, (void *)1);
    if (klen == 4 && dj_memcmp(key, "trim", 4) == 0) return dj_native(str_trim, NULL);
    if (klen == 5 && dj_memcmp(key, "split", 5) == 0) return dj_native(str_split, NULL);
    if (klen == 7 && dj_memcmp(key, "replace", 7) == 0) return dj_native(str_replace, NULL);
    if (klen == 10 && dj_memcmp(key, "replaceAll", 10) == 0) return dj_native(str_replace, (void *)1);
    if (klen == 6 && dj_memcmp(key, "charAt", 6) == 0) return dj_native(str_char_at, NULL);
    if (klen == 10 && dj_memcmp(key, "charCodeAt", 10) == 0) return dj_native(str_char_at, (void *)1);
    return dj_undef();
}

/* ---- Array Prototype Methods ---------------------------------------------------------------- */

static DjVal arr_push_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (tv.kind != DJ_VAL_ARR || !tv.u.a) return dj_num(0.0);
    for (int i = 0; i < argc; i++) dj_arr_push(rt, tv.u.a, args[i]);
    return dj_num((double)tv.u.a->len);
}

static DjVal arr_pop_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)rt; (void)args; (void)argc; (void)ctx;
    if (tv.kind != DJ_VAL_ARR || !tv.u.a || tv.u.a->len == 0) return dj_undef();
    return tv.u.a->items[--tv.u.a->len];
}

static DjVal arr_shift_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)rt; (void)args; (void)argc; (void)ctx;
    if (tv.kind != DJ_VAL_ARR || !tv.u.a || tv.u.a->len == 0) return dj_undef();
    DjVal first = tv.u.a->items[0];
    if (tv.u.a->len > 1) {
        dj_memmove(tv.u.a->items, tv.u.a->items + 1, (tv.u.a->len - 1) * sizeof(DjVal));
    }
    tv.u.a->len--;
    return first;
}

static DjVal arr_join_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (tv.kind != DJ_VAL_ARR || !tv.u.a) return dj_str(rt, "");
    DjStr *sep = (argc > 0 && args[0].kind != DJ_VAL_UNDEF) ? dj_to_str(rt, args[0]) : dj_str(rt, ",").u.s;
    size_t cap = 64, len = 0;
    char *buf = (char *)dj_alloc(rt, cap);
    if (!buf) return dj_undef();
    for (size_t i = 0; i < tv.u.a->len; i++) {
        if (i > 0 && sep && sep->len > 0) {
            while (len + sep->len + 1 >= cap) {
                char *nb = (char *)dj_realloc(rt, buf, cap, cap * 2);
                if (!nb) { dj_free(rt, buf, cap); return dj_undef(); }
                buf = nb; cap *= 2;
            }
            dj_memcpy(buf + len, sep->data, sep->len);
            len += sep->len;
        }
        DjVal it = tv.u.a->items[i];
        if (it.kind != DJ_VAL_NULL && it.kind != DJ_VAL_UNDEF) {
            DjStr *is = dj_to_str(rt, it);
            if (is && is->len > 0) {
                while (len + is->len + 1 >= cap) {
                    char *nb = (char *)dj_realloc(rt, buf, cap, cap * 2);
                    if (!nb) { dj_free(rt, buf, cap); return dj_undef(); }
                    buf = nb; cap *= 2;
                }
                dj_memcpy(buf + len, is->data, is->len);
                len += is->len;
            }
        }
    }
    DjVal r = dj_str_n(rt, buf, len);
    dj_free(rt, buf, cap);
    return r;
}

static DjVal arr_slice_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    DjArr *out = dj_arr_new(rt, 4);
    if (tv.kind != DJ_VAL_ARR || !tv.u.a || !out) return dj_arr_val(out);
    int64_t len = (int64_t)tv.u.a->len;
    int64_t a = (argc > 0) ? (int64_t)dj_to_num(args[0]) : 0;
    int64_t b = (argc > 1 && args[1].kind != DJ_VAL_UNDEF) ? (int64_t)dj_to_num(args[1]) : len;
    if (a < 0) a = (len + a < 0) ? 0 : (len + a);
    if (b < 0) b = (len + b < 0) ? 0 : (len + b);
    if (a > len) a = len;
    if (b > len) b = len;
    for (int64_t i = a; i < b; i++) dj_arr_push(rt, out, tv.u.a->items[i]);
    return dj_arr_val(out);
}

static DjVal arr_iter_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    int mode = (int)(intptr_t)ctx; /* 0=forEach, 1=map, 2=filter, 3=find, 4=some, 5=every */
    if (tv.kind != DJ_VAL_ARR || !tv.u.a || argc < 1) return dj_undef();
    DjVal cb = args[0];
    DjArr *out = (mode == 1 || mode == 2) ? dj_arr_new(rt, tv.u.a->len) : NULL;
    for (size_t i = 0; i < tv.u.a->len && rt->flow == FLOW_NONE && !rt->timed_out; i++) {
        DjVal cargs[3] = { tv.u.a->items[i], dj_num((double)i), tv };
        DjVal r = dj_call_val(rt, cb, dj_undef(), cargs, 3);
        if (mode == 1) dj_arr_push(rt, out, r);
        else if (mode == 2 && dj_to_bool(r)) dj_arr_push(rt, out, tv.u.a->items[i]);
        else if (mode == 3 && dj_to_bool(r)) return tv.u.a->items[i];
        else if (mode == 4 && dj_to_bool(r)) return dj_bool(true);
        else if (mode == 5 && !dj_to_bool(r)) return dj_bool(false);
    }
    if (mode == 1 || mode == 2) return dj_arr_val(out);
    if (mode == 4) return dj_bool(false);
    if (mode == 5) return dj_bool(true);
    return dj_undef();
}

static DjVal arr_reduce_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (tv.kind != DJ_VAL_ARR || !tv.u.a || argc < 1) return dj_undef();
    size_t start = 0;
    DjVal acc = dj_undef();
    if (argc >= 2) {
        acc = args[1];
    } else if (tv.u.a->len > 0) {
        acc = tv.u.a->items[0];
        start = 1;
    }
    for (size_t i = start; i < tv.u.a->len && rt->flow == FLOW_NONE && !rt->timed_out && !rt->oom; i++) {
        DjVal cargs[4] = { acc, tv.u.a->items[i], dj_num((double)i), tv };
        acc = dj_call_val(rt, args[0], dj_undef(), cargs, 4);
    }
    return acc;
}

static DjVal arr_indexof_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    bool inc = (ctx != NULL);
    (void)rt;
    if (tv.kind != DJ_VAL_ARR || !tv.u.a || argc < 1) return inc ? dj_bool(false) : dj_num(-1.0);
    for (size_t i = 0; i < tv.u.a->len; i++) {
        if (dj_strict_eq(tv.u.a->items[i], args[0])) {
            return inc ? dj_bool(true) : dj_num((double)i);
        }
    }
    return inc ? dj_bool(false) : dj_num(-1.0);
}

static DjVal arr_concat_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    DjArr *out = dj_arr_new(rt, 8);
    if (tv.kind == DJ_VAL_ARR && tv.u.a) {
        for (size_t i = 0; i < tv.u.a->len; i++) dj_arr_push(rt, out, tv.u.a->items[i]);
    }
    for (int k = 0; k < argc; k++) {
        if (args[k].kind == DJ_VAL_ARR && args[k].u.a) {
            for (size_t i = 0; i < args[k].u.a->len; i++) dj_arr_push(rt, out, args[k].u.a->items[i]);
        } else {
            dj_arr_push(rt, out, args[k]);
        }
    }
    return dj_arr_val(out);
}

static DjVal arr_reverse_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)rt; (void)args; (void)argc; (void)ctx;
    if (tv.kind == DJ_VAL_ARR && tv.u.a && tv.u.a->len > 1) {
        size_t i = 0, j = tv.u.a->len - 1;
        while (i < j) {
            DjVal tmp = tv.u.a->items[i];
            tv.u.a->items[i] = tv.u.a->items[j];
            tv.u.a->items[j] = tmp;
            i++; j--;
        }
    }
    return tv;
}

static DjVal arr_method_dispatch(DosJsRuntime *rt, DjArr *a, const char *key, size_t klen) {
    (void)rt; (void)a;
    if (klen == 4 && dj_memcmp(key, "push", 4) == 0) return dj_native(arr_push_fn, NULL);
    if (klen == 3 && dj_memcmp(key, "pop", 3) == 0) return dj_native(arr_pop_fn, NULL);
    if (klen == 5 && dj_memcmp(key, "shift", 5) == 0) return dj_native(arr_shift_fn, NULL);
    if (klen == 4 && dj_memcmp(key, "join", 4) == 0) return dj_native(arr_join_fn, NULL);
    if (klen == 5 && dj_memcmp(key, "slice", 5) == 0) return dj_native(arr_slice_fn, NULL);
    if (klen == 7 && dj_memcmp(key, "forEach", 7) == 0) return dj_native(arr_iter_fn, (void *)0);
    if (klen == 3 && dj_memcmp(key, "map", 3) == 0) return dj_native(arr_iter_fn, (void *)1);
    if (klen == 6 && dj_memcmp(key, "filter", 6) == 0) return dj_native(arr_iter_fn, (void *)2);
    if (klen == 4 && dj_memcmp(key, "find", 4) == 0) return dj_native(arr_iter_fn, (void *)3);
    if (klen == 4 && dj_memcmp(key, "some", 4) == 0) return dj_native(arr_iter_fn, (void *)4);
    if (klen == 5 && dj_memcmp(key, "every", 5) == 0) return dj_native(arr_iter_fn, (void *)5);
    if (klen == 6 && dj_memcmp(key, "reduce", 6) == 0) return dj_native(arr_reduce_fn, NULL);
    if (klen == 7 && dj_memcmp(key, "indexOf", 7) == 0) return dj_native(arr_indexof_fn, NULL);
    if (klen == 8 && dj_memcmp(key, "includes", 8) == 0) return dj_native(arr_indexof_fn, (void *)1);
    if (klen == 6 && dj_memcmp(key, "concat", 6) == 0) return dj_native(arr_concat_fn, NULL);
    if (klen == 7 && dj_memcmp(key, "reverse", 7) == 0) return dj_native(arr_reverse_fn, NULL);
    return dj_undef();
}

/* ---- Standard Builtins (Math, JSON, Object, Array, Promise, Console, Globals) --------------- */

static DjVal bi_parse_int(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1) return dj_num(0.0 / 0.0);
    DjStr *s = dj_to_str(rt, args[0]);
    if (!s) return dj_num(0.0 / 0.0);
    int radix = (argc >= 2 && args[1].kind != DJ_VAL_UNDEF) ? (int)dj_to_num(args[1]) : 10;
    if (radix == 0) radix = 10;
    if (radix < 2 || radix > 36) return dj_num(0.0 / 0.0);
    size_t i = 0;
    while (i < s->len && dj_is_space(s->data[i])) i++;
    bool neg = false;
    if (i < s->len && (s->data[i] == '-' || s->data[i] == '+')) { neg = (s->data[i] == '-'); i++; }
    if (radix == 16 && i + 2 <= s->len && s->data[i] == '0' && (s->data[i + 1] == 'x' || s->data[i + 1] == 'X')) i += 2;
    double acc = 0.0;
    bool any = false;
    while (i < s->len) {
        char c = s->data[i++];
        int d = -1;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'z') d = 10 + (c - 'a');
        else if (c >= 'A' && c <= 'Z') d = 10 + (c - 'A');
        if (d < 0 || d >= radix) break;
        acc = acc * (double)radix + (double)d;
        any = true;
    }
    return any ? dj_num(neg ? -acc : acc) : dj_num(0.0 / 0.0);
}

static DjVal bi_parse_float(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1) return dj_num(0.0 / 0.0);
    DjStr *s = dj_to_str(rt, args[0]);
    if (!s) return dj_num(0.0 / 0.0);
    bool ok = false;
    return dj_num(dj_strtod(s->data, s->len, &ok));
}

static DjVal bi_isnan(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)rt; (void)tv; (void)ctx;
    return dj_bool(argc < 1 || dj_isnan(dj_to_num(args[0])));
}

static DjVal bi_encode_uri(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1) return dj_str(rt, "");
    DjStr *s = dj_to_str(rt, args[0]);
    if (!s) return dj_str(rt, "");
    static const char HEX[17] = "0123456789ABCDEF";
    char *out = (char *)dj_alloc(rt, s->len * 3 + 1);
    if (!out) return dj_undef();
    size_t w = 0;
    for (size_t i = 0; i < s->len; i++) {
        uint8_t b = (uint8_t)s->data[i];
        if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
            b == '-' || b == '_' || b == '.' || b == '~') {
            out[w++] = (char)b;
        } else {
            out[w++] = '%';
            out[w++] = HEX[b >> 4];
            out[w++] = HEX[b & 0xF];
        }
    }
    DjVal r = dj_str_n(rt, out, w);
    dj_free(rt, out, s->len * 3 + 1);
    return r;
}

static DjVal bi_decode_uri(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1) return dj_str(rt, "");
    DjStr *s = dj_to_str(rt, args[0]);
    if (!s) return dj_str(rt, "");
    char *out = (char *)dj_alloc(rt, s->len + 1);
    if (!out) return dj_undef();
    size_t w = 0;
    for (size_t i = 0; i < s->len; i++) {
        if (s->data[i] == '%' && i + 2 < s->len) {
            int hi = -1, lo = -1;
            char a = s->data[i + 1], b = s->data[i + 2];
            if (a >= '0' && a <= '9') hi = a - '0'; else if (a >= 'a' && a <= 'f') hi = 10 + a - 'a'; else if (a >= 'A' && a <= 'F') hi = 10 + a - 'A';
            if (b >= '0' && b <= '9') lo = b - '0'; else if (b >= 'a' && b <= 'f') lo = 10 + b - 'a'; else if (b >= 'A' && b <= 'F') lo = 10 + b - 'A';
            if (hi >= 0 && lo >= 0) { out[w++] = (char)((hi << 4) | lo); i += 2; continue; }
        }
        out[w++] = s->data[i];
    }
    DjVal r = dj_str_n(rt, out, w);
    dj_free(rt, out, s->len + 1);
    return r;
}

static DjVal bi_math_op(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv;
    int op = (int)(intptr_t)ctx;
    double a = (argc > 0) ? dj_to_num(args[0]) : 0.0 / 0.0;
    switch (op) {
        case 0: return dj_num(a < 0.0 ? -a : a);
        case 1: return dj_num(dj_floor(a));
        case 2: return dj_num(dj_ceil(a));
        case 3: return dj_num(dj_floor(a + 0.5));
        case 4: return dj_num(dj_trunc(a));
        case 5: return dj_num(dj_sqrt(a));
        case 6: return dj_num(dj_pow(a, argc > 1 ? dj_to_num(args[1]) : 0.0 / 0.0));
        case 7: {
            if (argc == 0) return dj_num(1.0 / 0.0);
            double m = dj_to_num(args[0]);
            for (int i = 1; i < argc; i++) { double v = dj_to_num(args[i]); if (v < m) m = v; }
            return dj_num(m);
        }
        case 8: {
            if (argc == 0) return dj_num(-1.0 / 0.0);
            double m = dj_to_num(args[0]);
            for (int i = 1; i < argc; i++) { double v = dj_to_num(args[i]); if (v > m) m = v; }
            return dj_num(m);
        }
        case 9: return dj_num(dj_sin(a));
        case 10: return dj_num(dj_cos(a));
        case 11: {
            uint64_t x = rt->rng_state;
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            rt->rng_state = x;
            return dj_num((double)(x & 0x1FFFFFFFFFFFFFULL) / (double)0x20000000000000ULL);
        }
        default: return dj_num(0.0);
    }
}

static DjVal bi_obj_keys(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    int mode = (int)(intptr_t)ctx; /* 0=keys, 1=values, 2=entries */
    (void)tv;
    DjArr *out = dj_arr_new(rt, 8);
    if (argc < 1 || args[0].kind != DJ_VAL_OBJ || !args[0].u.o) return dj_arr_val(out);
    DjObj *o = args[0].u.o;
    for (size_t i = 0; i < o->count; i++) {
        if (mode == 0) {
            dj_arr_push(rt, out, dj_str_n(rt, o->props[i].key, o->props[i].key_len));
        } else if (mode == 1) {
            dj_arr_push(rt, out, o->props[i].val);
        } else {
            DjArr *pair = dj_arr_new(rt, 2);
            dj_arr_push(rt, pair, dj_str_n(rt, o->props[i].key, o->props[i].key_len));
            dj_arr_push(rt, pair, o->props[i].val);
            dj_arr_push(rt, out, dj_arr_val(pair));
        }
    }
    return dj_arr_val(out);
}

static DjVal bi_obj_assign(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1 || args[0].kind != DJ_VAL_OBJ || !args[0].u.o) return dj_undef();
    for (int i = 1; i < argc; i++) {
        if (args[i].kind == DJ_VAL_OBJ && args[i].u.o) {
            for (size_t k = 0; k < args[i].u.o->count; k++) {
                dj_obj_set(rt, args[0].u.o, args[i].u.o->props[k].key, args[i].u.o->props[k].key_len, args[i].u.o->props[k].val);
            }
        }
    }
    return args[0];
}

static DjVal bi_arr_isarray(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)rt; (void)tv; (void)ctx;
    return dj_bool(argc > 0 && args[0].kind == DJ_VAL_ARR);
}

static DjVal bi_json_parse(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1) return dj_undef();
    DjStr *s = dj_to_str(rt, args[0]);
    if (!s) return dj_undef();
    /* Wrap JSON text in parentheses and evaluate via the bounded parser/evaluator. */
    size_t nlen = s->len + 2;
    char *wrapped = (char *)dj_alloc(rt, nlen + 1);
    if (!wrapped) return dj_undef();
    wrapped[0] = '(';
    dj_memcpy(wrapped + 1, s->data, s->len);
    wrapped[s->len + 1] = ')';
    wrapped[nlen] = '\0';
    DjNode *ast = dj_parse_program(rt, wrapped, nlen);
    dj_free(rt, wrapped, nlen + 1);
    return ast ? dj_eval_node(rt, ast, rt->global_env, dj_undef()) : dj_undef();
}

static void json_write_val(DosJsRuntime *rt, DjVal v, char **buf, size_t *len, size_t *cap, int depth);

static void json_append(DosJsRuntime *rt, char **buf, size_t *len, size_t *cap, const char *s, size_t n) {
    if (rt->oom || n == 0) return;
    while (*len + n + 1 >= *cap) {
        size_t ncap = (*cap) * 2;
        char *nb = (char *)dj_realloc(rt, *buf, *cap, ncap);
        if (!nb) return;
        *buf = nb; *cap = ncap;
    }
    dj_memcpy(*buf + *len, s, n);
    *len += n;
    (*buf)[*len] = '\0';
}

static void json_write_str(DosJsRuntime *rt, const char *s, size_t n, char **buf, size_t *len, size_t *cap) {
    json_append(rt, buf, len, cap, "\"", 1);
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '"') json_append(rt, buf, len, cap, "\\\"", 2);
        else if (c == '\\') json_append(rt, buf, len, cap, "\\\\", 2);
        else if (c == '\n') json_append(rt, buf, len, cap, "\\n", 2);
        else if (c == '\r') json_append(rt, buf, len, cap, "\\r", 2);
        else if (c == '\t') json_append(rt, buf, len, cap, "\\t", 2);
        else json_append(rt, buf, len, cap, &c, 1);
    }
    json_append(rt, buf, len, cap, "\"", 1);
}

static void json_write_val(DosJsRuntime *rt, DjVal v, char **buf, size_t *len, size_t *cap, int depth) {
    if (depth > 24 || rt->oom) { json_append(rt, buf, len, cap, "null", 4); return; }
    switch (v.kind) {
        case DJ_VAL_NULL:
        case DJ_VAL_UNDEF: json_append(rt, buf, len, cap, "null", 4); break;
        case DJ_VAL_BOOL:  json_append(rt, buf, len, cap, v.u.b ? "true" : "false", v.u.b ? 4 : 5); break;
        case DJ_VAL_NUM: {
            if (dj_isnan(v.u.n) || dj_isinf(v.u.n)) {
                json_append(rt, buf, len, cap, "null", 4);
            } else {
                char nb[64];
                size_t nl = dj_dtoa(v.u.n, nb, sizeof(nb));
                json_append(rt, buf, len, cap, nb, nl);
            }
            break;
        }
        case DJ_VAL_STR:
            json_write_str(rt, v.u.s ? v.u.s->data : "", v.u.s ? v.u.s->len : 0, buf, len, cap);
            break;
        case DJ_VAL_ARR: {
            json_append(rt, buf, len, cap, "[", 1);
            if (v.u.a) {
                for (size_t i = 0; i < v.u.a->len; i++) {
                    if (i > 0) json_append(rt, buf, len, cap, ",", 1);
                    json_write_val(rt, v.u.a->items[i], buf, len, cap, depth + 1);
                }
            }
            json_append(rt, buf, len, cap, "]", 1);
            break;
        }
        case DJ_VAL_OBJ: {
            json_append(rt, buf, len, cap, "{", 1);
            if (v.u.o) {
                bool first = true;
                for (size_t i = 0; i < v.u.o->count; i++) {
                    if (v.u.o->props[i].val.kind == DJ_VAL_UNDEF || v.u.o->props[i].val.kind == DJ_VAL_FUNC ||
                        v.u.o->props[i].val.kind == DJ_VAL_NATIVE) continue;
                    if (!first) json_append(rt, buf, len, cap, ",", 1);
                    first = false;
                    json_write_str(rt, v.u.o->props[i].key, v.u.o->props[i].key_len, buf, len, cap);
                    json_append(rt, buf, len, cap, ":", 1);
                    json_write_val(rt, v.u.o->props[i].val, buf, len, cap, depth + 1);
                }
            }
            json_append(rt, buf, len, cap, "}", 1);
            break;
        }
        default:
            json_append(rt, buf, len, cap, "null", 4);
            break;
    }
}

static DjVal bi_json_stringify(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1) return dj_undef();
    size_t cap = 128, len = 0;
    char *buf = (char *)dj_alloc(rt, cap);
    if (!buf) return dj_undef();
    json_write_val(rt, args[0], &buf, &len, &cap, 0);
    DjVal r = dj_str_n(rt, buf, len);
    dj_free(rt, buf, cap);
    return r;
}

static DjVal bi_console_log(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (!rt->ops.log_msg || !rt->scratch) return dj_undef();
    size_t pos = 0;
    for (int i = 0; i < argc; i++) {
        if (i > 0 && pos + 1 < rt->scratch_cap) rt->scratch[pos++] = ' ';
        DjStr *s = dj_to_str(rt, args[i]);
        if (s && s->len > 0) {
            size_t take = s->len;
            if (pos + take >= rt->scratch_cap) take = rt->scratch_cap - pos - 1;
            dj_memcpy(rt->scratch + pos, s->data, take);
            pos += take;
        }
    }
    rt->scratch[pos] = '\0';
    rt->ops.log_msg(rt->ops.user, rt->scratch);
    return dj_undef();
}

static DjVal bi_date_now(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)args; (void)argc; (void)ctx;
    int64_t ms = rt->ops.now_ms ? rt->ops.now_ms(rt->ops.user) : 1760000000000LL;
    return dj_num((double)ms);
}

static DjVal bi_promise_then(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    bool is_catch = (ctx != NULL);
    if (tv.kind != DJ_VAL_OBJ || !tv.u.o) return tv;
    DjVal val = dj_obj_get_s(rt, tv.u.o, "__val");
    DjVal rej = dj_obj_get_s(rt, tv.u.o, "__rej");
    DjVal next_v = val;
    DjVal on_ful = (!is_catch && argc > 0) ? args[0] : dj_undef();
    DjVal on_rej = is_catch ? (argc > 0 ? args[0] : dj_undef())
                            : (argc > 1 ? args[1] : dj_undef());
    if (dj_to_bool(rej)) {
        if (on_rej.kind == DJ_VAL_FUNC || on_rej.kind == DJ_VAL_NATIVE) {
            next_v = dj_call_val(rt, on_rej, dj_undef(), &val, 1);
            rej = dj_bool(false);
        }
    } else if (on_ful.kind == DJ_VAL_FUNC || on_ful.kind == DJ_VAL_NATIVE) {
        next_v = dj_call_val(rt, on_ful, dj_undef(), &val, 1);
    }
    if (next_v.kind == DJ_VAL_OBJ && next_v.u.o && next_v.u.o->obj_kind == DJ_OBJ_PROMISE) {
        return next_v;
    }
    DjObj *p = dj_obj_new(rt, DJ_OBJ_PROMISE);
    if (p) {
        dj_obj_set_s(rt, p, "__val", next_v);
        dj_obj_set_s(rt, p, "__rej", rej);
        dj_obj_set_s(rt, p, "then", dj_native(bi_promise_then, NULL));
        dj_obj_set_s(rt, p, "catch", dj_native(bi_promise_then, (void *)1));
    }
    return dj_obj_val(p);
}

static DjVal bi_promise_resolve(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv;
    bool rejected = (ctx != NULL);
    DjObj *p = dj_obj_new(rt, DJ_OBJ_PROMISE);
    if (p) {
        dj_obj_set_s(rt, p, "__val", argc > 0 ? args[0] : dj_undef());
        dj_obj_set_s(rt, p, "__rej", dj_bool(rejected));
        dj_obj_set_s(rt, p, "then", dj_native(bi_promise_then, NULL));
        dj_obj_set_s(rt, p, "catch", dj_native(bi_promise_then, (void *)1));
    }
    return dj_obj_val(p);
}

static DjVal bi_number_ctor(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)rt; (void)tv; (void)ctx;
    return dj_num(argc > 0 ? dj_to_num(args[0]) : 0.0);
}

static DjVal bi_string_ctor(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc == 0) return dj_str(rt, "");
    DjStr *s = dj_to_str(rt, args[0]);
    return s ? dj_str_n(rt, s->data, s->len) : dj_str(rt, "");
}

static DjVal bi_bool_ctor(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)rt; (void)tv; (void)ctx;
    return dj_bool(argc > 0 && dj_to_bool(args[0]));
}

static DjVal bi_eval_fn(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1) return dj_undef();
    DjStr *s = dj_to_str(rt, args[0]);
    if (!s) return dj_undef();
    DjNode *ast = dj_parse_program(rt, s->data, s->len);
    return ast ? dj_eval_node(rt, ast, rt->global_env, dj_obj_val(rt->global_obj)) : dj_undef();
}

void dj_init_builtins(DosJsRuntime *rt) {
    DjEnv *g = rt->global_env;
    DjObj *go = rt->global_obj;
    #define DEF_G(name, val) do { DjVal _v = (val); dj_env_def(rt, g, name, dj_strlen(name), _v, false); dj_obj_set_s(rt, go, name, _v); } while (0)

    DEF_G("undefined", dj_undef());
    DEF_G("NaN", dj_num(0.0 / 0.0));
    DEF_G("Infinity", dj_num(1.0 / 0.0));
    DEF_G("parseInt", dj_native(bi_parse_int, NULL));
    DEF_G("parseFloat", dj_native(bi_parse_float, NULL));
    DEF_G("isNaN", dj_native(bi_isnan, NULL));
    DEF_G("encodeURIComponent", dj_native(bi_encode_uri, NULL));
    DEF_G("decodeURIComponent", dj_native(bi_decode_uri, NULL));
    DEF_G("encodeURI", dj_native(bi_encode_uri, NULL));
    DEF_G("decodeURI", dj_native(bi_decode_uri, NULL));
    DEF_G("Number", dj_native(bi_number_ctor, NULL));
    DEF_G("String", dj_native(bi_string_ctor, NULL));
    DEF_G("Boolean", dj_native(bi_bool_ctor, NULL));
    DEF_G("eval", dj_native(bi_eval_fn, NULL));

    DjObj *math_o = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (math_o) {
        dj_obj_set_s(rt, math_o, "PI", dj_num(3.14159265358979323846));
        dj_obj_set_s(rt, math_o, "E", dj_num(2.71828182845904523536));
        dj_obj_set_s(rt, math_o, "abs", dj_native(bi_math_op, (void *)0));
        dj_obj_set_s(rt, math_o, "floor", dj_native(bi_math_op, (void *)1));
        dj_obj_set_s(rt, math_o, "ceil", dj_native(bi_math_op, (void *)2));
        dj_obj_set_s(rt, math_o, "round", dj_native(bi_math_op, (void *)3));
        dj_obj_set_s(rt, math_o, "trunc", dj_native(bi_math_op, (void *)4));
        dj_obj_set_s(rt, math_o, "sqrt", dj_native(bi_math_op, (void *)5));
        dj_obj_set_s(rt, math_o, "pow", dj_native(bi_math_op, (void *)6));
        dj_obj_set_s(rt, math_o, "min", dj_native(bi_math_op, (void *)7));
        dj_obj_set_s(rt, math_o, "max", dj_native(bi_math_op, (void *)8));
        dj_obj_set_s(rt, math_o, "sin", dj_native(bi_math_op, (void *)9));
        dj_obj_set_s(rt, math_o, "cos", dj_native(bi_math_op, (void *)10));
        dj_obj_set_s(rt, math_o, "random", dj_native(bi_math_op, (void *)11));
        DEF_G("Math", dj_obj_val(math_o));
    }

    DjObj *obj_o = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (obj_o) {
        dj_obj_set_s(rt, obj_o, "keys", dj_native(bi_obj_keys, (void *)0));
        dj_obj_set_s(rt, obj_o, "values", dj_native(bi_obj_keys, (void *)1));
        dj_obj_set_s(rt, obj_o, "entries", dj_native(bi_obj_keys, (void *)2));
        dj_obj_set_s(rt, obj_o, "assign", dj_native(bi_obj_assign, NULL));
        DEF_G("Object", dj_obj_val(obj_o));
    }

    DjObj *arr_o = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (arr_o) {
        dj_obj_set_s(rt, arr_o, "isArray", dj_native(bi_arr_isarray, NULL));
        DEF_G("Array", dj_obj_val(arr_o));
    }

    DjObj *json_o = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (json_o) {
        dj_obj_set_s(rt, json_o, "parse", dj_native(bi_json_parse, NULL));
        dj_obj_set_s(rt, json_o, "stringify", dj_native(bi_json_stringify, NULL));
        DEF_G("JSON", dj_obj_val(json_o));
    }

    DjObj *con_o = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (con_o) {
        DjVal log_fn = dj_native(bi_console_log, NULL);
        dj_obj_set_s(rt, con_o, "log", log_fn);
        dj_obj_set_s(rt, con_o, "info", log_fn);
        dj_obj_set_s(rt, con_o, "warn", log_fn);
        dj_obj_set_s(rt, con_o, "error", log_fn);
        DEF_G("console", dj_obj_val(con_o));
    }

    DjObj *date_o = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (date_o) {
        dj_obj_set_s(rt, date_o, "now", dj_native(bi_date_now, NULL));
        DEF_G("Date", dj_obj_val(date_o));
    }

    DjObj *prom_o = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (prom_o) {
        dj_obj_set_s(rt, prom_o, "resolve", dj_native(bi_promise_resolve, NULL));
        dj_obj_set_s(rt, prom_o, "reject", dj_native(bi_promise_resolve, (void *)1));
        DEF_G("Promise", dj_obj_val(prom_o));
    }

    #undef DEF_G
}

/* ---- Public Eval API ------------------------------------------------------------------------ */

int32_t dosjs_eval(
    DosJsRuntime *rt,
    const char *code,
    size_t len,
    char *out_buf,
    size_t out_cap
) {
    if (!rt || !code) return -1;
    rt->flow = FLOW_NONE;
    rt->flow_val = dj_undef();
    rt->err_msg[0] = '\0';

    DjNode *prog = dj_parse_program(rt, code, len);
    if (!prog || rt->oom) {
        if (out_buf && out_cap > 0) {
            const char *m = "JS memory limit exceeded";
            size_t l = dj_strlen(m);
            if (l >= out_cap) l = out_cap - 1;
            dj_memcpy(out_buf, m, l);
            out_buf[l] = '\0';
        }
        return -2;
    }

    DjVal res = dj_eval_node(rt, prog, rt->global_env, dj_obj_val(rt->global_obj));
    if (rt->timed_out || rt->oom || rt->flow == FLOW_THROW) {
        if (out_buf && out_cap > 0) {
            const char *m = rt->err_msg[0] ? rt->err_msg : "JS runtime error";
            if (rt->flow == FLOW_THROW) {
                DjStr *es = dj_to_str(rt, rt->flow_val);
                if (es && es->data) m = es->data;
            }
            size_t l = dj_strlen(m);
            if (l >= out_cap) l = out_cap - 1;
            dj_memcpy(out_buf, m, l);
            out_buf[l] = '\0';
        }
        rt->flow = FLOW_NONE;
        return -1;
    }
    if (out_buf && out_cap > 0) {
        DjStr *s = dj_to_str(rt, res);
        if (s && s->data) {
            size_t l = s->len;
            if (l >= out_cap) l = out_cap - 1;
            dj_memcpy(out_buf, s->data, l);
            out_buf[l] = '\0';
        } else {
            out_buf[0] = '\0';
        }
    }
    return 0;
}

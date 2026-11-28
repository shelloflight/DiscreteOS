#include "dosjs_internal.h"

/* ---- Host DOM Call Helpers ------------------------------------------------------------------ */

static int64_t call_dom(
    DosJsRuntime *rt,
    const char *op,
    int64_t node_id,
    const char *a1,
    const char *a2
) {
    if (!rt || !rt->ops.dom_op || !rt->scratch) return -1;
    rt->scratch[0] = '\0';
    return rt->ops.dom_op(rt->ops.user, op, node_id, a1 ? a1 : "", a2 ? a2 : "", rt->scratch, rt->scratch_cap);
}

static DjArr *parse_node_id_list(DosJsRuntime *rt, const char *csv) {
    DjArr *arr = dj_arr_new(rt, 8);
    if (!arr || !csv || !csv[0]) return arr;
    const char *p = csv;
    while (*p) {
        while (*p == ',' || dj_is_space(*p)) p++;
        if (!*p) break;
        const char *s0 = p;
        while (*p && *p != ',') p++;
        int64_t id = dj_atoi64(s0, (size_t)(p - s0));
        if (id >= 0) {
            dj_arr_push(rt, arr, dj_obj_val(dj_make_dom_element(rt, id)));
        }
    }
    return arr;
}

/* ---- Event Listener Registry ---------------------------------------------------------------- */

static void add_listener(DosJsRuntime *rt, int64_t node_id, const char *type, DjVal cb) {
    if (!rt || !type || !type[0] || rt->listener_count >= DJ_MAX_LISTENERS) return;
    if (cb.kind != DJ_VAL_FUNC && cb.kind != DJ_VAL_NATIVE) return;
    DjListener *l = &rt->listeners[rt->listener_count++];
    l->node_id = node_id;
    size_t tl = dj_strlen(type);
    if (tl >= sizeof(l->type)) tl = sizeof(l->type) - 1;
    dj_memcpy(l->type, type, tl);
    l->type[tl] = '\0';
    l->cb = cb;
}

/* ---- DOM Element & Document Methods --------------------------------------------------------- */

static DjVal dom_el_add_listener(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (argc < 2 || tv.kind != DJ_VAL_OBJ || !tv.u.o) return dj_undef();
    DjStr *ty = dj_to_str(rt, args[0]);
    if (ty) add_listener(rt, tv.u.o->dom_id, ty->data, args[1]);
    return dj_undef();
}

static DjVal dom_el_get_attr(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (argc < 1 || tv.kind != DJ_VAL_OBJ || !tv.u.o) return dj_null();
    DjStr *nm = dj_to_str(rt, args[0]);
    if (!nm) return dj_null();
    int64_t r = call_dom(rt, "get_attr", tv.u.o->dom_id, nm->data, "");
    return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_null();
}

static DjVal dom_el_set_attr(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (argc < 2 || tv.kind != DJ_VAL_OBJ || !tv.u.o) return dj_undef();
    DjStr *nm = dj_to_str(rt, args[0]);
    DjStr *vl = dj_to_str(rt, args[1]);
    if (nm && vl) (void)call_dom(rt, "set_attr", tv.u.o->dom_id, nm->data, vl->data);
    return dj_undef();
}

static DjVal dom_el_rem_attr(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (argc < 1 || tv.kind != DJ_VAL_OBJ || !tv.u.o) return dj_undef();
    DjStr *nm = dj_to_str(rt, args[0]);
    if (nm) (void)call_dom(rt, "rem_attr", tv.u.o->dom_id, nm->data, "");
    return dj_undef();
}

static DjVal dom_el_has_attr(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (argc < 1 || tv.kind != DJ_VAL_OBJ || !tv.u.o) return dj_bool(false);
    DjStr *nm = dj_to_str(rt, args[0]);
    if (!nm) return dj_bool(false);
    return dj_bool(call_dom(rt, "get_attr", tv.u.o->dom_id, nm->data, "") >= 0);
}

static DjVal dom_el_append_child(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (argc < 1 || tv.kind != DJ_VAL_OBJ || !tv.u.o) return dj_undef();
    for (int i = 0; i < argc; i++) {
        if (args[i].kind == DJ_VAL_OBJ && args[i].u.o && args[i].u.o->obj_kind == DJ_OBJ_DOM_NODE) {
            char idb[32];
            dj_i64toa(args[i].u.o->dom_id, idb, sizeof(idb));
            (void)call_dom(rt, "append_child", tv.u.o->dom_id, idb, "");
        } else if (args[i].kind == DJ_VAL_STR && args[i].u.s) {
            int64_t tid = call_dom(rt, "create_text", -1, args[i].u.s->data, "");
            if (tid >= 0) {
                char idb[32];
                dj_i64toa(tid, idb, sizeof(idb));
                (void)call_dom(rt, "append_child", tv.u.o->dom_id, idb, "");
            }
        }
    }
    return args[0];
}

static DjVal dom_el_remove_child(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)ctx;
    if (argc < 1 || tv.kind != DJ_VAL_OBJ || !tv.u.o) return dj_undef();
    if (args[0].kind == DJ_VAL_OBJ && args[0].u.o && args[0].u.o->obj_kind == DJ_OBJ_DOM_NODE) {
        char idb[32];
        dj_i64toa(args[0].u.o->dom_id, idb, sizeof(idb));
        (void)call_dom(rt, "remove_child", tv.u.o->dom_id, idb, "");
    }
    return args[0];
}

static DjVal dom_el_remove_self(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)args; (void)argc; (void)ctx;
    if (tv.kind != DJ_VAL_OBJ || !tv.u.o) return dj_undef();
    int64_t pid = call_dom(rt, "get_parent", tv.u.o->dom_id, "", "");
    if (pid >= 0) {
        char idb[32];
        dj_i64toa(tv.u.o->dom_id, idb, sizeof(idb));
        (void)call_dom(rt, "remove_child", pid, idb, "");
    }
    return dj_undef();
}

static DjVal dom_el_query(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    bool all = (ctx != NULL);
    if (argc < 1) return all ? dj_arr_val(dj_arr_new(rt, 0)) : dj_null();
    int64_t root_id = (tv.kind == DJ_VAL_OBJ && tv.u.o) ? tv.u.o->dom_id : -1;
    DjStr *sel = dj_to_str(rt, args[0]);
    if (!sel) return all ? dj_arr_val(dj_arr_new(rt, 0)) : dj_null();
    if (all) {
        (void)call_dom(rt, "query_all", root_id, sel->data, "");
        return dj_arr_val(parse_node_id_list(rt, rt->scratch));
    }
    int64_t id = call_dom(rt, "query", root_id, sel->data, "");
    return (id >= 0) ? dj_obj_val(dj_make_dom_element(rt, id)) : dj_null();
}

static DjVal dom_el_click(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)args; (void)argc; (void)ctx;
    if (tv.kind == DJ_VAL_OBJ && tv.u.o && tv.u.o->dom_id >= 0) {
        (void)dosjs_dispatch_event(rt, tv.u.o->dom_id, "click", "");
    }
    return dj_undef();
}

static DjVal dom_el_submit(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)args; (void)argc; (void)ctx;
    if (tv.kind == DJ_VAL_OBJ && tv.u.o && tv.u.o->dom_id >= 0) {
        (void)call_dom(rt, "submit_form", tv.u.o->dom_id, "", "");
    }
    return dj_undef();
}

static DjVal dom_classlist_op(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    const char *op = (const char *)ctx;
    if (argc < 1 || tv.kind != DJ_VAL_OBJ || !tv.u.o || !op) return dj_bool(false);
    int64_t last = 0;
    for (int i = 0; i < argc; i++) {
        DjStr *cls = dj_to_str(rt, args[i]);
        if (cls) last = call_dom(rt, "class_op", tv.u.o->dom_id, op, cls->data);
    }
    return dj_bool(last != 0);
}

static DjVal dom_doc_get_by_id(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1) return dj_null();
    DjStr *id_s = dj_to_str(rt, args[0]);
    if (!id_s) return dj_null();
    int64_t nid = call_dom(rt, "get_by_id", -1, id_s->data, "");
    return (nid >= 0) ? dj_obj_val(dj_make_dom_element(rt, nid)) : dj_null();
}

static DjVal dom_doc_by_tag_or_class(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    bool is_class = (ctx != NULL);
    if (argc < 1) return dj_arr_val(dj_arr_new(rt, 0));
    int64_t root_id = (tv.kind == DJ_VAL_OBJ && tv.u.o) ? tv.u.o->dom_id : -1;
    DjStr *nm = dj_to_str(rt, args[0]);
    if (!nm) return dj_arr_val(dj_arr_new(rt, 0));
    char sel[128];
    size_t pos = 0;
    if (is_class && pos + 1 < sizeof(sel)) sel[pos++] = '.';
    size_t take = nm->len;
    if (pos + take >= sizeof(sel)) take = sizeof(sel) - pos - 1;
    dj_memcpy(sel + pos, nm->data, take);
    sel[pos + take] = '\0';
    (void)call_dom(rt, "query_all", root_id, sel, "");
    return dj_arr_val(parse_node_id_list(rt, rt->scratch));
}

static DjVal dom_doc_create_el(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    bool is_text = (ctx != NULL);
    (void)tv;
    DjStr *a = (argc > 0) ? dj_to_str(rt, args[0]) : dj_str(rt, is_text ? "" : "div").u.s;
    int64_t nid = call_dom(rt, is_text ? "create_text" : "create_el", -1, a ? a->data : "", "");
    return (nid >= 0) ? dj_obj_val(dj_make_dom_element(rt, nid)) : dj_null();
}

static DjVal dom_doc_write(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    for (int i = 0; i < argc; i++) {
        DjStr *s = dj_to_str(rt, args[i]);
        if (s) (void)call_dom(rt, "doc_write", -1, s->data, "");
    }
    return dj_undef();
}

DjObj *dj_make_dom_element(DosJsRuntime *rt, int64_t node_id) {
    DjObj *el = dj_obj_new(rt, DJ_OBJ_DOM_NODE);
    if (!el) return NULL;
    el->dom_id = node_id;
    return el;
}

/* ---- Dynamic DOM / Style / Location / Storage Property Accessors ---------------------------- */

DjVal dj_dom_get_prop(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen) {
    if (!o || !key) return dj_undef();

    if (o->obj_kind == DJ_OBJ_STYLE) {
        char prop[64];
        size_t p = 0;
        /* Convert camelCase (`backgroundColor`) -> kebab-case (`background-color`). */
        for (size_t i = 0; i < klen && p + 2 < sizeof(prop); i++) {
            char c = key[i];
            if (c >= 'A' && c <= 'Z') {
                prop[p++] = '-';
                prop[p++] = (char)(c + 32);
            } else {
                prop[p++] = c;
            }
        }
        prop[p] = '\0';
        int64_t r = call_dom(rt, "get_style", o->dom_id, prop, "");
        return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
    }

    if (o->obj_kind == DJ_OBJ_CLASSLIST) {
        if (klen == 3 && dj_memcmp(key, "add", 3) == 0) return dj_native(dom_classlist_op, (void *)"add");
        if (klen == 6 && dj_memcmp(key, "remove", 6) == 0) return dj_native(dom_classlist_op, (void *)"remove");
        if (klen == 6 && dj_memcmp(key, "toggle", 6) == 0) return dj_native(dom_classlist_op, (void *)"toggle");
        if (klen == 8 && dj_memcmp(key, "contains", 8) == 0) return dj_native(dom_classlist_op, (void *)"contains");
        return dj_undef();
    }

    if (o->obj_kind == DJ_OBJ_LOCATION) {
        if (klen == 4 && dj_memcmp(key, "href", 4) == 0) {
            int64_t r = call_dom(rt, "get_url", -1, "", "");
            return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
        }
        return dj_undef();
    }

    if (o->obj_kind == DJ_OBJ_DOM_NODE) {
        /* Document object (`dom_id == -1`) */
        if (o->dom_id == -1) {
            if (klen == 5 && dj_memcmp(key, "title", 5) == 0) {
                int64_t r = call_dom(rt, "get_title", -1, "", "");
                return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
            }
            if (klen == 6 && dj_memcmp(key, "cookie", 6) == 0) {
                int64_t r = call_dom(rt, "get_cookie", -1, "", "");
                return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
            }
            if (klen == 4 && dj_memcmp(key, "body", 4) == 0) {
                int64_t id = call_dom(rt, "get_body", -1, "", "");
                return (id >= 0) ? dj_obj_val(dj_make_dom_element(rt, id)) : dj_null();
            }
            if (klen == 4 && dj_memcmp(key, "head", 4) == 0) {
                int64_t id = call_dom(rt, "get_head", -1, "", "");
                return (id >= 0) ? dj_obj_val(dj_make_dom_element(rt, id)) : dj_null();
            }
            if (klen == 15 && dj_memcmp(key, "documentElement", 15) == 0) {
                int64_t id = call_dom(rt, "get_root", -1, "", "");
                return (id >= 0) ? dj_obj_val(dj_make_dom_element(rt, id)) : dj_null();
            }
            if (klen == 3 && dj_memcmp(key, "URL", 3) == 0) {
                int64_t r = call_dom(rt, "get_url", -1, "", "");
                return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
            }
            return dj_undef();
        }
        /* Element node (`dom_id >= 0`) */
        if (klen == 7 && dj_memcmp(key, "tagName", 7) == 0) {
            int64_t r = call_dom(rt, "get_tag", o->dom_id, "", "");
            return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
        }
        if (klen == 2 && dj_memcmp(key, "id", 2) == 0) {
            int64_t r = call_dom(rt, "get_attr", o->dom_id, "id", "");
            return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
        }
        if (klen == 9 && dj_memcmp(key, "className", 9) == 0) {
            int64_t r = call_dom(rt, "get_attr", o->dom_id, "class", "");
            return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
        }
        if ((klen == 11 && dj_memcmp(key, "textContent", 11) == 0) ||
            (klen == 9 && dj_memcmp(key, "innerText", 9) == 0)) {
            int64_t r = call_dom(rt, "get_text", o->dom_id, "", "");
            return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
        }
        if (klen == 9 && dj_memcmp(key, "innerHTML", 9) == 0) {
            int64_t r = call_dom(rt, "get_html", o->dom_id, "", "");
            return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
        }
        if (klen == 5 && dj_memcmp(key, "value", 5) == 0) {
            int64_t r = call_dom(rt, "get_value", o->dom_id, "", "");
            return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
        }
        if (klen == 7 && dj_memcmp(key, "checked", 7) == 0) {
            return dj_bool(call_dom(rt, "get_checked", o->dom_id, "", "") != 0);
        }
        if (klen == 4 && (dj_memcmp(key, "href", 4) == 0 || dj_memcmp(key, "name", 4) == 0 || dj_memcmp(key, "type", 4) == 0)) {
            char kbuf[8];
            dj_memcpy(kbuf, key, 4); kbuf[4] = '\0';
            int64_t r = call_dom(rt, "get_attr", o->dom_id, kbuf, "");
            return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
        }
        if (klen == 3 && dj_memcmp(key, "src", 3) == 0) {
            int64_t r = call_dom(rt, "get_attr", o->dom_id, "src", "");
            return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_str(rt, "");
        }
        if (klen == 5 && dj_memcmp(key, "style", 5) == 0) {
            DjObj *st = dj_obj_new(rt, DJ_OBJ_STYLE);
            if (st) st->dom_id = o->dom_id;
            return dj_obj_val(st);
        }
        if (klen == 9 && dj_memcmp(key, "classList", 9) == 0) {
            DjObj *cl = dj_obj_new(rt, DJ_OBJ_CLASSLIST);
            if (cl) cl->dom_id = o->dom_id;
            return dj_obj_val(cl);
        }
        if ((klen == 10 && dj_memcmp(key, "parentNode", 10) == 0) ||
            (klen == 13 && dj_memcmp(key, "parentElement", 13) == 0)) {
            int64_t pid = call_dom(rt, "get_parent", o->dom_id, "", "");
            return (pid >= 0) ? dj_obj_val(dj_make_dom_element(rt, pid)) : dj_null();
        }
        if ((klen == 8 && dj_memcmp(key, "children", 8) == 0) ||
            (klen == 10 && dj_memcmp(key, "childNodes", 10) == 0)) {
            (void)call_dom(rt, "get_children", o->dom_id, "", "");
            return dj_arr_val(parse_node_id_list(rt, rt->scratch));
        }
        if (klen == 16 && dj_memcmp(key, "addEventListener", 16) == 0) return dj_native(dom_el_add_listener, NULL);
        if (klen == 12 && dj_memcmp(key, "getAttribute", 12) == 0) return dj_native(dom_el_get_attr, NULL);
        if (klen == 12 && dj_memcmp(key, "setAttribute", 12) == 0) return dj_native(dom_el_set_attr, NULL);
        if (klen == 15 && dj_memcmp(key, "removeAttribute", 15) == 0) return dj_native(dom_el_rem_attr, NULL);
        if (klen == 12 && dj_memcmp(key, "hasAttribute", 12) == 0) return dj_native(dom_el_has_attr, NULL);
        if ((klen == 11 && dj_memcmp(key, "appendChild", 11) == 0) || (klen == 6 && dj_memcmp(key, "append", 6) == 0))
            return dj_native(dom_el_append_child, NULL);
        if (klen == 11 && dj_memcmp(key, "removeChild", 11) == 0) return dj_native(dom_el_remove_child, NULL);
        if (klen == 6 && dj_memcmp(key, "remove", 6) == 0) return dj_native(dom_el_remove_self, NULL);
        if (klen == 13 && dj_memcmp(key, "querySelector", 13) == 0) return dj_native(dom_el_query, NULL);
        if (klen == 16 && dj_memcmp(key, "querySelectorAll", 16) == 0) return dj_native(dom_el_query, (void *)1);
        if (klen == 20 && dj_memcmp(key, "getElementsByTagName", 20) == 0) return dj_native(dom_doc_by_tag_or_class, NULL);
        if (klen == 22 && dj_memcmp(key, "getElementsByClassName", 22) == 0) return dj_native(dom_doc_by_tag_or_class, (void *)1);
        if (klen == 5 && dj_memcmp(key, "click", 5) == 0) return dj_native(dom_el_click, NULL);
        if (klen == 6 && dj_memcmp(key, "submit", 6) == 0) return dj_native(dom_el_submit, NULL);
    }
    return dj_undef();
}

bool dj_dom_set_prop(DosJsRuntime *rt, DjObj *o, const char *key, size_t klen, DjVal val) {
    if (!o || !key) return false;

    if (o->obj_kind == DJ_OBJ_STYLE) {
        char prop[64];
        size_t p = 0;
        for (size_t i = 0; i < klen && p + 2 < sizeof(prop); i++) {
            char c = key[i];
            if (c >= 'A' && c <= 'Z') { prop[p++] = '-'; prop[p++] = (char)(c + 32); }
            else prop[p++] = c;
        }
        prop[p] = '\0';
        DjStr *vs = dj_to_str(rt, val);
        if (vs) (void)call_dom(rt, "set_style", o->dom_id, prop, vs->data);
        return true;
    }

    if (o->obj_kind == DJ_OBJ_LOCATION) {
        if (klen == 4 && dj_memcmp(key, "href", 4) == 0) {
            DjStr *vs = dj_to_str(rt, val);
            if (vs) (void)call_dom(rt, "navigate", -1, vs->data, "");
            return true;
        }
        return false;
    }

    if (o->obj_kind == DJ_OBJ_DOM_NODE) {
        if (o->dom_id == -1) {
            if (klen == 5 && dj_memcmp(key, "title", 5) == 0) {
                DjStr *vs = dj_to_str(rt, val);
                if (vs) (void)call_dom(rt, "set_title", -1, vs->data, "");
                return true;
            }
            if (klen == 6 && dj_memcmp(key, "cookie", 6) == 0) {
                DjStr *vs = dj_to_str(rt, val);
                if (vs) (void)call_dom(rt, "set_cookie", -1, vs->data, "");
                return true;
            }
            return false;
        }
        if ((klen == 11 && dj_memcmp(key, "textContent", 11) == 0) ||
            (klen == 9 && dj_memcmp(key, "innerText", 9) == 0)) {
            DjStr *vs = dj_to_str(rt, val);
            if (vs) (void)call_dom(rt, "set_text", o->dom_id, vs->data, "");
            return true;
        }
        if (klen == 9 && dj_memcmp(key, "innerHTML", 9) == 0) {
            DjStr *vs = dj_to_str(rt, val);
            if (vs) (void)call_dom(rt, "set_html", o->dom_id, vs->data, "");
            return true;
        }
        if (klen == 5 && dj_memcmp(key, "value", 5) == 0) {
            DjStr *vs = dj_to_str(rt, val);
            if (vs) (void)call_dom(rt, "set_value", o->dom_id, vs->data, "");
            return true;
        }
        if (klen == 7 && dj_memcmp(key, "checked", 7) == 0) {
            (void)call_dom(rt, "set_checked", o->dom_id, dj_to_bool(val) ? "1" : "0", "");
            return true;
        }
        if (klen == 9 && dj_memcmp(key, "className", 9) == 0) {
            DjStr *vs = dj_to_str(rt, val);
            if (vs) (void)call_dom(rt, "set_attr", o->dom_id, "class", vs->data);
            return true;
        }
        if (klen == 2 && dj_memcmp(key, "id", 2) == 0) {
            DjStr *vs = dj_to_str(rt, val);
            if (vs) (void)call_dom(rt, "set_attr", o->dom_id, "id", vs->data);
            return true;
        }
        if (klen == 4 && dj_memcmp(key, "href", 4) == 0) {
            DjStr *vs = dj_to_str(rt, val);
            if (vs) (void)call_dom(rt, "set_attr", o->dom_id, "href", vs->data);
            return true;
        }
        if (klen == 3 && dj_memcmp(key, "src", 3) == 0) {
            DjStr *vs = dj_to_str(rt, val);
            if (vs) (void)call_dom(rt, "set_attr", o->dom_id, "src", vs->data);
            return true;
        }
        if (klen == 7 && dj_memcmp(key, "onclick", 7) == 0) {
            add_listener(rt, o->dom_id, "click", val);
            return true;
        }
        if (klen == 8 && dj_memcmp(key, "onsubmit", 8) == 0) {
            add_listener(rt, o->dom_id, "submit", val);
            return true;
        }
        if (klen == 7 && dj_memcmp(key, "oninput", 7) == 0) {
            add_listener(rt, o->dom_id, "input", val);
            return true;
        }
        if (klen == 8 && dj_memcmp(key, "onchange", 8) == 0) {
            add_listener(rt, o->dom_id, "change", val);
            return true;
        }
    }
    return false;
}

/* ---- Timers, Storage, Location, History, Fetch & XHR ---------------------------------------- */

static DjVal bi_set_timer(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv;
    bool repeat = (ctx != NULL);
    if (argc < 1) return dj_num(0.0);
    int64_t delay = (argc >= 2) ? (int64_t)dj_to_num(args[1]) : 0;
    if (delay < 0) delay = 0;
    if (delay > 60000) delay = 60000;
    int64_t now = rt->ops.now_ms ? rt->ops.now_ms(rt->ops.user) : 0;
    for (int i = 0; i < DJ_MAX_TIMERS; i++) {
        if (!rt->timers[i].active) {
            uint32_t id = ++rt->next_timer_id;
            rt->timers[i].id = id;
            rt->timers[i].active = true;
            rt->timers[i].repeat = repeat;
            rt->timers[i].interval_ms = delay > 16 ? delay : 16;
            rt->timers[i].fire_ms = now + delay;
            rt->timers[i].cb = args[0];
            return dj_num((double)id);
        }
    }
    return dj_num(0.0);
}

static DjVal bi_clear_timer(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc < 1) return dj_undef();
    uint32_t id = (uint32_t)(int64_t)dj_to_num(args[0]);
    for (int i = 0; i < DJ_MAX_TIMERS; i++) {
        if (rt->timers[i].active && rt->timers[i].id == id) {
            rt->timers[i].active = false;
        }
    }
    return dj_undef();
}

static DjVal bi_storage_op(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv;
    int mode = (int)(intptr_t)ctx; /* 0=getItem, 1=setItem, 2=removeItem */
    if (argc < 1) return dj_null();
    DjStr *k = dj_to_str(rt, args[0]);
    if (!k) return dj_null();
    if (mode == 0) {
        int64_t r = call_dom(rt, "storage_get", -1, k->data, "");
        return (r >= 0) ? dj_str_n(rt, rt->scratch, (size_t)r) : dj_null();
    }
    if (mode == 1 && argc >= 2) {
        DjStr *v = dj_to_str(rt, args[1]);
        if (v) (void)call_dom(rt, "storage_set", -1, k->data, v->data);
    } else if (mode == 2) {
        (void)call_dom(rt, "storage_rem", -1, k->data, "");
    }
    return dj_undef();
}

static DjVal bi_loc_op(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv;
    const char *op = (const char *)ctx;
    if (dj_strcmp(op, "navigate") == 0) {
        if (argc > 0) {
            DjStr *u = dj_to_str(rt, args[0]);
            if (u) (void)call_dom(rt, "navigate", -1, u->data, "");
        }
    } else {
        (void)call_dom(rt, op, -1, "", "");
    }
    return dj_undef();
}

static DjVal bi_fetch_resp_text(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)args; (void)argc;
    bool as_json = (ctx != NULL);
    DjVal body = (tv.kind == DJ_VAL_OBJ && tv.u.o) ? dj_obj_get_s(rt, tv.u.o, "__body") : dj_str(rt, "");
    DjVal out = body;
    if (as_json) {
        DjVal json_o = dj_obj_get_s(rt, rt->global_obj, "JSON");
        DjVal parse_fn = dj_get_prop(rt, json_o, "parse", 5);
        out = dj_call_val(rt, parse_fn, json_o, &body, 1);
    }
    DjVal prom_o = dj_obj_get_s(rt, rt->global_obj, "Promise");
    DjVal res_fn = dj_get_prop(rt, prom_o, "resolve", 7);
    return dj_call_val(rt, res_fn, prom_o, &out, 1);
}

static DjVal bi_fetch(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    DjVal prom_o = dj_obj_get_s(rt, rt->global_obj, "Promise");
    DjVal res_fn = dj_get_prop(rt, prom_o, "resolve", 7);
    DjVal rej_fn = dj_get_prop(rt, prom_o, "reject", 6);
    if (argc < 1 || !rt->ops.fetch_sync || !rt->scratch) {
        DjVal err = dj_str(rt, "fetch unavailable");
        return dj_call_val(rt, rej_fn, prom_o, &err, 1);
    }
    DjStr *url = dj_to_str(rt, args[0]);
    const char *method = "GET";
    const char *body = "";
    if (argc >= 2 && args[1].kind == DJ_VAL_OBJ && args[1].u.o) {
        DjVal mv = dj_obj_get_s(rt, args[1].u.o, "method");
        if (mv.kind == DJ_VAL_STR && mv.u.s) method = mv.u.s->data;
        DjVal bv = dj_obj_get_s(rt, args[1].u.o, "body");
        if (bv.kind == DJ_VAL_STR && bv.u.s) body = bv.u.s->data;
    }
    int32_t status = 0;
    int64_t n = rt->ops.fetch_sync(rt->ops.user, method, url ? url->data : "", body, rt->scratch, rt->scratch_cap, &status);
    if (n < 0) {
        DjVal err = dj_str(rt, "Network error");
        return dj_call_val(rt, rej_fn, prom_o, &err, 1);
    }
    DjObj *resp = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (resp) {
        dj_obj_set_s(rt, resp, "status", dj_num((double)status));
        dj_obj_set_s(rt, resp, "ok", dj_bool(status >= 200 && status < 300));
        dj_obj_set_s(rt, resp, "__body", dj_str_n(rt, rt->scratch, (size_t)n));
        dj_obj_set_s(rt, resp, "text", dj_native(bi_fetch_resp_text, NULL));
        dj_obj_set_s(rt, resp, "json", dj_native(bi_fetch_resp_text, (void *)1));
    }
    DjVal rv = dj_obj_val(resp);
    return dj_call_val(rt, res_fn, prom_o, &rv, 1);
}

static DjVal bi_win_add_listener(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)tv; (void)ctx;
    if (argc >= 2) {
        DjStr *ty = dj_to_str(rt, args[0]);
        if (ty) add_listener(rt, -2, ty->data, args[1]);
    }
    return dj_undef();
}

static DjVal bi_event_flag(DosJsRuntime *rt, DjVal tv, const DjVal *args, int argc, void *ctx) {
    (void)args; (void)argc;
    const char *key = (const char *)ctx;
    if (tv.kind == DJ_VAL_OBJ && tv.u.o && key) {
        dj_obj_set_s(rt, tv.u.o, key, dj_bool(true));
    }
    return dj_undef();
}

void dj_init_dom(DosJsRuntime *rt) {
    DjEnv *g = rt->global_env;
    DjObj *go = rt->global_obj;
    #define DEF_G(name, val) do { DjVal _v = (val); dj_env_def(rt, g, name, dj_strlen(name), _v, false); dj_obj_set_s(rt, go, name, _v); } while (0)

    /* document (`dom_id == -1`) */
    DjObj *doc = dj_obj_new(rt, DJ_OBJ_DOM_NODE);
    if (doc) {
        doc->dom_id = -1;
        dj_obj_set_s(rt, doc, "readyState", dj_str(rt, "complete"));
        dj_obj_set_s(rt, doc, "getElementById", dj_native(dom_doc_get_by_id, NULL));
        dj_obj_set_s(rt, doc, "querySelector", dj_native(dom_el_query, NULL));
        dj_obj_set_s(rt, doc, "querySelectorAll", dj_native(dom_el_query, (void *)1));
        dj_obj_set_s(rt, doc, "getElementsByTagName", dj_native(dom_doc_by_tag_or_class, NULL));
        dj_obj_set_s(rt, doc, "getElementsByClassName", dj_native(dom_doc_by_tag_or_class, (void *)1));
        dj_obj_set_s(rt, doc, "createElement", dj_native(dom_doc_create_el, NULL));
        dj_obj_set_s(rt, doc, "createTextNode", dj_native(dom_doc_create_el, (void *)1));
        dj_obj_set_s(rt, doc, "write", dj_native(dom_doc_write, NULL));
        dj_obj_set_s(rt, doc, "writeln", dj_native(dom_doc_write, NULL));
        dj_obj_set_s(rt, doc, "addEventListener", dj_native(dom_el_add_listener, NULL));
        DEF_G("document", dj_obj_val(doc));
    }

    DjObj *loc = dj_obj_new(rt, DJ_OBJ_LOCATION);
    if (loc) {
        dj_obj_set_s(rt, loc, "assign", dj_native(bi_loc_op, (void *)"navigate"));
        dj_obj_set_s(rt, loc, "replace", dj_native(bi_loc_op, (void *)"navigate"));
        dj_obj_set_s(rt, loc, "reload", dj_native(bi_loc_op, (void *)"reload"));
        DEF_G("location", dj_obj_val(loc));
    }

    DjObj *hist = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (hist) {
        dj_obj_set_s(rt, hist, "back", dj_native(bi_loc_op, (void *)"history_back"));
        dj_obj_set_s(rt, hist, "forward", dj_native(bi_loc_op, (void *)"history_forward"));
        DEF_G("history", dj_obj_val(hist));
    }

    DjObj *nav = dj_obj_new(rt, DJ_OBJ_PLAIN);
    if (nav) {
        dj_obj_set_s(rt, nav, "userAgent", dj_str(rt, "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"));
        dj_obj_set_s(rt, nav, "language", dj_str(rt, "en-US"));
        dj_obj_set_s(rt, nav, "platform", dj_str(rt, "DiscreteOS x86_64"));
        dj_obj_set_s(rt, nav, "cookieEnabled", dj_bool(true));
        dj_obj_set_s(rt, nav, "onLine", dj_bool(true));
        DEF_G("navigator", dj_obj_val(nav));
    }

    DjObj *stor = dj_obj_new(rt, DJ_OBJ_STORAGE);
    if (stor) {
        dj_obj_set_s(rt, stor, "getItem", dj_native(bi_storage_op, (void *)0));
        dj_obj_set_s(rt, stor, "setItem", dj_native(bi_storage_op, (void *)1));
        dj_obj_set_s(rt, stor, "removeItem", dj_native(bi_storage_op, (void *)2));
        DEF_G("localStorage", dj_obj_val(stor));
        DEF_G("sessionStorage", dj_obj_val(stor));
    }

    DEF_G("setTimeout", dj_native(bi_set_timer, NULL));
    DEF_G("setInterval", dj_native(bi_set_timer, (void *)1));
    DEF_G("requestAnimationFrame", dj_native(bi_set_timer, NULL));
    DEF_G("clearTimeout", dj_native(bi_clear_timer, NULL));
    DEF_G("clearInterval", dj_native(bi_clear_timer, NULL));
    DEF_G("fetch", dj_native(bi_fetch, NULL));
    DEF_G("addEventListener", dj_native(bi_win_add_listener, NULL));
    DEF_G("window", dj_obj_val(go));
    DEF_G("self", dj_obj_val(go));
    DEF_G("globalThis", dj_obj_val(go));
    DEF_G("innerWidth", dj_num(1024.0));
    DEF_G("innerHeight", dj_num(720.0));

    #undef DEF_G
}

/* ---- Event Dispatch & Timer Pump ------------------------------------------------------------ */

int32_t dosjs_dispatch_event(
    DosJsRuntime *rt,
    int64_t node_id,
    const char *event_type,
    const char *detail_val
) {
    if (!rt || !event_type) return 0;
    DjObj *ev = dj_obj_new(rt, DJ_OBJ_EVENT);
    if (!ev) return 0;
    dj_obj_set_s(rt, ev, "type", dj_str(rt, event_type));
    dj_obj_set_s(rt, ev, "defaultPrevented", dj_bool(false));
    dj_obj_set_s(rt, ev, "__stopped", dj_bool(false));
    dj_obj_set_s(rt, ev, "preventDefault", dj_native(bi_event_flag, (void *)"defaultPrevented"));
    dj_obj_set_s(rt, ev, "stopPropagation", dj_native(bi_event_flag, (void *)"__stopped"));
    if (node_id >= 0) {
        dj_obj_set_s(rt, ev, "target", dj_obj_val(dj_make_dom_element(rt, node_id)));
    }
    if (detail_val) {
        dj_obj_set_s(rt, ev, "key", dj_str(rt, detail_val));
    }

    int32_t handled = 0;
    DjVal ev_val = dj_obj_val(ev);

    /* Bubble from target node up through ancestors, then document (-1) and window (-2). */
    int64_t cur = node_id;
    int hops = 0;
    while (hops < 32 && !rt->oom && !rt->timed_out) {
        /* 1) Run inline HTML `on<event>` attribute if present on element nodes. */
        if (cur >= 0) {
            char attr_name[40];
            attr_name[0] = 'o'; attr_name[1] = 'n';
            size_t tl = dj_strlen(event_type);
            if (tl > 36) tl = 36;
            dj_memcpy(attr_name + 2, event_type, tl);
            attr_name[2 + tl] = '\0';
            int64_t alen = call_dom(rt, "get_attr", cur, attr_name, "");
            if (alen > 0) {
                char *code_copy = dj_strdup_n(rt, rt->scratch, (size_t)alen);
                if (code_copy) {
                    handled = 1;
                    DjEnv *ev_env = dj_env_new(rt, rt->global_env);
                    if (ev_env) dj_env_def(rt, ev_env, "event", 5, ev_val, false);
                    DjNode *ast = dj_parse_program(rt, code_copy, (size_t)alen);
                    if (ast) {
                        DjVal r = dj_eval_node(rt, ast, ev_env ? ev_env : rt->global_env, dj_obj_val(dj_make_dom_element(rt, cur)));
                        if (r.kind == DJ_VAL_BOOL && !r.u.b) {
                            dj_obj_set_s(rt, ev, "defaultPrevented", dj_bool(true));
                        }
                    }
                    dj_free(rt, code_copy, (size_t)alen + 1);
                }
            }
        }
        /* 2) Run registered addEventListener callbacks for `cur`. */
        size_t lcount = rt->listener_count;
        for (size_t i = 0; i < lcount && !rt->oom && !rt->timed_out; i++) {
            if (rt->listeners[i].node_id == cur && dj_strcmp(rt->listeners[i].type, event_type) == 0) {
                handled = 1;
                DjVal this_v = (cur >= 0) ? dj_obj_val(dj_make_dom_element(rt, cur)) : dj_obj_val(rt->global_obj);
                rt->flow = FLOW_NONE;
                (void)dj_call_val(rt, rt->listeners[i].cb, this_v, &ev_val, 1);
            }
        }
        if (dj_to_bool(dj_obj_get_s(rt, ev, "__stopped"))) break;
        if (cur >= 0) {
            cur = call_dom(rt, "get_parent", cur, "", "");
            if (cur < 0) cur = -1;
        } else if (cur == -1) {
            cur = -2;
        } else {
            break;
        }
        hops++;
    }

    int32_t prevented = dj_to_bool(dj_obj_get_s(rt, ev, "defaultPrevented")) ? 2 : 0;
    return handled | prevented;
}

int32_t dosjs_tick_timers(DosJsRuntime *rt, int64_t now_ms, int32_t max_run) {
    if (!rt || max_run <= 0) return 0;
    int32_t ran = 0;
    for (int i = 0; i < DJ_MAX_TIMERS && ran < max_run && !rt->oom && !rt->timed_out; i++) {
        if (rt->timers[i].active && now_ms >= rt->timers[i].fire_ms) {
            DjVal cb = rt->timers[i].cb;
            if (rt->timers[i].repeat) {
                rt->timers[i].fire_ms = now_ms + rt->timers[i].interval_ms;
            } else {
                rt->timers[i].active = false;
            }
            rt->flow = FLOW_NONE;
            if (cb.kind == DJ_VAL_STR && cb.u.s) {
                (void)dosjs_eval(rt, cb.u.s->data, cb.u.s->len, NULL, 0);
            } else {
                (void)dj_call_val(rt, cb, dj_obj_val(rt->global_obj), NULL, 0);
            }
            ran++;
        }
    }
    return ran;
}

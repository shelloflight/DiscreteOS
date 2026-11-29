#include "dosjs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *dosjs_host_alloc(size_t size) {
    return malloc(size ? size : 1);
}

void *dosjs_host_realloc(void *ptr, size_t old_size, size_t new_size) {
    (void)old_size;
    return realloc(ptr, new_size ? new_size : 1);
}

void dosjs_host_free(void *ptr, size_t size) {
    (void)size;
    free(ptr);
}

typedef struct MockDom {
    char title[128];
    char btn_text[128];
    char btn_cls[128];
    int clicks;
    int64_t now;
} MockDom;

static int64_t mock_dom_op(
    void *user,
    const char *op,
    int64_t node_id,
    const char *arg1,
    const char *arg2,
    char *out_buf,
    size_t out_cap
) {
    MockDom *d = (MockDom *)user;
    if (strcmp(op, "get_title") == 0) {
        size_t n = strlen(d->title);
        if (out_buf && out_cap > n) {
            memcpy(out_buf, d->title, n + 1);
            return (int64_t)n;
        }
        return 0;
    }
    if (strcmp(op, "set_title") == 0 && arg1) {
        snprintf(d->title, sizeof(d->title), "%s", arg1);
        return 0;
    }
    if (strcmp(op, "get_by_id") == 0 && arg1) {
        if (strcmp(arg1, "btn") == 0) return 42;
        return -1;
    }
    if (strcmp(op, "get_text") == 0 && node_id == 42) {
        size_t n = strlen(d->btn_text);
        if (out_buf && out_cap > n) {
            memcpy(out_buf, d->btn_text, n + 1);
            return (int64_t)n;
        }
        return 0;
    }
    if (strcmp(op, "set_text") == 0 && node_id == 42 && arg1) {
        snprintf(d->btn_text, sizeof(d->btn_text), "%s", arg1);
        d->clicks++;
        return 0;
    }
    if (strcmp(op, "class_op") == 0 && node_id == 42 && arg1 && arg2) {
        if (strcmp(arg1, "add") == 0) {
            snprintf(d->btn_cls, sizeof(d->btn_cls), "%s", arg2);
            return 1;
        }
        if (strcmp(arg1, "contains") == 0) {
            return strcmp(d->btn_cls, arg2) == 0 ? 1 : 0;
        }
    }
    if (strcmp(op, "get_tag") == 0 && node_id == 42) {
        if (out_buf && out_cap > 6) {
            memcpy(out_buf, "button", 7);
            return 6;
        }
    }
    if (strcmp(op, "get_parent") == 0) {
        return -1;
    }
    return -1;
}

static int64_t mock_now_ms(void *user) {
    MockDom *d = (MockDom *)user;
    return d->now;
}

static int failures = 0;

static void check_eval(DosJsRuntime *rt, const char *name, const char *code, const char *expect) {
    char buf[512];
    dosjs_reset_steps(rt, 200000);
    int32_t rc = dosjs_eval(rt, code, strlen(code), buf, sizeof(buf));
    if (rc != 0 || strcmp(buf, expect) != 0) {
        fprintf(stderr, "FAIL [%s]: rc=%d got='%s' expect='%s'\n", name, rc, buf, expect);
        failures++;
    }
}

int main(void) {
    MockDom dom;
    memset(&dom, 0, sizeof(dom));
    snprintf(dom.title, sizeof(dom.title), "Initial");
    snprintf(dom.btn_text, sizeof(dom.btn_text), "Click me");
    dom.now = 1000;

    DosJsHostOps ops;
    memset(&ops, 0, sizeof(ops));
    ops.user = &dom;
    ops.dom_op = mock_dom_op;
    ops.now_ms = mock_now_ms;

    DosJsRuntime *rt = dosjs_create(&ops, 200000, 4 * 1024 * 1024);
    if (!rt) {
        fprintf(stderr, "FAIL: dosjs_create returned NULL\n");
        return 1;
    }

    check_eval(rt, "arith", "1 + 2 * 3 - 4 / 2", "5");
    check_eval(rt, "closure",
        "function makeAdder(x) { return (y) => x + y; } const add10 = makeAdder(10); add10(32);",
        "42");
    check_eval(rt, "array_hof",
        "[1, 2, 3, 4].map(x => x * x).filter(x => x > 4).reduce((a, b) => a + b, 0)",
        "25");
    check_eval(rt, "string_tpl",
        "const name = 'D-OS'; `Hello ${name.toUpperCase()}!`.split(' ').join('_')",
        "Hello_D-OS!");
    check_eval(rt, "json_roundtrip",
        "const o = JSON.parse('{\"a\":7,\"b\":[1,2]}'); o.a + o.b[1]",
        "9");
    check_eval(rt, "class_and_this",
        "class Counter { constructor(n) { this.n = n; } inc(d) { this.n += d; return this.n; } } "
        "const c = new Counter(5); c.inc(3); c.inc(4);",
        "12");
    check_eval(rt, "try_catch",
        "let out = ''; try { throw 'boom'; } catch (e) { out = 'caught:' + e; } finally { out += '!'; } out;",
        "caught:boom!");
    check_eval(rt, "nullish_opt",
        "const obj = { a: { b: 9 } }; (obj?.a?.b ?? 0) + (obj?.missing?.x ?? 3)",
        "12");
    check_eval(rt, "dom_read_write",
        "document.title = 'Updated'; "
        "const b = document.getElementById('btn'); "
        "b.classList.add('active'); "
        "b.addEventListener('click', (e) => { e.preventDefault(); b.textContent = 'Clicked!'; }); "
        "document.title + ':' + b.classList.contains('active')",
        "Updated:true");

    dosjs_reset_steps(rt, 200000);
    int32_t ev = dosjs_dispatch_event(rt, 42, "click", NULL);
    if ((ev & 3) != 3 || strcmp(dom.btn_text, "Clicked!") != 0) {
        fprintf(stderr, "FAIL [dom_event]: ev=%d text='%s'\n", ev, dom.btn_text);
        failures++;
    }

    check_eval(rt, "timer_schedule",
        "let tval = 0; setTimeout(() => { tval = 99; }, 50); tval;",
        "0");
    dom.now = 1060;
    dosjs_reset_steps(rt, 200000);
    int32_t ran = dosjs_tick_timers(rt, dom.now, 8);
    if (ran != 1) {
        fprintf(stderr, "FAIL [timer_tick]: ran=%d\n", ran);
        failures++;
    }
    check_eval(rt, "timer_effect", "tval", "99");

    /* Regression tests: Promise.catch, Math.pow(Infinity), escaped strings, BigInt suffix, unterminated comment. */
    check_eval(rt, "promise_catch_rej",
        "let pc = ''; Promise.reject('err').catch(e => { pc = 'caught:' + e; }); pc;",
        "caught:err");
    check_eval(rt, "promise_catch_ok",
        "let po = 'ok'; Promise.resolve('val').catch(() => { po = 'bad'; }); po;",
        "ok");
    check_eval(rt, "pow_inf",
        "Math.pow(Infinity, 0.5) === Infinity && Math.pow(Infinity, -0.5) === 0",
        "true");
    check_eval(rt, "escaped_str",
        "const s = 'a\\nb\\tc\\\"d'; s.length",
        "7");
    check_eval(rt, "bigint_num",
        "42n + 8",
        "50");
    check_eval(rt, "unterm_comment",
        "123 /* unterminated",
        "123");

    /* Step-budget sandbox test: infinite loop must terminate cleanly! */
    char errbuf[128];
    dosjs_reset_steps(rt, 5000);
    int32_t inf_rc = dosjs_eval(rt, "while (true) {}", 15, errbuf, sizeof(errbuf));
    if (inf_rc == 0) {
        fprintf(stderr, "FAIL [step_budget]: infinite loop did not abort\n");
        failures++;
    }

    dosjs_destroy(rt);
    if (failures == 0) {
        printf("dosjs host tests: 18/18 passed\n");
        return 0;
    }
    fprintf(stderr, "dosjs host tests: %d failure(s)\n", failures);
    return 1;
}

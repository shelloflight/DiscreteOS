#ifndef DOSJS_H
#define DOSJS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Freestanding C17 JavaScript (ES6+) engine for D-OS Browser.
 *
 * Security invariants:
 * - Zero JIT / zero RWX memory (strict W^X, zero `vmex`).
 * - Hard step, recursion, and heap allocation budgets prevent infinite loops or OOM.
 * - All FFI boundaries use integer / pointer arguments only (no float ABI coupling).
 */

typedef struct DosJsRuntime DosJsRuntime;

/* Host allocator callbacks (provided by Rust `libd` / host test harness). */
extern void *dosjs_host_alloc(size_t size);
extern void *dosjs_host_realloc(void *ptr, size_t old_size, size_t new_size);
extern void dosjs_host_free(void *ptr, size_t size);

/*
 * Host bridge callbacks invoked by JS for DOM, navigation, storage, timers, and fetch.
 *
 * `dom_op` operations:
 *   "get_title" / "set_title"
 *   "get_url" / "navigate" / "reload" / "history_back" / "history_forward"
 *   "get_cookie" / "set_cookie"
 *   "get_by_id" (arg1=id) -> node_id or -1
 *   "query" (node_id=root, arg1=selector) -> node_id or -1
 *   "query_all" (node_id=root, arg1=selector) -> comma-separated node_ids in out_buf
 *   "create_el" (arg1=tag) -> node_id
 *   "create_text" (arg1=text) -> node_id
 *   "append_child" (node_id=parent, arg1=child_id_str) -> child_id
 *   "remove_child" (node_id=parent, arg1=child_id_str) -> 0
 *   "insert_before" (node_id=parent, arg1=new_id_str, arg2=ref_id_str) -> new_id
 *   "get_parent" (node_id) -> parent_id or -1
 *   "get_children" (node_id) -> comma-separated child element node_ids in out_buf
 *   "get_tag" (node_id) -> tag name in out_buf
 *   "get_attr" (node_id, arg1=name) -> value in out_buf, returns len or -1 if absent
 *   "set_attr" (node_id, arg1=name, arg2=value) -> 0
 *   "rem_attr" (node_id, arg1=name) -> 0
 *   "get_text" (node_id) -> textContent in out_buf
 *   "set_text" (node_id, arg1=text) -> 0
 *   "get_html" (node_id) -> innerHTML in out_buf
 *   "set_html" (node_id, arg1=html) -> 0
 *   "get_style" (node_id, arg1=prop) -> value in out_buf
 *   "set_style" (node_id, arg1=prop, arg2=val) -> 0
 *   "get_value" (node_id) -> form control value in out_buf
 *   "set_value" (node_id, arg1=val) -> 0
 *   "get_checked" (node_id) -> 1 or 0
 *   "set_checked" (node_id, arg1="1"|"0") -> 0
 *   "class_op" (node_id, arg1="add"|"remove"|"toggle"|"contains", arg2=cls) -> 1 or 0
 *   "doc_write" (arg1=html) -> 0
 *   "get_body" / "get_head" / "get_root" -> node_id or -1
 *   "submit_form" (node_id) -> 0
 *   "storage_get" (arg1=key) -> value in out_buf, returns len or -1
 *   "storage_set" (arg1=key, arg2=val) -> 0
 *   "storage_rem" (arg1=key) -> 0
 */
typedef struct DosJsHostOps {
    void *user;
    int64_t (*dom_op)(
        void *user,
        const char *op,
        int64_t node_id,
        const char *arg1,
        const char *arg2,
        char *out_buf,
        size_t out_cap
    );
    int64_t (*fetch_sync)(
        void *user,
        const char *method,
        const char *url,
        const char *body,
        char *out_buf,
        size_t out_cap,
        int32_t *out_status
    );
    void (*log_msg)(void *user, const char *msg);
    int64_t (*now_ms)(void *user);
} DosJsHostOps;

/* Create a new sandboxed JS runtime (NULL on OOM). */
DosJsRuntime *dosjs_create(const DosJsHostOps *ops, uint32_t step_limit, size_t mem_limit);

/* Destroy a JS runtime and release all memory. */
void dosjs_destroy(DosJsRuntime *rt);

/* Reset step counter for a new script/event turn. */
void dosjs_reset_steps(DosJsRuntime *rt, uint32_t step_limit);

/*
 * Evaluate UTF-8 JavaScript source `code` of length `len`.
 * Writes stringified result (or error message) to `out_buf` if non-NULL.
 * Returns 0 on success, non-zero on syntax/runtime/budget error.
 */
int32_t dosjs_eval(
    DosJsRuntime *rt,
    const char *code,
    size_t len,
    char *out_buf,
    size_t out_cap
);

/*
 * Dispatch a DOM event (e.g. "click", "input", "submit", "DOMContentLoaded", "load")
 * on `node_id` (or -1 for document/window).
 * Returns bitmask: bit 0 = handled, bit 1 = preventDefault() called.
 */
int32_t dosjs_dispatch_event(
    DosJsRuntime *rt,
    int64_t node_id,
    const char *event_type,
    const char *detail_val
);

/* Run any due `setTimeout` / `requestAnimationFrame` callbacks (up to `max_run`). Returns count run. */
int32_t dosjs_tick_timers(DosJsRuntime *rt, int64_t now_ms, int32_t max_run);

/* Return number of DOM mutations / pending timers tracked by this runtime. */
uint32_t dosjs_pending_timers(const DosJsRuntime *rt);

#ifdef __cplusplus
}
#endif

#endif /* DOSJS_H */

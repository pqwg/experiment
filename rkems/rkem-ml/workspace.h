#ifndef PQWG_REBAR_WORKSPACE_H
#define PQWG_REBAR_WORKSPACE_H

#ifdef __KERNEL__
#include <linux/slab.h>
#include <linux/types.h>
#else
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#endif

/*
 * Rebar's polynomial temporaries are 4-8 KiB per call, too much for the
 * kernel stack, so they live in per-call heap workspaces. All kernel callers
 * run in process context (handshake workers holding only semaphores), so
 * GFP_KERNEL is fine. Workspaces hold secret-dependent data and are wiped on
 * free.
 */
static inline void *rebar_ws_alloc(size_t n) {
#ifdef __KERNEL__
    return kmalloc(n, GFP_KERNEL);
#else
    return malloc(n);
#endif
}

static inline void rebar_ws_free(void *p, size_t n) {
#ifdef __KERNEL__
    (void)n;
    kfree_sensitive(p);
#else
    if (p) {
        volatile uint8_t *v = p;
        while (n--) {
            *v++ = 0;
        }
    }
    free(p);
#endif
}

#endif

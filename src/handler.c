// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2020 Facebook */
#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include "handler.h"
#include "execsnoop.skel.h"
#include "structs.h"

int handle_event(void *ctx, void *data, size_t data_sz) {
  struct event_header *h = data;

  // 	if (e->duration_ns)
  // 		printf(" (%llums)", e->duration_ns / 1000000);

  switch (h->type) {
    case EVENT_STATFS: {
      struct event_statfs *e = data;
      printf("[statfs_%s] pid=%d ",
        e->exit_event ? "exit" : "enter",
        e->pid);
      if (!e->exit_event)
        printf("path=%s\n", e->filename);
      else
        printf("\n");
      break;
    }
    case EVENT_EXEC: {
      struct event_exec *e = data;
      printf("[exec_%s] pid=%d ppid=%d comm=%s ",
        e->exit_event ? "exit" : "enter",
        e->pid,
        e->ppid,
        e->comm);
      if (!e->exit_event)
        printf("path=%s\n", e->filename);
      else
        printf("\n");
      break;
    }
    default:
      printf("Unknown event type %d\n", h->type);
  }

	return 0;
}

int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args) {
  if (level == LIBBPF_DEBUG && !env.verbose)
    return 0;
  return vfprintf(stderr, format, args);
}
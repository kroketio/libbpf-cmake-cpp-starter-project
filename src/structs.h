/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2020 Facebook */
#pragma once

typedef unsigned short uint16_t;

#define TASK_COMM_LEN	 16
#define MAX_FILENAME_LEN 127

enum event_type {
  EVENT_STATFS,
  EVENT_SETUID,
  EVENT_EXEC
};

struct event_header {
  uint16_t type;
  uint16_t size;
} __attribute__((packed));

struct event_statfs {
  struct event_header header;
  int pid;
  int ppid;
  char filename[MAX_FILENAME_LEN];
  char comm[TASK_COMM_LEN];
  bool exit_event;
  long ret;
} __attribute__((packed));

struct event_exec {
  struct event_header header;
  int pid;
  int ppid;
  unsigned exit_code;
  unsigned long long duration_ns;
  char comm[TASK_COMM_LEN];
  char filename[MAX_FILENAME_LEN];
  bool exit_event;
} __attribute__((packed));

static struct env {
  bool verbose;
  long min_duration_ms;
} env;
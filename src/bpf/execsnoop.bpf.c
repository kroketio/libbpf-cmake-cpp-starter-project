/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2020 Facebook */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "structs.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, pid_t);
	__type(value, u64);
} exec_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} rb SEC(".maps");

const volatile unsigned long long min_duration_ns = 0;

SEC("tp/sched/sched_process_exec")
int handle_exec(struct trace_event_raw_sched_process_exec *ctx) {
  struct task_struct *task;
  struct event_exec *e;
  unsigned fname_off;
  pid_t pid;
  u64 ts;

  /* remember time exec() was executed for this PID */
  pid = bpf_get_current_pid_tgid() >> 32;
  ts = bpf_ktime_get_ns();
  bpf_map_update_elem(&exec_start, &pid, &ts, BPF_ANY);

  /* don't emit exec events when minimum duration is specified */
  if (min_duration_ns)
    return 0;

  /* reserve sample from BPF ringbuf */
  e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
  if (!e)
    return 0;

  /* fill out event header */
  e->header.type = EVENT_EXEC;
  e->header.size = sizeof(*e);

  /* fill out event data */
  task = (struct task_struct *)bpf_get_current_task();

  e->exit_event = false;
  e->pid = pid;
  e->ppid = BPF_CORE_READ(task, real_parent, tgid);
  e->exit_code = 0;                 /* not applicable yet */
  e->duration_ns = 0;               /* will be set on exit */
  bpf_get_current_comm(&e->comm, sizeof(e->comm));

  fname_off = ctx->__data_loc_filename & 0xFFFF;
  bpf_probe_read_str(&e->filename, sizeof(e->filename), (void *)ctx + fname_off);

  /* submit to userspace */
  bpf_ringbuf_submit(e, 0);
  return 0;
}


SEC("tp/sched/sched_process_exit")
int handle_exit(struct trace_event_raw_sched_process_template *ctx)
{
  struct task_struct *task;
  struct event_exec *e;
  pid_t pid, tid;
  u64 id, ts, *start_ts, duration_ns = 0;

  /* get PID and TID of exiting thread/process */
  id = bpf_get_current_pid_tgid();
  pid = id >> 32;
  tid = (u32)id;

  /* ignore thread exits */
  if (pid != tid)
    return 0;

  /* if we recorded start of the process, calculate lifetime duration */
  start_ts = bpf_map_lookup_elem(&exec_start, &pid);
  if (start_ts)
    duration_ns = bpf_ktime_get_ns() - *start_ts;
  else if (min_duration_ns)
    return 0;
  bpf_map_delete_elem(&exec_start, &pid);

  /* if process didn't live long enough, return early */
  if (min_duration_ns && duration_ns < min_duration_ns)
    return 0;

  /* reserve sample from BPF ringbuf */
  e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
  if (!e)
    return 0;

  /* fill out event header */
  e->header.type = EVENT_EXEC;
  e->header.size = sizeof(*e);

  /* fill out the rest of the event */
  task = (struct task_struct *)bpf_get_current_task();

  e->exit_event = true;
  e->duration_ns = duration_ns;
  e->pid = pid;
  e->ppid = BPF_CORE_READ(task, real_parent, tgid);
  e->exit_code = (BPF_CORE_READ(task, exit_code) >> 8) & 0xff;
  bpf_get_current_comm(&e->comm, sizeof(e->comm));

  /* submit to user-space */
  bpf_ringbuf_submit(e, 0);
  return 0;
}

// stat

SEC("tracepoint/syscalls/sys_enter_statfs")
int handle_enter_statfs(struct trace_event_raw_sys_enter *ctx)
{
  struct task_struct *task;
  struct event_statfs *e;
  pid_t pid;
  const char *pathname;   // remove __user

  /* get pid */
  pid = bpf_get_current_pid_tgid() >> 32;

  /* reserve ringbuf */
  e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
  if (!e)
    return 0;

  /* current task */
  task = (struct task_struct *)bpf_get_current_task();

  /* fill header */
  e->header.type = EVENT_STATFS;
  e->header.size = sizeof(*e);

  e->pid = pid;
  e->ppid = BPF_CORE_READ(task, real_parent, tgid);
  bpf_get_current_comm(&e->comm, sizeof(e->comm));

  /* read user-space filename safely */
  pathname = (const char *)ctx->args[0];
  bpf_probe_read_user_str(&e->filename, sizeof(e->filename), pathname);

  e->exit_event = false;
  e->ret = 0;

  bpf_ringbuf_submit(e, 0);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_statfs")
int handle_exit_statfs(struct trace_event_raw_sys_exit *ctx)
{
  struct task_struct *task;
  struct event_statfs *e;
  pid_t pid;

  /* get pid */
  pid = bpf_get_current_pid_tgid() >> 32;

  /* reserve ringbuf */
  e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
  if (!e)
    return 0;

  /* current task */
  task = (struct task_struct *)bpf_get_current_task();

  /* fill header */
  e->header.type = EVENT_STATFS;
  e->header.size = sizeof(*e);

  e->pid = pid;
  e->ppid = BPF_CORE_READ(task, real_parent, tgid);
  bpf_get_current_comm(&e->comm, sizeof(e->comm));

  /* mark as exit */
  e->exit_event = true;
  e->ret = ctx->ret;

  /* filename unknown at exit, zero it */
  e->filename[0] = 0;

  /* submit to userspace */
  bpf_ringbuf_submit(e, 0);

  return 0;
}

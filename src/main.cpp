#include <getopt.h>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <ctime>
#include <sys/resource.h>

extern "C" {
  #include <bpf/libbpf.h>
  #include "handler.h"
  #include "execsnoop.skel.h"
  #include "structs.h"
}

static volatile bool exiting = false;

static void sig_handler(int sig) {
  exiting = true;
}

static void usage(const char *prog) {
  fprintf(stderr,
    "BPF bootstrap demo application.\n"
    "\n"
    "It traces process start and exits and shows associated\n"
    "information (filename, process duration, PID and PPID, etc).\n"
    "\n"
    "USAGE: %s [-d <min-duration-ms>] [-v]\n"
    "\n"
    "OPTIONS:\n"
    "  -v, --verbose          Verbose debug output\n"
    "  -d, --duration <ms>    Minimum process duration (ms) to report\n"
    "  -h, --help             Show this help message\n",
    prog);
}

int main(int argc, char **argv) {
  struct ring_buffer *rb = NULL;
  struct execsnoop_bpf *skel;
  int err;

  static const struct option long_opts[] = {
    {"verbose", no_argument, nullptr, 'v'},
    {"duration", required_argument, nullptr, 'd'},
    {"help", no_argument, nullptr, 'h'},
    {nullptr, 0, nullptr, 0}
  };

  int opt;
  while ((opt = getopt_long(argc, argv, "vd:h", long_opts, nullptr)) != -1) {
    switch (opt) {
      case 'v':
        env.verbose = true;
        break;
      case 'd': {
        errno = 0;
        env.min_duration_ms = strtol(optarg, nullptr, 10);
        if (errno || env.min_duration_ms <= 0) {
          fprintf(stderr, "Invalid duration: %s\n", optarg);
          usage(argv[0]);
          return 1;
        }
        break;
      }
      case 'h':
      default:
        usage(argv[0]);
        return 0;
    }
  }

  // set up libbpf errors and debug info callback
  libbpf_set_print(libbpf_print_fn);

  // handling of Ctrl-C
  signal(SIGINT, sig_handler);
  signal(SIGTERM, sig_handler);

  // load and verify BPF application
  skel = execsnoop_bpf__open();
  if (!skel) {
    fprintf(stderr, "Failed to open and load BPF skeleton\n");
    return 1;
  }

  // parameterize BPF code with minimum duration parameter
  skel->rodata->min_duration_ns = env.min_duration_ms * 1000000ULL;

  // load & verify BPF programs
  err = execsnoop_bpf__load(skel);
  if (err) {
    fprintf(stderr, "Failed to load and verify BPF skeleton\n");
    goto cleanup;
  }

  // attach tracepoints
  err = execsnoop_bpf__attach(skel);
  if (err) {
    fprintf(stderr, "Failed to attach BPF skeleton\n");
    goto cleanup;
  }

  // set up ring buffer polling
  rb = ring_buffer__new(bpf_map__fd(skel->maps.rb), handle_event, nullptr, nullptr);
  if (!rb) {
    err = -1;
    fprintf(stderr, "Failed to create ring buffer\n");
    goto cleanup;
  }

  while (!exiting) {
    err = ring_buffer__poll(rb, 100 /* timeout, ms */);
  }

cleanup:
  ring_buffer__free(rb);
  execsnoop_bpf__destroy(skel);
  return err < 0 ? -err : 0;
}

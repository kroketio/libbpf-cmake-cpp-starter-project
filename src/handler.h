/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2020 Facebook */
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

int handle_event(void *ctx, void *data, size_t data_sz);
int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args);

#ifdef __cplusplus
}
#endif
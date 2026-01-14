#ifndef NINE_S_H
#define NINE_S_H

#pragma once

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include "stdint.h"
#include "stddef.h"

typedef enum NineSErrorCode {
  Ok = 0,
  InvalidArgument = 1,
  NotFound = 2,
  Closed = 3,
  WatchUnavailable = 4,
  Io = 5,
  Serde = 6,
  Disconnected = 7,
  Unknown = 100,
} NineSErrorCode;

typedef struct StoreHandle {
  uint8_t _private[0];
} StoreHandle;

typedef struct KernelHandle {
  uint8_t _private[0];
} KernelHandle;

typedef struct WatchHandle {
  uint8_t _private[0];
} WatchHandle;

/**
 * Returns the semantic version of the FFI surface.
 */
uint32_t nine_s_version(void);

/**
 * Returns the last error message for the current thread (caller frees).
 */
char *nine_s_last_error_message(void);

/**
 * Returns the last error code for the current thread.
 */
enum NineSErrorCode nine_s_last_error_code(void);

/**
 * Frees a string returned from the FFI.
 *
 * Safety: The pointer must have been returned from this FFI and not already freed.
 */
void nine_s_string_free(char *ptr);

/**
 * Opens a store handle (caller owns the returned pointer).
 *
 * Safety:
 * - `app` must be a valid null-terminated C string.
 * - If `master_key_len > 0`, `master_key` must point to a valid buffer of that length.
 */
struct StoreHandle *nine_s_store_open(const char *app,
                                      const uint8_t *master_key,
                                      uintptr_t master_key_len);

/**
 * Closes a store handle.
 */
void nine_s_store_close(struct StoreHandle *handle);

/**
 * Writes JSON data to a path and returns the stored scroll JSON (caller frees).
 */
char *nine_s_store_write(struct StoreHandle *handle, const char *path, const char *json);

/**
 * Reads a scroll by path and returns its JSON payload (caller frees).
 */
char *nine_s_store_read(struct StoreHandle *handle, const char *path);

/**
 * Lists keys under a prefix and returns a JSON array of strings.
 */
char *nine_s_store_list(struct StoreHandle *handle, const char *prefix);

/**
 * Creates an anchor and returns the anchor id (caller frees).
 */
char *nine_s_store_anchor(struct StoreHandle *handle);

/**
 * Restores a store to the anchor id. Returns 1 on success, 0 on error.
 */
int32_t nine_s_store_restore(struct StoreHandle *handle, const char *anchor_id);

/**
 * Creates a new kernel handle.
 */
struct KernelHandle *nine_s_kernel_new(void);

/**
 * Closes a kernel handle.
 */
void nine_s_kernel_close(struct KernelHandle *handle);

/**
 * Mounts a store handle into the kernel at a prefix.
 */
int32_t nine_s_kernel_mount_store(struct KernelHandle *handle,
                                  const char *prefix,
                                  struct StoreHandle *store_handle,
                                  int32_t priority);

/**
 * Unmounts the namespace at a prefix. Returns 1 on success.
 */
int32_t nine_s_kernel_unmount(struct KernelHandle *handle, const char *prefix);

/**
 * Writes JSON data through the kernel and returns the stored scroll JSON.
 */
char *nine_s_kernel_write(struct KernelHandle *handle, const char *path, const char *json);

/**
 * Reads a scroll through the kernel and returns its JSON payload.
 */
char *nine_s_kernel_read(struct KernelHandle *handle, const char *path);

/**
 * Lists keys under a prefix through the kernel.
 */
char *nine_s_kernel_list(struct KernelHandle *handle, const char *prefix);

/**
 * Subscribes to kernel watch events. Returns a watch handle.
 */
struct WatchHandle *nine_s_kernel_watch(struct KernelHandle *handle, const char *pattern);

/**
 * Receives the next watch event (blocking). Returns NULL on disconnect.
 */
char *nine_s_watch_next(struct WatchHandle *handle);

/**
 * Attempts to receive the next watch event without blocking.
 */
char *nine_s_watch_next_try(struct WatchHandle *handle);

/**
 * Receives the next watch event with a timeout (ms).
 */
char *nine_s_watch_next_timeout(struct WatchHandle *handle, uint64_t timeout_ms);

/**
 * Closes a watch handle.
 */
void nine_s_watch_close(struct WatchHandle *handle);

#endif /* NINE_S_H */

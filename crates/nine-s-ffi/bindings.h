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
 * Callback function type for scroll events.
 *
 * # Safety
 * The JSON string is valid only for the duration of the callback.
 * Host must copy the data if needed beyond the callback scope.
 */
typedef void (*ScrollCallback)(const char *event_json, void *user_data);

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
 * # Safety
 * The pointer must have been returned from this FFI and not already freed.
 */
void nine_s_string_free(char *ptr);

/**
 * Opens a store handle (caller owns the returned pointer).
 *
 * # Safety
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

/**
 * Seals a scroll with n-dimensional protection.
 *
 * # Arguments
 * * `scroll_json` - JSON string of the scroll to seal
 * * `seal_json` - JSON string of the Seal configuration
 * * `credentials_json` - JSON string of credentials (e.g., `{"password": "1234"}`)
 *
 * # Returns
 * JSON string of the sealed scroll, or NULL on error.
 */
char *nine_s_seal(const char *scroll_json, const char *seal_json, const char *credentials_json);

/**
 * Unseals a scroll by satisfying all dimensions.
 *
 * # Arguments
 * * `sealed_json` - JSON string of the sealed scroll
 * * `credentials_json` - JSON string of credentials
 *
 * # Returns
 * JSON string of the unsealed scroll, or NULL on error.
 */
char *nine_s_unseal(const char *sealed_json, const char *credentials_json);

/**
 * Creates a seal configuration with secret (password) dimension.
 *
 * # Arguments
 * * `password` - The password to protect with
 *
 * # Returns
 * JSON string of the Seal configuration, or NULL on error.
 */
char *nine_s_seal_with_secret(const char *password);

/**
 * Creates a PreventNow-style seal (time + secret).
 *
 * # Arguments
 * * `password` - The password to protect with
 * * `expires_at` - ISO 8601 expiry timestamp
 *
 * # Returns
 * JSON string of the Seal configuration, or NULL on error.
 */
char *nine_s_seal_preventnow(const char *password, const char *expires_at);

/**
 * Subscribes to scroll changes matching a glob pattern.
 *
 * The callback will be invoked on the calling thread whenever a scroll
 * matching the pattern is written. Events are JSON-encoded:
 *
 * ```json
 * {"type": "scroll_changed", "scroll": {...}}
 * {"type": "scroll_deleted", "path": "/vault/old"}
 * {"type": "subscribed", "subscription_id": 1, "pattern": "/vault/**"}
 * {"type": "unsubscribed", "subscription_id": 1}
 * {"type": "error", "code": "...", "message": "..."}
 * ```
 *
 * # Arguments
 * * `pattern` - Glob pattern (e.g., "/vault/**", "/wallet/*")
 * * `callback` - Function called with (event_json, user_data)
 * * `user_data` - Opaque pointer passed to callback
 *
 * # Returns
 * Subscription ID (> 0) on success, 0 on error.
 *
 * # Safety
 * - `pattern` must be a valid null-terminated C string.
 * - `callback` must be a valid function pointer.
 * - `user_data` is passed through unchanged to the callback.
 */
uint64_t nine_s_subscribe(const char *pattern, ScrollCallback callback, void *user_data);

/**
 * Unsubscribes from scroll changes.
 *
 * # Arguments
 * * `subscription_id` - ID returned from `nine_s_subscribe`
 *
 * # Returns
 * 1 if successfully unsubscribed, 0 if subscription not found.
 */
int32_t nine_s_unsubscribe(uint64_t subscription_id);

/**
 * Returns the number of active subscriptions.
 */
uint64_t nine_s_subscription_count(void);

/**
 * Dispatches a scroll change event to all matching subscribers.
 *
 * Call this after a successful write operation to notify subscribers.
 * This is typically called internally by kernel write operations.
 *
 * # Arguments
 * * `scroll_json` - JSON string of the scroll that changed
 *
 * # Returns
 * 1 on success, 0 on error.
 */
int32_t nine_s_dispatch_scroll_changed(const char *scroll_json);

/**
 * Kernel write with automatic event dispatch.
 *
 * This is the preferred write function for reactive UIs. It:
 * 1. Writes the scroll to the kernel
 * 2. Automatically dispatches the change to all subscribers
 *
 * # Arguments
 * * `handle` - Kernel handle
 * * `path` - Scroll path
 * * `json` - JSON data to write
 *
 * # Returns
 * JSON string of the written scroll, or NULL on error.
 */
char *nine_s_kernel_write_notify(struct KernelHandle *handle, const char *path, const char *json);

/**
 * Clears all event subscriptions.
 *
 * Call this on application shutdown or when resetting state.
 */
void nine_s_clear_subscriptions(void);

#endif /* NINE_S_H */

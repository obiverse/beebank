# Shell Grey Paper

**Version**: 0.2.0
**Status**: Blueprint
**Last Updated**: 2025-01-15

> Shell is the sole interface clients need. Everything else is implementation detail.

---

## 0. Purpose

This Grey Paper specifies **Shell** — the declarative runtime orchestrator for beebank.

Shell is not merely an ergonomic layer over 9S. It **is** the interface. Clients interact only with Shell. The kernel, store, namespaces, FFI — all become implementation details that Shell orchestrates internally.

```
┌─────────────────────────────────────────────────────────────┐
│                       CLIENT                                 │
│                                                              │
│   Sees only: Shell                                          │
│   Uses only: paths ($), data, five verbs                    │
│                                                              │
├─────────────────────────────────────────────────────────────┤
│                       SHELL                                  │
│                                                              │
│   The runtime orchestrator                                  │
│   Handles: config, lifecycle, security, reactivity          │
│   Orchestrates: kernel, store, namespaces, encryption       │
│                                                              │
├ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ─ ┤
│                 INTERNAL (hidden from client)                │
│                                                              │
│   Kernel │ Store │ Core │ FFI │ Namespaces │ Crypto        │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

---

## 1. Design Principles

### 1.1 Shell Is the Only Interface

Clients never import kernel, store, or FFI directly. They import Shell.

```typescript
// The ONLY import a client needs
import { Shell } from '@beebank/shell';

// Everything flows through Shell
const shell = await Shell.init({ app: 'myapp', schema });
```

### 1.2 Minimal Surface Area

Shell exposes the minimum needed for general-purpose computing:

| Surface | Purpose |
|---------|---------|
| `Shell.init(config)` | Bootstrap the runtime |
| `$` (paths) | Address any data |
| Five verbs | Operate on data |
| `shell.close()` | Cleanup |

That's it. No kernel methods. No store methods. No namespace methods. Just paths and verbs.

### 1.3 Configuration Over Code

Everything configurable is configured at init, not scattered through code:

```typescript
const shell = await Shell.init({
  // Identity
  app: 'myapp',

  // Schema defines the entire data model
  schema: { ... },

  // Security
  identity: () => currentIdentity,
  masterKey: derivedKey,  // or keychain reference

  // Optional: custom namespaces
  namespaces: {
    '/remote': networkNamespace,
  },
});
```

### 1.4 Lifecycle Correctness

Shell manages its own lifecycle and ensures invariants:

```
init → ready → [operations] → close

Invariants:
- Cannot operate before init completes
- Cannot operate after close
- Resources released on close
- Subscriptions cleaned up on close
```

### 1.5 Everything Through Paths

All data — local, remote, ephemeral, persistent, encrypted, plain — is addressed through paths:

```typescript
$.users(id).profile      // Local persistent data
$.sys.identity           // Runtime state
$.cache.temp             // Ephemeral data
$.remote(peer).feed      // Network data (via namespace)
$.vault.secrets          // Encrypted data (via sealed)
```

One addressing scheme. Universal.

---

## 2. Shell Initialization

### 2.1 Init Config

```typescript
interface ShellConfig {
  /** Application identifier (determines storage location) */
  app: string;

  /** Schema definition */
  schema: SchemaShape;

  /** Master key for encryption (optional, enables sealed scrolls) */
  masterKey?: Uint8Array | (() => Promise<Uint8Array>);

  /** Identity provider (optional, enables permission checks) */
  identity?: () => Identity | null;

  /** Additional namespace mounts (optional) */
  namespaces?: Record<string, Namespace>;

  /** Storage root override (optional, default: ~/.nine-s) */
  root?: string;
}
```

### 2.2 Init Sequence

```
Shell.init(config):
  1. Validate config
  2. Resolve master key (if provided)
  3. Initialize Store with app name and key
  4. Initialize Kernel
  5. Mount Store at "/"
  6. Mount additional namespaces (if provided)
  7. Build path proxy ($) from schema
  8. Initialize system paths (/sys/*)
  9. Return Shell instance

On failure at any step:
  - Clean up partial initialization
  - Throw ShellError with context
```

### 2.3 System Paths

Shell automatically provides system paths:

```typescript
// Always available after init
$.sys.identity    // Current identity (from config.identity)
$.sys.app         // App metadata { name, version }
$.sys.lifecycle   // Lifecycle state { phase, startedAt }
$.sys.ready       // Boolean, true when fully initialized
```

These are virtual — backed by runtime state, not persisted.

---

## 3. The Five Verbs

### 3.1 Interface

```typescript
interface Shell<S extends SchemaShape> {
  /** Path proxy — the address space */
  readonly $: PathProxy<S>;

  /** Read data at path */
  get<T>(path: Path<T>): Promise<T | null>;

  /** Write data to path */
  put<T>(path: Path<T>, value: T): Promise<void>;

  /** List IDs in collection */
  all<C>(collection: Collection<C>): Promise<string[]>;

  /** Subscribe to changes */
  on<T>(path: Path<T> | Pattern<T>): Observable<T | null>;

  /** Delete path */
  drop(path: Path<any>): Promise<void>;

  /** Shutdown */
  close(): Promise<void>;
}
```

### 3.2 Semantics

#### get(path) → T | null

```
1. Resolve path to string
2. Lookup schema node for path
3. Check read permission (if defined)
4. Read from kernel
5. If not found or deleted → return null
6. If sealed → decrypt
7. Validate (if validateOn includes 'read')
8. Apply default (if defined and value is null)
9. Return typed data
```

#### put(path, value) → void

```
1. Resolve path to string
2. Lookup schema node for path
3. Validate value (if validator defined)
4. Check write permission (if defined)
5. Build scroll with metadata
6. If sealed → encrypt
7. Write to kernel
8. Notify subscribers
```

#### all(collection) → string[]

```
1. Resolve collection base path
2. List from kernel
3. Filter to direct children
4. Extract IDs
5. Return array
```

#### on(path | pattern) → Observable<T | null>

```
1. Resolve path/pattern to string
2. Get current value(s) via get()
3. Setup kernel watch
4. Return Observable that:
   - Emits current value immediately
   - Emits on each change
   - Transforms scroll.data to T
   - Handles deletion as null
   - Completes on shell.close()
```

#### drop(path) → void

```
1. Resolve path to string
2. Check write permission (if defined)
3. Write tombstone scroll
4. Notify subscribers with null
```

#### close() → void

```
1. Mark shell as closing
2. Complete all subscriptions
3. Close kernel
4. Release resources
5. Mark shell as closed
```

---

## 4. Schema

### 4.1 Purpose

Schema defines:
- What paths exist
- What types live at each path
- Validation rules
- Permission requirements
- Encryption requirements

Schema is the **single source of truth** for the data model.

### 4.2 Primitives

```typescript
/** Leaf node — holds typed data */
function scroll<T>(options?: {
  validate?: Validator<T>;
  read?: Permission;
  write?: Permission;
  sealed?: boolean;
  default?: T | (() => T);
}): ScrollDef<T>;

/** Branch node — parameterized container */
function collection<C>(children: C): CollectionDef<C>;

/** ID-only collection — membership without data */
function set<T extends string>(options?: {
  read?: Permission;
  write?: Permission;
}): SetDef<T>;
```

### 4.3 Example

```typescript
const schema = {
  // User data
  users: collection({
    profile: scroll<Profile>({
      validate: ProfileSchema,
      read: 'public',
      write: 'owner',
    }),
    vault: scroll<Vault>({
      read: 'owner',
      write: 'owner',
      sealed: true,
    }),
    sessions: collection({
      data: scroll<Session>(),
    }),
  }),

  // App config
  config: scroll<Config>({
    read: 'authenticated',
    write: { role: 'admin' },
  }),

  // Admin list
  admins: set<UserId>({
    write: { role: 'superadmin' },
  }),

  // Ephemeral cache (no persistence options = default)
  cache: {
    search: scroll<SearchState>(),
    draft: scroll<DraftState>(),
  },
};
```

### 4.4 Path Proxy Generation

Schema generates the `$` proxy at init:

```typescript
// From schema above:
$.users                         // Collection
$.users(id)                     // { profile, vault, sessions }
$.users(id).profile             // Path<Profile>
$.users(id).vault               // Path<Vault>
$.users(id).sessions            // Collection
$.users(id).sessions(sid).data  // Path<Session>
$.config                        // Path<Config>
$.admins                        // Set<UserId>
$.cache.search                  // Path<SearchState>
$.cache.draft                   // Path<DraftState>

// System paths (always available)
$.sys.identity                  // Path<Identity>
$.sys.app                       // Path<AppInfo>
$.sys.lifecycle                 // Path<Lifecycle>
```

---

## 5. Permissions

### 5.1 Permission Types

```typescript
type Permission =
  | 'public'                    // No restriction
  | 'authenticated'             // Requires identity
  | 'owner'                     // Identity owns resource
  | { role: string }            // Identity has role
  | { check: PermissionFn };    // Custom logic

type PermissionFn = (ctx: {
  identity: Identity | null;
  path: string;
  operation: 'read' | 'write';
}) => boolean;
```

### 5.2 Owner Resolution

For `'owner'` permission:

1. Extract owner from path (e.g., `/users/{owner}/...`)
2. Or from scroll.metadata.subject
3. Compare to current identity.id

### 5.3 Enforcement

Permissions are checked in `get()`, `put()`, `drop()`. If check fails:

```typescript
throw new ShellError('FORBIDDEN', path, {
  required: 'owner',
  actual: identity?.id ?? 'anonymous',
});
```

---

## 6. Validation

### 6.1 Validator Interface

```typescript
interface Validator<T> {
  validate(value: unknown):
    | { ok: true; value: T }
    | { ok: false; errors: ValidationError[] };
}

interface ValidationError {
  path: string;     // Field path (e.g., ".name")
  message: string;
  code?: string;
}
```

### 6.2 Integration

Validation runs in `put()` before write. On failure:

```typescript
throw new ShellError('VALIDATION_FAILED', path, {
  errors: [...],
});
```

### 6.3 Adapters

```typescript
// Zod
const validator = zodAdapter(z.object({ name: z.string() }));

// Valibot
const validator = valibotAdapter(v.object({ name: v.string() }));

// Custom
const validator = {
  validate: (v) => typeof v.name === 'string'
    ? { ok: true, value: v }
    : { ok: false, errors: [{ path: '.name', message: 'required' }] }
};
```

---

## 7. Encryption (Sealed Scrolls)

### 7.1 Configuration

```typescript
const shell = await Shell.init({
  app: 'myapp',
  masterKey: derivedKey,  // Required for sealed scrolls
  schema: {
    vault: scroll<Secrets>({ sealed: true }),
  },
});
```

### 7.2 Behavior

When `sealed: true`:

- `put()` encrypts data before storage
- `get()` decrypts data after retrieval
- Encryption uses AES-256-GCM with per-scroll nonce
- Key derived from masterKey via HKDF

### 7.3 Without Master Key

If schema has `sealed: true` but no masterKey provided:

```typescript
throw new ShellError('CONFIG_ERROR', '/', {
  message: 'Schema requires sealed scrolls but no masterKey provided',
});
```

---

## 8. Reactivity

### 8.1 Observable Contract

```typescript
interface Observable<T> {
  subscribe(observer: Observer<T> | ((value: T) => void)): Subscription;
}

interface Subscription {
  unsubscribe(): void;
}
```

### 8.2 Behavior

```typescript
const sub = shell.on($.users(id).profile).subscribe(profile => {
  // Called immediately with current value
  // Called on every change
  // Called with null on deletion
});

// Later
sub.unsubscribe();  // Stop receiving updates

// Or
await shell.close();  // All subscriptions complete
```

### 8.3 Patterns

```typescript
// Single path
shell.on($.users(id).profile)  // Observable<Profile | null>

// Wildcard — all users' profiles
shell.on($.users.$all.profile)  // Observable<Profile | null>

// Deep wildcard — anything under users
shell.on($.users.$deep)  // Observable<unknown>
```

---

## 9. Error Handling

### 9.1 Error Types

```typescript
class ShellError extends Error {
  readonly code: ShellErrorCode;
  readonly path: string;
  readonly details?: Record<string, unknown>;
}

type ShellErrorCode =
  | 'NOT_INITIALIZED'     // Operation before init
  | 'ALREADY_CLOSED'      // Operation after close
  | 'CONFIG_ERROR'        // Invalid configuration
  | 'VALIDATION_FAILED'   // Data validation failed
  | 'FORBIDDEN'           // Permission denied
  | 'INVALID_PATH'        // Path syntax error
  | 'INTERNAL';           // Unexpected error
```

### 9.2 Invariants

```typescript
// Before init completes
shell.get(...)  // throws NOT_INITIALIZED

// After close
shell.get(...)  // throws ALREADY_CLOSED

// Invalid path
shell.get($.nonexistent.path)  // compile error (type system)

// Runtime path error
shell.get({ __path: '/invalid//path' })  // throws INVALID_PATH
```

---

## 10. Implementation

### 10.1 Internal Structure

```typescript
class ShellImpl<S> implements Shell<S> {
  private kernel: Kernel;
  private store: Store;
  private schema: ResolvedSchema;
  private identity: () => Identity | null;
  private subscriptions: Set<Subscription>;
  private state: 'init' | 'ready' | 'closing' | 'closed';

  readonly $: PathProxy<S>;

  // ... methods
}
```

### 10.2 Uses Existing Beebank

Shell orchestrates existing crates:

| Internal | Crate | Purpose |
|----------|-------|---------|
| Store | `nine-s-store` | Persistence, encryption |
| Kernel | `nine-s-kernel` | Routing, mount table |
| Core types | `nine-s-core` | Scroll, Metadata, Namespace |
| FFI | `nine-s-ffi` | Host language bindings |

### 10.3 Implementation Language

Shell implementation in Rust, exposed via FFI. Client bindings:

| Platform | Binding |
|----------|---------|
| TypeScript/Node | WASM or native addon |
| Flutter/Dart | FFI via dart:ffi |
| Swift/iOS | C FFI |
| Kotlin/Android | JNI via C FFI |

---

## 11. Test Criteria

### 11.1 Lifecycle Tests

```typescript
test('cannot operate before init', async () => {
  const shell = new ShellImpl();  // Not initialized
  await expect(shell.get($.config)).rejects.toThrow('NOT_INITIALIZED');
});

test('cannot operate after close', async () => {
  const shell = await Shell.init(config);
  await shell.close();
  await expect(shell.get($.config)).rejects.toThrow('ALREADY_CLOSED');
});

test('close completes all subscriptions', async () => {
  const shell = await Shell.init(config);
  const completed = jest.fn();
  shell.on($.config).subscribe({ complete: completed });
  await shell.close();
  expect(completed).toHaveBeenCalled();
});
```

### 11.2 CRUD Tests

```typescript
test('put then get returns same data', async () => {
  await shell.put($.users('a').profile, { name: 'Alice' });
  const result = await shell.get($.users('a').profile);
  expect(result).toEqual({ name: 'Alice' });
});

test('drop then get returns null', async () => {
  await shell.put($.users('a').profile, { name: 'Alice' });
  await shell.drop($.users('a').profile);
  const result = await shell.get($.users('a').profile);
  expect(result).toBeNull();
});

test('all returns collection IDs', async () => {
  await shell.put($.users('a').profile, { name: 'A' });
  await shell.put($.users('b').profile, { name: 'B' });
  const ids = await shell.all($.users);
  expect(ids).toContain('a');
  expect(ids).toContain('b');
});
```

### 11.3 Reactivity Tests

```typescript
test('on emits current value immediately', async () => {
  await shell.put($.config, { debug: true });
  const value = await firstValueFrom(shell.on($.config));
  expect(value).toEqual({ debug: true });
});

test('on emits on changes', async () => {
  const values: Config[] = [];
  shell.on($.config).subscribe(v => values.push(v));

  await shell.put($.config, { v: 1 });
  await shell.put($.config, { v: 2 });

  expect(values).toContainEqual({ v: 1 });
  expect(values).toContainEqual({ v: 2 });
});
```

### 11.4 Security Tests

```typescript
test('sealed scrolls are encrypted in storage', async () => {
  await shell.put($.users('a').vault, { secret: '123' });

  // Direct store access shows encrypted data
  const raw = await store.read('/users/a/vault');
  expect(raw.data).not.toEqual({ secret: '123' });
  expect(raw.nonce).toBeDefined();

  // Shell access decrypts
  const result = await shell.get($.users('a').vault);
  expect(result).toEqual({ secret: '123' });
});

test('permission denied throws FORBIDDEN', async () => {
  // Set identity to non-owner
  setIdentity({ id: 'other' });

  await expect(
    shell.put($.users('a').profile, { name: 'Hacked' })
  ).rejects.toThrow('FORBIDDEN');
});
```

---

## 12. Migration

### 12.1 From Raw 9S

Existing code using kernel directly can migrate incrementally:

```typescript
// Before (raw kernel)
const scroll = kernel.read('/users/abc/profile');
const profile = scroll?.data as Profile;

// After (shell)
const profile = await shell.get($.users('abc').profile);

// Coexistence: shell.kernel available as escape hatch
const raw = shell.kernel.read('/some/untyped/path');
```

### 12.2 Incremental Adoption

1. Initialize Shell with minimal schema
2. Add new features using Shell
3. Gradually add existing paths to schema
4. Eventually remove direct kernel usage

---

## 13. Open Questions

1. **Transactions**: Add `shell.tx(fn)` for atomic multi-path operations?
2. **Batch reads**: Add `shell.getMany(...paths)` for parallel reads?
3. **Computed paths**: Support derived/computed scrolls?
4. **Offline queue**: Queue writes when network namespace unavailable?
5. **Conflict resolution**: Strategy for concurrent writes?

---

## Appendix A: Type Definitions

```typescript
// ═══════════════════════════════════════════════════════════════════════════
// CONFIG
// ═══════════════════════════════════════════════════════════════════════════

interface ShellConfig<S extends SchemaShape> {
  app: string;
  schema: S;
  masterKey?: Uint8Array | (() => Promise<Uint8Array>);
  identity?: () => Identity | null;
  namespaces?: Record<string, Namespace>;
  root?: string;
}

// ═══════════════════════════════════════════════════════════════════════════
// SHELL
// ═══════════════════════════════════════════════════════════════════════════

interface Shell<S extends SchemaShape> {
  readonly $: PathProxy<S>;

  get<T>(path: Path<T>): Promise<T | null>;
  put<T>(path: Path<T>, value: T): Promise<void>;
  all<C>(collection: Collection<C>): Promise<string[]>;
  on<T>(path: Path<T> | Pattern<T>): Observable<T | null>;
  drop(path: Path<any>): Promise<void>;
  close(): Promise<void>;
}

declare function init<S extends SchemaShape>(
  config: ShellConfig<S>
): Promise<Shell<S>>;

// ═══════════════════════════════════════════════════════════════════════════
// SCHEMA
// ═══════════════════════════════════════════════════════════════════════════

interface ScrollDef<T> {
  readonly __kind: 'scroll';
  readonly __type: T;
  validate?: Validator<T>;
  read?: Permission;
  write?: Permission;
  sealed?: boolean;
  default?: T | (() => T);
}

interface CollectionDef<C> {
  readonly __kind: 'collection';
  readonly __children: C;
}

interface SetDef<T extends string> {
  readonly __kind: 'set';
  readonly __type: T;
  read?: Permission;
  write?: Permission;
}

type SchemaShape = Record<string,
  | ScrollDef<any>
  | CollectionDef<any>
  | SetDef<any>
  | SchemaShape
>;

// ═══════════════════════════════════════════════════════════════════════════
// PATHS
// ═══════════════════════════════════════════════════════════════════════════

interface Path<T> {
  readonly __path: string;
  readonly __type: T;
  readonly __kind: 'path';
}

interface Collection<C> {
  (id: string): PathProxy<C>;
  readonly __path: string;
  readonly __kind: 'collection';
  readonly $all: Pattern<C>;
  readonly $deep: Pattern<unknown>;
}

interface Pattern<T> {
  readonly __path: string;
  readonly __type: T;
  readonly __kind: 'pattern';
}

interface Set_<T extends string> {
  readonly __path: string;
  readonly __kind: 'set';
  has(id: T): Path<boolean>;
  add(id: T): Promise<void>;
  remove(id: T): Promise<void>;
}

type PathProxy<S> = {
  [K in keyof S]:
    S[K] extends ScrollDef<infer T> ? Path<T> :
    S[K] extends CollectionDef<infer C> ? Collection<C> :
    S[K] extends SetDef<infer T> ? Set_<T> :
    S[K] extends SchemaShape ? PathProxy<S[K]> :
    never;
} & {
  sys: SystemPaths;
};

interface SystemPaths {
  identity: Path<Identity | null>;
  app: Path<AppInfo>;
  lifecycle: Path<Lifecycle>;
  ready: Path<boolean>;
}

// ═══════════════════════════════════════════════════════════════════════════
// PERMISSION & VALIDATION
// ═══════════════════════════════════════════════════════════════════════════

type Permission =
  | 'public'
  | 'authenticated'
  | 'owner'
  | { role: string }
  | { check: (ctx: PermissionContext) => boolean };

interface PermissionContext {
  identity: Identity | null;
  path: string;
  operation: 'read' | 'write';
}

interface Validator<T> {
  validate(value: unknown): ValidationResult<T>;
}

type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: ValidationError[] };

interface ValidationError {
  path: string;
  message: string;
  code?: string;
}

// ═══════════════════════════════════════════════════════════════════════════
// ERROR
// ═══════════════════════════════════════════════════════════════════════════

type ShellErrorCode =
  | 'NOT_INITIALIZED'
  | 'ALREADY_CLOSED'
  | 'CONFIG_ERROR'
  | 'VALIDATION_FAILED'
  | 'FORBIDDEN'
  | 'INVALID_PATH'
  | 'INTERNAL';

declare class ShellError extends Error {
  readonly code: ShellErrorCode;
  readonly path: string;
  readonly details?: Record<string, unknown>;
}

// ═══════════════════════════════════════════════════════════════════════════
// OBSERVABLE
// ═══════════════════════════════════════════════════════════════════════════

interface Observable<T> {
  subscribe(observer: Observer<T> | ((value: T) => void)): Subscription;
}

interface Observer<T> {
  next: (value: T) => void;
  error?: (err: Error) => void;
  complete?: () => void;
}

interface Subscription {
  unsubscribe(): void;
  readonly closed: boolean;
}
```

---

**Document Status**: Blueprint
**Next**: See [THOUGHT_EXPERIMENTS.md](./THOUGHT_EXPERIMENTS.md) for application examples

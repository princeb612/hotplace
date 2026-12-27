## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1107                    │
│ Source base : Revision 1158                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & behavior│
└──────────────────────────────────────────────┘
```

# Key/value utility

## 1. Role

`keyvalue.hpp` provides a lightweight key/value representation for name/value-oriented data. It is distinct from the general-purpose container family: its purpose is to carry a pair-like value rather than to provide a collection algorithm.

## 2. Data Model

The main type is `t_stringkey_value<TYPE>`. It stores values by string key, protects access with a `critical_section`, and maintains separate ordering maps alongside the value map. The default value type is `std::string`, while `TYPE` may be another default-constructible, copy-assignable mapped type. `operator[]` returns a copy of the stored `TYPE`; a missing key produces a default-constructed value.

The same header also defines the separate generic `t_key_value<KEY, TYPE>` map. Unlike the string-key wrapper, it does not maintain insertion-order indexes; it provides typed-key storage, atomic access/increment operations, copy/assignment operations, and an optional instance-local observation hook.

## 3. Behavior Model

### Lookup and mutation flow

```text
set(name, value, mode) ─► value map + ordering metadata
          │
          ├─ exist() / query() / get() / operator[] ─► lookup result
          └─ remove() / clear() ─► update or reset stored state
```

Duplicate-key behavior depends on the selected mode; see the operation rules below.

### Lookup and mutation

- set(name, value, mode) inserts a new key or applies the selected duplicate-key policy. kv_update replaces an existing value; kv_keep and kv_move are copy/merge modes and do not overwrite an existing value through set().
- update() is shorthand for set(..., kv_update).
- exist(), query(), get(), and operator[] provide lookup paths. query() returns not_found when the key is absent; get() and operator[] return a default-constructed value if lookup fails.
- remove() removes a key. Removing an absent key is a successful no-op, including repeated removal. clear() resets values and ordering state.
- copy(), copyfrom(), and copyto() transfer entries between maps. kv_move clears the destination before copying, kv_update overwrites duplicate keys, and kv_keep preserves existing destination values.
- key_value_case_sensitive enables case-sensitive keys; without this flag, keys are normalized byte-by-byte with `std::tolower()` using the active C locale. Each input byte is converted to `unsigned char` before the call, avoiding undefined behavior from passing a negative signed `char`. The input is not decoded as UTF-8 and this is not Unicode case folding; the exact single-byte mappings can depend on the active C locale. Configure the flags in the constructor or with set(uint32) before inserting entries. Changing flags while entries exist is unsupported; existing keys and ordering indexes are not rebuilt.
- In case-insensitive mode, the normalized key is used consistently for storage, lookup, removal, and ordered iteration.

### Generic typed map and observation hook

`t_key_value<KEY, TYPE>` is a separate typed-key map. Its `set()`, `get()`, `access()`, `inc()`, and `remove()` methods serialize map access with a critical section. `access(key, false)` reads the current value while creating a default-valued entry if absent; `access(key, true)` returns the current value and increments the stored value. `inc()` increments and returns the updated value. `copyfrom()` rejects a null source and treats self-copy as success; copy assignment and `copyfrom()` replace the destination map.

The optional `set_hook(handler, parameter)` / `clear_hook()` pair installs an observer on one `t_key_value` instance. `get()` returns a default-constructed value for a missing key; the corresponding hook event distinguishes that case through `after_exists == false`. Events identify the operation (`set`, `get`, `access`, `increment`, `remove`, `assign`, or `copyfrom`), owner/source, key, and before/after existence and values. The callback runs after the key-value critical section has been released, so it can filter keys or use a debugger breakpoint without running under the map lock. The before/after value pointers are valid only during the callback. The hook is opt-in and instance-local; when disabled, an atomic enabled flag avoids taking the hook mutex on the normal path. Copy/assignment replacement notifications are reported per key, with the before/after state supplied in each event.

This hook is an observation/debugging facility, not a transaction callback or a mechanism for vetoing mutations. Keep callback state thread-safe when the same map is used by multiple threads.

### Concrete caller path: HTTP query parameters in OAuth 2.0

The HTTP URI layer parses query text into a `skey_value`; the OAuth 2.0 authorization handler then reads named parameters from that map:

```cpp
skey_value& kv = request->get_http_uri().get_query_keyvalue();

std::string client_id = kv.get("client_id");
std::string redirect_uri = kv.get("redirect_uri");
std::string state = kv.get("state");
```

This is the useful application-level role of the string-key map: the URI parser handles the `key=value&...` text, while the handler asks for semantic parameter names. In this implementation, `get()` returns a default-constructed value if a key is missing; it does not itself distinguish “missing” from “present with an empty value.” Callers that require that distinction must check key presence or use the query API with explicit status handling.

Sources: `sdk/net/http/http_uri.cpp`, `http_uri::to_keyvalue()`; `sdk/net/http/auth/oauth2.cpp`, `oauth2_authorization_code_grant_provider::authorization_handler()`.

## 4. Relationships
- `keyvalue.hpp` implements the value map and ordering indexes; it uses `critical_section.hpp` to serialize access.

## 5. References

No external references are listed.

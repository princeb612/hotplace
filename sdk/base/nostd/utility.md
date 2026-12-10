## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 1 · Revision 1107                    │
│ Source base : Revision 1146                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & behavior│
└──────────────────────────────────────────────┘
```

# Utility helpers

## 1. Role

This page groups small, cross-cutting helpers that do not form a single data structure: numeric text conversion (`atoi.hpp`), project-specific casting (`cast.hpp`), miscellaneous utilities (`utility.hpp`), memory helpers (`memory.hpp`) and enum-class support (`enumclass.hpp`).

## 2. Data Model

This page groups stateless helpers rather than defining one shared stored representation. The functions operate on caller-provided values, strings, enums, and pointers; ownership is relevant only to the memory helpers documented separately in [memory.md](memory.md).

## 3. Behavior Model

### Conversion and ownership boundaries

- `atoi.hpp` provides numeric text conversion helpers; malformed or out-of-range input behavior must be checked against the specific overload rather than assumed to match every `std::` conversion.
- `cast.hpp` provides project-specific narrowing/conversion helpers. `t_narrow_cast<TYPE>(value)` with an explicit destination type performs the conversion immediately and checks round-trip value and signedness in DEBUG builds. `t_narrow_cast(value)` without a destination type returns a proxy whose conversion performs the same DEBUG check at the point of use. `t_justdoit(value)` returns an unchecked proxy. These checks are diagnostic-only; release builds perform the static cast without the DEBUG exception checks.
- `memory.hpp` provides C++11-compatible unique ownership helpers, custom deleters, and a raw-pointer adoption wrapper. See [Memory ownership helpers](memory.md).
- `enumclass.hpp` and `utility.hpp` provide small generic helpers; they do not establish a common error policy for every conversion.
- `capacity.hpp` calculates the minimum signed byte width for an integer representation. It complements, but is not the same operation as, the unsigned bit-width helpers in `sdk/base/inline.hpp`.

## 4. Relationships

- `atoi.hpp` provides string-to-integer conversion; `cast.hpp` and `utility.hpp` provide conversion/casting helpers; `enumclass.hpp` supplies enum-class support. [Memory ownership helpers](memory.md) cover object/array ownership and custom deleters. The adjacent tests `testcase_int.cpp` and `testcase_narrowcast.cpp` cover integer classification and narrowing/conversion behavior.

## 5. References

No external references are listed.

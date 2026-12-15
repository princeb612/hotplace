## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1107                    │
│ Source Basis Revision: 1150                  │
│ Documented with GPT-6                        │
│ — source structure, implementation & tests   │
└──────────────────────────────────────────────┘
```
# HTTP/1.x protocol implementation

## 1. Role

`http1` implements the HTTP/1.x framing adapter used by the generic network protocol pipeline. It answers the transport-layer question “do the buffered bytes contain a complete HTTP/1.x message?” before the common `http_request` or `http_response` parser interprets the message.

It is not the common HTTP object model, the router, or the socket/session manager.

## 2. Data Model

### Framing components

| Component | Responsibility / representation |
|---|---|
| `network_stream` | Buffered transport input; read boundaries are not HTTP message boundaries |
| `network_protocol_group` | Registry and selection boundary for protocol interpreters |
| `http_protocol` | HTTP/1.x recognition and framing-state implementation |
| `http_protocol_session` | Per-connection Expect state; creates HTTP 100/417/400 control output and close action |
| `http_request` | Parsed request line, URI, headers, and body/content |
| `http_response` | Parsed/composed response status, headers, and body/content |

The generic `network_protocol` interface reports framing state and message size. `http_protocol` determines the current HTTP/1.x message boundary; the shared request/response classes represent semantic messages after framing. HTTP/2 uses a related protocol interface but has binary frame and stream state rather than HTTP/1.x textual framing.

## 3. Behavior Model

HTTP/1.x runs over a TCP byte stream. One read may contain only part of the start line or headers, a header block without the full body, one complete message, or bytes from more than one persistent-connection message. The protocol layer therefore works against buffered bytes rather than treating each read as a complete request.

The current framing path recognizes the header terminator and determines the message boundary from the request/response role and the parsed `Content-Length` / `Transfer-Encoding` fields. For an HTTP/1.1 request with `Expect: 100-continue`, a framed body that is not complete produces `protocol_state_t::header`. The per-connection `http_protocol_session` receives that state and records a one-shot HTTP 100 control response; `network_stream` retains the raw bytes and exposes the protocol session's opaque output. After the consume pass, `network_server` transmits those bytes without interpreting or constructing an HTTP response. The request is not copied to the application stream until the body completes. Unsupported expectations and `100-continue` on HTTP/1.0 produce `expectation_failed`; the HTTP protocol session supplies `417 Expectation Failed` bytes and a close action, which the generic server transmits/applies. If the full body is already buffered, or no body is framed, the request completes normally without an interim response. The parser reports a framed byte boundary; it does not itself send the interim response or produce the application-visible semantic body.

After framing, `http_request::open_h1()` and `http_response::open()` interpret their respective start lines, field lines, and bodies. The request path removes the supported `chunked` transfer coding before exposing request content; preceding unsupported transfer codings remain outside the current implementation boundary. Both request and response field parsers implement the legacy RFC 1945/2068/2616 continuation-line rule described below. Do not infer blanket RFC 9112 conformance from these focused paths.

### Protocol pipeline boundary

```text
network_server / network_session
       │ buffered network_stream bytes
       ▼
network_protocol_group
       │ asks registered network_protocol objects to identify/frame input
       ▼
http_protocol : network_protocol
       ├─ is_kind_of(...)  -> identify HTTP/1.x bytes
       └─ read_stream(...) -> determine message boundary / expectation state
              ├─ header -> retain raw input; http_protocol_session records 100 control output
              ├─ expectation_failed -> http_protocol_session supplies 417 control output + close action
              └─ complete -> publish complete message
       ▼
complete HTTP/1.x message bytes
       ├─ http_request::open(...)
       |      └─ http_request::open_h1() -> request fields / legacy LWS unfolding / body
       └─ http_response::open(...)
```

This view emphasizes responsibility boundaries across the generic network pipeline. The detailed flow below describes how `http_protocol` finds the message boundary and handles incomplete or coalesced input; the request/response parsers interpret the complete framed bytes afterward.

The framing helper in `http_protocol.cpp` applies the same legacy unfolding before it evaluates `Content-Length` and `Transfer-Encoding`. This is required for boundary consistency: the framing layer and the later semantic parser must see the same logical field value. An orphan continuation is rejected; a folded framing field is validated after its continuation has been joined, rather than using only its first physical line.

### Request and response field parsing — legacy continuation lines

Framing and field interpretation are separate steps. `http_protocol::read_stream()` identifies the complete HTTP/1.x message bytes. Only then do `http_request::open_h1()` and `http_response::open()` interpret their physical header lines and construct the common `http_header` collection.

For the legacy RFC 1945/2068/2616 profile, a line beginning with SP or HT is a continuation of the immediately preceding field occurrence. RFC 2616 §2.2 defines LWS as CRLF followed by one or more SP/HT octets; unfolding replaces that sequence with one SP. Both parsers keep a pending field until the next ordinary field or the empty header/body separator is seen. This lets a continuation extend the correct occurrence while `http_header::append()` continues to preserve repeated same-name fields as separate ordered occurrences. The direct request and response tests each cover the same twelve-case matrix; the folded Transfer-Encoding semantic cases assert that the normalized field value is exactly `chunked` and that a non-empty chunked `DATA` body is exposed as `DATA`. When a field's initial value is empty, its first continuation contributes no extra leading SP; subsequent continuation lines still join non-empty values with one SP. Ten additional framing tests verify acceptance of folded ordinary fields, rejection of invalid unfolded Content-Length values, folded Transfer-Encoding chunked-body framing, and orphan-fold rejection.

```text
buffered HTTP/1.x bytes
          |
          v
http_protocol::read_stream()
          |
          +--> parse_framing_headers()
          |       -> unfold SP/HT continuation lines
          |       -> validate Content-Length / Transfer-Encoding
          |
          v
complete framed message
          |
          v
http_request::open_h1() / http_response::open()
          |
          +--> ordinary field line -> pending field occurrence
          |
          +--> SP/HT continuation
          |       -> require preceding field
          |       -> CRLF + leading SP/HT becomes one SP
          |       -> append to pending value
          |
          +--> next field / empty line
                  -> flush pending field
                  -> preserve body boundary
```

An SP/HT-leading line without a preceding field is rejected as malformed. A continuation does not create a new field name, and it does not attach to an earlier duplicate when a newer occurrence intervenes.

This is the legacy compatibility behavior covered by the HTTP GPT request- and response-header tests. It also chooses a handling path permitted by RFC 9112 §5.2: a server may replace obs-fold in a request with one or more SP octets; a proxy/gateway may do the same for a response; and a user agent must replace obs-fold in a response. These parsers normalize each continuation to one SP. The APIs do not expose a selector for the alternative role-specific 400 rejection / 502 discard paths, and this focused work does not claim blanket RFC 9112 conformance outside the folding behavior covered here.

### Step-by-step framing flow

```text
network_stream::do_writep()
  -> network_protocol_group identifies http_protocol
  -> http_protocol::read_stream(buffer, message_size, state, priority)
  -> locate CRLF-CRLF
  -> unfold legacy SP/HT continuation lines in header fields
  -> parse Content-Length / Transfer-Encoding, Expect, and response method/status
  -> determine fixed-length, chunked, header-only, or EOF-delimited boundary
  -> Expect: 100-continue + incomplete request body
       -> return header state; retain raw bytes; protocol session records 100 control output
  -> unsupported expectation / HTTP/1.0 Expect
       -> return expectation_failed; protocol session supplies 417 control output + close action
  -> insufficient bytes without Expect: retain input for next producer pass
  -> complete: consume exactly message_size bytes
       ├─ trailing bytes remain for another persistent message
       └─ complete message enters target stream
  -> http_request::open() / http_response::open()
```

For `Expect: 100-continue`, the `header` state is deliberately not a complete message: the protocol reader has enough bytes to decide the expectation, but the body boundary has not yet been reached. The HTTP protocol session records the interim response while the raw stream retains the header bytes. The generic network stream forwards parser state and exposes opaque control output; the network server transmits those bytes and applies the close action without interpreting HTTP semantics. A later producer pass appends the body and runs framing again. This keeps HTTP response construction in the HTTP protocol/session boundary and keeps application callbacks restricted to complete requests.

The `message_size` returned by framing is a byte count, not an HTTP semantic object. Parsing the request line, headers, URI, and body happens after this boundary. If several messages arrive in one read, the generic stream loop can process one complete message and retain or revisit the remaining bytes; if a message spans reads, the incomplete bytes remain queued.

The generic protocol abstraction is important to the architecture because it lets `network_stream` and `network_protocol_group` coordinate message framing without hard-coding HTTP parsing into the multiplexer callback. Protocol-specific behavior remains behind the `network_protocol` interface.

### Real-code example: the parser must outlive one read

`test/applet/httpserver1/run_server.cpp` is the consumer-side endpoint: its callback acts on an `http_request` only after the network/protocol path has assembled it. To understand why the callback does not parse each socket read as a request, follow `network-stream-and-protocol.md` and the HTTP/1 framing implementation together.

```text
TCP read #1: partial headers
TCP read #2: remaining headers + partial body
TCP read #3: remaining body + next message bytes
       -> buffered framing consumes one complete message
       -> preserves trailing bytes for the next message
       -> callback receives completed http_request
```

This is a behavior example rather than a claim that every HTTP/1 body mode is implemented. The current framing path's supported length rules and limitations remain those documented above.

## 4. Relationships
- `http_protocol.hpp/.cpp` — HTTP/1.x implementation of the network protocol abstraction.
- `../../server/network_protocol.hpp/.cpp`, `network_stream.hpp/.cpp`, `network_session.hpp/.cpp` — generic protocol registration, buffered input, and session flow.
- `../http_request.hpp/.cpp`, `../http_response.hpp/.cpp` — parse/compose semantic messages after framing.
- [HTTP core model](../http-core-model.md)
- [HTTP protocol stack](../http-protocol-stack.md) — HTTP/1.x and HTTP/2 framing boundaries.
- [HTTP server/client flow](../http-server-client.md) — request callback and routing boundary.
- [HTTP/2 implementation](../http2/README.md) — sibling binary framing path.
- `../../../../test/testcase/net/http/testcase_http.cpp` — source-level HTTP parsing/framing tests.
- `../../../../test/testcase/net/gpt/framing/testcase_gpt_http_header_folding.cpp` — direct request/response field continuation-line tests and framing-boundary cases.
- `../../../../test/testcase/net/gpt/framing/testcase_gpt_http_framing.cpp` — HTTP/1.x message-boundary tests.

## 5. References
- [RFC 1945 — HTTP/1.0](https://www.rfc-editor.org/rfc/rfc1945)
- [RFC 2068 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc2068)
- [RFC 2616 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc2616), especially §§8.2.3 and 14.20 for Expect: 100-continue and 417 handling.
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112)

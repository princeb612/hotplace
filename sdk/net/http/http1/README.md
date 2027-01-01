## Publication

```text
┌──────────────────────────────────────────────┐
│ hotplace source tree                         │
│ Edition 2 · Revision 1107                    │
│ Source base : Revision 1166                  │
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
| `http_request` | Parsed request line, URI, headers, and body/content |
| `http_response` | Parsed/composed response status, headers, and body/content |

The generic `network_protocol` interface reports framing state and message size. `http_protocol` determines the current HTTP/1.x message boundary; the shared request/response classes represent semantic messages after framing. HTTP/2 uses a related protocol interface but has binary frame and stream state rather than HTTP/1.x textual framing.

## 3. Behavior Model

HTTP/1.x runs over a TCP byte stream. One read may contain only part of the start line or headers, a header block without the full body, one complete message, or bytes from more than one persistent-connection message. The protocol layer therefore works against buffered bytes rather than treating each read as a complete request.

The framing path recognizes the header terminator, unfolds legacy SP/HT continuation lines before evaluating framing fields, and then selects the message boundary. Requests with `Content-Length` wait for the declared body bytes; requests with `Transfer-Encoding: chunked` use the supported chunked decoder; requests with neither framing field complete at the header boundary. Responses with `Content-Length` or chunked transfer coding use the corresponding boundary, while responses without either are close-delimited and complete at EOF. Only the chunked transfer coding is decoded by this path; do not infer support for arbitrary transfer-coding chains or every RFC 9112 body-length rule. The protocol layer returns the framed message to the common request/response parser, which independently unfolds the same header representation before exposing fields and semantic body content.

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
       └─ read_stream(...) -> determine message boundary
       ▼
complete HTTP/1.x message bytes
       ├─ http_request::open(...)
       └─ http_response::open(...)
```

This view emphasizes responsibility boundaries across the generic network pipeline. The detailed flow below describes how `http_protocol` finds the message boundary and handles incomplete or coalesced input; the request/response parsers interpret the complete framed bytes afterward.

### Step-by-step framing flow

```text
network_stream::do_writep()
  -> network_protocol_group identifies http_protocol
  -> http_protocol::read_stream(buffer, message_size, state, priority)
  -> locate CRLF-CRLF
  -> calculate required message length
       header only, or header + Content-Length body
  -> insufficient bytes: retain input for next producer pass
  -> complete: consume exactly message_size bytes
       ├─ trailing bytes remain for another persistent message
       └─ complete message enters target stream
  -> http_request::open() / http_response::open()
```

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

## Legacy header continuation lines

The HTTP/1.x framing parser and the semantic Request / Response parsers share the legacy RFC 1945 / 2068 / 2616 unfolding rule. A physical line beginning with SP or HT continues only the immediately preceding field occurrence. The parser holds that occurrence pending, removes trailing OWS before the continuation, removes continuation-leading SP/HT, and joins the text with one SP when the previous value is non-empty. An empty initial value receives the continuation text without an artificial leading SP.

The framing path applies unfolding before Content-Length and Transfer-Encoding decisions; the semantic paths apply it before adding normalized occurrences to the common HTTP header collection. Thus a folded Content-Length is validated as one value, a folded Transfer-Encoding can select chunked framing, and the semantic body parser sees decoded body bytes rather than chunk syntax. Repeated same-name fields remain separate occurrences. An orphan continuation or malformed ordinary field line is rejected.

The selected compatibility profile replaces obs-fold with one SP. The implementation does not emit folded fields or implement the role-specific 400 / 502 alternatives described by RFC 9112 §5.2. HTTP/2 and HTTP/3 are separate field representations and are not covered here.

```mermaid
sequenceDiagram
    participant Wire as HTTP/1.x header bytes
    participant Framing as HTTP framing parser
    participant Semantic as Request / Response parser
    participant Fields as HTTP header collection
    Wire->>Framing: physical field and continuation lines
    Framing->>Framing: unfold before CL / TE boundary decisions
    Wire->>Semantic: complete framed message
    Semantic->>Semantic: retain pending field occurrence
    Semantic->>Fields: append normalized occurrence
    Fields-->>Semantic: ordered field values
```


## HTTP/1.1 response content-coding negotiation

`http_response::get_response()` applies the request's `Accept-Encoding` preferences only to the configured response codings (`deflate` and `gzip`).

```text
Accept-Encoding field occurrences
        |
        v
get_list_value() combines comma-list values
        |
        v
parse coding token and qvalue
        |
        +-- explicit coding entry overrides "*"
        +-- "*" applies to unlisted configured codings
        +-- identity is acceptable by default
        |
        v
choose the highest acceptable qvalue
        |
        +-- equal qvalue: deflate, then gzip
        +-- identity wins when its qvalue is higher
        +-- no acceptable representation: 406 response
```

- A missing `Accept-Encoding` field prefers identity, as recommended by RFC 2616 §14.3.
- An empty field value permits only identity.
- An explicit coding with `q=0` is not selected. A wildcard applies only to codings without an explicit entry.
- Identity remains acceptable unless `identity;q=0` is present, or `*;q=0` is present without an explicit identity entry.
- qvalues are parsed as thousandths and accept at most three fractional digits. Malformed list items or qvalues disable compression rather than being treated as a positive preference.
- The server's `allow_content_encoding()` configuration limits which compression codings are available. When identity and every configured coding are unacceptable, the response composer emits an empty 406 response, following the RFC's SHOULD recommendation.
- Adding or merging `Vary: Accept-Encoding` is a separate cache-correctness item (HTTP-IG-85). HTTP/2 has a distinct negotiation path (HTTP-IG-61); this section describes HTTP/1.1 only.


## 4. Relationships
- `http_protocol.hpp/.cpp` — HTTP/1.x implementation of the network protocol abstraction.
- `../../server/network_protocol.hpp/.cpp`, `network_stream.hpp/.cpp`, `network_session.hpp/.cpp` — generic protocol registration, buffered input, and session flow.
- `../http_request.hpp/.cpp`, `../http_response.hpp/.cpp` — parse/compose semantic messages after framing.
- [HTTP core model](../http-core-model.md)
- [HTTP protocol stack](../http-protocol-stack.md) — HTTP/1.x and HTTP/2 framing boundaries.
- [HTTP server/client flow](../http-server-client.md) — request callback and routing boundary.
- [HTTP/2 implementation](../http2/README.md) — sibling binary framing path.
- `../../../../test/testcase/net/http/testcase_http.cpp` — source-level HTTP parsing/framing tests.

## 5. References
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112)

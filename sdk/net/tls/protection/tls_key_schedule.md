```text
┌──────────────────────────────────────────────┐
│ hotplace protocol study                      │
│ Source base : RFC 5246 / RFC 8446            │
│ Documented with GPT-6                        │
│ — TLS 1.2 and TLS 1.3 key derivation         │
└──────────────────────────────────────────────┘
```

# TLS key schedule
### 1. TLS 1.2 vs TLS 1.3

- TLS 1.2:
  - Included IV Derivation (Client/Server Write IVs) alongside MAC and Encryption Keys within the Key Block.
  - Clarified that TLS 1.2 PRF relies on HMAC (MD5 + SHA-1 or SHA-256) depending on the cipher suite.
- TLS 1.3:
  - Complete HKDF Derivation Path: Added explicit derivation stages for Derived Secrets, Resumption Master Secret, and Exporter Master Secret.
  - Transcript Hash Integration: Emphasized that each stage uses HKDF-Expand-Label with the running Handshake Transcript Hash as context.
  - Key & IV Generation: Explicitly illustrated how actual key and iv pairs are derived from each Traffic Secret using HKDF-Expand-Label.

### 2. TLS Key Schedule

1. TLS 1.2 Key Derivation Flow

```
Client/Server Hello Randoms
          │
          ▼
   Pre-Master Secret ──────> [ PRF (HMAC-SHA256/384) ] ──────> Master Secret (48 Bytes)
                                       │
                                       ▼
                       [ PRF (Master Secret + "key expansion" + Randoms) ]
                                       │
                                       ▼
                                   Key Block
  ┌───────────────┬───────────────┬───────────────┬───────────────┬───────────────┬───────────────┐
  ▼               ▼               ▼               ▼               ▼               ▼
Client MAC      Server MAC     Client Enc      Server Enc      Client Write    Server Write
  Key             Key             Key             Key              IV              IV
```

- Pre-Master Secret to Master Secret: Generated via RSA key exchange or Ephemeral Diffie-Hellman (DHE/ECDHE). Derived using PRF with "master secret" label and Client/Server Randoms.
- Key Block Generation: A single contiguous Key Block is generated via PRF with "key expansion" label and sliced sequentially into 6 distinct parameters (MAC keys, Encryption keys, and Write IVs).

2. TLS 1.3 HKDF Key Schedule Flow

```
0 (Salt)
 │
 ▼
[ HKDF-Extract ] <── PSK (or 0s if unauthenticated)
 │
 ▼
Early Secret ───┬───> [ HKDF-Expand-Label ] ───> Client Early Traffic Secret ───> early key / iv
 │              └───> [ HKDF-Expand-Label ] ───> Early Exporter Master Secret
 ▼
[ Derive-Secret("derived", "") ]
 │
 ▼
[ HKDF-Extract ] <── ECDHE / DHE Shared Secret
 │
 ▼
Handshake Secret ───┬───> [ HKDF-Expand-Label ] ───> Client Handshake Traffic Secret ───> c_hs_key / iv
 │                  └───> [ HKDF-Expand-Label ] ───> Server Handshake Traffic Secret ───> s_hs_key / iv
 ▼
[ Derive-Secret("derived", "") ]
 │
 ▼
[ HKDF-Extract ] <── 0
 │
 ▼
Master Secret ───┬───> [ HKDF-Expand-Label ] ───> Client App Traffic Secret 0 ───> c_app_key / iv
                 ├───> [ HKDF-Expand-Label ] ───> Server App Traffic Secret 0 ───> s_app_key / iv
                 ├───> [ HKDF-Expand-Label ] ───> Exporter Master Secret
                 └───> [ HKDF-Expand-Label ] ───> Resumption Master Secret
```

### TLS 1.3 PSK resumption and ticket-derived PSKs

The TLS 1.3 PSK path begins at the Early Secret, but a resumption PSK is derived from the previous connection's Resumption Master Secret and the NewSessionTicket nonce. The ticket cache therefore stores a derived PSK plus the metadata needed to decide whether it can be offered; a fresh resumed connection does not copy the previous connection's traffic secrets or transcript.

```text
previous completed handshake
          |
          v
Resumption Master Secret
          |
          | HKDF-Expand-Label("resumption", ticket_nonce)
          v
ticket PSK + identity + suite/hash + lifetime + SNI/ALPN scope
          |
          v
new connection: HKDF-Extract(0, PSK)
          |
          v
Early Secret
   ├─ binder key -> Finished key -> PSK binder over truncated ClientHello
   ├─ client early traffic secret -> 0-RTT key/IV (if ticket permits)
   └─ Derive-Secret("derived") -> mix (EC)DHE when psk_dhe_ke is selected
                                  |
                                  v
                            Handshake Secret
                                  |
                                  v
                       normal TLS 1.3 key schedule
```

The binder is a proof of possession of the selected PSK over the truncated ClientHello transcript. The credential origin selects the binder label: an application-provisioned external PSK uses `ext binder`, while a ticket-backed resumption PSK uses `res binder`. A ticket's cipher-suite hash and the selected/HRR-fixed suite hash constrain which binder can be verified; the hash is credential metadata and must not be inferred from a not-yet-negotiated connection suite. A valid binder alone does not make a ticket eligible for early data: the server must also select identity zero and the ticket must carry a nonzero early-data allowance.

### TLS 1.3 KeyUpdate advances one traffic-secret generation

KeyUpdate does not re-enter the main key schedule. For the direction being updated, the current application traffic secret is expanded with the traffic upd label; the result becomes the next generation's traffic secret, from which that direction's key and IV are derived.

```text
client application traffic secret N  -- traffic upd --> secret N+1
        |                                               |
        v                                               v
client key / IV N                              client key / IV N+1

server application traffic secret N  -- traffic upd --> secret N+1
        |                                               |
        v                                               v
server key / IV N                              server key / IV N+1
```

The two rows advance independently. A received KeyUpdate advances the corresponding read direction; a requested response sends a non-requesting KeyUpdate and advances the local write direction. The current implementation uses this handshake-message path for TLS 1.3 stream sessions only; DTLS 1.3 and QUIC have different epoch/packet-key update procedures. See the protection README for the exact derive/activate functions and record-number/key-usage reset behavior.

### 3. Key Differences Summary

| Feature | TLS 1.2 | TLS 1.3 |
| -- | -- | -- |
| Derivation Mechanism | Custom PRF (HMAC-based) | Standardized HKDF (RFC 5869) |
| Key Generation Strategy | Monolithic Key Block sliced for all keys | Stage-based Secret Chain (Early $\rightarrow$ Handshake $\rightarrow$ Application) |
| Handshake Transcript Context | Not directly mixed into Master Secret | Every derived secret explicitly binds the current Transcript Hash |
| Key Update Support | No KeyUpdate message; renegotiation is a separate handshake, otherwise establish a new connection | Native post-handshake key updates via HKDF-Expand-Label |
| IV Handling | Fixed IVs or explicit per-record IVs derived from Key Block | Implicit static IV derived per secret; XOR-masked with sequence numbers |

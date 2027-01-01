# history

* topic
  * [study] ITU-T X.690 ISO/IEC 8825-1 ASN.1 encoding rules: Specification of Basic Encoding Rules (BER), Canonical Encoding Rules (CER) and Distinguished Encoding Rules (DER)
  * [study] QUIC (RFC 9001, 9369)
  * [study] TLS (RFC 4346, 5246, 8446, 8448)
  * [study] HTTP/2 (RFC 7541, 7540, 9113)
  * [study] CBOR/COSE (RFC 7049, 8949, 8152)

* understanding
  * Revision 1126-
    * RFC MUST / MUST NOT requirements
    * GPT has been involved in development since revision 1128.
  * Revision 1086-
    * ASN.1 loader
  * Revision 1031-1084 (Tag 1.139, Revision 1084)
    * ASN.1 runtime
  * Revision 927-933 (Tag 1.92, Revision 957)
    * MSVC environment (beta status) - application verifier (basics)
  * Revision 910-926
    * MSVC environment (alpha status) - build and run
  * Revision 876-904 (Tag 1.71, Revision 904)
    * ML-KEM Post-Quantum Key Agreement for TLS 1.3
  * Revision 777-804
    * server - TLS, HTTP/1.1, HTTP/2
  * Revision 682-776
    * client - TLS, DTLS
  * Revision 673-680 (Tag 0.97, Revision.684)
    * RFC 8448 Example Handshake Traces for TLS 1.3
  * Revision 650-672
    * understanding TLS/DTLS
      * https://tls13.xargs.org/
      * https://tls12.xargs.org/
      * https://dtls.xargs.org/
  * Revision 501-523 (Tag 0.56, Revision.528)
    * server - HTTP/2 (libssl)
  * Revision 221-442
    * COSE
  * Revision 144-220
    * CBOR

* details
  * Revision 1167
  * Revision 1165
    * TLS certificate authentication and negotiation hardening across TLS 1.2/1.3, including certificate-chain construction, signature-policy enforcement, client authentication and request-scoped Post-Handshake Authentication.
    * HTTP authentication and OAuth lifecycle validation covering Authorization field multiplicity, Digest and Bearer validation, PKCE, token refresh/revocation, scope authorization, and client/token cleanup.
    * Strengthened protocol regression coverage for HPACK/Huffman decoding, TLS/DTLS version and key-strength boundaries, ALPN isolation, and DTLS 1.3 compatibility-CCS serialization.
  * Revision 1164
    * Tightened TLS/DTLS certificate selection against peer signature algorithms and enforced minimum RSA/ECDH strength.
    * Validated ClientHello legacy-version fields independently of record-layer versions, with negotiation-boundary regression coverage.
  * Revision 1163
    * Corrected OpenSSL key ownership and reference accounting across insertion, copying, generation, and PEM/DER loading.
    * Added status-returning random-generation APIs with defined output behavior on failure.
  * Revision 1162
    * Made TLS 1.3 Post-Handshake Authentication identity selection specific to each CertificateRequest, including request-context binding and signature-policy fallback.
    * Clarified certificate-chain signature filtering and separated root issuer, server credential, and ASN.1 DER fixtures.
  * Revision 1161
    * Clarified HTTP/2 HPACK as connection-scoped directional state shared across streams; strengthened Session Wire-to-Adapter ordering and asynchronous Send lifetime handling.
    * Hardened streaming size/finalization contracts, malformed Huffman/Base128 handling, send-queue interfaces, and Linux time portability.
  * Revision 1157
    * Hardened Windows IOCP shutdown so late-starting Producers can drain submitted completions while new I/O admission remains closed.
    * Prevented shutdown completion when pending I/O has no active Producer, preserving the context instead of abandoning operations.
  * Revision 1149
    * Reorganized documentation into source-tree references, concept-driven study materials, and cross-cutting architecture reviews.
    * Clarified the scope of each view: implementation details, learning progression, and architectural relationships.
  * Revision 1148
    * Grouped timing-related test cases by scope and clarified their execution boundaries.
    * Updated build revision metadata for the corresponding source release.
  * Revision 1147
    * Reduced unnecessary delays during TLS connection shutdown.
    * Refined shutdown timing to avoid redundant waiting during connection closure.
  * Revision 1145
    * Added TLS 1.3 external PSK support backed by a credential store.
    * Bound PSK binders to each ticket's hash and added OpenSSL interoperability coverage.
  * Revision 1143
    * Validated TLS 1.2 ServerHello extensions against the extensions offered by the client.
    * Ensured fatal alerts are flushed through the record path before connection termination.
  * Revision 1141
    * Added TLS 1.2 certificate/key selection based on the peer's signature_algorithms offer.
    * Applied signature-policy handling to Post-Handshake Authentication as well as initial authentication.
  * Revision 1140
    * Added TLS 1.3 KeyUpdate processing and application traffic-secret/key rotation.
    * Covered transitions between successive application traffic-key generations.
  * Revision 1139
    * Strengthened HelloRetryRequest and ClientHello2 validation across the second ClientHello.
    * Checked cipher-suite consistency and key-share selection against the original negotiation state.
  * Revision 1138
    * Corrected lifetime handling for the trial TLS server handshake callback.
    * Kept callback-owned state valid across asynchronous handshake processing and completion.
  * Revision 1137
    * Integrated TLS 1.3 Post-Handshake Authentication with ticket-backed PSK handshakes.
    * Extended post-handshake state handling to support authentication and resumption flows together.
  * Revision 1136
    * Added TLS 1.2 client/server renegotiation flow handling.
    * Protected record processing against sequence-number exhaustion on long-lived connections.
  * Revision 1135
    * Implemented TLS 1.2 secure renegotiation policy in accordance with RFC 5746.
    * Added resumption-session reuse handling alongside renegotiation.
  * Revision 1134
    * Added TLS 1.2 SessionTicket-based session resumption in accordance with RFC 5077.
    * Covered restoration of session state for subsequent handshakes.
  * Revision 1133
    * Hardened TLS 1.3 PSK ticket-expiry handling and buffered 0-RTT data lifecycle.
    * Ensured expired tickets and early data are handled within the applicable resumption state.
  * Revision 1132
    * Added TLS 1.3 PSK resumption with per-ticket binder hashing and identity/binder consistency checks.
    * Validated selected identity, key-exchange modes, key shares, HRR transcript handling, and cipher-suite hash compatibility.
    * Bounded accepted/rejected 0-RTT ciphertext by byte and record counts; covered expiry, buffering, discard, and overflow.
  * Revision 1124
    * Extended ASN.1 parameterized-type reconstruction to propagate parser state through the parse tree and visitor.
    * Used parameter symbols for definitions and parser state to assemble concrete type/value arguments at instantiation sites.
  * Revision 1123
    * Added the definition-side foundation for ASN.1 parameterized types.
    * Parameterized definitions were represented; instantiation was not yet implemented.
  * Revision 1122
    * Removed the future-promise dependency from `t_value`.
    * Recorded sanitizer, Valgrind Memcheck/Helgrind/DRD, and Application Verifier coverage.
  * Revision 1120
    * Added ASN.1 parameterized-type specialization and instantiation for type and value parameters.
    * Validated instantiated values against parameter-dependent constraints.
  * Revision 1118
    * Strengthened `asn1_object::validate` with built-in type value checks.
    * Added `asn1_object::validate_type` and corrected ENUMERATED constraint validation.
  * Revision 1116
    * Unified file-version metadata for MinGW64 and MSVC binaries.
    * Moved version values into the shared `version.txt` source.
  * Revision 1114
    * Verified shared-library builds across MinGW64, MSVC, Ubuntu 20, Rocky Linux 8, and CentOS 7.
    * Corrected Linux shared-library RTTI symbol exports through the version script.
  * Revision 1113
    * Fixed an MSVC Concurrency compilation error in the Windows type definitions.
    * Restored compiler compatibility for the affected Windows build configuration.
  * Revision 1111
    * Added source-tree documentation covering project structure and major implementation areas.
    * Consolidated module-level references to improve source navigation.
  * Revision 1105
    * Restored Authenticode certificate revocation checking and corrected COSE partial-IV handling.
    * Added process-management and OID-dictionary support.
  * Revision 1104
    * Prototyped ASN.1 parameterized-type definition and value handling.
    * Refined the value/future pattern, renamed the ASN.1 runtime context to modules, and advanced the binary parsing-table format.
  * Revision 1103
    * Corrected ASN.1 publisher handling for TypeAssignment.
    * Improved conversion from parsed assignments into semantic ASN.1 objects.
  * Revision 1102
    * Renamed ASN.1 runtime and runtime-context types to module and module-context types.
    * Expanded lexical/grammar support for parameterized assignments, types, and values; updated the binary parsing-table format.
  * Revision 1100
    * Renamed `asn1_resource` to `asn1_advisor`.
    * Clarified the component's role in ASN.1 semantic assistance and lookup.
  * Revision 1099
    * Added ASN.1 EXPORTS and IMPORTS handling.
    * Implemented module linkage updates and symbol resolvability checks.
  * Revision 1098
    * Corrected datetime acquisition, time-difference calculation, and system clock access.
    * Aligned testcase time representation with the corrected time APIs.
  * Revision 1097
    * Added the initial ASN.1 loader foundation.
    * Introduced the first binary parsing-table format for loader grammar data.
  * Revision 1096
    * Added graph-structured stack support to the parser.
    * Corrected parse-tree construction for the GLR parsing path.
  * Revision 1094
    * Added a binary parsing-table layout for Productions, ACTION, GOTO, and terminal data.
    * Implemented dedicated table read, write, and import operations.
  * Revision 1093
    * Added CFG support for ASN.1 extension markers in versions 1 and 2.
    * Extended grammar handling for extensible ASN.1 constructs.
  * Revision 1091
    * Added CFG support for ASN.1 information object classes.
    * Expanded grammar coverage for object-class declarations and related notation.
  * Revision 1090
    * Added the GLR parser and initial CFG support for ASN.1 parameterized notation.
    * Introduced parameterized-token lexical handling for the grammar.
  * Revision 1089
    * Added context-aware parser switching.
    * Extended `travel_ranges` with level- and edge-triggered traversal modes.
  * Revision 1088
    * Added CFG support for ASN.1 modules.
    * Established grammar handling for module-level declarations and structure.
  * Revision 1087
    * Added block reduction to the Aho-Corasick reducer.
    * Added import support to the LALR(1) parser.
  * Revision 1086
    * Introduced an initial ASN.1 loader/compiler design.
    * Recorded the first implementation sketch connecting ASN.1 grammar and semantic processing.
  * Revision 1083
    * Added ASN.1 semantic-object publication from parse trees, including string-range constraints.
    * Extended string-set range operations, graph topological sorting, and ASN.1 module resolution.
  * Revision 1082
    * Extended ASN.1 semantic publication with exclusive string-range boundaries.
    * Added parsing and representation for bounded string ranges.
  * Revision 1081
    * Added ASN.1 constraint publication from parse trees.
    * Connected parsed constraint expressions to semantic ASN.1 objects.
  * Revision 1079
    * Verified compiler compatibility with GCC 4.8.5.
    * Addressed compatibility issues affecting the older toolchain.
  * Revision 1078
    * Added ASN.1 semantic publication for CHOICE, DEFAULT, and OPTIONAL.
    * Converted parsed constructs into their corresponding semantic object forms.
  * Revision 1077
    * Added ASN.1 semantic publication for Named Number Lists, Named Bit Lists, and ENUMERATED.
    * Extended parse-tree conversion for named and enumerated values.
  * Revision 1076
    * Rolled back the `t_range_set` change.
    * Corrected testcase result handling.
  * Revision 1074
    * Added the first working step of ASN.1 semantic-object publication from parse trees.
    * Established the initial path from syntax recognition to semantic representation.
  * Revision 1072
    * Corrected Aho-Corasick wildcard search and trie scan/lookup behavior.
    * Optimized lexical analysis and applied user-defined types in the ASN.1 parser.
  * Revision 1070
    * Added parse-tree visitor support and built-in memory/pool utilities.
    * Extended multiline Base64 and radix-64 handling, with a scan-path correction.
  * Revision 1069
    * Added parse-tree representation as the foundation for syntax-to-semantic processing.
    * Established the tree structure consumed by subsequent visitors and publishers.
  * Revision 1067
    * Corrected sign-extension overflow in the `valist` implementation.
    * Added ASN.1 PATTERN testcase coverage.
  * Revision 1064
    * Added the LALR(1) parser.
    * Introduced CFG support for ASN.1 notation as the basis for grammar-driven parsing.
  * Revision 1059
    * Added testcase coverage for Aho-Corasick token grouping and sub-pattern reduction.
    * Verified repeat-rule processing across grouped pattern matches.
  * Revision 1056-1058
    * Added strongly typed ASN.1 decoding on top of the weakly typed decoding path.
    * Recorded sanitizer validation for the decoding changes.
  * Revision 1045-1055
    * Added weakly typed ASN.1 decoding.
    * Established the decoded-value representation preceding strongly typed binding.
  * Revision 1044
    * Added ASN.1 constraints for FROM, SEQUENCE OF, SET OF, ENUMERATED, OCTET STRING, and BIT STRING.
    * Expanded validation across collection and primitive string/bit-string forms.
  * Revision 1043
    * Recorded Application Verifier and sanitizer validation.
    * Added runtime diagnostics for memory and execution behavior.
  * Revision 1042
    * Added ASN.1 constraint operators UNION, INTERSECT, EXCEPT, and ALL EXCEPT.
    * Added single-value, size, and range constraints.
  * Revision 1040
    * Added runtime context to ASN.1 constraint evaluation.
    * Enabled validation to use the context associated with the value being checked.
  * Revision 1039
    * Improved `range_set` behavior.
    * Refined range operations used by parser and constraint-processing components.
  * Revision 1037
    * Added the ASN.1 constraint-processing foundation.
    * Established representation and evaluation of constraint expressions.
  * Revision 1036
    * Added ASN.1 BIT STRING handling.
    * Extended decoding and value representation for bit-string data.
  * Revision 1035
    * Added ASN.1 DEFAULT, ENUMERATED, and ANY handling.
    * Expanded semantic support for defaults, enumerated values, and open types.
  * Revision 1034
    * Added ASN.1 SEQUENCE, SEQUENCE OF, SET, SET OF, and CHOICE support.
    * Added value binding for the corresponding constructed types.
  * Revision 1033
    * Recorded sanitizer validation for the ASN.1 implementation.
    * Used runtime instrumentation to check memory-safety behavior.
  * Revision 1032
    * Added ASN.1 length aggregation and IMPLICIT/EXPLICIT tagging support.
    * Corrected constructed-bit propagation through nested encodings.
  * Revision 1031
    * Added ASN.1 built-in and referenced type handling.
    * Established type resolution between primitive definitions and references.
  * Revision 1024
    * Integrated HTTP Huffman coding with `encoder_stream` and `decoder_stream`.
    * Connected streaming interfaces to the shared Huffman implementation.
  * Revision 1023
    * Improved `error_traits`.
    * Refined common error classification and handling behavior.
  * Revision 1020
    * Added `crypto_keygen` for cryptographic key generation.
    * Consolidated key-generation entry points for supported key types.
  * Revision 1015
    * Corrected DTLS 1.2 testcase handling for shuffled UDP traffic.
    * Improved coverage of datagram reordering during handshake processing.
  * Revision 1014
    * Verified builds with Ubuntu 20 and MSVC.
    * Recorded cross-platform compiler and environment coverage.
  * Revision 1012
    * Refactored `return_t` and Huffman coding interfaces.
    * Verified the updated implementation with MINGW64.
  * Revision 1010
    * Corrected a GCC 4.8.5 compatibility error involving defaulted `noexcept` members.
    * Restored compilation on the older GCC toolchain.
  * Revision 1006
    * Refactored `variant`, `basic_stream`, `ansi_string`, and `wide_string`.
    * Consolidated foundational value and stream abstractions.
  * Revision 1004
    * Refactored Base16 and Base64 encoding/decoding.
    * Improved consistency across common radix-encoding interfaces.
  * Revision 999
    * Added exploratory TLS 1.3 integration for SLH-DSA certificate authentication.
    * Tracked the then-current SLH-DSA TLS specification work.
  * Revision 998
    * Verified ML-DSA integration for JOSE and COSE.
    * Added coverage for post-quantum signatures in both object-security formats.
  * Revision 994
    * Corrected floating-point and big-number handling and updated self-signed certificate fixtures.
    * Rolled back the concurrent TLS, HTTP/2, and QUIC changes to restore a stable baseline.
  * Revision 979
    * Verified `sprintf` format-string behavior.
    * Added coverage for supported formatting syntax and edge cases.
  * Revision 969-971
    * Reviewed and corrected GCC compiler warnings across the affected source.
    * Improved warning cleanliness for supported GCC builds.
  * Revision 966
    * Corrected an MSVC compiler warning.
    * Improved compatibility with the Microsoft toolchain.
  * Revision 958 (Tag 1.93)
    * Corrected floating-point decoding in `cbor_reader`.
    * Released the change under Tag 1.93.
  * Revision 953
    * Verified TLS 1.3 certificate authentication with ML-DSA.
    * Added coverage for a post-quantum signature certificate in the TLS handshake.
  * Revision 946
    * Verified compatibility with OpenSSL 1.1.1.
    * Preserved support for the older OpenSSL platform.
  * Revision 938
    * Verified compatibility with OpenSSL 4.0.
    * Checked crypto integration against the newer OpenSSL API/runtime.
  * Revision 933
    * Recorded Valgrind, Application Verifier, and sanitizer validation.
    * Added runtime-diagnostic coverage for memory and execution behavior.
  * Revision 926
    * Verified the CBOR/COSE refactoring.
    * Checked the revised encoding and object-security integration.
  * Revision 907
    * Recorded Valgrind validation.
    * Used memory diagnostics to check the affected implementation.
  * Revision 905
    * Added DTLS support with built-in datagram reordering.
    * Integrated reorder handling into DTLS record and handshake processing.
  * Revision 902
    * Corrected TLS 1.3 hybrid groups SecP256r1MLKEM768 and SecP384r1MLKEM1024.
    * Improved key exchange for combined elliptic-curve and ML-KEM groups.
  * Revision 901
    * Verified TLS 1.3 X25519MLKEM768 key exchange.
    * Added coverage for the hybrid X25519 and ML-KEM group.
  * Revision 898
    * Verified TLS key-exchange group handling.
    * Expanded coverage for supported group negotiation.
  * Revision 890
    * Verified TLS 1.3 ML-KEM-512, ML-KEM-768, and ML-KEM-1024.
    * Added coverage for supported post-quantum key-encapsulation groups.
  * Revision 889
    * Verified post-quantum KEM integration with OpenSSL 3.5.
    * Checked provider-backed KEM operations through the crypto abstraction.
  * Revision 884
    * Verified DSA integration through the Open Quantum Safe provider.
    * Added provider-backed signature test coverage.
  * Revision 883
    * Verified KEM integration through the Open Quantum Safe provider.
    * Added provider-backed key-encapsulation test coverage.
  * Revision 839
    * Verified DTLS record processing.
    * Added coverage for datagram record handling and parsing.
  * Revision 836
    * Verified the DTLS 1.2 server on Linux.
    * Recorded the epoll-based server execution path.
  * Revision 835
    * Verified the DTLS 1.2 server on MINGW64.
    * Recorded the Windows-compatible server execution path.
  * Revision 834
    * Addressed an MSYS2/GCC 15 library assertion involving vector subscript validation.
    * Tracked the upstream libstdc++ issue affecting the updated toolchain.
  * Revision 833
    * Verified shared-library builds and compatibility with GCC versions older than 4.9.
    * Checked dynamic-library packaging and legacy compiler support.
  * Revision 831
    * Recorded Valgrind validation.
    * Used memory diagnostics to check the affected source.
  * Revision 826
    * Verified DTLS 1.2 AES-GCM and ChaCha20-Poly1305 cipher suites.
    * Added coverage for supported AEAD record-protection modes.
  * Revision 825
    * Verified TLS 1.2 ChaCha20-Poly1305 cipher-suite handling.
    * Added coverage for stream-oriented AEAD record protection.
  * Revision 824
    * Corrected QPACK behavior.
    * Improved HTTP/3 header-compression handling.
  * Revision 823
    * Verified QPACK against RFC 9204.
    * Added protocol conformance coverage for HTTP/3 header compression.
  * Revision 804
    * Verified HTTP/2 interoperability with curl on MINGW64 and Linux.
    * Checked server behavior against an independent client implementation.
  * Revision 803
    * Verified HTTP/1.1 interoperability with curl.
    * Checked request/response behavior against an independent client.
  * Revision 799
    * Verified the HTTP/1.1 server on Linux.
    * Recorded the Linux server integration path.
  * Revision 795
    * Verified the HTTP/2 server on MINGW64.
    * Recorded the Windows-compatible HTTP/2 server integration path.
  * Revision 794
    * Verified the HTTP/1.1 server on MINGW64.
    * Recorded the Windows-compatible HTTP/1.1 server integration path.
  * Revision 789
    * Corrected TLS key_share handling.
    * Improved key-exchange extension processing during handshake negotiation.
  * Revision 788
    * Verified TLS 1.2 GCM cipher suites.
    * Added coverage for AES-GCM record protection in TLS 1.2.
  * Revision 785
    * Recorded the corresponding protocol implementation checkpoint.
    * No additional feature detail was listed for this revision.
  * Revision 784
    * Verified the CCM_8 cipher suite.
    * Recorded the lack of a matching s_server/s_client test vector for external comparison.
  * Revision 783
    * Corrected AEAD_AES_128_CCM and AEAD_AES_256_CCM handling.
    * Improved CCM record protection for the applicable protocol paths.
  * Revision 781
    * Verified DTLS fragmentation.
    * Added coverage for handshake messages split across datagram records.
  * Revision 779
    * Corrected TLS 1.2 ServerKeyExchange handling and ECDSA signature DER encoding.
    * Verified Extended Master Secret and CBC cipher-suite processing.
  * Revision 778
    * Verified TLS server certificate handling.
    * Added coverage for certificate loading and use in server handshakes.
  * Revision 777
    * Verified server-socket handling and network-server integration.
    * Checked the listener-to-session path used by the server.
  * Revision 770
    * Recorded Valgrind validation and applied OpenSSL 3.5.0 LTS integration.
    * Checked memory behavior after the crypto-library update.
  * Revision 766
    * Verified the DTLS-over-UDP client.
    * Added coverage for client-side datagram transport and handshake behavior.
  * Revision 764
    * Corrected DTLS reconstruction data, including record epoch/sequence and handshake message sequence.
    * Improved reassembly ordering across fragmented and reordered datagrams.
  * Revision 762
    * Verified DTLS reconstruction data, including record epoch/sequence and handshake message sequence.
    * Added coverage for reconstructing handshake messages from datagram records.
  * Revision 760
    * Verified TLS 1.2 Finished processing.
    * Added coverage for handshake transcript authentication and completion.
  * Revision 752
    * Verified Encrypt-Then-MAC handling.
    * Added coverage for the TLS record-protection mode defined by the extension.
  * Revision 740
    * Corrected TLS 1.2 protocol handling.
    * Improved the TLS 1.2 handshake and record path covered at this revision.
  * Revision 731
    * Recorded Valgrind validation for TCP, TLS, UDP, and DTLS server samples.
    * Checked memory behavior across supported server transport paths.
  * Revision 729
    * Added a simple TLS-over-TCP client.
    * Demonstrated the client/server path with `test/netclient` and `test/tlsserver`.
  * Revision 716
    * Verified QUIC Version 2 against RFC 9369.
    * Added coverage for version-specific transport and handshake behavior.
  * Revision 715
    * Recorded Valgrind validation for the QUIC-related implementation.
    * Used memory diagnostics to check the affected transport path.
  * Revision 714
    * Verified interoperability with the quic.xargs.org reference exercise.
    * Added an external end-to-end check of the QUIC handshake and data path.
  * Revision 702
    * Verified DSA key and signature handling.
    * Added coverage for supported DSA cryptographic operations.
  * Revision 684 (Tag 0.97)
    * Released the corresponding source checkpoint as Tag 0.97.
    * No additional feature detail was listed for this revision.
  * Revision 679
    * Verified TLS 1.3 client authentication using RFC 8448 section 6.
    * Verified TLS 1.3 compatibility mode using RFC 8448 section 7.
  * Revision 677
    * Verified the TLS 1.3 HelloRetryRequest flow using RFC 8448 section 5.
    * Added coverage for retry negotiation and the second ClientHello.
  * Revision 675
    * Verified the TLS 1.3 resumed 0-RTT handshake using RFC 8448 section 4.
    * Added coverage for PSK resumption and early-data negotiation.
  * Revision 671
    * Verified DTLS handshake behavior against the dtls.xargs.org reference exercise.
    * Added an external protocol walkthrough for datagram TLS.
  * Revision 669
    * Added study coverage for SSLKEYLOGFILE.
    * Documented the key-log mechanism used to inspect TLS traffic in debugging tools.
  * Revision 667
    * Verified TLS 1.2 behavior against the tls12.xargs.org reference exercise.
    * Added an external walkthrough of the TLS 1.2 handshake.
  * Revision 663
    * Verified the TLS 1.3 simple 1-RTT handshake using RFC 8448 section 3.
    * Added a reference transcript for the baseline full handshake.
  * Revision 660
    * Verified TLS 1.3 behavior against the tls13.xargs.org reference exercise.
    * Added an external walkthrough of the TLS 1.3 handshake.
  * Revision 658
    * Verified TLS 1.3 CertificateVerify and Finished processing.
    * Added coverage for handshake signature verification and transcript authentication.
  * Revision 657
    * Added FFDHE 2048, 3072, 4096, 6144, and 8192 groups.
    * Expanded finite-field Diffie-Hellman group support for TLS key exchange.
  * Revision 656
    * Verified RSA-PSS key handling.
    * Added coverage for the RSA-PSS signature scheme and key representation.
  * Revision 654
    * Verified automatic indentation in stream output.
    * Added coverage for formatted stream-writing behavior.
  * Revision 647
    * Verified QUIC Initial and Retry processing against RFC 9001.
    * Added study coverage for TLS 1.3 (RFC 8446), the security foundation for QUIC.
  * Revision 646
    * Verified QUIC Client Initial and Server Initial packet processing against RFC 9001.
    * Added coverage for Initial packet protection and handshake startup.
  * Revision 644
    * Added configurable logging levels.
    * Enabled callers to control diagnostic verbosity through the logging interface.
  * Revision 634, 635
    * Verified HPACK and QPACK behavior.
    * Added coverage for HTTP/2 and HTTP/3 header-compression components.
  * Revision 629, 630
    * Added study coverage for HTTP/2 Server Push.
    * Documented the frame and stream behavior of server-initiated push.
  * Revision 627, 628
    * Added study coverage for the HTTP/2 ALTSVC frame.
    * Documented alternative-service advertisement and its protocol role.
  * Revision 626
    * Verified QPACK against RFC 9204.
    * Added coverage for HTTP/3 header compression and dynamic-table behavior.
  * Revision 625
    * Verified the QPACK RFC 9204 Appendix B examples.
    * Updated Required Insert Count handling to match protocol reconstruction rules.
  * Revision 624
    * Corrected QPACK duplicate handling.
    * Improved dynamic-table insertion and reference behavior for duplicate entries.
  * Revision 623
    * Verified HPACK dynamic-table eviction.
    * Added coverage for capacity changes and entry removal.
  * Revision 622
    * Updated HPACK/QPACK eviction behavior.
    * Improved dynamic-table capacity and eviction handling across both formats.
  * Revision 621
    * Corrected HPACK integer encoding when an index exceeds 255.
    * Updated the parameter type and encoding path to preserve larger index values.
  * Revision 620
    * Improved matching and selection performance in `hpack_dynamic_table`.
    * Reduced lookup overhead in dynamic-table operations.
  * Revision 617
    * Added DTLS support to `network_server` on epoll and IOCP.
    * Verified the DTLS server path on Linux/epoll.
  * Revision 615
    * Changed TLS I/O processing to support non-blocking operation.
    * Improved integration with asynchronous network transport.
  * Revision 614
    * Verified the DTLS server on Windows IOCP.
    * Added coverage for the Windows datagram server path.
  * Revision 613
    * Added TCP, TLS, UDP, and DTLS client support in `test/netclient`.
    * Consolidated client-side transport testing in one sample.
  * Revision 607
    * Corrected `sprintf` handling.
    * Improved formatted-output behavior for the affected format cases.
  * Revision 601
    * Added UDP support to `network_server` on epoll and IOCP.
    * Verified the `udpserver2` sample on both backend architectures.
  * Revision 600
    * Updated UDP server integration with `network_server` on Linux/epoll.
    * Improved the Linux event-driven datagram server path.
  * Revision 598
    * Updated UDP server integration with `network_server` on Windows IOCP.
    * Improved the Windows completion-driven datagram server path.
  * Revision 584
    * Corrected Authenticode verification, including an empty-range comparison that could overflow the stack.
    * Normalized digest-algorithm name handling to accept lowercase input.
  * Revision 578
    * Added the Aho-Corasick algorithm with single-character and wildcard matching.
    * Verified wildcard matching for arbitrary-length spans.
  * Revision 573
    * Verified single-character wildcard matching in the Aho-Corasick implementation.
    * Added focused coverage for wildcard transitions and match results.
  * Revision 553
    * Added the Ukkonen suffix-tree construction algorithm.
    * Established online suffix-tree construction for string indexing.
  * Revision 551
    * Added suffix-tree data structures and operations.
    * Established the tree representation used by subsequent string-search features.
  * Revision 550
    * Added trie data structures and lookup operations.
    * Established prefix-oriented string indexing for later search components.
  * Revision 548
    * Added the Aho-Corasick multi-pattern string-search algorithm.
    * Established shared-prefix matching across a set of search patterns.
  * Revision 541
    * Added shortest-path calculation using Dijkstra's algorithm.
    * Introduced weighted-graph path search support.
  * Revision 536
    * Added parser infrastructure and the Knuth-Morris-Pratt string-search algorithm.
    * Established reusable parsing and linear-time pattern-matching components.
  * Revision 528 (Tag 0.56)
    * Released the corresponding source checkpoint as Tag 0.56.
    * No additional feature detail was listed for this revision.
  * Revision 524
    * Added the logging component.
    * Established reusable diagnostic output and message-level handling.
  * Revision 523
    * Added HTTP/2 support based on RFC 7541 and RFC 9113.
    * Introduced protocol and HPACK integration for HTTP/2.
  * Revision 506
    * Added HPACK support based on RFC 7541.
    * Implemented header-compression primitives for HTTP/2.
  * Revision 505
    * Added Huffman coding support.
    * Introduced the shared coding primitive later used by HTTP header compression.
  * Revision 486
    * Added OAuth 2.0 support based on RFC 6749.
    * Introduced authorization and token-related protocol structures.
  * Revision 472
    * Added RS1 support.
    * Extended the available cryptographic signature/hash algorithm set.
  * Revision 455
    * Added HTTP Digest Access Authentication based on RFC 7616, including userhash.
    * Extended HTTP authentication beyond the Basic scheme.
  * Revision 454
    * Added HTTP Basic and Digest Access Authentication based on RFC 2617.
    * Introduced credential challenge and response handling for HTTP authentication.
  * Revision 442
    * Added COSE support for the listed signing, encryption, key, and algorithm specifications.
    * Verified the COSE implementation with Valgrind.
  * Revision 411
    * Added COSE support for the two-layer recipient information structure in RFC 8152 Appendix B.
    * Extended message processing for nested recipient arrangements.
  * Revision 392
    * Corrected terminal-delay behavior in the MINGW environment.
    * Removed unnecessary waiting from the Windows-compatible terminal path.
  * Revision 305
    * Added the B-163, K-163, and P-192 elliptic curves.
    * Expanded the supported elliptic-curve parameter set.
  * Revision 211
    * Added COSE examples in CBOR and diagnostic notation.
    * Provided encoded examples for inspecting COSE message structures.
  * Revision 108
    * Added Authenticode signature verification.
    * Introduced verification of Windows executable and package signatures.
  * Revision 107
    * Added CBOR support based on RFC 7049 and RFC 8949.
    * Introduced compact binary representation and encoding/decoding primitives.
  * Revision 106
    * Added ODBC support.
    * Introduced database connectivity through the ODBC interface.
  * Revision 38
    * Added HOTP and TOTP support based on RFC 4226 and RFC 6238.
    * Introduced counter-based and time-based one-time password generation and verification.

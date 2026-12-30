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
  * Revision 1164
  * Revision 1163
    *
  * Revision 1161
    *
  * Revision 1157
    * Windows IOCP shutdown now admits late-starting Producers to drain outstanding completions while rejecting new operations.
  * Revision 1149
    * Restructured project documentation into source-tree references, study materials, and architecture reviews.
  * Revision 1148
    * Refined timing-scope testcase grouping and updated build revision metadata.
  * Revision 1147
    * Reduce unnecessary delays during TLS connection shutdown
  * Revision 1145
    * TLS 1.3 external PSK (credential store, PSK-hash-specific binders, OpenSSL interoperability)
  * Revision 1143
    * TLS 1.2 ServerHello extension-offer validation and fatal-alert flushing
  * Revision 1141
    * TLS 1.2 signature_algorithms-aware certificate/key selection and PHA signature-policy handling
  * Revision 1140
    * TLS 1.3 KeyUpdate and application traffic-secret/key rotation
  * Revision 1139
    * HRR / ClientHello2 negotiation validation, including cipher-suite and key-share consistency
  * Revision 1138
    * Trial TLS server handshake callback lifetime fix
  * Revision 1137
    * TLS 1.3 Post-Handshake Authentication and ticket-backed PSK handshake integration
  * Revision 1136
    * TLS 1.2 client/server renegotiation flow and record-sequence exhaustion protection
  * Revision 1135
    * TLS 1.2 secure renegotiation policy (RFC 5746) and resumption-session reuse
  * Revision 1134
    * TLS 1.2 SessionTicket resumption (RFC 5077)
  * Revision 1133
    * TLS 1.3 PSK ticket-expiry handling and 0-RTT buffering lifecycle
  * Revision 1132
    * TLS 1.3 PSK resumption and early-data hardening
      * generate and verify each PSK binder with the hash associated with its offered ticket
      * validate PSK identity/binder pairing, selected_identity, offered key-exchange modes, key_share requirements, and selected-suite hash compatibility across HelloRetryRequest / ClientHello2
      * constrain 0-RTT acceptance to identity zero and the selected ticket's version, cipher suite, ALPN, and early-data allowance
      * bound pending and rejected early-data ciphertext independently by byte and TLS-record-count limits
      * add regression cases for ticket age/expiry, multiple identities, binder/HRR transcript handling, early-data acceptance/rejection, buffering, discard, and overflow
  * Revision 1124
    * ASN.1 parameterized type reconstruction
      * include state in parse_tree and parse_tree_visitor to paropagate state to child nodes
      * while definitions can be handled using "Parameter" symbols, instantiations are managed via state—rather than by constructing separate context information—to form the actual parameter list (values) within `SimpleTypeSpec` and `ValueElement`.
  * Revision 1123
    * ASN.1 parameterized type reconstruction (definition only, instantiation not implemented yet)
  * Revision 1122
    * [tested] sanitizer, valgrind(memcheck, hellgrind, drd), application verifier
    * removed future-promise from t_value
  * Revision 1120
    * ASN.1 parameterized type specialization and instantiation
      * specialize parameterized type templates with type and value parameters
      * validate instantiated values against parameter-dependent constraints
  * Revision 1118
    * strengthened `asn1_object::validate` built-in type value checks
      * [added] `asn1_object::validate_type` for basic ASN.1 type validation
      * [fixed] `asn1_constraints::do_validate` ENUMERATED validation
  * Revision 1116
    * [changed] unified file-version metadata for MinGW64/MSVC binaries; version values moved to `version.txt`
  * Revision 1114
    * [tested] shared build in MinGW64, MSVC, Ubuntu 20, Rocky Linux 8, and CentOS 7 (revisions 1112-1114)
    * [fixed] Linux shared-library RTTI symbol exports (sdk/version.script)
  * Revision 1113
    * [fixed] [MSVC Concurrency compile error](sdk/base/system/windows/types.hpp)
  * Revision 1111
    * source-tree documentation 1106-1111
  * Revision 1105
    * fixed
      * authenticode_verifier - restored the 'revocation check'
      * COSE partial iv
    * added process, oid_dictionary
  * Revision 1104
    * asn1_parameterized_type::define, asn1_parameter::value (prototyping)
    * t_value<T> - not exception-sensitive future-promise pattern
    * rename asn1_runtime_context to asn1_modules
    * binary parsing table revision 3
  * Revision 1103
    * [fixed] asn1_publisher - TypeAssignment
  * Revision 1102
    * renamed
      * asn1_runtime, asn1_runtime_context to asn1_module, asn1_module_context
    * added
      * lexical_analyzer - handle_squoted, handle_hexstring
    * changed
      * ASN.1 CFG - ParameterizedAssignment, ParameterizedType, ParameterizedValue
        * binary parsing table revision 2
    * dropped
      * lexical_analyzer - handle_asn1parameterized (due to the limitations of parameterized value handling)
    * variant as<T>()
  * Revision 1100
    * rename asn1_resource to asn1_advisor
  * Revision 1099
    * ASN.1 EXPORTS, IMPORTS
    * asn1_module update_linkage, is_resolvable, resolve
  * Revision 1098
    * [fixed] datetime, time_diff, system_gettime and test_case time representation
  * Revision 1097
    * ASN.1 Loader - baby step
      * binary parsing table revision 1
  * Revision 1096
    * graph-structured stack
    * [fixed] parse tree of GLR parser
  * Revision 1094
    * [parsing table binary file layout](sdk/io/parser/README.md)
      * read, write, and import dedicated table files containing Productions, ACTION, GOTO, and terminal data.
      * binary parsing table revision 0
  * Revision 1093
    * CFG for ASN.1 extension marker version 1 and 2
  * Revision 1091
    * CFG for ASN.1 information object class
  * Revision 1090
    * GLR parser
    * CFG for ASN.1 parameterized
    * lexical_analyzer - handle_asn1parameterized
  * Revision 1089
    * context-aware parser switching pattern
      * travel_ranges - enum class trigger_t {level, edge}
  * Revision 1088
    * CFG for ASN.1 module
  * Revision 1087
    * aho corasick reducer - block reduction
    * lalr1_parser - import
  * Revision 1086
    * [sketch] ASN.1 loader and compiler
  * Revision 1083
    * generates a semantic asn1_object\* using the parse tree (asn1_publisher)
      * string range ("a"..<"z", "a"<.."z", "a"<..<"z")
    * string_set - erase_range, intersect
    * graph - topological sort
    * asn1_module - resolve, is_resolvable
  * Revision 1082
    * generates a semantic asn1_object\* using the parse tree (asn1_publisher)
      * exclusive boundary (1..<256, 1<..256, 1<..<256)
      * string range ("a".."z)
  * Revision 1081
    * generates a semantic asn1_object\* using the parse tree (asn1_publisher) - Constraints
  * Revision 1079
    * [tested] gcc 4.8.5
  * Revision 1078
    * generates a semantic asn1_object\* using the parse tree (asn1_publisher) - CHOICE, DEFAULT, OPTIONAL
  * Revision 1077
    * generates a semantic asn1_object\* using the parse tree (asn1_publisher) - Named Number List, Named Bit List, ENUMERATED
  * Revision 1076
    * t_range_set - rollback
    * [fixed] test_case - result
  * Revision 1074
    * generates a semantic asn1_object\* using the parse tree (asn1_publisher) - first baby step, toddling
  * Revision 1072
    * [fixed] t_aho_corasick_wildcard - dosearch
    * [fixed] t_trie - scan, lookup
    * [changed] lexical_analyzer - optimized
    * asn1_parser - usertype applied
  * Revision 1070
    * parse tree visitor
    * builtinmemory, builtinpool
    * base64 multiline
    * radix64
    * [fixed] scan
  * Revision 1069
    * parse tree
  * Revision 1067
    * [fixed] valist sign-extension overflow problem
    * [tested] ASN.1 PATTERN
  * Revision 1064
    * LALR(1) parser
    * CFG for ASN.1 notation
  * Revision 1059
    * [tested] aho corasick parser - token grouping, sub-pattern reduction, and repeat-rule processing
  * Revision 1056-1058
    * ASN.1 strongly-typed decoding
    * [tested] sanitizer
  * Revision 1045-1055
    * ASN.1 weakly-typed decoding
  * Revision 1044
    * ASN.1 constraints (FROM, SEQUENCE OF, SET OF, ENUMERATED, OCTET STRING, BIT STRING)
  * Revision 1043
    * [tested] application verifier, sanitizer
  * Revision 1042
    * ASN.1 constraints (UNION, INTERSECT, EXCEPT, ALL EXCEPT, single value, size, range)
  * Revision 1040
    * set runtime for constraints
  * Revision 1039
    * [improvement] range_set
  * Revision 1037
    * ASN.1 constraints
  * Revision 1036
    * ASN.1 BIT STRING
  * Revision 1035
    * ASN.1 DEFAULT, ENUMERATED, ANY
  * Revision 1034
    * ASN.1 SEQUENCE, SEQUENCE OF, SET, SET OF, CHOICE, value binding
  * Revision 1033
    * sanitizer
  * Revision 1032
    * ASN.1 length aggregation, IMPLICIT, EXPLICIT, constructed bit propagation
  * Revision 1031
    * ASN.1 builtin type, referenced type
  * Revision 1024
    * encoder_stream/decode_stream intergrates http_huffman_encoding
  * Revision 1023
    * [improvement] error_traits
  * Revision 1020
    * [added] crypto_keygen
  * Revision 1015
    * [fixed] DTLS 1.2 testcase (shuffle UDP traffic)
  * Revision 1014
    * [tested] ubuntu 20, MSVC
  * Revision 1012
    * refactoring return_t, huffman_coding
    * [tested] MINGW64
  * Revision 1010
    * gcc 4.8.5 error (noexcept = default;)
  * Revision 1006
    * refactoring variant, basic_stream, ansi_string, wide_string
  * Revision 1004
    * refactoring base16, base64
  * Revision 999
    * [Use of SLH-DSA in TLS 1.3](https://www.ietf.org/archive/id/draft-reddy-tls-slhdsa-02.txt)
  * Revision 998
    * [tested] ML-DSA for JOSE and COSE
  * Revision 994
    * [fixed] floating point, bignumber
    * [changed] self-signed certificates
    * [rollback] TLS, HTTP/2, QUIC
  * Revision 979
    * [tested] sprintf (format string syntax)
  * Revision 969-971
    * [tested] gcc warnings
  * Revision 966
    * [fixed] MSVC compiler warning
  * Revision 958 (Tag 1.93)
    * [fixed] cbor_reader floating point
  * Revision 953
    * [tested] TLS 1.3 ML-DSA certificate
  * Revision 946
    * [tested] openssl-1.1.1 (old platform)
  * Revision 938
    * [tested] openssl-4.0
  * Revision 933
    * [tested] valgrind, application verifier, sanitize
  * Revision 926
    * [tested] CBOR/COSE refactoring
  * Revision 907
    * [tested] valgrind
  * Revision 905
    * [added] DTLS (built-in reorder feature)
  * Revision 902
    * [fixed] TLS 1.3 SecP256r1MLKEM768, SecP384r1MLKEM1024
  * Revision 901
    * [tested] TLS 1.3 X25519MLKEM768
  * Revision 898
    * [tested] keyexchange TLS group
  * Revision 890
    * [tested] TLS 1.3 MLKEM512, MLKEM768, MLKEM1024
  * Revision 889
    * [tested] PQC KEM (openssl-3.5)
  * Revision 884
    * [tested] oqs-provider DSA
  * Revision 883
    * [tested] oqs-provider KEM
  * Revision 839
    * [tested] DTLS records
  * Revision 836
    * [tested] DTLS 1.2 server (linux)
  * Revision 835
    * [tested] DTLS 1.2 server (mingw64)
  * Revision 834
    * [tested] MSYS2 update issue [gcc 15 __glibcxx_requires_subscript assertion](https://gcc.gnu.org/bugzilla/show_bug.cgi?id=111250)
  * Revision 833
    * [tested] shared build
    * [tested] gcc < 4.9
  * Revision 831
    * [tested] valgrind
  * Revision 826
    * [tested] DTLS 1.2 AES-GCM, chacha20-poly1305
  * Revision 825
    * [tested] TLS 1.2 chacha20-poly1305
  * Revision 824
    * [fixed] QPACK
  * Revision 823
    * [tested] RFC 9204
  * Revision 804
    * [tested] HTTP/2 feat. curl (MINGW64, linux environment)
  * Revision 803
    * [tested] HTTP/1.1 feat. curl
  * Revision 799
    * [tested] http_server HTTP/1.1 (linux environment)
  * Revision 795
    * [tested] http_server HTTP/2 (MINGW64 environment)
  * Revision 794
    * [tested] http_server HTTP/1.1 (MINGW64 environment)
  * Revision 789
    * [fixed] key_share
  * Revision 788
    * [tested] TLS 1.2 ciphersuites (GCM)
  * Revision 785
  * Revision 784
    * [tested] CCM_8
      * no test vector (s_server/s_client)
  * Revision 783
    * [fixed] AEAD_AES_128_CCM, AEAD_AES_256_CCM
  * Revision 781
    * [tested] DTLS fragmentation
  * Revision 779
    * [fixed] server_key_exchange, ECDSA DER format
    * [tested] extended_master_secret
    * [tested] TLS 1.2 ciphersuites (CBC)
  * Revision 778
    * [tested] server certificates
  * Revision 777
    * [tested] server socket, netserver integration
  * Revision 770
    * [tested] valgrind
    * [applied] openssl-3.5.0 (LTS)
  * Revision 766
    * [tested] DTLS over UDP, client
  * Revision 764
    * [fixed] DTLS reconstruction data (record epoch and sequence), handshake message sequence
  * Revision 762
    * [tested] DTLS reconstruction data (record epoch and sequence), handshake message sequence
  * Revision 760
    * [tested] TLS 1.2 finished
  * Revision 752
    * [tested] encrypt_then_mac
  * Revision 740
    * [fixed] TLS 1.2
  * Revision 731
    * [tested] valgrind (tcpserver1, tcpserver2, tlsserver, udpserver1, udpserver2, dtlsserver)
  * Revision 729
    * simple client (TLS over TCP)
      * test/netclient <-> test/tlsserver
  * Revision 716
    * [tested] RFC 9369 QUIC Version 2
  * Revision 715
    * [tested] valgrind
  * Revision 714
    * [tested] https://quic.xargs.org/
  * Revision 702
    * [tested] DSA
  * Revision 684 (Tag 0.97)
  * Revision 679
    * [tested] RFC 8448 6.  Client Authentication
    * [tested] RFC 8448 7.  Compatibility Mode
  * Revision 677
    * [tested] RFC 8448 5.  HelloRetryRequest
  * Revision 675
    * [tested] RFC 8448 4.  Resumed 0-RTT Handshake
  * Revision 671
    * [tested] https://dtls.xargs.org/
  * Revision 669
    * [study] SSLKEYLOGFILE
  * Revision 667
    * [tested] https://tls12.xargs.org/
  * Revision 663
    * [tested] RFC 8448 3.  Simple 1-RTT Handshake
  * Revision 660
    * [tested] https://tls13.xargs.org/
  * Revision 658
    * [tested] TLS 1.3 certificate_verify, finished
  * Revision 657
    * [added] ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192
  * Revision 656
    * [tested] RSA_PSS key
  * Revision 654
    * [tested] stream autoindent
  * Revision 647
    * [tested] QUIC (RFC 9001)
      * A.4.  Retry
    * [study] TLS (RFC 8446)
  * Revision 646
    * [tested] QUIC (RFC 9001)
      * A.2.  Client Initial
      * A.3.  Server Initial
  * Revision 644
    * [added] log level
  * Revision 634, 635
    * [tested] HPACK/QPACK
  * Revision 629, 630
    * [study] HTTP/2 Server Push
  * Revision 627, 628
    * [study] ALTSVC HTTP/2 Frame
  * Revision 626
    * [tested] QPACK (RFC 9204)
  * Revision 625
    * [tested] RFC 9204 Appendix B.
    * [changed] QPACK RIC
  * Revision 624
    * [changed] QPACK duplicate
  * Revision 623
    * [tested] HPACK eviction
  * Revision 622
    * [changed] HPACK/QPACK eviction
  * Revision 621
    * [fixed] HPACK (changed parameter type to encode index over 255)
  * Revision 620
    * [changed] faster match/select (hpack_dynamic_table)
  * Revision 617
    * [feature] DTLS on network_server (epoll/IOCP)
    * [tested] DTLS server (epoll)
  * Revision 615
    * [changed] TLS non-blocking io
  * Revision 614
    * [tested] DTLS server (IOCP)
  * Revision 613
    * [added] TCP/TLS/UDP/DTLS client (see test/netclient)
  * Revision 607
    * [fixed] sprintf
  * Revision 601
    * [feature] UDP on network_server (epoll/IOCP)
    * [tested] test/udpserver2 (udp server on network_server, epoll/iocp)
  * Revision 600
    * [changed] udp server on network_server, epoll
  * Revision 598
    * [changed] udp server on network_server, iocp
  * Revision 584
    * [fixed] authenticode_verifier::verify
      * std::equal (a.begin(), a.end(), empty.begin()) stack overflow
    * [fixed] lower case digest algorithm
  * Revision 578
    * [feature] Aho Corasick Algorithm + wildcard (single, any)
    * [tested] Aho Corasick Algorithm + wildcard (any)
  * Revision 573
    * [tested] Aho Corasick Algorithm + wildcard (single)
  * Revision 553
    * [feature] Ukkonen algorithm
  * Revision 551
    * [feature] suffix tree
  * Revision 550
    * [feature] trie
  * Revision 548
    * [feature] Aho Corasick algorithm
  * Revision 541
    * [feature] shortest path (djkstra)
  * Revision 536
    * [feature] parser
    * [feature] Knuth-Morris-Pratt Algorithm
  * Revision 528 (Tag 0.56)
  * Revision 524
    * [feature] logger
  * Revision 523
    * [feature] HTTP/2 (RFC 7541, RFC 9113)
  * Revision 506
    * [feature] HPACK (RFC 7541)
  * Revision 505
    * [feature] huffman_coding
  * Revision 486
    * [feature] OAuth 2.0 (RFC 6749)
  * Revision 472
    * [added] RS1
  * Revision 455
    * [feature] HTTP Digest Access Authentication (RFC 7616, userhash)
  * Revision 454
    * [feature] HTTP Authentication: Basic and Digest Access Authentication (RFC 2617)
  * Revision 442
    * [feature] COSE (RFC 8152, RFC 8230, RFC 8392, RFC 8812, RFC 9052, RFC 9053, RFC 9338)
    * [tested] COSE (valgrind)
  * Revision 411
    * [changed] COSE (RFC 8152 Appendix B. Two Layers of Recipient Information)
  * Revision 392
    * [fixed] mingw terminal delay fixed
  * Revision 305
    * [added] elliptic curves B-163, K-163, P-192
  * Revision 211
    * [added] COSE (RFC 8152 examples .cbor, .diag)
  * Revision 108
    * [feature] Authenticode (verification only)
  * Revision 107
    * [feature] CBOR (RFC 7049, RFC 8949)
  * Revision 106
    * [feature] ODBC
  * Revision 38
    * [feature] HOTP(RFC 4226), TOTP(RFC 6238)

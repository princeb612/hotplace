#### server

````
$ openssl s_server -accept 9000 -cert server-ecdsa.crt -key server-ecdsa.key -state -debug -trace -status_verbose -keylogfile server-sslkeylog -tls1_3
Using default temp DH parameters
ACCEPT
SSL_accept:before SSL initialization
read from 0x28e5dd22a20 [0x28e5dd59c93] (5 bytes => 5 (0x5))
0000 - 16 03 01 00 d5                                    .....
Received TLS Record
Header:
  Version = TLS 1.0 (0x301)
  Content Type = Handshake (22)
  Length = 213
read from 0x28e5dd22a20 [0x28e5dd59c98] (213 bytes => 213 (0xD5))
0000 - 01 00 00 d1 03 03 bb b4-5b 6b ba c2 c0 5a 07 28   ........[k...Z.(
0010 - 14 de 25 74 5e 0c 18 a9-69 b1 7a 09 23 63 d3 0d   ..%t^...i.z.#c..
0020 - f3 78 5d ed 01 32 20 e5-73 4c 67 e0 cd 63 d7 72   .x]..2 .sLg..c.r
0030 - 1a d7 38 67 f9 6a 88 32-cc 4d 7e 7b 6a 22 a3 34   ..8g.j.2.M~{j".4
0040 - c9 fb 6e 9d ec 7a 61 00-02 13 01 01 00 00 86 00   ..n..za.........
0050 - 0b 00 02 01 00 00 0a 00-04 00 02 00 1d 00 23 00   ..............#.
0060 - 00 00 16 00 00 00 17 00-00 00 0d 00 2a 00 28 09   ............*.(.
0070 - 05 09 06 09 04 04 03 05-03 06 03 08 07 08 08 08   ................
0080 - 1a 08 1b 08 1c 08 09 08-0a 08 0b 08 04 08 05 08   ................
0090 - 06 04 01 05 01 06 01 00-2b 00 03 02 03 04 00 2d   ........+......-
00a0 - 00 02 01 01 00 33 00 26-00 24 00 1d 00 20 51 26   .....3.&.$... Q&
00b0 - df c2 86 70 f4 03 47 0e-7a 25 f8 c2 31 87 4d c2   ...p..G.z%..1.M.
00c0 - 34 2c d7 b6 e8 85 d8 71-69 25 ab 11 3f 1f 00 1b   4,.....qi%..?...
00d0 - 00 03 02 00 01                                    .....
SSL_accept:before SSL initialization
    ClientHello, Length=209
      client_version=0x303 (TLS 1.2)
      Random:
        gmt_unix_time=0xBBB45B6B
        random_bytes (len=28): BAC2C05A072814DE25745E0C18A969B17A092363D30DF3785DED0132
      session_id (len=32): E5734C67E0CD63D7721AD73867F96A8832CC4D7E7B6A22A334C9FB6E9DEC7A61
      cipher_suites (len=2)
        {0x13, 0x01} TLS_AES_128_GCM_SHA256
      compression_methods (len=1)
        No Compression (0x00)
      extensions, length = 134
        extension_type=ec_point_formats(11), length=2
          uncompressed (0)
        extension_type=supported_groups(10), length=4
          ecdh_x25519 (29)
        extension_type=session_ticket(35), length=0
        extension_type=encrypt_then_mac(22), length=0
        extension_type=extended_master_secret(23), length=0
        extension_type=signature_algorithms(13), length=42
          mldsa65 (0x0905)
          mldsa87 (0x0906)
          mldsa44 (0x0904)
          ecdsa_secp256r1_sha256 (0x0403)
          ecdsa_secp384r1_sha384 (0x0503)
          ecdsa_secp521r1_sha512 (0x0603)
          ed25519 (0x0807)
          ed448 (0x0808)
          ecdsa_brainpoolP256r1tls13_sha256 (0x081a)
          ecdsa_brainpoolP384r1tls13_sha384 (0x081b)
          ecdsa_brainpoolP512r1tls13_sha512 (0x081c)
          rsa_pss_pss_sha256 (0x0809)
          rsa_pss_pss_sha384 (0x080a)
          rsa_pss_pss_sha512 (0x080b)
          rsa_pss_rsae_sha256 (0x0804)
          rsa_pss_rsae_sha384 (0x0805)
          rsa_pss_rsae_sha512 (0x0806)
          rsa_pkcs1_sha256 (0x0401)
          rsa_pkcs1_sha384 (0x0501)
          rsa_pkcs1_sha512 (0x0601)
        extension_type=supported_versions(43), length=3
          TLS 1.3 (772)
        extension_type=psk_key_exchange_modes(45), length=2
          psk_dhe_ke (1)
        extension_type=key_share(51), length=38
            NamedGroup: ecdh_x25519 (29)
            key_exchange:  (len=32): 5126DFC28670F403470E7A25F8C231874DC2342CD7B6E885D8716925AB113F1F
        extension_type=compress_certificate(27), length=3
          zlib (1)

SSL_accept:SSLv3/TLS read client hello
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = Handshake (22)
  Length = 122
    ServerHello, Length=118
      server_version=0x303 (TLS 1.2)
      Random:
        gmt_unix_time=0x8614D3AA
        random_bytes (len=28): A8ED5061F8377B6CB6711F57FB741EF9ECF4F81F9A2185DEB3612045
      session_id (len=32): E5734C67E0CD63D7721AD73867F96A8832CC4D7E7B6A22A334C9FB6E9DEC7A61
      cipher_suite {0x13, 0x01} TLS_AES_128_GCM_SHA256
      compression_method: No Compression (0x00)
      extensions, length = 46
        extension_type=supported_versions(43), length=2
            TLS 1.3 (772)
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_x25519 (29)
            key_exchange:  (len=32): C97E15FB23F259BF800CE10F8C7E934BD83F810FAC5CB8D7282FE955B345106D

SSL_accept:SSLv3/TLS write server hello
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
    change_cipher_spec (1)

SSL_accept:SSLv3/TLS write change cipher spec
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 45
  Inner Content Type = Handshake (22)
    EncryptedExtensions, Length=24
      extensions, length = 22
        extension_type=supported_groups(10), length=18
          X25519MLKEM768 (4588)
          ecdh_x25519 (29)
          secp256r1 (P-256) (23)
          ecdh_x448 (30)
          secp384r1 (P-384) (24)
          secp521r1 (P-521) (25)
          ffdhe2048 (256)
          ffdhe3072 (257)

SSL_accept:TLSv1.3 write encrypted extensions
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 681
  Inner Content Type = Handshake (22)
    Certificate, Length=660
      context (len=0):
      certificate_list, length=656
        ASN.1Cert, length=651
------details-----
Certificate:
    Data:
        Version: 3 (0x2)
        Serial Number:
            54:62:ff:be:6d:4b:20:ec:20:48:3b:13:c7:73:6a:d5:ad:af:ae:96
        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C = KR, ST = KN, L = GJ, O = Test, OU = Test, CN = Test Root
        Validity
            Not Before: May 13 22:20:02 2026 GMT
            Not After : May 13 22:20:02 2027 GMT
        Subject: C = KR, ST = KN, L = GJ, O = Test, OU = Test, CN = test.com
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                pub:
                    04:b2:7f:4a:c8:e3:26:69:39:f4:28:1d:d9:02:d4:
                    27:4a:40:09:74:f4:7a:29:e4:8b:36:64:2e:67:33:
                    98:0c:59:06:e4:fb:ce:12:b6:4e:87:7a:f0:66:b2:
                    4e:db:c6:d7:19:2c:be:21:74:f8:fa:9f:cb:4d:8f:
                    7b:07:72:59:50:a1:1e:a4:60:d1:27:b6:16:71:06:
                    1f:e1:e1:7a:a7:cd:00:47:d9:b8:3a:d0:ed:b7:c2:
                    75:5e:1d:15:1e:cc:5b
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Basic Constraints:
                CA:FALSE
            X509v3 Key Usage:
                Digital Signature
            X509v3 Extended Key Usage:
                TLS Web Server Authentication
            X509v3 Subject Alternative Name:
                DNS:test.com, DNS:localhost, IP Address:127.0.0.1
            X509v3 Subject Key Identifier:
                F0:6A:54:51:F4:17:33:FC:37:7F:66:B1:94:D7:C5:6A:78:E2:F0:32
            X509v3 Authority Key Identifier:
                6C:B3:F5:87:BF:38:EE:DF:DC:86:97:57:C6:91:69:EA:01:23:13:4E
    Signature Algorithm: ecdsa-with-SHA256
    Signature Value:
        30:65:02:30:4c:34:05:3f:7c:d0:34:15:f9:d2:35:53:68:0c:
        78:0d:db:13:e7:0c:dc:c8:86:1f:a9:cc:87:67:e7:71:11:9d:
        0a:91:29:a8:8b:b5:aa:14:00:4c:a1:a9:ea:ec:43:d9:02:31:
        00:ac:f1:ef:2f:d5:dd:2f:e9:a1:74:b1:7a:51:38:46:c3:fc:
        6c:30:f1:12:3f:47:ce:ff:fc:94:a3:5e:80:51:6b:77:8c:fc:
        94:2d:3d:45:1a:a7:5e:e2:93:41:7d:1b:57
-----BEGIN CERTIFICATE-----
MIIChzCCAg2gAwIBAgIUVGL/vm1LIOwgSDsTx3Nq1a2vrpYwCgYIKoZIzj0EAwIw
WTELMAkGA1UEBhMCS1IxCzAJBgNVBAgMAktOMQswCQYDVQQHDAJHSjENMAsGA1UE
CgwEVGVzdDENMAsGA1UECwwEVGVzdDESMBAGA1UEAwwJVGVzdCBSb290MB4XDTI2
MDUxMzIyMjAwMloXDTI3MDUxMzIyMjAwMlowWDELMAkGA1UEBhMCS1IxCzAJBgNV
BAgMAktOMQswCQYDVQQHDAJHSjENMAsGA1UECgwEVGVzdDENMAsGA1UECwwEVGVz
dDERMA8GA1UEAwwIdGVzdC5jb20wdjAQBgcqhkjOPQIBBgUrgQQAIgNiAASyf0rI
4yZpOfQoHdkC1CdKQAl09Hop5Is2ZC5nM5gMWQbk+84Stk6HevBmsk7bxtcZLL4h
dPj6n8tNj3sHcllQoR6kYNEnthZxBh/h4XqnzQBH2bg60O23wnVeHRUezFujgZYw
gZMwCQYDVR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEw
JAYDVR0RBB0wG4IIdGVzdC5jb22CCWxvY2FsaG9zdIcEfwAAATAdBgNVHQ4EFgQU
8GpUUfQXM/w3f2axlNfFanji8DIwHwYDVR0jBBgwFoAUbLP1h7847t/chpdXxpFp
6gEjE04wCgYIKoZIzj0EAwIDaAAwZQIwTDQFP3zQNBX50jVTaAx4DdsT5wzcyIYf
qcyHZ+dxEZ0KkSmoi7WqFABMoanq7EPZAjEArPHvL9XdL+mhdLF6UThGw/xsMPES
P0fO//yUo16AUWt3jPyULT1FGqde4pNBfRtX
-----END CERTIFICATE-----
------------------
        No extensions

SSL_accept:SSLv3/TLS write certificate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 129
  Inner Content Type = Handshake (22)
    CertificateVerify, Length=108
      Signature Algorithm: ecdsa_secp384r1_sha384 (0x0503)
      Signature (len=104): 3066023100AFC755E79B0638D705B24154755A3739177B50369F3953871051F4A0CCF792BDAA44872CAC319A66141B2C6E9242A6CE02310091138CA9CB93BF197501781C42BA53BD35A5112BC065871916C90A96D6AC31C0F8C4EC59CE2AA8189175BE84844053F5

SSL_accept:TLSv1.3 write server certificate verify
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
  Inner Content Type = Handshake (22)
    Finished, Length=32
      verify_data (len=32): FA815C8E48A78F109B8607A7DC4A80E34C0A9987DE941261CE8E1FD7DBFB0F16

write to 0x28e5dd22a20 [0x28e5dd58c80] (1061 bytes => 1061 (0x425))
0000 - 16 03 03 00 7a 02 00 00-76 03 03 86 14 d3 aa a8   ....z...v.......
0010 - ed 50 61 f8 37 7b 6c b6-71 1f 57 fb 74 1e f9 ec   .Pa.7{l.q.W.t...
0020 - f4 f8 1f 9a 21 85 de b3-61 20 45 20 e5 73 4c 67   ....!...a E .sLg
0030 - e0 cd 63 d7 72 1a d7 38-67 f9 6a 88 32 cc 4d 7e   ..c.r..8g.j.2.M~
0040 - 7b 6a 22 a3 34 c9 fb 6e-9d ec 7a 61 13 01 00 00   {j".4..n..za....
0050 - 2e 00 2b 00 02 03 04 00-33 00 24 00 1d 00 20 c9   ..+.....3.$... .
0060 - 7e 15 fb 23 f2 59 bf 80-0c e1 0f 8c 7e 93 4b d8   ~..#.Y......~.K.
0070 - 3f 81 0f ac 5c b8 d7 28-2f e9 55 b3 45 10 6d 14   ?...\..(/.U.E.m.
0080 - 03 03 00 01 01 17 03 03-00 2d 87 9f b9 97 4e 8a   .........-....N.
0090 - 2e 7e 52 42 70 76 65 af-14 4c 89 74 db af fe df   .~RBpve..L.t....
00a0 - cd dc 8a e6 c3 93 ed 2d-c1 98 2a d5 1b f7 bf 83   .......-..*.....
00b0 - 6a 35 4f 69 89 7c 45 17-03 03 02 a9 d1 84 32 7c   j5Oi.|E.......2|
00c0 - 1c d9 8d 6a c5 5a 26 c4-64 6b c6 b3 fa 29 0d a0   ...j.Z&.dk...)..
00d0 - dc b3 18 7e cb fa ca d4-34 b5 33 71 52 dd af a3   ...~....4.3qR...
00e0 - 79 bd db b6 f6 f2 36 22-88 79 8d c3 5d 31 9d 7d   y.....6".y..]1.}
00f0 - 81 45 e3 51 cb 3e e7 f7-a6 5d 93 38 26 52 7f 63   .E.Q.>...].8&R.c
0100 - a8 f4 65 6c e8 6b 16 0b-0d 87 ca d1 29 a4 da fb   ..el.k......)...
0110 - 4a a3 e7 48 53 cb 8f 1c-ce 6f 4a 4c db dc 3d de   J..HS....oJL..=.
0120 - 81 d9 a7 6f bb eb 5e 5c-98 5b 8f d8 fe bf c8 fc   ...o..^\.[......
0130 - b1 f4 c0 26 b1 f3 46 88-b3 83 34 7b 11 18 3a 2e   ...&..F...4{..:.
0140 - 51 87 4d 28 77 d5 23 bc-59 a6 a9 11 4b 48 0b 7e   Q.M(w.#.Y...KH.~
0150 - f1 07 d5 65 ff 54 33 7e-7e b0 73 a6 71 6c b2 bc   ...e.T3~~.s.ql..
0160 - 08 c7 07 0b e8 71 25 a0-e5 1c 36 ef 1d 62 0d 2d   .....q%...6..b.-
0170 - dc 8c 1f 4b 4c cc fd bc-4b b9 00 0d c3 7c 24 34   ...KL...K....|$4
0180 - f7 e2 9b 1e fc 18 a0 46-16 aa 69 ef d5 c0 11 af   .......F..i.....
0190 - 7f 44 d4 35 9e 2a 33 e6-53 84 55 7f 0b 9c 83 8d   .D.5.*3.S.U.....
01a0 - 1e 86 a7 f3 7e 00 b4 b6-e5 b7 75 49 5f 8f d1 d0   ....~.....uI_...
01b0 - 84 bd 9b d8 a2 e5 3c 65-84 85 36 2a 96 ce e9 4f   ......<e..6*...O
01c0 - 13 52 48 b9 2b 4d 34 bb-6b 45 a0 fd 8f 0d 6a 6d   .RH.+M4.kE....jm
01d0 - b5 cc 14 52 62 c8 98 2e-e5 09 1e 20 d7 a4 c9 8a   ...Rb...... ....
01e0 - 2b c6 2c 5a 11 d9 40 6d-b5 2b e3 38 e5 bb 46 3d   +.,Z..@m.+.8..F=
01f0 - 2e 61 a8 5e 21 77 96 26-8f 72 23 ee 59 ca 4c f5   .a.^!w.&.r#.Y.L.
0200 - 20 77 a1 81 82 0a 07 11-e8 b4 0a 45 2f 93 86 7e    w.........E/..~
0210 - 2e 2d 59 a8 b8 1a 30 36-5f 44 50 e3 5a 9f ea 7d   .-Y...06_DP.Z..}
0220 - 5e 7e bb 5a 20 f4 20 84-4c 03 4c 49 e7 ad 21 f8   ^~.Z . .L.LI..!.
0230 - dc 39 26 bb 16 33 a0 e5-1e 85 09 ea b9 ff f0 fe   .9&..3..........
0240 - 94 fc 63 77 4a 62 f7 31-9c 85 24 86 c1 33 5f 25   ..cwJb.1..$..3_%
0250 - aa 26 aa d3 c4 48 0b 88-84 92 39 29 3c 94 7e 41   .&...H....9)<.~A
0260 - 98 be c5 25 5e de 33 d8-40 42 6d 34 2e f5 b3 e3   ...%^.3.@Bm4....
0270 - ce 3a a9 ad 41 6a 4b 14-23 43 42 5f be 62 12 ce   .:..AjK.#CB_.b..
0280 - 67 26 c5 ae 32 70 a5 d1-2c a0 5d ab dd 00 80 90   g&..2p..,.].....
0290 - 34 10 a0 2a 7a 39 11 28-b9 47 90 b1 de ee 6f cf   4..*z9.(.G....o.
02a0 - 55 1a 19 b5 6b a7 33 4a-6d b6 81 83 fa af 21 a2   U...k.3Jm.....!.
02b0 - 0e 12 45 83 ea 12 ca df-84 68 3d dd 28 49 68 4a   ..E......h=.(IhJ
02c0 - 0c 42 8f 0c 48 d5 6b 08-11 b4 fe d4 7d 07 ce ce   .B..H.k.....}...
02d0 - d6 1f 12 5f b3 e3 b0 0a-73 db 19 8e 8d da b7 7e   ..._....s......~
02e0 - 1a 5b 6a 47 cc 67 f8 26-7d 10 3f 4f ff 94 84 b1   .[jG.g.&}.?O....
02f0 - e3 5b 51 b9 57 41 84 0d-32 07 cf f7 1d 60 0b 57   .[Q.WA..2....`.W
0300 - 75 5d b8 4d 5c aa 28 33-52 2d 11 a4 1a 95 b1 74   u].M\.(3R-.....t
0310 - 7e 61 31 d0 32 0a aa f6-93 c1 71 56 a9 05 aa dc   ~a1.2.....qV....
0320 - 6f 5e 86 ef ed 76 60 30-bd 53 39 af d4 95 e5 54   o^...v`0.S9....T
0330 - 09 93 83 02 d1 18 0d 05-77 9b 1e a5 fc 19 9d 24   ........w......$
0340 - 11 a1 8a 00 85 f5 55 9f-be da 1b e0 d5 5c f3 7a   ......U......\.z
0350 - 95 a9 b8 50 db 81 91 f9-c3 ab 5b 7e d9 9f e5 61   ...P......[~...a
0360 - bc 9f f6 44 da 17 03 03-00 81 56 8b fe c6 0f 46   ...D......V....F
0370 - 62 f9 7a cf ee 3d 51 43-16 c4 3c 9b 58 c5 6d 88   b.z..=QC..<.X.m.
0380 - 94 2f 0d 86 b0 00 3d 8d-83 97 41 e6 e9 2c d1 62   ./....=...A..,.b
0390 - 30 9d 25 58 12 24 f8 43-ac 0a 45 09 b8 ae 0b 68   0.%X.$.C..E....h
03a0 - ec 63 1e 3c 3f 00 91 73-fd a9 12 ae 13 92 1c 5a   .c.<?..s.......Z
03b0 - cc 3c 96 fd 9f 6d 79 d1-8c bd eb 1b 5f 7b c8 66   .<...my....._{.f
03c0 - 79 ea 7a 0a f2 16 c7 39-3a 4b d5 99 f6 37 53 e0   y.z....9:K...7S.
03d0 - 18 d8 95 b5 78 c7 9f aa-2e d4 e8 f6 33 32 9c 89   ....x.......32..
03e0 - 43 ee 95 52 a5 38 db 04-fe ce 68 17 03 03 00 35   C..R.8....h....5
03f0 - 2f 4d cc 24 02 6e e2 ac-6e c3 35 98 c9 eb a0 ba   /M.$.n..n.5.....
0400 - 78 19 8b b3 d1 b1 7d e9-e0 c5 b5 49 a0 9b 77 d8   x.....}....I..w.
0410 - 3b 92 3f fe 67 c0 7f d5-53 a6 7c 42 4b 2b 5a 9e   ;.?.g...S.|BK+Z.
0420 - 8b cd 6d 90 59                                    ..m.Y
SSL_accept:SSLv3/TLS write finished
SSL_accept:TLSv1.3 early data
read from 0x28e5dd22a20 [0x28e5dd66633] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x28e5dd22a20 [0x28e5dd66638] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x28e5dd22a20 [0x28e5dd66633] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x28e5dd22a20 [0x28e5dd66638] (53 bytes => 53 (0x35))
0000 - 22 13 1b 18 44 cf 8c 50-9c b1 9a 4b e0 35 c4 c5   "...D..P...K.5..
0010 - 49 b1 54 34 f0 72 e4 2b-32 76 3b af 3b b2 7e 44   I.T4.r.+2v;.;.~D
0020 - 64 22 9d cc 7f 77 a1 fa-4a f6 ad 1e a8 4e aa ad   d"...w..J....N..
0030 - 7c 41 24 32 cd                                    |A$2.
  Inner Content Type = Handshake (22)
SSL_accept:TLSv1.3 early data
    Finished, Length=32
      verify_data (len=32): B5C41CD01419E50BCD06DCAAA5861765230CCCF21C595CB42D75B40E8231F178

SSL_accept:SSLv3/TLS read finished
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
  Inner Content Type = Handshake (22)
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=3175930388
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 6760D1F3F8E4394DA721D4421E34D94187841157438776AB4ECCDF2BEAEFBD5474AC1D3B29C979A5610FBE29EC2D21292A2758E51A1C2739979A3705C40CBF6B61C7F8633DA49235BC0C7793EAD860E987D8713F405554189EC7ABABD55F4BF2703417DF1CC5B28F4CF3C905C7E1612900C25A37AD7AD1D0981BAB9ABDCC1FE86E5515EE55A6DF11E9395EC5CFAB6A89C05D6D8E6366B890B0297F18DFD123DD44843D3085544BD91E4FDC245C0B30C2DABB8C0866709363EB9E85FBF470842E
        No extensions

write to 0x28e5dd22a20 [0x28e5dd58c80] (239 bytes => 239 (0xEF))
0000 - 17 03 03 00 ea 7a 08 3f-a6 c0 27 82 db 88 61 30   .....z.?..'...a0
0010 - 34 bf 06 72 68 c7 30 de-05 14 d7 28 f2 05 c7 c0   4..rh.0....(....
0020 - f3 3f 29 8b 84 83 fd a4-0f fc 47 4e ca 59 7c 24   .?).......GN.Y|$
0030 - 62 d3 19 2f c5 a1 6b 12-d5 f4 0b 11 fb de 0d ed   b../..k.........
0040 - 16 9e be 3a 03 9d ca 93-92 a1 3c ae f8 b3 e7 fe   ...:......<.....
0050 - a6 dc 2c 65 61 12 65 c8-fa 43 4c ca 2b 4e 25 5a   ..,ea.e..CL.+N%Z
0060 - af 2c 57 52 dc b2 e7 ef-ab ce 3c 17 c0 47 35 e0   .,WR......<..G5.
0070 - 1d 78 86 db 2e 49 00 12-f4 52 d9 d0 3a 25 3e f7   .x...I...R..:%>.
0080 - 49 04 02 40 b8 df 9d 66-b7 e0 fb 1f 67 d9 32 9a   I..@...f....g.2.
0090 - 70 3a 19 1b 6d ae cc 4a-04 25 86 1b 13 d9 14 e5   p:..m..J.%......
00a0 - 19 2c 80 86 76 e6 76 ff-89 d7 f7 d7 03 0b d6 1b   .,..v.v.........
00b0 - bb 70 b9 10 9b 86 8d 18-dd 65 82 c0 23 2b 80 ee   .p.......e..#+..
00c0 - 11 d6 4a fc 43 ee 93 fb-d7 53 61 f7 e3 cb af fa   ..J.C....Sa.....
00d0 - c4 98 49 7c b7 af a9 c4-71 43 3a 1c 68 18 45 fb   ..I|....qC:.h.E.
00e0 - 5b 25 b9 28 5d 2d 1a 6b-28 cf dc 32 4b a5 80      [%.(]-.k(..2K..
SSL_accept:SSLv3/TLS write session ticket
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
  Inner Content Type = Handshake (22)
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=337539433
        ticket_nonce (len=8): 0000000000000001
        ticket (len=192): 6760D1F3F8E4394DA721D4421E34D941EA7F589018388FA612FE7F3A99472A8CD5692284653B7D55B245D96233FD1E8A1495ED72AEEA930BCE83EB879D5A74D629A564351FA975830DB2F74F659E32FBCF476B6EB4F9B24ED7485F599D1B9D5367A4C4F374E3DE01FFE748A68E5A022D41A39712069F818441FE9BB570646C507E3D3AF5D7FB15D238F877789A3394B48AD2AD4C09D0451C7F550527DF92CD0006A42DFD5545BFDCE08EB887410ED6EAC7EEAF600E9AB90AEEB26DF4B70299A3
        No extensions

write to 0x28e5dd22a20 [0x28e5dd58c80] (239 bytes => 239 (0xEF))
0000 - 17 03 03 00 ea 5b 14 32-21 fa 3a 2d 4b 93 64 71   .....[.2!.:-K.dq
0010 - f3 f7 e7 11 04 1c 9d 68-9a cb 3b 85 a5 ea f2 78   .......h..;....x
0020 - 69 2d 39 5f 4a 75 f5 df-92 a5 3a f9 aa 5a 7e 36   i-9_Ju....:..Z~6
0030 - ef c4 7d 9f cc c8 1e b1-17 71 a2 a0 e8 6c a3 ab   ..}......q...l..
0040 - 04 ab 28 72 34 c1 c4 90-7d 2b 2d 0f a9 b4 ce 3b   ..(r4...}+-....;
0050 - bc dc 65 7b 14 97 1f a4-79 72 0f e1 57 68 f5 71   ..e{....yr..Wh.q
0060 - f9 f4 bd 39 65 37 23 83-72 78 70 ea 5f fb a2 48   ...9e7#.rxp._..H
0070 - 5e c1 b2 d7 f1 90 f0 d1-3f 96 d6 6e 0a fb b0 be   ^.......?..n....
0080 - 63 a0 be 4d 4c 1c eb 9b-df bd 87 eb dc 4b 9e fc   c..ML........K..
0090 - 03 8c 1b cc 6d 2b f4 e9-88 c7 35 cd 71 be a5 dc   ....m+....5.q...
00a0 - b3 4e 19 35 b8 81 3c f6-2d 5f b8 4d fe 01 41 e4   .N.5..<.-_.M..A.
00b0 - c4 a9 29 77 6b b5 5d fe-a9 e0 28 c8 01 0f f4 35   ..)wk.]...(....5
00c0 - 20 f0 10 42 5a 17 17 f5-c9 3e 0a 74 6e 8d 80 aa    ..BZ....>.tn...
00d0 - 6c 0e 77 bd 13 a8 14 bd-30 b0 35 83 5d dc 05 cd   l.w.....0.5.]...
00e0 - 79 16 5a 32 17 03 09 9d-b8 b2 f1 cf 75 68 db      y.Z2........uh.
SSL_accept:SSLv3/TLS write session ticket
-----BEGIN SSL SESSION PARAMETERS-----
MHICAQECAgMEBAITAQQg37N/XKvvFDSI2camT/+oJkVSdUL8KGeJIRCy1t0ENI0E
INTWCAk0RpC6ScGUdGTilVqveBNGy+wfQxdnqj21RrPfoQYCBGsP3tGiBAICHCCk
BgQEAQAAAK4GAgQUHnFpswMCAR0=
-----END SSL SESSION PARAMETERS-----
Shared ciphers:TLS_AES_128_GCM_SHA256
Signature Algorithms: id-ml-dsa-65:id-ml-dsa-87:id-ml-dsa-44:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:ecdsa_brainpoolP256r1_sha256:ecdsa_brainpoolP384r1_sha384:ecdsa_brainpoolP512r1_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512
Shared Signature Algorithms: id-ml-dsa-65:id-ml-dsa-87:id-ml-dsa-44:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:ecdsa_brainpoolP256r1_sha256:ecdsa_brainpoolP384r1_sha384:ecdsa_brainpoolP512r1_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512
Supported groups: x25519
Shared groups: x25519
CIPHER is TLS_AES_128_GCM_SHA256
This TLS version forbids renegotiation.
read from 0x28e5dd22a20 [0x28e5dd51963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2a                                    ....*
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
read from 0x28e5dd22a20 [0x28e5dd51968] (42 bytes => 42 (0x2A))
0000 - b8 39 c8 55 b0 45 15 d1-d5 96 1b 01 a9 1a fd 9d   .9.U.E..........
0010 - 32 1a a3 f8 4b 23 52 95-5d 59 74 28 bc b7 3d 7a   2...K#R.]Yt(..=z
0020 - 0b 87 40 9a 1a 0c 48 7c-3d 6f                     ..@...H|=o
  Inner Content Type = ApplicationData (23)
client before keyupdate
server before keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
  Inner Content Type = ApplicationData (23)
write to 0x28e5dd22a20 [0x28e5dd66633] (47 bytes => 47 (0x2F))
0000 - 17 03 03 00 2a d1 8d 97-e2 27 5a 50 1f 19 42 7a   ....*....'ZP..Bz
0010 - 03 5c b7 f4 c2 81 f7 66-ce 6b 2d 74 c4 ad a4 09   .\.....f.k-t....
0020 - cc 76 ba 99 6a f0 38 b9-43 3d 1a 8e 68 a4 fd      .v..j.8.C=..h..
read from 0x28e5dd22a20 [0x28e5dd51963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 16                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
read from 0x28e5dd22a20 [0x28e5dd51968] (22 bytes => 22 (0x16))
0000 - 3b d6 54 52 15 4d cb 0e-a3 05 7d aa e6 05 e3 86   ;.TR.M....}.....
0010 - 38 d4 d8 c8 61 c0                                 8...a.
  Inner Content Type = Handshake (22)
SSL_accept:SSL negotiation finished successfully
SSL_accept:SSL negotiation finished successfully
    KeyUpdate, Length=1
      update_requested (1)

SSL_accept:TLSv1.3 read client key update
Read BLOCK
read from 0x28e5dd22a20 [0x28e5dd8d423] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 29                                    ....)
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
read from 0x28e5dd22a20 [0x28e5dd8d428] (41 bytes => 41 (0x29))
0000 - 93 38 29 c9 fd 6c a7 1e-7d a7 05 f1 c0 dd 3a 48   .8)..l..}.....:H
0010 - 25 c4 98 18 27 7f e2 0e-63 7e be 04 17 42 05 36   %...'...c~...B.6
0020 - 53 64 66 aa 4c 7d 78 f3-23                        Sdf.L}x.#
  Inner Content Type = ApplicationData (23)
client after keyupdate
server after keyupdate
SSL_accept:SSL negotiation finished successfully
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
  Inner Content Type = Handshake (22)
    KeyUpdate, Length=1
      update_not_requested (0)

write to 0x28e5dd22a20 [0x28e5dd6a700] (27 bytes => 27 (0x1B))
0000 - 17 03 03 00 16 b0 87 64-eb 17 11 11 d2 9b 60 81   .......d......`.
0010 - c3 02 1e ad ca 10 be 5e-20 46 b5                  .......^ F.
SSL_accept:TLSv1.3 write server key update
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
  Inner Content Type = ApplicationData (23)
write to 0x28e5dd22a20 [0x28e5dd51963] (46 bytes => 46 (0x2E))
0000 - 17 03 03 00 29 4f e0 83-ac 00 e5 1c 6e 1d 39 3c   ....)O......n.9<
0010 - 28 ce 9e 27 a2 9a 38 a5-f3 6e 54 dc 00 ac d5 d5   (..'..8..nT.....
0020 - 09 da af e5 ea 6b c5 a2-59 50 46 f8 aa 04         .....k..YPF...
read from 0x28e5dd22a20 [0x28e5dd8d423] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 13                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 19
read from 0x28e5dd22a20 [0x28e5dd8d428] (19 bytes => 19 (0x13))
0000 - e3 00 d2 18 54 41 2e b5-c2 1f 48 d9 a9 ac 22 f9   ....TA....H...".
0010 - 92 5e f4                                          .^.
  Inner Content Type = Alert (21)
    Level=warning(1), description=close notify(0)

SSL3 alert read:warning:close notify
DONE
shutting down SSL
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 19
  Inner Content Type = Alert (21)
write to 0x28e5dd22a20 [0x28e5dd51963] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 4e bb e7-8c 0c 5c f9 03 a7 72 c4   .....N....\...r.
0010 - 28 33 2d 96 78 a9 92 d3-                          (3-.x...
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
CONNECTION CLOSED
````

[TOC](README.md)

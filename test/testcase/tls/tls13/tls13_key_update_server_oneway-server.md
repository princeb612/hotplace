#### server

````
$ openssl s_server -accept 9000 -cert server-ecdsa.crt -key server-ecdsa.key -state -debug -trace -status_verbose -keylogfile server-sslkeylog -tls1_3
Using default temp DH parameters
ACCEPT
SSL_accept:before SSL initialization
read from 0x22f1caedb60 [0x22f1cb29c93] (5 bytes => 5 (0x5))
0000 - 16 03 01 00 d5                                    .....
Received TLS Record
Header:
  Version = TLS 1.0 (0x301)
  Content Type = Handshake (22)
  Length = 213
read from 0x22f1caedb60 [0x22f1cb29c98] (213 bytes => 213 (0xD5))
0000 - 01 00 00 d1 03 03 a0 b7-18 f7 6d a9 93 01 2a 89   ..........m...*.
0010 - 95 7f 8e 07 2f 98 22 45-e2 2f 96 53 47 a7 3f 42   ..../."E./.SG.?B
0020 - a6 c4 26 b5 3c 4a 20 44-92 35 04 72 71 c4 e4 91   ..&.<J D.5.rq...
0030 - bb 5b 5d 41 aa b0 f0 2a-13 51 ce 36 a7 0f 18 80   .[]A...*.Q.6....
0040 - a5 87 e0 6c 01 2d f4 00-02 13 01 01 00 00 86 00   ...l.-..........
0050 - 0b 00 02 01 00 00 0a 00-04 00 02 00 1d 00 23 00   ..............#.
0060 - 00 00 16 00 00 00 17 00-00 00 0d 00 2a 00 28 09   ............*.(.
0070 - 05 09 06 09 04 04 03 05-03 06 03 08 07 08 08 08   ................
0080 - 1a 08 1b 08 1c 08 09 08-0a 08 0b 08 04 08 05 08   ................
0090 - 06 04 01 05 01 06 01 00-2b 00 03 02 03 04 00 2d   ........+......-
00a0 - 00 02 01 01 00 33 00 26-00 24 00 1d 00 20 5a 03   .....3.&.$... Z.
00b0 - e8 e7 bd 4c 77 c4 19 e1-d7 8e a2 5f 8d b7 cf 78   ...Lw......_...x
00c0 - b9 c8 c7 82 4a 1b 52 00-2a 93 fd b5 fd 3a 00 1b   ....J.R.*....:..
00d0 - 00 03 02 00 01                                    .....
SSL_accept:before SSL initialization
    ClientHello, Length=209
      client_version=0x303 (TLS 1.2)
      Random:
        gmt_unix_time=0xA0B718F7
        random_bytes (len=28): 6DA993012A89957F8E072F982245E22F965347A73F42A6C426B53C4A
      session_id (len=32): 449235047271C4E491BB5B5D41AAB0F02A1351CE36A70F1880A587E06C012DF4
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
            key_exchange:  (len=32): 5A03E8E7BD4C77C419E1D78EA25F8DB7CF78B9C8C7824A1B52002A93FDB5FD3A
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
        gmt_unix_time=0xE8CB55D1
        random_bytes (len=28): 5D7A2EDE1BD711F86AED07D95889232C224532F9E986C655191A1C6D
      session_id (len=32): 449235047271C4E491BB5B5D41AAB0F02A1351CE36A70F1880A587E06C012DF4
      cipher_suite {0x13, 0x01} TLS_AES_128_GCM_SHA256
      compression_method: No Compression (0x00)
      extensions, length = 46
        extension_type=supported_versions(43), length=2
            TLS 1.3 (772)
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_x25519 (29)
            key_exchange:  (len=32): 39241F8F818C2CE42BA91593E1DAFDE711E22A0F359C5EB7203B776F49F77B66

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
  Length = 128
  Inner Content Type = Handshake (22)
    CertificateVerify, Length=107
      Signature Algorithm: ecdsa_secp384r1_sha384 (0x0503)
      Signature (len=103): 3065023100A257D27AE2CBC400ED6B2162C88635621014A61237B78EBF0688F06A4F87949CD758FA5B35D6DC9DFC257ACEDB04863002305371D6A99180CABE0BE9B4EDB249EFBE3734FD9DEF29A58603F81E595E645181D170FF953E57F305BB9A530BCEC0398B

SSL_accept:TLSv1.3 write server certificate verify
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
  Inner Content Type = Handshake (22)
    Finished, Length=32
      verify_data (len=32): 4B080793FE4EC8F378A831768FFA4F451B68031F77B725D7FBB72D37751EB98C

write to 0x22f1caedb60 [0x22f1cb28c80] (1060 bytes => 1060 (0x424))
0000 - 16 03 03 00 7a 02 00 00-76 03 03 e8 cb 55 d1 5d   ....z...v....U.]
0010 - 7a 2e de 1b d7 11 f8 6a-ed 07 d9 58 89 23 2c 22   z......j...X.#,"
0020 - 45 32 f9 e9 86 c6 55 19-1a 1c 6d 20 44 92 35 04   E2....U...m D.5.
0030 - 72 71 c4 e4 91 bb 5b 5d-41 aa b0 f0 2a 13 51 ce   rq....[]A...*.Q.
0040 - 36 a7 0f 18 80 a5 87 e0-6c 01 2d f4 13 01 00 00   6.......l.-.....
0050 - 2e 00 2b 00 02 03 04 00-33 00 24 00 1d 00 20 39   ..+.....3.$... 9
0060 - 24 1f 8f 81 8c 2c e4 2b-a9 15 93 e1 da fd e7 11   $....,.+........
0070 - e2 2a 0f 35 9c 5e b7 20-3b 77 6f 49 f7 7b 66 14   .*.5.^. ;woI.{f.
0080 - 03 03 00 01 01 17 03 03-00 2d b9 df bd 3c e7 27   .........-...<.'
0090 - b9 b3 a1 1b f9 70 e5 38-d7 eb 11 f6 24 ff 85 ad   .....p.8....$...
00a0 - 35 3d c1 55 75 23 7e 38-ae 48 46 ef ea 40 56 09   5=.Uu#~8.HF..@V.
00b0 - aa 9d ae 50 39 dc 28 17-03 03 02 a9 91 91 07 84   ...P9.(.........
00c0 - a5 b0 ea 12 c0 b6 1d 5e-50 56 ed da c2 ea a8 6b   .......^PV.....k
00d0 - 78 cb 6d 9c 10 63 74 a3-36 cf 8f ec e8 a7 dc 55   x.m..ct.6......U
00e0 - e3 87 33 4e 2d 40 91 3c-56 06 9a af 11 cf 15 ba   ..3N-@.<V.......
00f0 - dc 2a c1 c3 ec 39 59 20-1e 6d 8a c6 72 dd db 12   .*...9Y .m..r...
0100 - 72 52 9b 1e 3d 40 72 40-51 54 ea be 3e eb 6d fc   rR..=@r@QT..>.m.
0110 - aa 9b 6d b1 64 25 8b 84-10 4a fa 19 d6 d6 d3 4c   ..m.d%...J.....L
0120 - f2 cc 9c f6 7d fe fd 2e-93 ba 08 11 38 8f 97 ee   ....}.......8...
0130 - 13 cd 24 9c 2a 8d 88 25-73 48 b1 58 af fd bb 63   ..$.*..%sH.X...c
0140 - 02 8e f1 be 8c 09 33 d7-1c 76 62 d0 da 4e e2 4f   ......3..vb..N.O
0150 - 2f 7d 3d 49 00 e1 ef 1c-c5 b6 1d 55 2f 19 29 df   /}=I.......U/.).
0160 - 7f 82 e8 f6 97 84 04 c2-dc c5 6d e2 9c 27 6e 21   ..........m..'n!
0170 - 06 39 7e cd c6 9f 2c 61-93 24 b9 08 fb ec d4 03   .9~...,a.$......
0180 - 7f e0 08 47 31 c0 a1 0a-02 86 5a cd 45 f8 dc 78   ...G1.....Z.E..x
0190 - 58 42 a0 1c 3e 15 fc 28-fb 81 ca 64 22 82 7d d8   XB..>..(...d".}.
01a0 - cc 3a 6f 87 a0 db 48 38-d7 49 f0 8b b7 62 b3 38   .:o...H8.I...b.8
01b0 - 99 4a c8 fa 07 00 62 26-09 00 5b 95 56 77 de 60   .J....b&..[.Vw.`
01c0 - 3f 73 4b bb a4 0b 82 fa-f5 f0 95 60 ce 72 7a 43   ?sK........`.rzC
01d0 - 74 8d c5 23 bd d7 77 cc-05 4f 36 21 29 b5 cd 33   t..#..w..O6!)..3
01e0 - 80 66 16 74 00 16 f4 57-29 71 c6 f4 69 f0 41 f3   .f.t...W)q..i.A.
01f0 - f2 40 14 62 05 c8 4c 60-a6 f6 51 f4 3b fb 7c 6e   .@.b..L`..Q.;.|n
0200 - c9 36 a4 35 ce 6f e0 1b-5f 49 cb f4 c2 c3 66 28   .6.5.o.._I....f(
0210 - 25 77 2f 31 1f 17 24 ea-6e 61 c5 fb 4d f7 5e 46   %w/1..$.na..M.^F
0220 - 61 8e 4c 5c 5c 07 3b 54-c1 7a b2 52 e3 a6 b9 38   a.L\\.;T.z.R...8
0230 - f7 8f a9 36 77 e8 5c 3b-81 12 d2 2f 52 10 e4 2d   ...6w.\;.../R..-
0240 - a6 a4 30 bf 6e ec 18 76-a6 6b f9 a2 d5 81 a0 f9   ..0.n..v.k......
0250 - b2 9d 24 63 39 9d a9 5c-81 1b 2a b2 fd 7e 82 a1   ..$c9..\..*..~..
0260 - b2 4e a2 d1 a2 17 08 57-e7 df 1f a5 93 a7 5e 1b   .N.....W......^.
0270 - 9e ce 5e 98 a0 e3 10 1d-3c 0d 5c 95 c3 5c 37 e1   ..^.....<.\..\7.
0280 - b7 b1 90 ce b0 27 95 a3-2c 2c 5c dc 73 c6 a7 67   .....'..,,\.s..g
0290 - 65 78 7c 9b 4c 0c 6a d6-e6 15 0e 2d 12 75 44 56   ex|.L.j....-.uDV
02a0 - df c6 11 87 f4 08 a7 7f-d6 7e b7 75 92 32 0a cc   .........~.u.2..
02b0 - 5d 51 21 f5 e6 d9 b1 fc-fe d8 a4 c1 91 0c a0 89   ]Q!.............
02c0 - 9b e9 32 7f bd 91 d1 3c-13 89 02 f1 7f f5 14 d5   ..2....<........
02d0 - 7a b4 b5 8f e3 4a 48 3c-3f 9b 72 18 ea a1 71 a9   z....JH<?.r...q.
02e0 - 50 c4 11 66 d3 c9 a1 da-56 3b 86 14 40 90 fe 0e   P..f....V;..@...
02f0 - 21 0d dc 85 cc 48 7a 39-f3 a0 bc 18 dd 9c 80 67   !....Hz9.......g
0300 - f8 eb 4b bd e0 9f fc a7-b2 86 95 c3 31 89 74 2d   ..K.........1.t-
0310 - 7e d2 18 99 1e 2a 42 3e-b8 18 f3 3e 8c c1 24 2a   ~....*B>...>..$*
0320 - 38 01 60 41 10 c7 93 2e-85 58 74 fa de 03 45 28   8.`A.....Xt...E(
0330 - 3a 3d 73 1e fc 5a 4b ba-6e 52 ed 52 c9 3f 65 ee   :=s..ZK.nR.R.?e.
0340 - b6 34 27 99 03 4a 35 8b-67 15 54 18 13 92 27 63   .4'..J5.g.T...'c
0350 - 57 a1 a7 0c 48 76 af ce-c0 16 dd 8b dc 3c 1b 6e   W...Hv.......<.n
0360 - fd 9f 7b b9 23 17 03 03-00 80 1c 26 63 39 05 92   ..{.#......&c9..
0370 - c6 a9 71 4d 93 37 e5 1f-9d 07 a2 c3 4d f3 d3 87   ..qM.7......M...
0380 - a5 44 da fc 48 f7 03 c5-93 83 0a 52 c8 35 ff c3   .D..H......R.5..
0390 - 38 9c 48 88 d4 cc 76 73-1e 27 ba a0 5b 6c a1 31   8.H...vs.'..[l.1
03a0 - ff c1 45 03 b2 14 ba 8f-62 ea 7c 87 ed 01 5d 20   ..E.....b.|...]
03b0 - 62 aa e0 56 e4 6e b7 5f-ca 59 15 f7 e3 8a a6 37   b..V.n._.Y.....7
03c0 - 35 7a 7a 22 0f a8 cd 02-4c 83 1c 64 22 b2 dc b3   5zz"....L..d"...
03d0 - 65 6c 94 26 98 30 e5 aa-f6 2d a4 e5 39 dc 51 4f   el.&.0...-..9.QO
03e0 - 0a fd 43 cb 9c 59 d9 19-e5 1f 17 03 03 00 35 28   ..C..Y........5(
03f0 - 6b 14 fe 1e 0b 69 3d a9-f4 c9 fd 8c ed 27 0e 0a   k....i=......'..
0400 - c3 eb e1 67 d2 78 a5 e3-63 63 8b 40 d5 f1 f7 1a   ...g.x..cc.@....
0410 - 56 a7 c4 0f a8 70 4e 30-a5 57 c2 74 8f d6 d7 0e   V....pN0.W.t....
0420 - 60 69 45 b3                                       `iE.
SSL_accept:SSLv3/TLS write finished
SSL_accept:TLSv1.3 early data
read from 0x22f1caedb60 [0x22f1cb36633] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x22f1caedb60 [0x22f1cb36638] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x22f1caedb60 [0x22f1cb36633] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x22f1caedb60 [0x22f1cb36638] (53 bytes => 53 (0x35))
0000 - bc 7e 55 42 0e a0 81 27-8c 6e c1 7e 51 98 fc 7f   .~UB...'.n.~Q...
0010 - 0c 04 0b 32 af 0f db 42-37 94 29 40 24 f0 2c 7b   ...2...B7.)@$.,{
0020 - 8c 53 98 26 b5 f8 db bd-6b 4b 8f b0 fd a2 11 41   .S.&....kK.....A
0030 - 23 6f 7a 10 52                                    #oz.R
  Inner Content Type = Handshake (22)
SSL_accept:TLSv1.3 early data
    Finished, Length=32
      verify_data (len=32): 7DFCBD8C72AD25ADF56D9E09AE260C5A3DD0C7A683798C42C9A67631E6E3183F

SSL_accept:SSLv3/TLS read finished
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
  Inner Content Type = Handshake (22)
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=1131650715
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 8EE4566938FE2D12594CF57898647A623109BC8B8C87F6059802A4F5D897714839E774D68931182C7F7B8DD4D0B4D25E8B17D898CF845AB6809CDEABDA1712FAE132A156CF2F4719FEC6064F92347ADA71E0B5A903518914B3AC551594E3276C086C4C24FA48FB31A83EF6F215EACF31A95E821BB24BC27311D458A04BA88A241A618204261376F222BE4F03B51D0D88234B4986A703C91C2D87A0BB202EF60BEADDFB3CA822B73E70B60ED524472D41761AB347324A1EE66615C1B29DFE1A8D
        No extensions

write to 0x22f1caedb60 [0x22f1cb28c80] (239 bytes => 239 (0xEF))
0000 - 17 03 03 00 ea bc 89 c2-b5 d5 17 0f 14 ce 57 95   ..............W.
0010 - b9 f9 21 a4 70 ca c5 af-2f 20 db b6 18 f4 d8 c9   ..!.p.../ ......
0020 - c2 61 fb aa 5f 35 d6 5e-9b 0b c3 e7 55 02 25 b3   .a.._5.^....U.%.
0030 - ee d5 f2 a9 a7 65 5f f2-49 21 77 0b 8c be b2 b2   .....e_.I!w.....
0040 - b9 ca 84 9b e5 03 b0 b1-d3 1e 11 82 e8 94 65 46   ..............eF
0050 - 88 c7 00 30 b7 d2 fd 0e-2d d8 1f 61 d2 38 92 52   ...0....-..a.8.R
0060 - 56 e2 1c 9f fd 87 b6 cc-ea 06 bf 79 2f 82 b2 7f   V..........y/...
0070 - f3 6e c2 5e c3 85 a7 6e-65 5c 61 e5 d8 dd 38 1d   .n.^...ne\a...8.
0080 - 83 da 0e 09 17 14 d8 61-98 6e d7 f8 a5 7c 4c b9   .......a.n...|L.
0090 - 8a c1 b3 4b 20 54 1a 41-3f 11 11 a9 2a 45 c3 b5   ...K T.A?...*E..
00a0 - 1d 69 f5 1c 77 62 64 b0-c0 75 4e 5d 91 2b e9 e6   .i..wbd..uN].+..
00b0 - 3f 64 d6 ba 92 ce 69 77-cc bf 52 2d ef 2c 12 77   ?d....iw..R-.,.w
00c0 - 5a 63 03 d2 b5 27 18 7e-c5 e0 68 8f c9 7e 0f 6d   Zc...'.~..h..~.m
00d0 - fc 3a d7 ae fd 35 89 6e-ec a3 f2 e9 53 9a dd 2f   .:...5.n....S../
00e0 - 7e 24 ba ac 62 34 61 cf-14 3a 30 df c1 e1 42      ~$..b4a..:0...B
SSL_accept:SSLv3/TLS write session ticket
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
  Inner Content Type = Handshake (22)
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=1375226423
        ticket_nonce (len=8): 0000000000000001
        ticket (len=192): 8EE4566938FE2D12594CF57898647A629A7244EF187CDAA61FA5E8E7570CD989C430643745578E6B04AC4BF66D46B84070F3A79DBDC8947940209EB17108DE48C58A3CF052D43F5ABEA16D6E7496D138CC1F3898BCDDBA3D61A84A66E4E6628C0F0CD997A2A3A2960F65B27E51AE38EC474C80AC075204993849BF361E79A970D6B5E5D351D5319DE3A0ECE3190EA1CE9D2C85BA12BB115C56AD9BE3DE840BC9C0E609F118ED37EE400246D3878E33A7FFDE7D9B9492A7DC79D8608499D44A8B
        No extensions

write to 0x22f1caedb60 [0x22f1cb28c80] (239 bytes => 239 (0xEF))
0000 - 17 03 03 00 ea fc 3e f3-8d 76 2e b4 9c bb 02 62   ......>..v.....b
0010 - c4 3d b6 eb c1 03 3c 2c-e2 53 e7 49 de e0 7e 39   .=....<,.S.I..~9
0020 - 33 8c f1 2f 6d 3a 01 56-77 c3 fc 72 59 70 22 3d   3../m:.Vw..rYp"=
0030 - 7f fc 7a e8 8e 93 cc 0a-8b 2b a2 2f 85 65 d4 4e   ..z......+./.e.N
0040 - 7d 45 06 76 18 a6 f8 0e-7c 8b 35 e3 5f 89 6f f0   }E.v....|.5._.o.
0050 - 39 1e 97 6a e6 97 17 1b-4b 4a 3a 02 07 5c fb 3b   9..j....KJ:..\.;
0060 - 84 9b 6f a2 0c b5 05 ed-61 9a 46 48 52 31 bb 5e   ..o.....a.FHR1.^
0070 - 1e 1d cc b9 77 19 7e c0-51 03 66 87 38 06 2d de   ....w.~.Q.f.8.-.
0080 - 05 cc 34 b6 aa e8 b5 fa-7a 33 91 3d 62 9f 0b 48   ..4.....z3.=b..H
0090 - 50 d5 b4 7b f5 4c 9b 45-b9 ea f5 4a d7 fb cd 6d   P..{.L.E...J...m
00a0 - 57 f5 7d 7b 46 c5 09 2f-25 17 26 7a 0d e4 49 f1   W.}{F../%.&z..I.
00b0 - fe a3 c8 ab 7a ce de f8-31 d7 69 11 29 a5 a9 47   ....z...1.i.)..G
00c0 - d3 09 84 78 a3 93 31 26-34 ff 37 d3 1a 40 21 31   ...x..1&4.7..@!1
00d0 - 89 43 b7 00 11 a7 c6 3b-9d 27 8e 7e 01 90 05 1d   .C.....;.'.~....
00e0 - f0 80 02 e9 40 8d 6c bb-df fb bb a1 d2 02 6d      ....@.l.......m
SSL_accept:SSLv3/TLS write session ticket
-----BEGIN SSL SESSION PARAMETERS-----
MHICAQECAgMEBAITAQQg29Rp6Wq0R6XlPgC5rlgQrdgH9LAE9Zp99eiSPUBKAC0E
IPWD88D/iCQKZUbBvj+YtzPFKGUKvSR5tLwmOOAvF2rGoQYCBGsP3MuiBAICHCCk
BgQEAQAAAK4GAgRR+Eo3swMCAR0=
-----END SSL SESSION PARAMETERS-----
Shared ciphers:TLS_AES_128_GCM_SHA256
Signature Algorithms: id-ml-dsa-65:id-ml-dsa-87:id-ml-dsa-44:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:ecdsa_brainpoolP256r1_sha256:ecdsa_brainpoolP384r1_sha384:ecdsa_brainpoolP512r1_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512
Shared Signature Algorithms: id-ml-dsa-65:id-ml-dsa-87:id-ml-dsa-44:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:ecdsa_brainpoolP256r1_sha256:ecdsa_brainpoolP384r1_sha384:ecdsa_brainpoolP512r1_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512
Supported groups: x25519
Shared groups: x25519
CIPHER is TLS_AES_128_GCM_SHA256
This TLS version forbids renegotiation.
read from 0x22f1caedb60 [0x22f1cb21963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2a                                    ....*
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
read from 0x22f1caedb60 [0x22f1cb21968] (42 bytes => 42 (0x2A))
0000 - 67 90 cc fd 28 62 c7 1a-c0 45 31 cc d6 a1 ec 0e   g...(b...E1.....
0010 - 04 0a 97 20 b1 1f 40 b7-85 c1 0d 0d 6a ab 78 10   ... ..@.....j.x.
0020 - a9 5e 33 20 a4 e6 3f a8-9c da                     .^3 ..?...
  Inner Content Type = ApplicationData (23)
client before keyupdate
server before keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
  Inner Content Type = ApplicationData (23)
write to 0x22f1caedb60 [0x22f1cb36633] (47 bytes => 47 (0x2F))
0000 - 17 03 03 00 2a c0 bf 31-3d 91 c4 c3 0c d5 dc 57   ....*..1=......W
0010 - 99 6e 7d f4 9b e8 81 1c-85 ab dc b3 ba a3 3f db   .n}...........?.
0020 - be 55 a2 4f 63 d2 3e bb-e6 9e 0b 27 da 60 c7      .U.Oc.>....'.`.
k
SSL_accept:SSL negotiation finished successfully
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
  Inner Content Type = Handshake (22)
    KeyUpdate, Length=1
      update_not_requested (0)

write to 0x22f1caedb60 [0x22f1cb63ad0] (27 bytes => 27 (0x1B))
0000 - 17 03 03 00 16 b4 b0 80-b8 04 fd ab 0f a6 f2 5d   ...............]
0010 - d7 a4 bd 4c d9 e8 4e da-6c f2 2d                  ...L..N.l.-
SSL_accept:TLSv1.3 write server key update
SSL_do_handshake -> 1
read from 0x22f1caedb60 [0x22f1cb21963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 29                                    ....)
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
read from 0x22f1caedb60 [0x22f1cb21968] (41 bytes => 41 (0x29))
0000 - d9 16 eb ec a3 98 0a 45-01 c9 9d 65 b6 9d 8a 50   .......E...e...P
0010 - 4e 3d 45 fc eb 79 aa 69-90 0f 9e 64 55 b8 dd 8a   N=E..y.i...dU...
0020 - af ee b5 66 ee 1c 3c ef-d1                        ...f..<..
  Inner Content Type = ApplicationData (23)
client after keyupdate
server after keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
  Inner Content Type = ApplicationData (23)
write to 0x22f1caedb60 [0x22f1cb25ac3] (46 bytes => 46 (0x2E))
0000 - 17 03 03 00 29 ee f2 61-23 cc cd 43 30 df fc b2   ....)..a#..C0...
0010 - c0 66 8e 11 0e aa 11 97-1e d9 2c de 63 ac d0 d6   .f........,.c...
0020 - d8 65 49 89 60 97 29 07-12 b5 bf 1b 49 f1         .eI.`.).....I.
read from 0x22f1caedb60 [0x22f1cb21963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 13                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 19
read from 0x22f1caedb60 [0x22f1cb21968] (19 bytes => 19 (0x13))
0000 - 62 8f f0 7c 38 46 ce a4-2d 62 5f 8c 81 ee 1d 55   b..|8F..-b_....U
0010 - 6f 73 a9                                          os.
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
write to 0x22f1caedb60 [0x22f1cb25ac3] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 52 0c 85-5e b0 bb 60 91 1a da 18   .....R..^..`....
0010 - 1a 73 be 8c ed b4 f6 90-                          .s......
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
CONNECTION CLOSED
````

[TOC](README.md)

#### client

````
$ openssl s_client -connect localhost:9000 -state -debug -trace -keylogfile client-sslkeylog -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -groups x25519
Connecting to ::1
CONNECTED(000000E4)
SSL_connect:before SSL initialization
Sent TLS Record
Header:
  Version = TLS 1.0 (0x301)
  Content Type = Handshake (22)
  Length = 213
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

write to 0x21b2d4ad2e0 [0x21b2d4cdd50] (218 bytes => 218 (0xDA))
0000 - 16 03 01 00 d5 01 00 00-d1 03 03 a0 b7 18 f7 6d   ...............m
0010 - a9 93 01 2a 89 95 7f 8e-07 2f 98 22 45 e2 2f 96   ...*...../."E./.
0020 - 53 47 a7 3f 42 a6 c4 26-b5 3c 4a 20 44 92 35 04   SG.?B..&.<J D.5.
0030 - 72 71 c4 e4 91 bb 5b 5d-41 aa b0 f0 2a 13 51 ce   rq....[]A...*.Q.
0040 - 36 a7 0f 18 80 a5 87 e0-6c 01 2d f4 00 02 13 01   6.......l.-.....
0050 - 01 00 00 86 00 0b 00 02-01 00 00 0a 00 04 00 02   ................
0060 - 00 1d 00 23 00 00 00 16-00 00 00 17 00 00 00 0d   ...#............
0070 - 00 2a 00 28 09 05 09 06-09 04 04 03 05 03 06 03   .*.(............
0080 - 08 07 08 08 08 1a 08 1b-08 1c 08 09 08 0a 08 0b   ................
0090 - 08 04 08 05 08 06 04 01-05 01 06 01 00 2b 00 03   .............+..
00a0 - 02 03 04 00 2d 00 02 01-01 00 33 00 26 00 24 00   ....-.....3.&.$.
00b0 - 1d 00 20 5a 03 e8 e7 bd-4c 77 c4 19 e1 d7 8e a2   .. Z....Lw......
00c0 - 5f 8d b7 cf 78 b9 c8 c7-82 4a 1b 52 00 2a 93 fd   _...x....J.R.*..
00d0 - b5 fd 3a 00 1b 00 03 02-00 01                     ..:.......
SSL_connect:SSLv3/TLS write client hello
read from 0x21b2d4ad2e0 [0x21b2d4d2e23] (5 bytes => 5 (0x5))
0000 - 16 03 03 00 7a                                    ....z
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = Handshake (22)
  Length = 122
read from 0x21b2d4ad2e0 [0x21b2d4d2e28] (122 bytes => 122 (0x7A))
0000 - 02 00 00 76 03 03 e8 cb-55 d1 5d 7a 2e de 1b d7   ...v....U.]z....
0010 - 11 f8 6a ed 07 d9 58 89-23 2c 22 45 32 f9 e9 86   ..j...X.#,"E2...
0020 - c6 55 19 1a 1c 6d 20 44-92 35 04 72 71 c4 e4 91   .U...m D.5.rq...
0030 - bb 5b 5d 41 aa b0 f0 2a-13 51 ce 36 a7 0f 18 80   .[]A...*.Q.6....
0040 - a5 87 e0 6c 01 2d f4 13-01 00 00 2e 00 2b 00 02   ...l.-.......+..
0050 - 03 04 00 33 00 24 00 1d-00 20 39 24 1f 8f 81 8c   ...3.$... 9$....
0060 - 2c e4 2b a9 15 93 e1 da-fd e7 11 e2 2a 0f 35 9c   ,.+.........*.5.
0070 - 5e b7 20 3b 77 6f 49 f7-7b 66                     ^. ;woI.{f
SSL_connect:SSLv3/TLS write client hello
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

read from 0x21b2d4ad2e0 [0x21b2d4d2e23] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x21b2d4ad2e0 [0x21b2d4d2e28] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x21b2d4ad2e0 [0x21b2d4d2e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2d                                    ....-
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 45
read from 0x21b2d4ad2e0 [0x21b2d4d2e28] (45 bytes => 45 (0x2D))
0000 - b9 df bd 3c e7 27 b9 b3-a1 1b f9 70 e5 38 d7 eb   ...<.'.....p.8..
0010 - 11 f6 24 ff 85 ad 35 3d-c1 55 75 23 7e 38 ae 48   ..$...5=.Uu#~8.H
0020 - 46 ef ea 40 56 09 aa 9d-ae 50 39 dc 28            F..@V....P9.(
  Inner Content Type = Handshake (22)
SSL_connect:SSLv3/TLS read server hello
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

Can't use SSL_get_servername
read from 0x21b2d4ad2e0 [0x21b2d4d2e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 02 a9                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 681
read from 0x21b2d4ad2e0 [0x21b2d4d2e28] (681 bytes => 681 (0x2A9))
0000 - 91 91 07 84 a5 b0 ea 12-c0 b6 1d 5e 50 56 ed da   ...........^PV..
0010 - c2 ea a8 6b 78 cb 6d 9c-10 63 74 a3 36 cf 8f ec   ...kx.m..ct.6...
0020 - e8 a7 dc 55 e3 87 33 4e-2d 40 91 3c 56 06 9a af   ...U..3N-@.<V...
0030 - 11 cf 15 ba dc 2a c1 c3-ec 39 59 20 1e 6d 8a c6   .....*...9Y .m..
0040 - 72 dd db 12 72 52 9b 1e-3d 40 72 40 51 54 ea be   r...rR..=@r@QT..
0050 - 3e eb 6d fc aa 9b 6d b1-64 25 8b 84 10 4a fa 19   >.m...m.d%...J..
0060 - d6 d6 d3 4c f2 cc 9c f6-7d fe fd 2e 93 ba 08 11   ...L....}.......
0070 - 38 8f 97 ee 13 cd 24 9c-2a 8d 88 25 73 48 b1 58   8.....$.*..%sH.X
0080 - af fd bb 63 02 8e f1 be-8c 09 33 d7 1c 76 62 d0   ...c......3..vb.
0090 - da 4e e2 4f 2f 7d 3d 49-00 e1 ef 1c c5 b6 1d 55   .N.O/}=I.......U
00a0 - 2f 19 29 df 7f 82 e8 f6-97 84 04 c2 dc c5 6d e2   /.)...........m.
00b0 - 9c 27 6e 21 06 39 7e cd-c6 9f 2c 61 93 24 b9 08   .'n!.9~...,a.$..
00c0 - fb ec d4 03 7f e0 08 47-31 c0 a1 0a 02 86 5a cd   .......G1.....Z.
00d0 - 45 f8 dc 78 58 42 a0 1c-3e 15 fc 28 fb 81 ca 64   E..xXB..>..(...d
00e0 - 22 82 7d d8 cc 3a 6f 87-a0 db 48 38 d7 49 f0 8b   ".}..:o...H8.I..
00f0 - b7 62 b3 38 99 4a c8 fa-07 00 62 26 09 00 5b 95   .b.8.J....b&..[.
0100 - 56 77 de 60 3f 73 4b bb-a4 0b 82 fa f5 f0 95 60   Vw.`?sK........`
0110 - ce 72 7a 43 74 8d c5 23-bd d7 77 cc 05 4f 36 21   .rzCt..#..w..O6!
0120 - 29 b5 cd 33 80 66 16 74-00 16 f4 57 29 71 c6 f4   )..3.f.t...W)q..
0130 - 69 f0 41 f3 f2 40 14 62-05 c8 4c 60 a6 f6 51 f4   i.A..@.b..L`..Q.
0140 - 3b fb 7c 6e c9 36 a4 35-ce 6f e0 1b 5f 49 cb f4   ;.|n.6.5.o.._I..
0150 - c2 c3 66 28 25 77 2f 31-1f 17 24 ea 6e 61 c5 fb   ..f(%w/1..$.na..
0160 - 4d f7 5e 46 61 8e 4c 5c-5c 07 3b 54 c1 7a b2 52   M.^Fa.L\\.;T.z.R
0170 - e3 a6 b9 38 f7 8f a9 36-77 e8 5c 3b 81 12 d2 2f   ...8...6w.\;.../
0180 - 52 10 e4 2d a6 a4 30 bf-6e ec 18 76 a6 6b f9 a2   R..-..0.n..v.k..
0190 - d5 81 a0 f9 b2 9d 24 63-39 9d a9 5c 81 1b 2a b2   ......$c9..\..*.
01a0 - fd 7e 82 a1 b2 4e a2 d1-a2 17 08 57 e7 df 1f a5   .~...N.....W....
01b0 - 93 a7 5e 1b 9e ce 5e 98-a0 e3 10 1d 3c 0d 5c 95   ..^...^.....<.\.
01c0 - c3 5c 37 e1 b7 b1 90 ce-b0 27 95 a3 2c 2c 5c dc   .\7......'..,,\.
01d0 - 73 c6 a7 67 65 78 7c 9b-4c 0c 6a d6 e6 15 0e 2d   s..gex|.L.j....-
01e0 - 12 75 44 56 df c6 11 87-f4 08 a7 7f d6 7e b7 75   .uDV.........~.u
01f0 - 92 32 0a cc 5d 51 21 f5-e6 d9 b1 fc fe d8 a4 c1   .2..]Q!.........
0200 - 91 0c a0 89 9b e9 32 7f-bd 91 d1 3c 13 89 02 f1   ......2....<....
0210 - 7f f5 14 d5 7a b4 b5 8f-e3 4a 48 3c 3f 9b 72 18   ....z....JH<?.r.
0220 - ea a1 71 a9 50 c4 11 66-d3 c9 a1 da 56 3b 86 14   ..q.P..f....V;..
0230 - 40 90 fe 0e 21 0d dc 85-cc 48 7a 39 f3 a0 bc 18   @...!....Hz9....
0240 - dd 9c 80 67 f8 eb 4b bd-e0 9f fc a7 b2 86 95 c3   ...g..K.........
0250 - 31 89 74 2d 7e d2 18 99-1e 2a 42 3e b8 18 f3 3e   1.t-~....*B>...>
0260 - 8c c1 24 2a 38 01 60 41-10 c7 93 2e 85 58 74 fa   ..$*8.`A.....Xt.
0270 - de 03 45 28 3a 3d 73 1e-fc 5a 4b ba 6e 52 ed 52   ..E(:=s..ZK.nR.R
0280 - c9 3f 65 ee b6 34 27 99-03 4a 35 8b 67 15 54 18   .?e..4'..J5.g.T.
0290 - 13 92 27 63 57 a1 a7 0c-48 76 af ce c0 16 dd 8b   ..'cW...Hv......
02a0 - dc 3c 1b 6e fd 9f 7b b9-23                        .<.n..{.#
  Inner Content Type = Handshake (22)
SSL_connect:TLSv1.3 read encrypted extensions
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

depth=0 C=KR, ST=KN, L=GJ, O=Test, OU=Test, CN=test.com
verify error:num=20:unable to get local issuer certificate
verify return:1
depth=0 C=KR, ST=KN, L=GJ, O=Test, OU=Test, CN=test.com
verify error:num=21:unable to verify the first certificate
verify return:1
depth=0 C=KR, ST=KN, L=GJ, O=Test, OU=Test, CN=test.com
verify return:1
read from 0x21b2d4ad2e0 [0x21b2d4d2e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 80                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 128
read from 0x21b2d4ad2e0 [0x21b2d4d2e28] (128 bytes => 128 (0x80))
0000 - 1c 26 63 39 05 92 c6 a9-71 4d 93 37 e5 1f 9d 07   .&c9....qM.7....
0010 - a2 c3 4d f3 d3 87 a5 44-da fc 48 f7 03 c5 93 83   ..M....D..H.....
0020 - 0a 52 c8 35 ff c3 38 9c-48 88 d4 cc 76 73 1e 27   .R.5..8.H...vs.'
0030 - ba a0 5b 6c a1 31 ff c1-45 03 b2 14 ba 8f 62 ea   ..[l.1..E.....b.
0040 - 7c 87 ed 01 5d 20 62 aa-e0 56 e4 6e b7 5f ca 59   |...] b..V.n._.Y
0050 - 15 f7 e3 8a a6 37 35 7a-7a 22 0f a8 cd 02 4c 83   .....75zz"....L.
0060 - 1c 64 22 b2 dc b3 65 6c-94 26 98 30 e5 aa f6 2d   .d"...el.&.0...-
0070 - a4 e5 39 dc 51 4f 0a fd-43 cb 9c 59 d9 19 e5 1f   ..9.QO..C..Y....
  Inner Content Type = Handshake (22)
SSL_connect:SSLv3/TLS read server certificate
    CertificateVerify, Length=107
      Signature Algorithm: ecdsa_secp384r1_sha384 (0x0503)
      Signature (len=103): 3065023100A257D27AE2CBC400ED6B2162C88635621014A61237B78EBF0688F06A4F87949CD758FA5B35D6DC9DFC257ACEDB04863002305371D6A99180CABE0BE9B4EDB249EFBE3734FD9DEF29A58603F81E595E645181D170FF953E57F305BB9A530BCEC0398B

read from 0x21b2d4ad2e0 [0x21b2d4d2e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x21b2d4ad2e0 [0x21b2d4d2e28] (53 bytes => 53 (0x35))
0000 - 28 6b 14 fe 1e 0b 69 3d-a9 f4 c9 fd 8c ed 27 0e   (k....i=......'.
0010 - 0a c3 eb e1 67 d2 78 a5-e3 63 63 8b 40 d5 f1 f7   ....g.x..cc.@...
0020 - 1a 56 a7 c4 0f a8 70 4e-30 a5 57 c2 74 8f d6 d7   .V....pN0.W.t...
0030 - 0e 60 69 45 b3                                    .`iE.
  Inner Content Type = Handshake (22)
SSL_connect:TLSv1.3 read server certificate verify
    Finished, Length=32
      verify_data (len=32): 4B080793FE4EC8F378A831768FFA4F451B68031F77B725D7FBB72D37751EB98C

SSL_connect:SSLv3/TLS read finished
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
    change_cipher_spec (1)

SSL_connect:SSLv3/TLS write change cipher spec
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
  Inner Content Type = Handshake (22)
    Finished, Length=32
      verify_data (len=32): 7DFCBD8C72AD25ADF56D9E09AE260C5A3DD0C7A683798C42C9A67631E6E3183F

write to 0x21b2d4ad2e0 [0x21b2d4cdd50] (64 bytes => 64 (0x40))
0000 - 14 03 03 00 01 01 17 03-03 00 35 bc 7e 55 42 0e   ..........5.~UB.
0010 - a0 81 27 8c 6e c1 7e 51-98 fc 7f 0c 04 0b 32 af   ..'.n.~Q......2.
0020 - 0f db 42 37 94 29 40 24-f0 2c 7b 8c 53 98 26 b5   ..B7.)@$.,{.S.&.
0030 - f8 db bd 6b 4b 8f b0 fd-a2 11 41 23 6f 7a 10 52   ...kK.....A#oz.R
SSL_connect:SSLv3/TLS write finished
---
Certificate chain
 0 s:C=KR, ST=KN, L=GJ, O=Test, OU=Test, CN=test.com
   i:C=KR, ST=KN, L=GJ, O=Test, OU=Test, CN=Test Root
   a:PKEY: EC, (secp384r1); sigalg: ecdsa-with-SHA256
   v:NotBefore: May 13 22:20:02 2026 GMT; NotAfter: May 13 22:20:02 2027 GMT
---
Server certificate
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
subject=C=KR, ST=KN, L=GJ, O=Test, OU=Test, CN=test.com
issuer=C=KR, ST=KN, L=GJ, O=Test, OU=Test, CN=Test Root
---
No client certificate CA names sent
Peer signing digest: SHA384
Peer signature type: ecdsa_secp384r1_sha384
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 1060 bytes and written 282 bytes
Verification error: unable to verify the first certificate
---
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
Protocol: TLSv1.3
Server public key is 384 bit
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 21 (unable to verify the first certificate)
---
read from 0x21b2d4ad2e0 [0x21b2d4c77e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 ea                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
read from 0x21b2d4ad2e0 [0x21b2d4c77e8] (234 bytes => 234 (0xEA))
0000 - bc 89 c2 b5 d5 17 0f 14-ce 57 95 b9 f9 21 a4 70   .........W...!.p
0010 - ca c5 af 2f 20 db b6 18-f4 d8 c9 c2 61 fb aa 5f   .../ .......a.._
0020 - 35 d6 5e 9b 0b c3 e7 55-02 25 b3 ee d5 f2 a9 a7   5.^....U.%......
0030 - 65 5f f2 49 21 77 0b 8c-be b2 b2 b9 ca 84 9b e5   e_.I!w..........
0040 - 03 b0 b1 d3 1e 11 82 e8-94 65 46 88 c7 00 30 b7   .........eF...0.
0050 - d2 fd 0e 2d d8 1f 61 d2-38 92 52 56 e2 1c 9f fd   ...-..a.8.RV....
0060 - 87 b6 cc ea 06 bf 79 2f-82 b2 7f f3 6e c2 5e c3   ......y/....n.^.
0070 - 85 a7 6e 65 5c 61 e5 d8-dd 38 1d 83 da 0e 09 17   ..ne\a...8......
0080 - 14 d8 61 98 6e d7 f8 a5-7c 4c b9 8a c1 b3 4b 20   ..a.n...|L....K
0090 - 54 1a 41 3f 11 11 a9 2a-45 c3 b5 1d 69 f5 1c 77   T.A?...*E...i..w
00a0 - 62 64 b0 c0 75 4e 5d 91-2b e9 e6 3f 64 d6 ba 92   bd..uN].+..?d...
00b0 - ce 69 77 cc bf 52 2d ef-2c 12 77 5a 63 03 d2 b5   .iw..R-.,.wZc...
00c0 - 27 18 7e c5 e0 68 8f c9-7e 0f 6d fc 3a d7 ae fd   '.~..h..~.m.:...
00d0 - 35 89 6e ec a3 f2 e9 53-9a dd 2f 7e 24 ba ac 62   5.n....S../~$..b
00e0 - 34 61 cf 14 3a 30 df c1-e1 42                     4a..:0...B
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=1131650715
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 8EE4566938FE2D12594CF57898647A623109BC8B8C87F6059802A4F5D897714839E774D68931182C7F7B8DD4D0B4D25E8B17D898CF845AB6809CDEABDA1712FAE132A156CF2F4719FEC6064F92347ADA71E0B5A903518914B3AC551594E3276C086C4C24FA48FB31A83EF6F215EACF31A95E821BB24BC27311D458A04BA88A241A618204261376F222BE4F03B51D0D88234B4986A703C91C2D87A0BB202EF60BEADDFB3CA822B73E70B60ED524472D41761AB347324A1EE66615C1B29DFE1A8D
        No extensions

---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_128_GCM_SHA256
    Session-ID: 27D4F81BF71BF0AAB4FA931A25ED1DE4611EB89B7D2AE966EACDBFDED6712C82
    Session-ID-ctx:
    Resumption PSK: 852D99FA83F89F7E630C00912566FA272C6E876855F1D7F5CC721BB03159E34A
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 8e e4 56 69 38 fe 2d 12-59 4c f5 78 98 64 7a 62   ..Vi8.-.YL.x.dzb
    0010 - 31 09 bc 8b 8c 87 f6 05-98 02 a4 f5 d8 97 71 48   1.............qH
    0020 - 39 e7 74 d6 89 31 18 2c-7f 7b 8d d4 d0 b4 d2 5e   9.t..1.,.{.....^
    0030 - 8b 17 d8 98 cf 84 5a b6-80 9c de ab da 17 12 fa   ......Z.........
    0040 - e1 32 a1 56 cf 2f 47 19-fe c6 06 4f 92 34 7a da   .2.V./G....O.4z.
    0050 - 71 e0 b5 a9 03 51 89 14-b3 ac 55 15 94 e3 27 6c   q....Q....U...'l
    0060 - 08 6c 4c 24 fa 48 fb 31-a8 3e f6 f2 15 ea cf 31   .lL$.H.1.>.....1
    0070 - a9 5e 82 1b b2 4b c2 73-11 d4 58 a0 4b a8 8a 24   .^...K.s..X.K..$
    0080 - 1a 61 82 04 26 13 76 f2-22 be 4f 03 b5 1d 0d 88   .a..&.v.".O.....
    0090 - 23 4b 49 86 a7 03 c9 1c-2d 87 a0 bb 20 2e f6 0b   #KI.....-... ...
    00a0 - ea dd fb 3c a8 22 b7 3e-70 b6 0e d5 24 47 2d 41   ...<.".>p...$G-A
    00b0 - 76 1a b3 47 32 4a 1e e6-66 15 c1 b2 9d fe 1a 8d   v..G2J..f.......

    Start Time: 1796201675
    Timeout   : 7200 (sec)
    Verify return code: 21 (unable to verify the first certificate)
    Extended master secret: no
    Max Early Data: 0
---
SSL_connect:SSLv3/TLS read server session ticket
read R BLOCK
read from 0x21b2d4ad2e0 [0x21b2d4c77e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 ea                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
read from 0x21b2d4ad2e0 [0x21b2d4c77e8] (234 bytes => 234 (0xEA))
0000 - fc 3e f3 8d 76 2e b4 9c-bb 02 62 c4 3d b6 eb c1   .>..v.....b.=...
0010 - 03 3c 2c e2 53 e7 49 de-e0 7e 39 33 8c f1 2f 6d   .<,.S.I..~93../m
0020 - 3a 01 56 77 c3 fc 72 59-70 22 3d 7f fc 7a e8 8e   :.Vw..rYp"=..z..
0030 - 93 cc 0a 8b 2b a2 2f 85-65 d4 4e 7d 45 06 76 18   ....+./.e.N}E.v.
0040 - a6 f8 0e 7c 8b 35 e3 5f-89 6f f0 39 1e 97 6a e6   ...|.5._.o.9..j.
0050 - 97 17 1b 4b 4a 3a 02 07-5c fb 3b 84 9b 6f a2 0c   ...KJ:..\.;..o..
0060 - b5 05 ed 61 9a 46 48 52-31 bb 5e 1e 1d cc b9 77   ...a.FHR1.^....w
0070 - 19 7e c0 51 03 66 87 38-06 2d de 05 cc 34 b6 aa   .~.Q.f.8.-...4..
0080 - e8 b5 fa 7a 33 91 3d 62-9f 0b 48 50 d5 b4 7b f5   ...z3.=b..HP..{.
0090 - 4c 9b 45 b9 ea f5 4a d7-fb cd 6d 57 f5 7d 7b 46   L.E...J...mW.}{F
00a0 - c5 09 2f 25 17 26 7a 0d-e4 49 f1 fe a3 c8 ab 7a   ../%.&z..I.....z
00b0 - ce de f8 31 d7 69 11 29-a5 a9 47 d3 09 84 78 a3   ...1.i.)..G...x.
00c0 - 93 31 26 34 ff 37 d3 1a-40 21 31 89 43 b7 00 11   .1&4.7..@!1.C...
00d0 - a7 c6 3b 9d 27 8e 7e 01-90 05 1d f0 80 02 e9 40   ..;.'.~........@
00e0 - 8d 6c bb df fb bb a1 d2-02 6d                     .l.......m
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=1375226423
        ticket_nonce (len=8): 0000000000000001
        ticket (len=192): 8EE4566938FE2D12594CF57898647A629A7244EF187CDAA61FA5E8E7570CD989C430643745578E6B04AC4BF66D46B84070F3A79DBDC8947940209EB17108DE48C58A3CF052D43F5ABEA16D6E7496D138CC1F3898BCDDBA3D61A84A66E4E6628C0F0CD997A2A3A2960F65B27E51AE38EC474C80AC075204993849BF361E79A970D6B5E5D351D5319DE3A0ECE3190EA1CE9D2C85BA12BB115C56AD9BE3DE840BC9C0E609F118ED37EE400246D3878E33A7FFDE7D9B9492A7DC79D8608499D44A8B
        No extensions

---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_128_GCM_SHA256
    Session-ID: 436BD89ED68EFF5DD16F7123F7A26AE3E48BD6F10DE6C709B239256720EEABB2
    Session-ID-ctx:
    Resumption PSK: F583F3C0FF88240A6546C1BE3F98B733C528650ABD2479B4BC2638E02F176AC6
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 8e e4 56 69 38 fe 2d 12-59 4c f5 78 98 64 7a 62   ..Vi8.-.YL.x.dzb
    0010 - 9a 72 44 ef 18 7c da a6-1f a5 e8 e7 57 0c d9 89   .rD..|......W...
    0020 - c4 30 64 37 45 57 8e 6b-04 ac 4b f6 6d 46 b8 40   .0d7EW.k..K.mF.@
    0030 - 70 f3 a7 9d bd c8 94 79-40 20 9e b1 71 08 de 48   p......y@ ..q..H
    0040 - c5 8a 3c f0 52 d4 3f 5a-be a1 6d 6e 74 96 d1 38   ..<.R.?Z..mnt..8
    0050 - cc 1f 38 98 bc dd ba 3d-61 a8 4a 66 e4 e6 62 8c   ..8....=a.Jf..b.
    0060 - 0f 0c d9 97 a2 a3 a2 96-0f 65 b2 7e 51 ae 38 ec   .........e.~Q.8.
    0070 - 47 4c 80 ac 07 52 04 99-38 49 bf 36 1e 79 a9 70   GL...R..8I.6.y.p
    0080 - d6 b5 e5 d3 51 d5 31 9d-e3 a0 ec e3 19 0e a1 ce   ....Q.1.........
    0090 - 9d 2c 85 ba 12 bb 11 5c-56 ad 9b e3 de 84 0b c9   .,.....\V.......
    00a0 - c0 e6 09 f1 18 ed 37 ee-40 02 46 d3 87 8e 33 a7   ......7.@.F...3.
    00b0 - ff de 7d 9b 94 92 a7 dc-79 d8 60 84 99 d4 4a 8b   ..}.....y.`...J.

    Start Time: 1796201675
    Timeout   : 7200 (sec)
    Verify return code: 21 (unable to verify the first certificate)
    Extended master secret: no
    Max Early Data: 0
---
SSL_connect:SSLv3/TLS read server session ticket
read R BLOCK
client before keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
  Inner Content Type = ApplicationData (23)
write to 0x21b2d4ad2e0 [0x21b2d4cb943] (47 bytes => 47 (0x2F))
0000 - 17 03 03 00 2a 67 90 cc-fd 28 62 c7 1a c0 45 31   ....*g...(b...E1
0010 - cc d6 a1 ec 0e 04 0a 97-20 b1 1f 40 b7 85 c1 0d   ........ ..@....
0020 - 0d 6a ab 78 10 a9 5e 33-20 a4 e6 3f a8 9c da      .j.x..^3 ..?...
read from 0x21b2d4ad2e0 [0x21b2d4c77e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2a                                    ....*
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
read from 0x21b2d4ad2e0 [0x21b2d4c77e8] (42 bytes => 42 (0x2A))
0000 - c0 bf 31 3d 91 c4 c3 0c-d5 dc 57 99 6e 7d f4 9b   ..1=......W.n}..
0010 - e8 81 1c 85 ab dc b3 ba-a3 3f db be 55 a2 4f 63   .........?..U.Oc
0020 - d2 3e bb e6 9e 0b 27 da-60 c7                     .>....'.`.
  Inner Content Type = ApplicationData (23)
server before keyupdate
read from 0x21b2d4ad2e0 [0x21b2d4c77e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 16                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
read from 0x21b2d4ad2e0 [0x21b2d4c77e8] (22 bytes => 22 (0x16))
0000 - b4 b0 80 b8 04 fd ab 0f-a6 f2 5d d7 a4 bd 4c d9   ..........]...L.
0010 - e8 4e da 6c f2 2d                                 .N.l.-
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    KeyUpdate, Length=1
      update_not_requested (0)

SSL_connect:TLSv1.3 read server key update
read R BLOCK
client after keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
  Inner Content Type = ApplicationData (23)
write to 0x21b2d4ad2e0 [0x21b2d4cb943] (46 bytes => 46 (0x2E))
0000 - 17 03 03 00 29 d9 16 eb-ec a3 98 0a 45 01 c9 9d   ....).......E...
0010 - 65 b6 9d 8a 50 4e 3d 45-fc eb 79 aa 69 90 0f 9e   e...PN=E..y.i...
0020 - 64 55 b8 dd 8a af ee b5-66 ee 1c 3c ef d1         dU......f..<..
read from 0x21b2d4ad2e0 [0x21b2d4c77e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 29                                    ....)
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
read from 0x21b2d4ad2e0 [0x21b2d4c77e8] (41 bytes => 41 (0x29))
0000 - ee f2 61 23 cc cd 43 30-df fc b2 c0 66 8e 11 0e   ..a#..C0....f...
0010 - aa 11 97 1e d9 2c de 63-ac d0 d6 d8 65 49 89 60   .....,.c....eI.`
0020 - 97 29 07 12 b5 bf 1b 49-f1                        .).....I.
  Inner Content Type = ApplicationData (23)
server after keyupdate
Q
DONE
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 19
  Inner Content Type = Alert (21)
write to 0x21b2d4ad2e0 [0x21b2d4cb943] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 62 8f f0-7c 38 46 ce a4 2d 62 5f   .....b..|8F..-b_
0010 - 8c 81 ee 1d 55 6f 73 a9-                          ....Uos.
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
read from 0x21b2d4ad2e0 [0x21b2d0348f0] (16384 bytes => 24 (0x18))
0000 - 17 03 03 00 13 52 0c 85-5e b0 bb 60 91 1a da 18   .....R..^..`....
0010 - 1a 73 be 8c ed b4 f6 90-                          .s......
read from 0x21b2d4ad2e0 [0x21b2d0348f0] (16384 bytes => 0)
````

[TOC](README.md)

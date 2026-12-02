#### client

````
$ openssl s_client -connect localhost:9000 -state -debug -trace -keylogfile client-sslkeylog -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -groups x25519
Connecting to ::1
CONNECTED(00000214)
SSL_connect:before SSL initialization
Sent TLS Record
Header:
  Version = TLS 1.0 (0x301)
  Content Type = Handshake (22)
  Length = 213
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

write to 0x1db4b67cb90 [0x1db4b69dd50] (218 bytes => 218 (0xDA))
0000 - 16 03 01 00 d5 01 00 00-d1 03 03 bb b4 5b 6b ba   .............[k.
0010 - c2 c0 5a 07 28 14 de 25-74 5e 0c 18 a9 69 b1 7a   ..Z.(..%t^...i.z
0020 - 09 23 63 d3 0d f3 78 5d-ed 01 32 20 e5 73 4c 67   .#c...x]..2 .sLg
0030 - e0 cd 63 d7 72 1a d7 38-67 f9 6a 88 32 cc 4d 7e   ..c.r..8g.j.2.M~
0040 - 7b 6a 22 a3 34 c9 fb 6e-9d ec 7a 61 00 02 13 01   {j".4..n..za....
0050 - 01 00 00 86 00 0b 00 02-01 00 00 0a 00 04 00 02   ................
0060 - 00 1d 00 23 00 00 00 16-00 00 00 17 00 00 00 0d   ...#............
0070 - 00 2a 00 28 09 05 09 06-09 04 04 03 05 03 06 03   .*.(............
0080 - 08 07 08 08 08 1a 08 1b-08 1c 08 09 08 0a 08 0b   ................
0090 - 08 04 08 05 08 06 04 01-05 01 06 01 00 2b 00 03   .............+..
00a0 - 02 03 04 00 2d 00 02 01-01 00 33 00 26 00 24 00   ....-.....3.&.$.
00b0 - 1d 00 20 51 26 df c2 86-70 f4 03 47 0e 7a 25 f8   .. Q&...p..G.z%.
00c0 - c2 31 87 4d c2 34 2c d7-b6 e8 85 d8 71 69 25 ab   .1.M.4,.....qi%.
00d0 - 11 3f 1f 00 1b 00 03 02-00 01                     .?........
SSL_connect:SSLv3/TLS write client hello
read from 0x1db4b67cb90 [0x1db4b6a2e23] (5 bytes => 5 (0x5))
0000 - 16 03 03 00 7a                                    ....z
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = Handshake (22)
  Length = 122
read from 0x1db4b67cb90 [0x1db4b6a2e28] (122 bytes => 122 (0x7A))
0000 - 02 00 00 76 03 03 86 14-d3 aa a8 ed 50 61 f8 37   ...v........Pa.7
0010 - 7b 6c b6 71 1f 57 fb 74-1e f9 ec f4 f8 1f 9a 21   {l.q.W.t.......!
0020 - 85 de b3 61 20 45 20 e5-73 4c 67 e0 cd 63 d7 72   ...a E .sLg..c.r
0030 - 1a d7 38 67 f9 6a 88 32-cc 4d 7e 7b 6a 22 a3 34   ..8g.j.2.M~{j".4
0040 - c9 fb 6e 9d ec 7a 61 13-01 00 00 2e 00 2b 00 02   ..n..za......+..
0050 - 03 04 00 33 00 24 00 1d-00 20 c9 7e 15 fb 23 f2   ...3.$... .~..#.
0060 - 59 bf 80 0c e1 0f 8c 7e-93 4b d8 3f 81 0f ac 5c   Y......~.K.?...\
0070 - b8 d7 28 2f e9 55 b3 45-10 6d                     ..(/.U.E.m
SSL_connect:SSLv3/TLS write client hello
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

read from 0x1db4b67cb90 [0x1db4b6a2e23] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x1db4b67cb90 [0x1db4b6a2e28] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x1db4b67cb90 [0x1db4b6a2e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2d                                    ....-
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 45
read from 0x1db4b67cb90 [0x1db4b6a2e28] (45 bytes => 45 (0x2D))
0000 - 87 9f b9 97 4e 8a 2e 7e-52 42 70 76 65 af 14 4c   ....N..~RBpve..L
0010 - 89 74 db af fe df cd dc-8a e6 c3 93 ed 2d c1 98   .t...........-..
0020 - 2a d5 1b f7 bf 83 6a 35-4f 69 89 7c 45            *.....j5Oi.|E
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
read from 0x1db4b67cb90 [0x1db4b6a2e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 02 a9                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 681
read from 0x1db4b67cb90 [0x1db4b6a2e28] (681 bytes => 681 (0x2A9))
0000 - d1 84 32 7c 1c d9 8d 6a-c5 5a 26 c4 64 6b c6 b3   ..2|...j.Z&.dk..
0010 - fa 29 0d a0 dc b3 18 7e-cb fa ca d4 34 b5 33 71   .).....~....4.3q
0020 - 52 dd af a3 79 bd db b6-f6 f2 36 22 88 79 8d c3   R...y.....6".y..
0030 - 5d 31 9d 7d 81 45 e3 51-cb 3e e7 f7 a6 5d 93 38   ]1.}.E.Q.>...].8
0040 - 26 52 7f 63 a8 f4 65 6c-e8 6b 16 0b 0d 87 ca d1   &R.c..el.k......
0050 - 29 a4 da fb 4a a3 e7 48-53 cb 8f 1c ce 6f 4a 4c   )...J..HS....oJL
0060 - db dc 3d de 81 d9 a7 6f-bb eb 5e 5c 98 5b 8f d8   ..=....o..^\.[..
0070 - fe bf c8 fc b1 f4 c0 26-b1 f3 46 88 b3 83 34 7b   .......&..F...4{
0080 - 11 18 3a 2e 51 87 4d 28-77 d5 23 bc 59 a6 a9 11   ..:.Q.M(w.#.Y...
0090 - 4b 48 0b 7e f1 07 d5 65-ff 54 33 7e 7e b0 73 a6   KH.~...e.T3~~.s.
00a0 - 71 6c b2 bc 08 c7 07 0b-e8 71 25 a0 e5 1c 36 ef   ql.......q%...6.
00b0 - 1d 62 0d 2d dc 8c 1f 4b-4c cc fd bc 4b b9 00 0d   .b.-...KL...K...
00c0 - c3 7c 24 34 f7 e2 9b 1e-fc 18 a0 46 16 aa 69 ef   .|$4.......F..i.
00d0 - d5 c0 11 af 7f 44 d4 35-9e 2a 33 e6 53 84 55 7f   .....D.5.*3.S.U.
00e0 - 0b 9c 83 8d 1e 86 a7 f3-7e 00 b4 b6 e5 b7 75 49   ........~.....uI
00f0 - 5f 8f d1 d0 84 bd 9b d8-a2 e5 3c 65 84 85 36 2a   _.........<e..6*
0100 - 96 ce e9 4f 13 52 48 b9-2b 4d 34 bb 6b 45 a0 fd   ...O.RH.+M4.kE..
0110 - 8f 0d 6a 6d b5 cc 14 52-62 c8 98 2e e5 09 1e 20   ..jm...Rb......
0120 - d7 a4 c9 8a 2b c6 2c 5a-11 d9 40 6d b5 2b e3 38   ....+.,Z..@m.+.8
0130 - e5 bb 46 3d 2e 61 a8 5e-21 77 96 26 8f 72 23 ee   ..F=.a.^!w.&.r#.
0140 - 59 ca 4c f5 20 77 a1 81-82 0a 07 11 e8 b4 0a 45   Y.L. w.........E
0150 - 2f 93 86 7e 2e 2d 59 a8-b8 1a 30 36 5f 44 50 e3   /..~.-Y...06_DP.
0160 - 5a 9f ea 7d 5e 7e bb 5a-20 f4 20 84 4c 03 4c 49   Z..}^~.Z . .L.LI
0170 - e7 ad 21 f8 dc 39 26 bb-16 33 a0 e5 1e 85 09 ea   ..!..9&..3......
0180 - b9 ff f0 fe 94 fc 63 77-4a 62 f7 31 9c 85 24 86   ......cwJb.1..$.
0190 - c1 33 5f 25 aa 26 aa d3-c4 48 0b 88 84 92 39 29   .3_%.&...H....9)
01a0 - 3c 94 7e 41 98 be c5 25-5e de 33 d8 40 42 6d 34   <.~A...%^.3.@Bm4
01b0 - 2e f5 b3 e3 ce 3a a9 ad-41 6a 4b 14 23 43 42 5f   .....:..AjK.#CB_
01c0 - be 62 12 ce 67 26 c5 ae-32 70 a5 d1 2c a0 5d ab   .b..g&..2p..,.].
01d0 - dd 00 80 90 34 10 a0 2a-7a 39 11 28 b9 47 90 b1   ....4..*z9.(.G..
01e0 - de ee 6f cf 55 1a 19 b5-6b a7 33 4a 6d b6 81 83   ..o.U...k.3Jm...
01f0 - fa af 21 a2 0e 12 45 83-ea 12 ca df 84 68 3d dd   ..!...E......h=.
0200 - 28 49 68 4a 0c 42 8f 0c-48 d5 6b 08 11 b4 fe d4   (IhJ.B..H.k.....
0210 - 7d 07 ce ce d6 1f 12 5f-b3 e3 b0 0a 73 db 19 8e   }......_....s...
0220 - 8d da b7 7e 1a 5b 6a 47-cc 67 f8 26 7d 10 3f 4f   ...~.[jG.g.&}.?O
0230 - ff 94 84 b1 e3 5b 51 b9-57 41 84 0d 32 07 cf f7   .....[Q.WA..2...
0240 - 1d 60 0b 57 75 5d b8 4d-5c aa 28 33 52 2d 11 a4   .`.Wu].M\.(3R-..
0250 - 1a 95 b1 74 7e 61 31 d0-32 0a aa f6 93 c1 71 56   ...t~a1.2.....qV
0260 - a9 05 aa dc 6f 5e 86 ef-ed 76 60 30 bd 53 39 af   ....o^...v`0.S9.
0270 - d4 95 e5 54 09 93 83 02-d1 18 0d 05 77 9b 1e a5   ...T........w...
0280 - fc 19 9d 24 11 a1 8a 00-85 f5 55 9f be da 1b e0   ...$......U.....
0290 - d5 5c f3 7a 95 a9 b8 50-db 81 91 f9 c3 ab 5b 7e   .\.z...P......[~
02a0 - d9 9f e5 61 bc 9f f6 44-da                        ...a...D.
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
read from 0x1db4b67cb90 [0x1db4b6a2e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 81                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 129
read from 0x1db4b67cb90 [0x1db4b6a2e28] (129 bytes => 129 (0x81))
0000 - 56 8b fe c6 0f 46 62 f9-7a cf ee 3d 51 43 16 c4   V....Fb.z..=QC..
0010 - 3c 9b 58 c5 6d 88 94 2f-0d 86 b0 00 3d 8d 83 97   <.X.m../....=...
0020 - 41 e6 e9 2c d1 62 30 9d-25 58 12 24 f8 43 ac 0a   A..,.b0.%X.$.C..
0030 - 45 09 b8 ae 0b 68 ec 63-1e 3c 3f 00 91 73 fd a9   E....h.c.<?..s..
0040 - 12 ae 13 92 1c 5a cc 3c-96 fd 9f 6d 79 d1 8c bd   .....Z.<...my...
0050 - eb 1b 5f 7b c8 66 79 ea-7a 0a f2 16 c7 39 3a 4b   .._{.fy.z....9:K
0060 - d5 99 f6 37 53 e0 18 d8-95 b5 78 c7 9f aa 2e d4   ...7S.....x.....
0070 - e8 f6 33 32 9c 89 43 ee-95 52 a5 38 db 04 fe ce   ..32..C..R.8....
0080 - 68                                                h
  Inner Content Type = Handshake (22)
SSL_connect:SSLv3/TLS read server certificate
    CertificateVerify, Length=108
      Signature Algorithm: ecdsa_secp384r1_sha384 (0x0503)
      Signature (len=104): 3066023100AFC755E79B0638D705B24154755A3739177B50369F3953871051F4A0CCF792BDAA44872CAC319A66141B2C6E9242A6CE02310091138CA9CB93BF197501781C42BA53BD35A5112BC065871916C90A96D6AC31C0F8C4EC59CE2AA8189175BE84844053F5

read from 0x1db4b67cb90 [0x1db4b6a2e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x1db4b67cb90 [0x1db4b6a2e28] (53 bytes => 53 (0x35))
0000 - 2f 4d cc 24 02 6e e2 ac-6e c3 35 98 c9 eb a0 ba   /M.$.n..n.5.....
0010 - 78 19 8b b3 d1 b1 7d e9-e0 c5 b5 49 a0 9b 77 d8   x.....}....I..w.
0020 - 3b 92 3f fe 67 c0 7f d5-53 a6 7c 42 4b 2b 5a 9e   ;.?.g...S.|BK+Z.
0030 - 8b cd 6d 90 59                                    ..m.Y
  Inner Content Type = Handshake (22)
SSL_connect:TLSv1.3 read server certificate verify
    Finished, Length=32
      verify_data (len=32): FA815C8E48A78F109B8607A7DC4A80E34C0A9987DE941261CE8E1FD7DBFB0F16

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
      verify_data (len=32): B5C41CD01419E50BCD06DCAAA5861765230CCCF21C595CB42D75B40E8231F178

write to 0x1db4b67cb90 [0x1db4b69dd50] (64 bytes => 64 (0x40))
0000 - 14 03 03 00 01 01 17 03-03 00 35 22 13 1b 18 44   ..........5"...D
0010 - cf 8c 50 9c b1 9a 4b e0-35 c4 c5 49 b1 54 34 f0   ..P...K.5..I.T4.
0020 - 72 e4 2b 32 76 3b af 3b-b2 7e 44 64 22 9d cc 7f   r.+2v;.;.~Dd"...
0030 - 77 a1 fa 4a f6 ad 1e a8-4e aa ad 7c 41 24 32 cd   w..J....N..|A$2.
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
SSL handshake has read 1061 bytes and written 282 bytes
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
read from 0x1db4b67cb90 [0x1db4b6977e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 ea                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
read from 0x1db4b67cb90 [0x1db4b6977e8] (234 bytes => 234 (0xEA))
0000 - 7a 08 3f a6 c0 27 82 db-88 61 30 34 bf 06 72 68   z.?..'...a04..rh
0010 - c7 30 de 05 14 d7 28 f2-05 c7 c0 f3 3f 29 8b 84   .0....(.....?)..
0020 - 83 fd a4 0f fc 47 4e ca-59 7c 24 62 d3 19 2f c5   .....GN.Y|$b../.
0030 - a1 6b 12 d5 f4 0b 11 fb-de 0d ed 16 9e be 3a 03   .k............:.
0040 - 9d ca 93 92 a1 3c ae f8-b3 e7 fe a6 dc 2c 65 61   .....<.......,ea
0050 - 12 65 c8 fa 43 4c ca 2b-4e 25 5a af 2c 57 52 dc   .e..CL.+N%Z.,WR.
0060 - b2 e7 ef ab ce 3c 17 c0-47 35 e0 1d 78 86 db 2e   .....<..G5..x...
0070 - 49 00 12 f4 52 d9 d0 3a-25 3e f7 49 04 02 40 b8   I...R..:%>.I..@.
0080 - df 9d 66 b7 e0 fb 1f 67-d9 32 9a 70 3a 19 1b 6d   ..f....g.2.p:..m
0090 - ae cc 4a 04 25 86 1b 13-d9 14 e5 19 2c 80 86 76   ..J.%.......,..v
00a0 - e6 76 ff 89 d7 f7 d7 03-0b d6 1b bb 70 b9 10 9b   .v..........p...
00b0 - 86 8d 18 dd 65 82 c0 23-2b 80 ee 11 d6 4a fc 43   ....e..#+....J.C
00c0 - ee 93 fb d7 53 61 f7 e3-cb af fa c4 98 49 7c b7   ....Sa.......I|.
00d0 - af a9 c4 71 43 3a 1c 68-18 45 fb 5b 25 b9 28 5d   ...qC:.h.E.[%.(]
00e0 - 2d 1a 6b 28 cf dc 32 4b-a5 80                     -.k(..2K..
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=3175930388
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 6760D1F3F8E4394DA721D4421E34D94187841157438776AB4ECCDF2BEAEFBD5474AC1D3B29C979A5610FBE29EC2D21292A2758E51A1C2739979A3705C40CBF6B61C7F8633DA49235BC0C7793EAD860E987D8713F405554189EC7ABABD55F4BF2703417DF1CC5B28F4CF3C905C7E1612900C25A37AD7AD1D0981BAB9ABDCC1FE86E5515EE55A6DF11E9395EC5CFAB6A89C05D6D8E6366B890B0297F18DFD123DD44843D3085544BD91E4FDC245C0B30C2DABB8C0866709363EB9E85FBF470842E
        No extensions

---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_128_GCM_SHA256
    Session-ID: 56C20D4B495AFE9DA375CD938D4EDF4A08093E415AFCEB961092A37E623815B5
    Session-ID-ctx:
    Resumption PSK: 8322B717B1D6F3C431A59A5303D6DC346312A1BEA2B57A89D8EF2FC82FD45D49
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 67 60 d1 f3 f8 e4 39 4d-a7 21 d4 42 1e 34 d9 41   g`....9M.!.B.4.A
    0010 - 87 84 11 57 43 87 76 ab-4e cc df 2b ea ef bd 54   ...WC.v.N..+...T
    0020 - 74 ac 1d 3b 29 c9 79 a5-61 0f be 29 ec 2d 21 29   t..;).y.a..).-!)
    0030 - 2a 27 58 e5 1a 1c 27 39-97 9a 37 05 c4 0c bf 6b   *'X...'9..7....k
    0040 - 61 c7 f8 63 3d a4 92 35-bc 0c 77 93 ea d8 60 e9   a..c=..5..w...`.
    0050 - 87 d8 71 3f 40 55 54 18-9e c7 ab ab d5 5f 4b f2   ..q?@UT......_K.
    0060 - 70 34 17 df 1c c5 b2 8f-4c f3 c9 05 c7 e1 61 29   p4......L.....a)
    0070 - 00 c2 5a 37 ad 7a d1 d0-98 1b ab 9a bd cc 1f e8   ..Z7.z..........
    0080 - 6e 55 15 ee 55 a6 df 11-e9 39 5e c5 cf ab 6a 89   nU..U....9^...j.
    0090 - c0 5d 6d 8e 63 66 b8 90-b0 29 7f 18 df d1 23 dd   .]m.cf...)....#.
    00a0 - 44 84 3d 30 85 54 4b d9-1e 4f dc 24 5c 0b 30 c2   D.=0.TK..O.$\.0.
    00b0 - da bb 8c 08 66 70 93 63-eb 9e 85 fb f4 70 84 2e   ....fp.c.....p..

    Start Time: 1796202193
    Timeout   : 7200 (sec)
    Verify return code: 21 (unable to verify the first certificate)
    Extended master secret: no
    Max Early Data: 0
---
SSL_connect:SSLv3/TLS read server session ticket
read R BLOCK
read from 0x1db4b67cb90 [0x1db4b6977e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 ea                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
read from 0x1db4b67cb90 [0x1db4b6977e8] (234 bytes => 234 (0xEA))
0000 - 5b 14 32 21 fa 3a 2d 4b-93 64 71 f3 f7 e7 11 04   [.2!.:-K.dq.....
0010 - 1c 9d 68 9a cb 3b 85 a5-ea f2 78 69 2d 39 5f 4a   ..h..;....xi-9_J
0020 - 75 f5 df 92 a5 3a f9 aa-5a 7e 36 ef c4 7d 9f cc   u....:..Z~6..}..
0030 - c8 1e b1 17 71 a2 a0 e8-6c a3 ab 04 ab 28 72 34   ....q...l....(r4
0040 - c1 c4 90 7d 2b 2d 0f a9-b4 ce 3b bc dc 65 7b 14   ...}+-....;..e{.
0050 - 97 1f a4 79 72 0f e1 57-68 f5 71 f9 f4 bd 39 65   ...yr..Wh.q...9e
0060 - 37 23 83 72 78 70 ea 5f-fb a2 48 5e c1 b2 d7 f1   7#.rxp._..H^....
0070 - 90 f0 d1 3f 96 d6 6e 0a-fb b0 be 63 a0 be 4d 4c   ...?..n....c..ML
0080 - 1c eb 9b df bd 87 eb dc-4b 9e fc 03 8c 1b cc 6d   ........K......m
0090 - 2b f4 e9 88 c7 35 cd 71-be a5 dc b3 4e 19 35 b8   +....5.q....N.5.
00a0 - 81 3c f6 2d 5f b8 4d fe-01 41 e4 c4 a9 29 77 6b   .<.-_.M..A...)wk
00b0 - b5 5d fe a9 e0 28 c8 01-0f f4 35 20 f0 10 42 5a   .]...(....5 ..BZ
00c0 - 17 17 f5 c9 3e 0a 74 6e-8d 80 aa 6c 0e 77 bd 13   ....>.tn...l.w..
00d0 - a8 14 bd 30 b0 35 83 5d-dc 05 cd 79 16 5a 32 17   ...0.5.]...y.Z2.
00e0 - 03 09 9d b8 b2 f1 cf 75-68 db                     .......uh.
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=337539433
        ticket_nonce (len=8): 0000000000000001
        ticket (len=192): 6760D1F3F8E4394DA721D4421E34D941EA7F589018388FA612FE7F3A99472A8CD5692284653B7D55B245D96233FD1E8A1495ED72AEEA930BCE83EB879D5A74D629A564351FA975830DB2F74F659E32FBCF476B6EB4F9B24ED7485F599D1B9D5367A4C4F374E3DE01FFE748A68E5A022D41A39712069F818441FE9BB570646C507E3D3AF5D7FB15D238F877789A3394B48AD2AD4C09D0451C7F550527DF92CD0006A42DFD5545BFDCE08EB887410ED6EAC7EEAF600E9AB90AEEB26DF4B70299A3
        No extensions

---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_128_GCM_SHA256
    Session-ID: F5943108B108C6233BC809D35BD6B15EFD495D1B878C97BBB5D17D0A690D7D5B
    Session-ID-ctx:
    Resumption PSK: D4D60809344690BA49C1947464E2955AAF781346CBEC1F431767AA3DB546B3DF
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 67 60 d1 f3 f8 e4 39 4d-a7 21 d4 42 1e 34 d9 41   g`....9M.!.B.4.A
    0010 - ea 7f 58 90 18 38 8f a6-12 fe 7f 3a 99 47 2a 8c   ..X..8.....:.G*.
    0020 - d5 69 22 84 65 3b 7d 55-b2 45 d9 62 33 fd 1e 8a   .i".e;}U.E.b3...
    0030 - 14 95 ed 72 ae ea 93 0b-ce 83 eb 87 9d 5a 74 d6   ...r.........Zt.
    0040 - 29 a5 64 35 1f a9 75 83-0d b2 f7 4f 65 9e 32 fb   ).d5..u....Oe.2.
    0050 - cf 47 6b 6e b4 f9 b2 4e-d7 48 5f 59 9d 1b 9d 53   .Gkn...N.H_Y...S
    0060 - 67 a4 c4 f3 74 e3 de 01-ff e7 48 a6 8e 5a 02 2d   g...t.....H..Z.-
    0070 - 41 a3 97 12 06 9f 81 84-41 fe 9b b5 70 64 6c 50   A.......A...pdlP
    0080 - 7e 3d 3a f5 d7 fb 15 d2-38 f8 77 78 9a 33 94 b4   ~=:.....8.wx.3..
    0090 - 8a d2 ad 4c 09 d0 45 1c-7f 55 05 27 df 92 cd 00   ...L..E..U.'....
    00a0 - 06 a4 2d fd 55 45 bf dc-e0 8e b8 87 41 0e d6 ea   ..-.UE......A...
    00b0 - c7 ee af 60 0e 9a b9 0a-ee b2 6d f4 b7 02 99 a3   ...`......m.....

    Start Time: 1796202193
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
write to 0x1db4b67cb90 [0x1db4b69b943] (47 bytes => 47 (0x2F))
0000 - 17 03 03 00 2a b8 39 c8-55 b0 45 15 d1 d5 96 1b   ....*.9.U.E.....
0010 - 01 a9 1a fd 9d 32 1a a3-f8 4b 23 52 95 5d 59 74   .....2...K#R.]Yt
0020 - 28 bc b7 3d 7a 0b 87 40-9a 1a 0c 48 7c 3d 6f      (..=z..@...H|=o
read from 0x1db4b67cb90 [0x1db4b6977e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2a                                    ....*
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
read from 0x1db4b67cb90 [0x1db4b6977e8] (42 bytes => 42 (0x2A))
0000 - d1 8d 97 e2 27 5a 50 1f-19 42 7a 03 5c b7 f4 c2   ....'ZP..Bz.\...
0010 - 81 f7 66 ce 6b 2d 74 c4-ad a4 09 cc 76 ba 99 6a   ..f.k-t.....v..j
0020 - f0 38 b9 43 3d 1a 8e 68-a4 fd                     .8.C=..h..
  Inner Content Type = ApplicationData (23)
server before keyupdate
K
KEYUPDATE
SSL_connect:SSL negotiation finished successfully
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
  Inner Content Type = Handshake (22)
    KeyUpdate, Length=1
      update_requested (1)

write to 0x1db4b67cb90 [0x1db4b6a4f70] (27 bytes => 27 (0x1B))
0000 - 17 03 03 00 16 3b d6 54-52 15 4d cb 0e a3 05 7d   .....;.TR.M....}
0010 - aa e6 05 e3 86 38 d4 d8-c8 61 c0                  .....8...a.
SSL_connect:TLSv1.3 write client key update
client after keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
  Inner Content Type = ApplicationData (23)
write to 0x1db4b67cb90 [0x1db4b69b943] (46 bytes => 46 (0x2E))
0000 - 17 03 03 00 29 93 38 29-c9 fd 6c a7 1e 7d a7 05   ....).8)..l..}..
0010 - f1 c0 dd 3a 48 25 c4 98-18 27 7f e2 0e 63 7e be   ...:H%...'...c~.
0020 - 04 17 42 05 36 53 64 66-aa 4c 7d 78 f3 23         ..B.6Sdf.L}x.#
read from 0x1db4b67cb90 [0x1db4b6977e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 16                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
read from 0x1db4b67cb90 [0x1db4b6977e8] (22 bytes => 22 (0x16))
0000 - b0 87 64 eb 17 11 11 d2-9b 60 81 c3 02 1e ad ca   ..d......`......
0010 - 10 be 5e 20 46 b5                                 ..^ F.
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    KeyUpdate, Length=1
      update_not_requested (0)

SSL_connect:TLSv1.3 read server key update
read R BLOCK
read from 0x1db4b67cb90 [0x1db4b695543] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 29                                    ....)
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
read from 0x1db4b67cb90 [0x1db4b695548] (41 bytes => 41 (0x29))
0000 - 4f e0 83 ac 00 e5 1c 6e-1d 39 3c 28 ce 9e 27 a2   O......n.9<(..'.
0010 - 9a 38 a5 f3 6e 54 dc 00-ac d5 d5 09 da af e5 ea   .8..nT..........
0020 - 6b c5 a2 59 50 46 f8 aa-04                        k..YPF...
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
write to 0x1db4b67cb90 [0x1db4b69b943] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 e3 00 d2-18 54 41 2e b5 c2 1f 48   .........TA....H
0010 - d9 a9 ac 22 f9 92 5e f4-                          ..."..^.
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
read from 0x1db4b67cb90 [0x1db49c348f0] (16384 bytes => 24 (0x18))
0000 - 17 03 03 00 13 4e bb e7-8c 0c 5c f9 03 a7 72 c4   .....N....\...r.
0010 - 28 33 2d 96 78 a9 92 d3-                          (3-.x...
read from 0x1db4b67cb90 [0x1db49c348f0] (16384 bytes => 0)
````

[TOC](README.md)

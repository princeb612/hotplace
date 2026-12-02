#### server

````
$ openssl s_server -accept 9000 -cert server-ecdsa.crt -key server-ecdsa.key -state -debug -trace -status_verbose -keylogfile server-sslkeylog -tls1_3
Using default temp DH parameters
ACCEPT
SSL_accept:before SSL initialization
read from 0x22525dd0b30 [0x22525e09c93] (5 bytes => 5 (0x5))
0000 - 16 03 01 00 d5                                    .....
Received TLS Record
Header:
  Version = TLS 1.0 (0x301)
  Content Type = Handshake (22)
  Length = 213
read from 0x22525dd0b30 [0x22525e09c98] (213 bytes => 213 (0xD5))
0000 - 01 00 00 d1 03 03 f3 dd-6b dc 69 51 f7 84 59 34   ........k.iQ..Y4
0010 - c3 23 07 6a ae 10 c7 f4-f5 33 5b 37 d3 8a 2d 4f   .#.j.....3[7..-O
0020 - c3 bf ec 21 8b 5a 20 b5-af 86 f3 92 87 91 98 8f   ...!.Z .........
0030 - a0 3c 42 d9 c6 15 23 44-67 b5 f6 92 07 07 fd 10   .<B...#Dg.......
0040 - 6b 0d 92 df 41 47 37 00-02 13 01 01 00 00 86 00   k...AG7.........
0050 - 0b 00 02 01 00 00 0a 00-04 00 02 00 1d 00 23 00   ..............#.
0060 - 00 00 16 00 00 00 17 00-00 00 0d 00 2a 00 28 09   ............*.(.
0070 - 05 09 06 09 04 04 03 05-03 06 03 08 07 08 08 08   ................
0080 - 1a 08 1b 08 1c 08 09 08-0a 08 0b 08 04 08 05 08   ................
0090 - 06 04 01 05 01 06 01 00-2b 00 03 02 03 04 00 2d   ........+......-
00a0 - 00 02 01 01 00 33 00 26-00 24 00 1d 00 20 8d 5a   .....3.&.$... .Z
00b0 - bf 94 12 35 30 9f 20 0e-53 ff 50 d3 59 b6 1b 60   ...50. .S.P.Y..`
00c0 - 73 a4 0c ec 06 95 d3 50-ff d3 72 c1 17 01 00 1b   s......P..r.....
00d0 - 00 03 02 00 01                                    .....
SSL_accept:before SSL initialization
    ClientHello, Length=209
      client_version=0x303 (TLS 1.2)
      Random:
        gmt_unix_time=0xF3DD6BDC
        random_bytes (len=28): 6951F7845934C323076AAE10C7F4F5335B37D38A2D4FC3BFEC218B5A
      session_id (len=32): B5AF86F3928791988FA03C42D9C615234467B5F6920707FD106B0D92DF414737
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
            key_exchange:  (len=32): 8D5ABF941235309F200E53FF50D359B61B6073A40CEC0695D350FFD372C11701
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
        gmt_unix_time=0xDD45E87E
        random_bytes (len=28): 676A788BA22CD796A221B7FFA247AC8CCD20D5CEC4D2D3483421D214
      session_id (len=32): B5AF86F3928791988FA03C42D9C615234467B5F6920707FD106B0D92DF414737
      cipher_suite {0x13, 0x01} TLS_AES_128_GCM_SHA256
      compression_method: No Compression (0x00)
      extensions, length = 46
        extension_type=supported_versions(43), length=2
            TLS 1.3 (772)
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_x25519 (29)
            key_exchange:  (len=32): 5F6FA9A28A09D057DA107563E7E6A60A9DBB799DEA9A6D7917257D481D84DC22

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
      Signature (len=104): 3066023100B29A18AB0F6B545EFCFD29ED2B908112F4B1ADB687738E20320D1CAD56400DAF64D2169DD6A0C32D67CD7F24FFE6965002310097C551B76FA2085FC1AAD2A145532D2048B8B8770DFD9C536637F7BB4C60C01E06BEB7ECC79D7CE756B01AF6F5505BB2

SSL_accept:TLSv1.3 write server certificate verify
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
  Inner Content Type = Handshake (22)
    Finished, Length=32
      verify_data (len=32): 361E62693CDA2ACEE1FC738479AA2FEBA96A0FD71F2F9A8B54627196E92CE539

write to 0x22525dd0b30 [0x22525e08c80] (1061 bytes => 1061 (0x425))
0000 - 16 03 03 00 7a 02 00 00-76 03 03 dd 45 e8 7e 67   ....z...v...E.~g
0010 - 6a 78 8b a2 2c d7 96 a2-21 b7 ff a2 47 ac 8c cd   jx..,...!...G...
0020 - 20 d5 ce c4 d2 d3 48 34-21 d2 14 20 b5 af 86 f3    .....H4!.. ....
0030 - 92 87 91 98 8f a0 3c 42-d9 c6 15 23 44 67 b5 f6   ......<B...#Dg..
0040 - 92 07 07 fd 10 6b 0d 92-df 41 47 37 13 01 00 00   .....k...AG7....
0050 - 2e 00 2b 00 02 03 04 00-33 00 24 00 1d 00 20 5f   ..+.....3.$... _
0060 - 6f a9 a2 8a 09 d0 57 da-10 75 63 e7 e6 a6 0a 9d   o.....W..uc.....
0070 - bb 79 9d ea 9a 6d 79 17-25 7d 48 1d 84 dc 22 14   .y...my.%}H...".
0080 - 03 03 00 01 01 17 03 03-00 2d f2 44 49 1d 0d 81   .........-.DI...
0090 - 5f 80 b2 9b ea f7 ee 18-33 fe 41 d0 d8 53 a5 b4   _.......3.A..S..
00a0 - b8 60 e9 25 1a e8 29 e8-f9 56 03 6d 7b 22 12 b8   .`.%..)..V.m{"..
00b0 - f0 bd 4c 7e 4b ab 1f 17-03 03 02 a9 7c 31 8a f5   ..L~K.......|1..
00c0 - 20 f0 39 d5 2e b7 b0 ce-c5 65 9e e6 a2 55 ff 6c    .9......e...U.l
00d0 - d9 91 95 fc 61 d6 b5 19-74 88 27 56 38 7b 6b b0   ....a...t.'V8{k.
00e0 - 24 d6 ed 99 64 36 ac df-1e b0 44 f6 a6 e0 04 2b   $...d6....D....+
00f0 - 82 c3 19 6a 17 e4 1f 66-d5 43 03 96 25 ee 1a 14   ...j...f.C..%...
0100 - b7 8b a2 63 13 13 55 de-7f d2 7c 68 30 84 a8 63   ...c..U...|h0..c
0110 - 01 c6 e6 31 6c 97 7e 48-d5 c3 21 b0 58 7f 41 fe   ...1l.~H..!.X.A.
0120 - 97 04 32 98 a4 f2 bb 98-cc c3 f8 db 71 a8 67 d6   ..2.........q.g.
0130 - 50 ac e9 df 2c 1f fb 0a-42 f9 f0 5f 4e 8d 4d 3b   P...,...B.._N.M;
0140 - 3e 7e cd ef 32 bb 84 39-bf 88 64 b3 f4 f7 91 04   >~..2..9..d.....
0150 - 41 5f 65 ad 86 df df d4-98 58 e3 67 92 04 2c 0d   A_e......X.g..,.
0160 - b6 e8 01 b8 2c fb d6 7f-3b a6 ae 09 16 44 be 19   ....,...;....D..
0170 - 01 cc e4 1a 98 a0 f8 87-66 ae 06 02 29 48 e0 ba   ........f...)H..
0180 - 6a b3 f4 24 fa 18 da b8-d2 4f f5 9a 67 4c 56 17   j..$.....O..gLV.
0190 - 9c f4 c1 29 3c 89 99 16-9b 3f 04 f3 0f a3 e3 a7   ...)<....?......
01a0 - c2 20 d5 d4 0e ce 44 fd-7b 63 e9 a2 d3 aa cf ef   . ....D.{c......
01b0 - 3a f9 79 80 52 d2 de 93-13 c4 a7 a8 83 73 7e 0c   :.y.R........s~.
01c0 - 46 7a 61 c3 99 b3 b8 ac-e0 73 fb f7 f6 33 22 73   Fza......s...3"s
01d0 - 7c ce bb c1 66 05 25 71-66 3f 7e c2 7f 08 c9 40   |...f.%qf?~....@
01e0 - 23 e7 47 93 f5 bc 07 5e-02 b1 cf 3d 48 b4 f4 77   #.G....^...=H..w
01f0 - 80 06 93 4a b4 e5 31 82-17 b8 4c f7 03 cd 29 9a   ...J..1...L...).
0200 - 85 70 71 2c 1b 61 2b e4-a3 58 fd 5e d3 3d 4e fd   .pq,.a+..X.^.=N.
0210 - ab 77 30 17 39 7e ac ed-78 f1 be 40 7a 31 b2 70   .w0.9~..x..@z1.p
0220 - 5c dc 52 70 7c c9 e5 19-b7 84 c5 44 6e af 11 70   \.Rp|......Dn..p
0230 - 9c c8 ac 84 b1 f8 7a a4-bf d8 e4 73 83 18 60 7f   ......z....s..`.
0240 - d0 fe 14 0a bd c4 96 8a-13 f7 62 aa 81 4e a0 62   ..........b..N.b
0250 - e6 e4 68 d8 41 c0 8a 2f-85 26 d7 52 cc 3b c9 b2   ..h.A../.&.R.;..
0260 - 12 7e 40 85 fd a8 e8 8b-88 f9 11 95 c4 08 ac e5   .~@.............
0270 - aa 22 66 3f 60 d3 bb de-69 e7 b1 6d b4 93 9e 1e   ."f?`...i..m....
0280 - 88 8e 97 b5 16 cc 39 d6-79 4f c0 86 12 90 0d c9   ......9.yO......
0290 - 28 55 41 ca d6 9b 9e ce-6f 26 5c c7 93 16 33 ad   (UA.....o&\...3.
02a0 - ff ac 23 b0 ee ac 5b c6-2f a9 af 3c d7 e4 8a da   ..#...[./..<....
02b0 - 00 85 03 80 24 0d c2 3c-3e e3 82 8f 06 69 6f 09   ....$..<>....io.
02c0 - 6a 0f 0a f2 e4 84 6a eb-e2 68 6e f3 f0 58 59 05   j.....j..hn..XY.
02d0 - 89 0c e5 fd 19 c4 67 83-7f 11 c0 da ec af 35 ae   ......g.......5.
02e0 - 9e 09 ba a2 68 09 9f ed-53 fc 9a e5 c7 c2 95 b9   ....h...S.......
02f0 - 17 77 d8 66 d8 72 61 26-ae d2 87 f5 80 02 49 4f   .w.f.ra&......IO
0300 - e0 a9 bc bf 3d bf 01 75-3a 93 d6 c9 cd 24 cb 01   ....=..u:....$..
0310 - 24 a6 da 41 0f d4 a1 1a-5b df a9 9f 5a de c2 cf   $..A....[...Z...
0320 - 69 04 3a 34 82 c0 a6 23-22 fe 8c 2a 49 82 75 c0   i.:4...#"..*I.u.
0330 - 16 96 ef 7d 71 dd 45 24-c7 5d 66 b7 75 0f 12 cc   ...}q.E$.]f.u...
0340 - c8 39 e2 94 ef f2 4f 32-32 81 d4 fc cc bd 33 d3   .9....O22.....3.
0350 - 1b 65 63 14 ba 99 8c 9f-ff ae 3b eb a3 bd 6d 95   .ec.......;...m.
0360 - 2e 57 8e b5 03 17 03 03-00 81 b9 2b 7d a0 34 18   .W.........+}.4.
0370 - d8 f0 eb 3c c8 7b 49 91-b7 b7 49 5c 1a ab 04 0b   ...<.{I...I\....
0380 - 97 3c c4 4d c5 db e9 cd-fd cc a5 54 c0 d1 b9 a9   .<.M.......T....
0390 - 5b 1c d1 65 4f b5 4e 13-90 b6 a8 21 0a 52 27 3d   [..eO.N....!.R'=
03a0 - ec cb e1 09 58 60 59 fa-a6 1e 7a c6 46 2a 34 9c   ....X`Y...z.F*4.
03b0 - 01 e4 80 a2 41 0c 67 51-3d 8f b1 c6 e4 bb 00 b4   ....A.gQ=.......
03c0 - f3 56 90 67 20 50 9f b0-2b bb 19 69 9a 00 af 2a   .V.g P..+..i...*
03d0 - df f4 77 06 f7 d4 8c b8-99 e0 b2 45 73 3d c6 47   ..w........Es=.G
03e0 - b6 88 27 29 32 cc 81 5f-f8 bd e6 17 03 03 00 35   ..')2.._.......5
03f0 - d3 19 9e e3 c3 ce cf 8d-8c 3d a9 75 9f 17 3f 9e   .........=.u..?.
0400 - 04 e9 d8 9a 0f 1a dd 83-90 0e cc 4e a4 20 00 ff   ...........N. ..
0410 - dd be 4e bf 77 e7 41 07-23 fd 25 ee 83 6d bd 43   ..N.w.A.#.%..m.C
0420 - 19 21 c8 73 d5                                    .!.s.
SSL_accept:SSLv3/TLS write finished
SSL_accept:TLSv1.3 early data
read from 0x22525dd0b30 [0x22525e16633] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x22525dd0b30 [0x22525e16638] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x22525dd0b30 [0x22525e16633] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x22525dd0b30 [0x22525e16638] (53 bytes => 53 (0x35))
0000 - 2a de 97 4a 33 83 a9 24-d7 3f 7a 19 26 94 e7 3c   *..J3..$.?z.&..<
0010 - cc 1e ba 5c eb ac 53 0c-c9 77 fe 25 98 56 f1 07   ...\..S..w.%.V..
0020 - 1d 46 66 fc 06 ec 72 e3-de 92 6c ee 3e f1 e4 18   .Ff...r...l.>...
0030 - 9c 56 e2 5d ef                                    .V.].
  Inner Content Type = Handshake (22)
SSL_accept:TLSv1.3 early data
    Finished, Length=32
      verify_data (len=32): FA1861BE4EAFAF8E64BD0DF5D1D11F6371BAA2375C148694BD58A138AC7752D2

SSL_accept:SSLv3/TLS read finished
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
  Inner Content Type = Handshake (22)
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=2543025971
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 95A22AF6CD40FCE10C8A1D08E243457FA8884C0F111F943D98B47BA97C3E5AFE52B13F410483DD067A55B882A1F63E660457C1FE6C0017FBC508F370AE540C7873798E587CF3F2BBEE3E9BC93BA1A4396B779CE2E37754EB9F9A3815A4F370F9E303DA8116500192CF7EA7E8545D6F9DA10107B21DFD6476E99B8F7AAEE0E76B416EE16AF21FA44B696CBFC22D1B8E8D8A8C2965686AA183E22A520AF0980EFED49F5E1C0E6CE33F217ED8AF3AFCDC06DF0B4BEE177CD3764A67C79D1E6FE6EF
        No extensions

write to 0x22525dd0b30 [0x22525e08c80] (239 bytes => 239 (0xEF))
0000 - 17 03 03 00 ea 4c 45 fa-d1 28 5b 8d ed b5 80 c1   .....LE..([.....
0010 - 5b 8e 63 98 5c d8 31 32-35 be 34 5e 1d cc ea 5e   [.c.\.125.4^...^
0020 - 31 cc 76 a9 cd 08 bf 19-c5 e2 92 5d b1 09 43 28   1.v........]..C(
0030 - 05 19 02 fe 41 e9 10 07-36 e0 f8 3c 8b ce b4 2a   ....A...6..<...*
0040 - 53 d1 1f d6 7d 52 7f 49-d7 52 16 32 88 95 63 bb   S...}R.I.R.2..c.
0050 - a8 fa a8 93 5a ba 6c be-12 b6 1c 54 a5 b2 e9 2f   ....Z.l....T.../
0060 - ea f6 2d 32 d5 68 91 38-f7 a8 1a 62 97 87 35 43   ..-2.h.8...b..5C
0070 - 16 d3 f8 47 97 8b 08 66-7f fc 90 55 41 a5 00 f9   ...G...f...UA...
0080 - 35 22 cd a4 53 77 d0 d0-b8 fc ff 8c 5c 92 b9 4a   5"..Sw......\..J
0090 - 09 eb 70 31 cf 25 71 89-8c 1d 98 46 ff a6 78 40   ..p1.%q....F..x@
00a0 - c3 7a a2 7a f0 9d b8 e0-ca 5e 55 7c 93 3b b2 56   .z.z.....^U|.;.V
00b0 - 9e 73 51 fe 5c 52 b5 02-59 6e 66 56 fa b4 72 6a   .sQ.\R..YnfV..rj
00c0 - 29 73 22 d3 6e 58 3f ef-38 9a 0c 37 f5 61 6a 5c   )s".nX?.8..7.aj\
00d0 - df 05 a2 51 3d 33 1c 02-4d 97 39 12 32 83 a0 b6   ...Q=3..M.9.2...
00e0 - cb f6 a9 fd ab 94 4f cb-42 3f 24 9e 33 e6 b3      ......O.B?$.3..
SSL_accept:SSLv3/TLS write session ticket
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
  Inner Content Type = Handshake (22)
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=1505159517
        ticket_nonce (len=8): 0000000000000001
        ticket (len=192): 95A22AF6CD40FCE10C8A1D08E243457F74B6970B0F8E1B5BF65D8B6A25A8A99E9663E83893D33E40F5583A36293E179FF5C57DA513AC0D00FA569571ECD089C112DDD4CFA31D8591527EDD04E29F5787459AAC6C2C81178AC9EE2DA68C5D7D46F31B6F0A595D9EFE1235E06B2127880736C18A4D2C9B80E4BDF7B7C8FB9F3370399A6E51F7A790959BD61DEA828F1FF169567C3DFD062EA25629FA8EC505E3D2813D175A10EF900595689C7EE23584B6534C89C4B21553F5961295F24DB58BE5
        No extensions

write to 0x22525dd0b30 [0x22525e08c80] (239 bytes => 239 (0xEF))
0000 - 17 03 03 00 ea d5 95 bc-28 56 30 02 05 9d d7 f3   ........(V0.....
0010 - 34 1e 9c 7b 0b da 9e c5-c4 0d f9 25 2b af f1 b6   4..{.......%+...
0020 - a5 e4 d1 16 79 89 86 8f-e6 a7 9d 1b e8 77 ff 2f   ....y........w./
0030 - bb 10 13 77 1c 15 5b 6a-1c bc 15 25 79 83 d5 04   ...w..[j...%y...
0040 - e7 7c 25 b5 f4 55 42 cc-dd 51 13 8a ec 46 6e 2f   .|%..UB..Q...Fn/
0050 - 67 75 ed 67 44 26 ae 04-8d 87 e5 2d 9d 24 83 fc   gu.gD&.....-.$..
0060 - 10 e1 0c 1a 8f 12 05 ad-25 5e 4b cd b1 9a 31 5c   ........%^K...1\
0070 - 9f 0b 71 71 4a 4d 36 e9-be b6 d9 ed c8 d1 87 e3   ..qqJM6.........
0080 - 3a 3d 1c 4c cd b7 3c b7-d5 55 d4 d6 1f 08 01 75   :=.L..<..U.....u
0090 - e8 d0 ca a7 bc 43 aa 84-b4 d8 9e f2 16 dd 03 ae   .....C..........
00a0 - c5 1f 89 ff cf 5d 4a 81-1d 68 41 13 65 f3 94 f4   .....]J..hA.e...
00b0 - ac 0d e4 d8 3c 38 3d 68-44 7d f1 45 c4 e0 2f 54   ....<8=hD}.E../T
00c0 - 7d 16 b3 71 e3 68 d0 95-83 d6 63 77 e0 91 87 c2   }..q.h....cw....
00d0 - fe 48 04 8e fc 63 9a d2-58 a5 14 6e f5 e8 5a f3   .H...c..X..n..Z.
00e0 - 2d d3 1c ac 6f 95 5a 44-87 f2 62 d5 9f 13 81      -...o.ZD..b....
SSL_accept:SSLv3/TLS write session ticket
-----BEGIN SSL SESSION PARAMETERS-----
MHICAQECAgMEBAITAQQgRhlJ93DpmLOVI6GrIFi80+ZUxKFUbuV5/o8FOjwRmrEE
IO03eUiUWDHRIzWQnfswUXmrNmWjrEecGZDEuJUXnCvOoQYCBGsP4MyiBAICHCCk
BgQEAQAAAK4GAgRZtuldswMCAR0=
-----END SSL SESSION PARAMETERS-----
Shared ciphers:TLS_AES_128_GCM_SHA256
Signature Algorithms: id-ml-dsa-65:id-ml-dsa-87:id-ml-dsa-44:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:ecdsa_brainpoolP256r1_sha256:ecdsa_brainpoolP384r1_sha384:ecdsa_brainpoolP512r1_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512
Shared Signature Algorithms: id-ml-dsa-65:id-ml-dsa-87:id-ml-dsa-44:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:ecdsa_brainpoolP256r1_sha256:ecdsa_brainpoolP384r1_sha384:ecdsa_brainpoolP512r1_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512
Supported groups: x25519
Shared groups: x25519
CIPHER is TLS_AES_128_GCM_SHA256
This TLS version forbids renegotiation.
read from 0x22525dd0b30 [0x22525e01963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2a                                    ....*
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
read from 0x22525dd0b30 [0x22525e01968] (42 bytes => 42 (0x2A))
0000 - a2 60 0a 50 c1 c1 e1 b9-a5 a0 00 e9 bb 66 50 26   .`.P.........fP&
0010 - 09 e6 2e ce 55 e1 1c e8-24 a8 7f 59 52 73 00 c8   ....U...$..YRs..
0020 - c1 9a 79 90 02 eb bc 35-af b6                     ..y....5..
  Inner Content Type = ApplicationData (23)
client before keyupdate
server before keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
  Inner Content Type = ApplicationData (23)
write to 0x22525dd0b30 [0x22525e16633] (47 bytes => 47 (0x2F))
0000 - 17 03 03 00 2a 21 49 25-63 b9 25 97 70 ad bd d6   ....*!I%c.%.p...
0010 - 06 1b 00 fe 51 da 5e e1-d9 dc 4b 05 f0 52 79 44   ....Q.^...K..RyD
0020 - db 7f 40 45 5e 8d b6 b4-49 76 07 42 2c ae 5c      ..@E^...Iv.B,.\
K
SSL_accept:SSL negotiation finished successfully
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
  Inner Content Type = Handshake (22)
    KeyUpdate, Length=1
      update_requested (1)

write to 0x22525dd0b30 [0x22525e43ad0] (27 bytes => 27 (0x1B))
0000 - 17 03 03 00 16 f7 36 01-98 c3 83 4b fb 29 12 1b   ......6....K.)..
0010 - fc 99 eb a9 d5 ff d5 f0-49 fe c1                  ........I..
SSL_accept:TLSv1.3 write server key update
SSL_do_handshake -> 1
read from 0x22525dd0b30 [0x22525e01963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 16                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
read from 0x22525dd0b30 [0x22525e01968] (22 bytes => 22 (0x16))
0000 - 90 08 5b 6b 61 60 65 ba-6b fc e1 5a 9a 0a 97 d8   ..[ka`e.k..Z....
0010 - 23 51 45 6f 54 db                                 #QEoT.
  Inner Content Type = Handshake (22)
SSL_accept:SSL negotiation finished successfully
SSL_accept:SSL negotiation finished successfully
    KeyUpdate, Length=1
      update_not_requested (0)

SSL_accept:TLSv1.3 read client key update
Read BLOCK
read from 0x22525dd0b30 [0x22525e01963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 29                                    ....)
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
read from 0x22525dd0b30 [0x22525e01968] (41 bytes => 41 (0x29))
0000 - 8d 54 3b 14 7b c4 7e 90-fc f3 75 d7 cf e7 86 ea   .T;.{.~...u.....
0010 - 00 ec f9 bc 4a 08 7f 86-65 45 e0 f9 ab 5b 4c 08   ....J...eE...[L.
0020 - 32 52 fb 51 13 7a 91 05-1b                        2R.Q.z...
  Inner Content Type = ApplicationData (23)
client after keyupdate
server after keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
  Inner Content Type = ApplicationData (23)
write to 0x22525dd0b30 [0x22525e16633] (46 bytes => 46 (0x2E))
0000 - 17 03 03 00 29 4b 43 a8-e7 f0 e0 7c 5b 81 67 43   ....)KC....|[.gC
0010 - f0 81 03 57 87 fa f2 31-ac f3 e6 28 3e d3 1a d9   ...W...1...(>...
0020 - ca 67 e3 72 91 b8 06 79-80 99 69 80 a3 92         .g.r...y..i...
read from 0x22525dd0b30 [0x22525e01963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 13                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 19
read from 0x22525dd0b30 [0x22525e01968] (19 bytes => 19 (0x13))
0000 - 9d 6e 7a 74 d9 ab b3 bb-d1 b3 e3 57 b9 f8 5a 95   .nzt.......W..Z.
0010 - 54 00 06                                          T..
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
write to 0x22525dd0b30 [0x22525e16633] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 8e 25 09-0b 89 e7 e6 09 f7 98 ba   ......%.........
0010 - 73 46 9e 28 2a 72 dc 15-                          sF.(*r..
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
CONNECTION CLOSED
````

[TOC](README.md)

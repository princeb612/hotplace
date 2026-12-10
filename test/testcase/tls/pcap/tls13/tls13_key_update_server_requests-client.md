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

write to 0x293c85522c0 [0x293c856dd50] (218 bytes => 218 (0xDA))
0000 - 16 03 01 00 d5 01 00 00-d1 03 03 f3 dd 6b dc 69   .............k.i
0010 - 51 f7 84 59 34 c3 23 07-6a ae 10 c7 f4 f5 33 5b   Q..Y4.#.j.....3[
0020 - 37 d3 8a 2d 4f c3 bf ec-21 8b 5a 20 b5 af 86 f3   7..-O...!.Z ....
0030 - 92 87 91 98 8f a0 3c 42-d9 c6 15 23 44 67 b5 f6   ......<B...#Dg..
0040 - 92 07 07 fd 10 6b 0d 92-df 41 47 37 00 02 13 01   .....k...AG7....
0050 - 01 00 00 86 00 0b 00 02-01 00 00 0a 00 04 00 02   ................
0060 - 00 1d 00 23 00 00 00 16-00 00 00 17 00 00 00 0d   ...#............
0070 - 00 2a 00 28 09 05 09 06-09 04 04 03 05 03 06 03   .*.(............
0080 - 08 07 08 08 08 1a 08 1b-08 1c 08 09 08 0a 08 0b   ................
0090 - 08 04 08 05 08 06 04 01-05 01 06 01 00 2b 00 03   .............+..
00a0 - 02 03 04 00 2d 00 02 01-01 00 33 00 26 00 24 00   ....-.....3.&.$.
00b0 - 1d 00 20 8d 5a bf 94 12-35 30 9f 20 0e 53 ff 50   .. .Z...50. .S.P
00c0 - d3 59 b6 1b 60 73 a4 0c-ec 06 95 d3 50 ff d3 72   .Y..`s......P..r
00d0 - c1 17 01 00 1b 00 03 02-00 01                     ..........
SSL_connect:SSLv3/TLS write client hello
read from 0x293c85522c0 [0x293c8572e23] (5 bytes => 5 (0x5))
0000 - 16 03 03 00 7a                                    ....z
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = Handshake (22)
  Length = 122
read from 0x293c85522c0 [0x293c8572e28] (122 bytes => 122 (0x7A))
0000 - 02 00 00 76 03 03 dd 45-e8 7e 67 6a 78 8b a2 2c   ...v...E.~gjx..,
0010 - d7 96 a2 21 b7 ff a2 47-ac 8c cd 20 d5 ce c4 d2   ...!...G... ....
0020 - d3 48 34 21 d2 14 20 b5-af 86 f3 92 87 91 98 8f   .H4!.. .........
0030 - a0 3c 42 d9 c6 15 23 44-67 b5 f6 92 07 07 fd 10   .<B...#Dg.......
0040 - 6b 0d 92 df 41 47 37 13-01 00 00 2e 00 2b 00 02   k...AG7......+..
0050 - 03 04 00 33 00 24 00 1d-00 20 5f 6f a9 a2 8a 09   ...3.$... _o....
0060 - d0 57 da 10 75 63 e7 e6-a6 0a 9d bb 79 9d ea 9a   .W..uc......y...
0070 - 6d 79 17 25 7d 48 1d 84-dc 22                     my.%}H..."
SSL_connect:SSLv3/TLS write client hello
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

read from 0x293c85522c0 [0x293c8572e23] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x293c85522c0 [0x293c8572e28] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x293c85522c0 [0x293c8572e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2d                                    ....-
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 45
read from 0x293c85522c0 [0x293c8572e28] (45 bytes => 45 (0x2D))
0000 - f2 44 49 1d 0d 81 5f 80-b2 9b ea f7 ee 18 33 fe   .DI..._.......3.
0010 - 41 d0 d8 53 a5 b4 b8 60-e9 25 1a e8 29 e8 f9 56   A..S...`.%..)..V
0020 - 03 6d 7b 22 12 b8 f0 bd-4c 7e 4b ab 1f            .m{"....L~K..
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
read from 0x293c85522c0 [0x293c8572e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 02 a9                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 681
read from 0x293c85522c0 [0x293c8572e28] (681 bytes => 681 (0x2A9))
0000 - 7c 31 8a f5 20 f0 39 d5-2e b7 b0 ce c5 65 9e e6   |1.. .9......e..
0010 - a2 55 ff 6c d9 91 95 fc-61 d6 b5 19 74 88 27 56   .U.l....a...t.'V
0020 - 38 7b 6b b0 24 d6 ed 99-64 36 ac df 1e b0 44 f6   8{k.$...d6....D.
0030 - a6 e0 04 2b 82 c3 19 6a-17 e4 1f 66 d5 43 03 96   ...+...j...f.C..
0040 - 25 ee 1a 14 b7 8b a2 63-13 13 55 de 7f d2 7c 68   %......c..U...|h
0050 - 30 84 a8 63 01 c6 e6 31-6c 97 7e 48 d5 c3 21 b0   0..c...1l.~H..!.
0060 - 58 7f 41 fe 97 04 32 98-a4 f2 bb 98 cc c3 f8 db   X.A...2.........
0070 - 71 a8 67 d6 50 ac e9 df-2c 1f fb 0a 42 f9 f0 5f   q.g.P...,...B.._
0080 - 4e 8d 4d 3b 3e 7e cd ef-32 bb 84 39 bf 88 64 b3   N.M;>~..2..9..d.
0090 - f4 f7 91 04 41 5f 65 ad-86 df df d4 98 58 e3 67   ....A_e......X.g
00a0 - 92 04 2c 0d b6 e8 01 b8-2c fb d6 7f 3b a6 ae 09   ..,.....,...;...
00b0 - 16 44 be 19 01 cc e4 1a-98 a0 f8 87 66 ae 06 02   .D..........f...
00c0 - 29 48 e0 ba 6a b3 f4 24-fa 18 da b8 d2 4f f5 9a   )H..j..$.....O..
00d0 - 67 4c 56 17 9c f4 c1 29-3c 89 99 16 9b 3f 04 f3   gLV....)<....?..
00e0 - 0f a3 e3 a7 c2 20 d5 d4-0e ce 44 fd 7b 63 e9 a2   ..... ....D.{c..
00f0 - d3 aa cf ef 3a f9 79 80-52 d2 de 93 13 c4 a7 a8   ....:.y.R.......
0100 - 83 73 7e 0c 46 7a 61 c3-99 b3 b8 ac e0 73 fb f7   .s~.Fza......s..
0110 - f6 33 22 73 7c ce bb c1-66 05 25 71 66 3f 7e c2   .3"s|...f.%qf?~.
0120 - 7f 08 c9 40 23 e7 47 93-f5 bc 07 5e 02 b1 cf 3d   ...@#.G....^...=
0130 - 48 b4 f4 77 80 06 93 4a-b4 e5 31 82 17 b8 4c f7   H..w...J..1...L.
0140 - 03 cd 29 9a 85 70 71 2c-1b 61 2b e4 a3 58 fd 5e   ..)..pq,.a+..X.^
0150 - d3 3d 4e fd ab 77 30 17-39 7e ac ed 78 f1 be 40   .=N..w0.9~..x..@
0160 - 7a 31 b2 70 5c dc 52 70-7c c9 e5 19 b7 84 c5 44   z1.p\.Rp|......D
0170 - 6e af 11 70 9c c8 ac 84-b1 f8 7a a4 bf d8 e4 73   n..p......z....s
0180 - 83 18 60 7f d0 fe 14 0a-bd c4 96 8a 13 f7 62 aa   ..`...........b.
0190 - 81 4e a0 62 e6 e4 68 d8-41 c0 8a 2f 85 26 d7 52   .N.b..h.A../.&.R
01a0 - cc 3b c9 b2 12 7e 40 85-fd a8 e8 8b 88 f9 11 95   .;...~@.........
01b0 - c4 08 ac e5 aa 22 66 3f-60 d3 bb de 69 e7 b1 6d   ....."f?`...i..m
01c0 - b4 93 9e 1e 88 8e 97 b5-16 cc 39 d6 79 4f c0 86   ..........9.yO..
01d0 - 12 90 0d c9 28 55 41 ca-d6 9b 9e ce 6f 26 5c c7   ....(UA.....o&\.
01e0 - 93 16 33 ad ff ac 23 b0-ee ac 5b c6 2f a9 af 3c   ..3...#...[./..<
01f0 - d7 e4 8a da 00 85 03 80-24 0d c2 3c 3e e3 82 8f   ........$..<>...
0200 - 06 69 6f 09 6a 0f 0a f2-e4 84 6a eb e2 68 6e f3   .io.j.....j..hn.
0210 - f0 58 59 05 89 0c e5 fd-19 c4 67 83 7f 11 c0 da   .XY.......g.....
0220 - ec af 35 ae 9e 09 ba a2-68 09 9f ed 53 fc 9a e5   ..5.....h...S...
0230 - c7 c2 95 b9 17 77 d8 66-d8 72 61 26 ae d2 87 f5   .....w.f.ra&....
0240 - 80 02 49 4f e0 a9 bc bf-3d bf 01 75 3a 93 d6 c9   ..IO....=..u:...
0250 - cd 24 cb 01 24 a6 da 41-0f d4 a1 1a 5b df a9 9f   .$..$..A....[...
0260 - 5a de c2 cf 69 04 3a 34-82 c0 a6 23 22 fe 8c 2a   Z...i.:4...#"..*
0270 - 49 82 75 c0 16 96 ef 7d-71 dd 45 24 c7 5d 66 b7   I.u....}q.E$.]f.
0280 - 75 0f 12 cc c8 39 e2 94-ef f2 4f 32 32 81 d4 fc   u....9....O22...
0290 - cc bd 33 d3 1b 65 63 14-ba 99 8c 9f ff ae 3b eb   ..3..ec.......;.
02a0 - a3 bd 6d 95 2e 57 8e b5-03                        ..m..W...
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
read from 0x293c85522c0 [0x293c8572e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 81                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 129
read from 0x293c85522c0 [0x293c8572e28] (129 bytes => 129 (0x81))
0000 - b9 2b 7d a0 34 18 d8 f0-eb 3c c8 7b 49 91 b7 b7   .+}.4....<.{I...
0010 - 49 5c 1a ab 04 0b 97 3c-c4 4d c5 db e9 cd fd cc   I\.....<.M......
0020 - a5 54 c0 d1 b9 a9 5b 1c-d1 65 4f b5 4e 13 90 b6   .T....[..eO.N...
0030 - a8 21 0a 52 27 3d ec cb-e1 09 58 60 59 fa a6 1e   .!.R'=....X`Y...
0040 - 7a c6 46 2a 34 9c 01 e4-80 a2 41 0c 67 51 3d 8f   z.F*4.....A.gQ=.
0050 - b1 c6 e4 bb 00 b4 f3 56-90 67 20 50 9f b0 2b bb   .......V.g P..+.
0060 - 19 69 9a 00 af 2a df f4-77 06 f7 d4 8c b8 99 e0   .i...*..w.......
0070 - b2 45 73 3d c6 47 b6 88-27 29 32 cc 81 5f f8 bd   .Es=.G..')2.._..
0080 - e6                                                .
  Inner Content Type = Handshake (22)
SSL_connect:SSLv3/TLS read server certificate
    CertificateVerify, Length=108
      Signature Algorithm: ecdsa_secp384r1_sha384 (0x0503)
      Signature (len=104): 3066023100B29A18AB0F6B545EFCFD29ED2B908112F4B1ADB687738E20320D1CAD56400DAF64D2169DD6A0C32D67CD7F24FFE6965002310097C551B76FA2085FC1AAD2A145532D2048B8B8770DFD9C536637F7BB4C60C01E06BEB7ECC79D7CE756B01AF6F5505BB2

read from 0x293c85522c0 [0x293c8572e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x293c85522c0 [0x293c8572e28] (53 bytes => 53 (0x35))
0000 - d3 19 9e e3 c3 ce cf 8d-8c 3d a9 75 9f 17 3f 9e   .........=.u..?.
0010 - 04 e9 d8 9a 0f 1a dd 83-90 0e cc 4e a4 20 00 ff   ...........N. ..
0020 - dd be 4e bf 77 e7 41 07-23 fd 25 ee 83 6d bd 43   ..N.w.A.#.%..m.C
0030 - 19 21 c8 73 d5                                    .!.s.
  Inner Content Type = Handshake (22)
SSL_connect:TLSv1.3 read server certificate verify
    Finished, Length=32
      verify_data (len=32): 361E62693CDA2ACEE1FC738479AA2FEBA96A0FD71F2F9A8B54627196E92CE539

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
      verify_data (len=32): FA1861BE4EAFAF8E64BD0DF5D1D11F6371BAA2375C148694BD58A138AC7752D2

write to 0x293c85522c0 [0x293c856dd50] (64 bytes => 64 (0x40))
0000 - 14 03 03 00 01 01 17 03-03 00 35 2a de 97 4a 33   ..........5*..J3
0010 - 83 a9 24 d7 3f 7a 19 26-94 e7 3c cc 1e ba 5c eb   ..$.?z.&..<...\.
0020 - ac 53 0c c9 77 fe 25 98-56 f1 07 1d 46 66 fc 06   .S..w.%.V...Ff..
0030 - ec 72 e3 de 92 6c ee 3e-f1 e4 18 9c 56 e2 5d ef   .r...l.>....V.].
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
read from 0x293c85522c0 [0x293c85677e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 ea                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
read from 0x293c85522c0 [0x293c85677e8] (234 bytes => 234 (0xEA))
0000 - 4c 45 fa d1 28 5b 8d ed-b5 80 c1 5b 8e 63 98 5c   LE..([.....[.c.\
0010 - d8 31 32 35 be 34 5e 1d-cc ea 5e 31 cc 76 a9 cd   .125.4^...^1.v..
0020 - 08 bf 19 c5 e2 92 5d b1-09 43 28 05 19 02 fe 41   ......]..C(....A
0030 - e9 10 07 36 e0 f8 3c 8b-ce b4 2a 53 d1 1f d6 7d   ...6..<...*S...}
0040 - 52 7f 49 d7 52 16 32 88-95 63 bb a8 fa a8 93 5a   R.I.R.2..c.....Z
0050 - ba 6c be 12 b6 1c 54 a5-b2 e9 2f ea f6 2d 32 d5   .l....T.../..-2.
0060 - 68 91 38 f7 a8 1a 62 97-87 35 43 16 d3 f8 47 97   h.8...b..5C...G.
0070 - 8b 08 66 7f fc 90 55 41-a5 00 f9 35 22 cd a4 53   ..f...UA...5"..S
0080 - 77 d0 d0 b8 fc ff 8c 5c-92 b9 4a 09 eb 70 31 cf   w......\..J..p1.
0090 - 25 71 89 8c 1d 98 46 ff-a6 78 40 c3 7a a2 7a f0   %q....F..x@.z.z.
00a0 - 9d b8 e0 ca 5e 55 7c 93-3b b2 56 9e 73 51 fe 5c   ....^U|.;.V.sQ.\
00b0 - 52 b5 02 59 6e 66 56 fa-b4 72 6a 29 73 22 d3 6e   R..YnfV..rj)s".n
00c0 - 58 3f ef 38 9a 0c 37 f5-61 6a 5c df 05 a2 51 3d   X?.8..7.aj\...Q=
00d0 - 33 1c 02 4d 97 39 12 32-83 a0 b6 cb f6 a9 fd ab   3..M.9.2........
00e0 - 94 4f cb 42 3f 24 9e 33-e6 b3                     .O.B?$.3..
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=2543025971
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 95A22AF6CD40FCE10C8A1D08E243457FA8884C0F111F943D98B47BA97C3E5AFE52B13F410483DD067A55B882A1F63E660457C1FE6C0017FBC508F370AE540C7873798E587CF3F2BBEE3E9BC93BA1A4396B779CE2E37754EB9F9A3815A4F370F9E303DA8116500192CF7EA7E8545D6F9DA10107B21DFD6476E99B8F7AAEE0E76B416EE16AF21FA44B696CBFC22D1B8E8D8A8C2965686AA183E22A520AF0980EFED49F5E1C0E6CE33F217ED8AF3AFCDC06DF0B4BEE177CD3764A67C79D1E6FE6EF
        No extensions

---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_128_GCM_SHA256
    Session-ID: 84EF0A6A437E1AE09897A9B1343CBDE843BE51CA88291EFA9A851806D7E22484
    Session-ID-ctx:
    Resumption PSK: CB18305206BD8B16162081EB9D6ABDB6BB8E5FA8CB67E8DE323D8B9B38456BCC
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 95 a2 2a f6 cd 40 fc e1-0c 8a 1d 08 e2 43 45 7f   ..*..@.......CE.
    0010 - a8 88 4c 0f 11 1f 94 3d-98 b4 7b a9 7c 3e 5a fe   ..L....=..{.|>Z.
    0020 - 52 b1 3f 41 04 83 dd 06-7a 55 b8 82 a1 f6 3e 66   R.?A....zU....>f
    0030 - 04 57 c1 fe 6c 00 17 fb-c5 08 f3 70 ae 54 0c 78   .W..l......p.T.x
    0040 - 73 79 8e 58 7c f3 f2 bb-ee 3e 9b c9 3b a1 a4 39   sy.X|....>..;..9
    0050 - 6b 77 9c e2 e3 77 54 eb-9f 9a 38 15 a4 f3 70 f9   kw...wT...8...p.
    0060 - e3 03 da 81 16 50 01 92-cf 7e a7 e8 54 5d 6f 9d   .....P...~..T]o.
    0070 - a1 01 07 b2 1d fd 64 76-e9 9b 8f 7a ae e0 e7 6b   ......dv...z...k
    0080 - 41 6e e1 6a f2 1f a4 4b-69 6c bf c2 2d 1b 8e 8d   An.j...Kil..-...
    0090 - 8a 8c 29 65 68 6a a1 83-e2 2a 52 0a f0 98 0e fe   ..)ehj...*R.....
    00a0 - d4 9f 5e 1c 0e 6c e3 3f-21 7e d8 af 3a fc dc 06   ..^..l.?!~..:...
    00b0 - df 0b 4b ee 17 7c d3 76-4a 67 c7 9d 1e 6f e6 ef   ..K..|.vJg...o..

    Start Time: 1796202700
    Timeout   : 7200 (sec)
    Verify return code: 21 (unable to verify the first certificate)
    Extended master secret: no
    Max Early Data: 0
---
SSL_connect:SSLv3/TLS read server session ticket
read R BLOCK
read from 0x293c85522c0 [0x293c85677e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 ea                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
read from 0x293c85522c0 [0x293c85677e8] (234 bytes => 234 (0xEA))
0000 - d5 95 bc 28 56 30 02 05-9d d7 f3 34 1e 9c 7b 0b   ...(V0.....4..{.
0010 - da 9e c5 c4 0d f9 25 2b-af f1 b6 a5 e4 d1 16 79   ......%+.......y
0020 - 89 86 8f e6 a7 9d 1b e8-77 ff 2f bb 10 13 77 1c   ........w./...w.
0030 - 15 5b 6a 1c bc 15 25 79-83 d5 04 e7 7c 25 b5 f4   .[j...%y....|%..
0040 - 55 42 cc dd 51 13 8a ec-46 6e 2f 67 75 ed 67 44   UB..Q...Fn/gu.gD
0050 - 26 ae 04 8d 87 e5 2d 9d-24 83 fc 10 e1 0c 1a 8f   &.....-.$.......
0060 - 12 05 ad 25 5e 4b cd b1-9a 31 5c 9f 0b 71 71 4a   ...%^K...1\..qqJ
0070 - 4d 36 e9 be b6 d9 ed c8-d1 87 e3 3a 3d 1c 4c cd   M6.........:=.L.
0080 - b7 3c b7 d5 55 d4 d6 1f-08 01 75 e8 d0 ca a7 bc   .<..U.....u.....
0090 - 43 aa 84 b4 d8 9e f2 16-dd 03 ae c5 1f 89 ff cf   C...............
00a0 - 5d 4a 81 1d 68 41 13 65-f3 94 f4 ac 0d e4 d8 3c   ]J..hA.e.......<
00b0 - 38 3d 68 44 7d f1 45 c4-e0 2f 54 7d 16 b3 71 e3   8=hD}.E../T}..q.
00c0 - 68 d0 95 83 d6 63 77 e0-91 87 c2 fe 48 04 8e fc   h....cw.....H...
00d0 - 63 9a d2 58 a5 14 6e f5-e8 5a f3 2d d3 1c ac 6f   c..X..n..Z.-...o
00e0 - 95 5a 44 87 f2 62 d5 9f-13 81                     .ZD..b....
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=1505159517
        ticket_nonce (len=8): 0000000000000001
        ticket (len=192): 95A22AF6CD40FCE10C8A1D08E243457F74B6970B0F8E1B5BF65D8B6A25A8A99E9663E83893D33E40F5583A36293E179FF5C57DA513AC0D00FA569571ECD089C112DDD4CFA31D8591527EDD04E29F5787459AAC6C2C81178AC9EE2DA68C5D7D46F31B6F0A595D9EFE1235E06B2127880736C18A4D2C9B80E4BDF7B7C8FB9F3370399A6E51F7A790959BD61DEA828F1FF169567C3DFD062EA25629FA8EC505E3D2813D175A10EF900595689C7EE23584B6534C89C4B21553F5961295F24DB58BE5
        No extensions

---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_128_GCM_SHA256
    Session-ID: E6CE6ACADDAF6947184C041266B66A2B41DEB784441CC3A398D2171F1A53077E
    Session-ID-ctx:
    Resumption PSK: ED377948945831D12335909DFB305179AB3665A3AC479C1990C4B895179C2BCE
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 95 a2 2a f6 cd 40 fc e1-0c 8a 1d 08 e2 43 45 7f   ..*..@.......CE.
    0010 - 74 b6 97 0b 0f 8e 1b 5b-f6 5d 8b 6a 25 a8 a9 9e   t......[.].j%...
    0020 - 96 63 e8 38 93 d3 3e 40-f5 58 3a 36 29 3e 17 9f   .c.8..>@.X:6)>..
    0030 - f5 c5 7d a5 13 ac 0d 00-fa 56 95 71 ec d0 89 c1   ..}......V.q....
    0040 - 12 dd d4 cf a3 1d 85 91-52 7e dd 04 e2 9f 57 87   ........R~....W.
    0050 - 45 9a ac 6c 2c 81 17 8a-c9 ee 2d a6 8c 5d 7d 46   E..l,.....-..]}F
    0060 - f3 1b 6f 0a 59 5d 9e fe-12 35 e0 6b 21 27 88 07   ..o.Y]...5.k!'..
    0070 - 36 c1 8a 4d 2c 9b 80 e4-bd f7 b7 c8 fb 9f 33 70   6..M,.........3p
    0080 - 39 9a 6e 51 f7 a7 90 95-9b d6 1d ea 82 8f 1f f1   9.nQ............
    0090 - 69 56 7c 3d fd 06 2e a2-56 29 fa 8e c5 05 e3 d2   iV|=....V)......
    00a0 - 81 3d 17 5a 10 ef 90 05-95 68 9c 7e e2 35 84 b6   .=.Z.....h.~.5..
    00b0 - 53 4c 89 c4 b2 15 53 f5-96 12 95 f2 4d b5 8b e5   SL....S.....M...

    Start Time: 1796202700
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
write to 0x293c85522c0 [0x293c856b943] (47 bytes => 47 (0x2F))
0000 - 17 03 03 00 2a a2 60 0a-50 c1 c1 e1 b9 a5 a0 00   ....*.`.P.......
0010 - e9 bb 66 50 26 09 e6 2e-ce 55 e1 1c e8 24 a8 7f   ..fP&....U...$..
0020 - 59 52 73 00 c8 c1 9a 79-90 02 eb bc 35 af b6      YRs....y....5..
read from 0x293c85522c0 [0x293c85677e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2a                                    ....*
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
read from 0x293c85522c0 [0x293c85677e8] (42 bytes => 42 (0x2A))
0000 - 21 49 25 63 b9 25 97 70-ad bd d6 06 1b 00 fe 51   !I%c.%.p.......Q
0010 - da 5e e1 d9 dc 4b 05 f0-52 79 44 db 7f 40 45 5e   .^...K..RyD..@E^
0020 - 8d b6 b4 49 76 07 42 2c-ae 5c                     ...Iv.B,.\
  Inner Content Type = ApplicationData (23)
server before keyupdate
read from 0x293c85522c0 [0x293c85677e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 16                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
read from 0x293c85522c0 [0x293c85677e8] (22 bytes => 22 (0x16))
0000 - f7 36 01 98 c3 83 4b fb-29 12 1b fc 99 eb a9 d5   .6....K.).......
0010 - ff d5 f0 49 fe c1                                 ...I..
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    KeyUpdate, Length=1
      update_requested (1)

SSL_connect:TLSv1.3 read server key update
read R BLOCK
client after keyupdate
SSL_connect:SSL negotiation finished successfully
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
  Inner Content Type = Handshake (22)
    KeyUpdate, Length=1
      update_not_requested (0)

write to 0x293c85522c0 [0x293c8565540] (27 bytes => 27 (0x1B))
0000 - 17 03 03 00 16 90 08 5b-6b 61 60 65 ba 6b fc e1   .......[ka`e.k..
0010 - 5a 9a 0a 97 d8 23 51 45-6f 54 db                  Z....#QEoT.
SSL_connect:TLSv1.3 write client key update
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
  Inner Content Type = ApplicationData (23)
write to 0x293c85522c0 [0x293c8565543] (46 bytes => 46 (0x2E))
0000 - 17 03 03 00 29 8d 54 3b-14 7b c4 7e 90 fc f3 75   ....).T;.{.~...u
0010 - d7 cf e7 86 ea 00 ec f9-bc 4a 08 7f 86 65 45 e0   .........J...eE.
0020 - f9 ab 5b 4c 08 32 52 fb-51 13 7a 91 05 1b         ..[L.2R.Q.z...
read from 0x293c85522c0 [0x293c8569613] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 29                                    ....)
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
read from 0x293c85522c0 [0x293c8569618] (41 bytes => 41 (0x29))
0000 - 4b 43 a8 e7 f0 e0 7c 5b-81 67 43 f0 81 03 57 87   KC....|[.gC...W.
0010 - fa f2 31 ac f3 e6 28 3e-d3 1a d9 ca 67 e3 72 91   ..1...(>....g.r.
0020 - b8 06 79 80 99 69 80 a3-92                        ..y..i...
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
write to 0x293c85522c0 [0x293c8565543] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 9d 6e 7a-74 d9 ab b3 bb d1 b3 e3   ......nzt.......
0010 - 57 b9 f8 5a 95 54 00 06-                          W..Z.T..
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
read from 0x293c85522c0 [0x293c80d48f0] (16384 bytes => 24 (0x18))
0000 - 17 03 03 00 13 8e 25 09-0b 89 e7 e6 09 f7 98 ba   ......%.........
0010 - 73 46 9e 28 2a 72 dc 15-                          sF.(*r..
read from 0x293c85522c0 [0x293c80d48f0] (16384 bytes => 0)
````

[TOC](README.md)

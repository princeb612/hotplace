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
        gmt_unix_time=0x84F42B01
        random_bytes (len=28): EDC611BB20682ADC5D139DE8CF58F64FB7D3B7ECFCA148296FBCD287
      session_id (len=32): 753B9EE76FF10D67CF44BB17E57C51625BCBC2AE86FD3E91753C4F67C6590F24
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
            key_exchange:  (len=32): 23856DD841CC9EAF7317E436D2EB62925D085A9DE31BFA7E7E2C47E60B21EA6F
        extension_type=compress_certificate(27), length=3
          zlib (1)

write to 0x1fec8d40730 [0x1fec8d5dd50] (218 bytes => 218 (0xDA))
0000 - 16 03 01 00 d5 01 00 00-d1 03 03 84 f4 2b 01 ed   .............+..
0010 - c6 11 bb 20 68 2a dc 5d-13 9d e8 cf 58 f6 4f b7   ... h*.]....X.O.
0020 - d3 b7 ec fc a1 48 29 6f-bc d2 87 20 75 3b 9e e7   .....H)o... u;..
0030 - 6f f1 0d 67 cf 44 bb 17-e5 7c 51 62 5b cb c2 ae   o..g.D...|Qb[...
0040 - 86 fd 3e 91 75 3c 4f 67-c6 59 0f 24 00 02 13 01   ..>.u<Og.Y.$....
0050 - 01 00 00 86 00 0b 00 02-01 00 00 0a 00 04 00 02   ................
0060 - 00 1d 00 23 00 00 00 16-00 00 00 17 00 00 00 0d   ...#............
0070 - 00 2a 00 28 09 05 09 06-09 04 04 03 05 03 06 03   .*.(............
0080 - 08 07 08 08 08 1a 08 1b-08 1c 08 09 08 0a 08 0b   ................
0090 - 08 04 08 05 08 06 04 01-05 01 06 01 00 2b 00 03   .............+..
00a0 - 02 03 04 00 2d 00 02 01-01 00 33 00 26 00 24 00   ....-.....3.&.$.
00b0 - 1d 00 20 23 85 6d d8 41-cc 9e af 73 17 e4 36 d2   .. #.m.A...s..6.
00c0 - eb 62 92 5d 08 5a 9d e3-1b fa 7e 7e 2c 47 e6 0b   .b.].Z....~~,G..
00d0 - 21 ea 6f 00 1b 00 03 02-00 01                     !.o.......
SSL_connect:SSLv3/TLS write client hello
read from 0x1fec8d40730 [0x1fec8d62e23] (5 bytes => 5 (0x5))
0000 - 16 03 03 00 7a                                    ....z
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = Handshake (22)
  Length = 122
read from 0x1fec8d40730 [0x1fec8d62e28] (122 bytes => 122 (0x7A))
0000 - 02 00 00 76 03 03 73 f9-36 37 e4 48 a2 64 c2 c7   ...v..s.67.H.d..
0010 - 63 fe d4 78 c4 2a f7 fb-e2 08 0e e1 af 57 0b 9f   c..x.*.......W..
0020 - d5 b1 a3 9d f0 02 20 75-3b 9e e7 6f f1 0d 67 cf   ...... u;..o..g.
0030 - 44 bb 17 e5 7c 51 62 5b-cb c2 ae 86 fd 3e 91 75   D...|Qb[.....>.u
0040 - 3c 4f 67 c6 59 0f 24 13-01 00 00 2e 00 2b 00 02   <Og.Y.$......+..
0050 - 03 04 00 33 00 24 00 1d-00 20 ea e7 a0 29 c4 84   ...3.$... ...)..
0060 - 90 d6 35 22 c7 19 8f 97-e1 3c ea 82 82 0f 96 01   ..5".....<......
0070 - a3 25 84 18 45 da 61 b1-00 51                     .%..E.a..Q
SSL_connect:SSLv3/TLS write client hello
    ServerHello, Length=118
      server_version=0x303 (TLS 1.2)
      Random:
        gmt_unix_time=0x73F93637
        random_bytes (len=28): E448A264C2C763FED478C42AF7FBE2080EE1AF570B9FD5B1A39DF002
      session_id (len=32): 753B9EE76FF10D67CF44BB17E57C51625BCBC2AE86FD3E91753C4F67C6590F24
      cipher_suite {0x13, 0x01} TLS_AES_128_GCM_SHA256
      compression_method: No Compression (0x00)
      extensions, length = 46
        extension_type=supported_versions(43), length=2
            TLS 1.3 (772)
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_x25519 (29)
            key_exchange:  (len=32): EAE7A029C48490D63522C7198F97E13CEA82820F9601A325841845DA61B10051

read from 0x1fec8d40730 [0x1fec8d62e23] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x1fec8d40730 [0x1fec8d62e28] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x1fec8d40730 [0x1fec8d62e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2d                                    ....-
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 45
read from 0x1fec8d40730 [0x1fec8d62e28] (45 bytes => 45 (0x2D))
0000 - 42 a2 60 7f 88 b8 1c 16-18 f2 a4 02 a1 e1 2c 1f   B.`...........,.
0010 - 0d ea 27 31 ef 88 50 65-1b a9 ef 6e ea cb dd f7   ..'1..Pe...n....
0020 - 69 b9 42 20 04 8f 7c 2c-77 c7 49 eb d3            i.B ..|,w.I..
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
read from 0x1fec8d40730 [0x1fec8d62e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 02 a9                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 681
read from 0x1fec8d40730 [0x1fec8d62e28] (681 bytes => 681 (0x2A9))
0000 - 15 ec 38 2f cb 6b 50 bc-6f d3 98 bb 1d b5 e3 42   ..8/.kP.o......B
0010 - 44 35 98 22 c4 8c 3e 62-85 8a de 6d 20 1d 97 a3   D5."..>b...m ...
0020 - d9 3e 64 95 20 bc 4b bd-9d a3 56 d9 e8 f7 9d 8d   .>d. .K...V.....
0030 - 27 bb 13 c3 49 5b 47 53-b6 4f 9a 5d af 80 e2 ef   '...I[GS.O.]....
0040 - a9 d1 a6 e5 f1 e2 1e c0-93 89 e9 87 28 41 0b 4f   ............(A.O
0050 - dd 9e 3c 32 c4 4d 2b 3a-7d 71 36 00 e9 16 d7 ff   ..<2.M+:}q6.....
0060 - f9 fe 40 6e 2b 49 53 09-20 5c eb e4 51 98 26 82   ..@n+IS. \..Q.&.
0070 - a9 3d ec 10 51 53 af 11-65 2a fc 6c 7a d7 25 09   .=..QS..e*.lz.%.
0080 - 3b 3b 8a ac 46 c6 f6 a7-03 1f 8d 24 fe 40 47 4c   ;;..F......$.@GL
0090 - 12 5d 13 04 28 76 2c ac-a5 72 4c ef 7d 43 55 dc   .]..(v,..rL.}CU.
00a0 - 4e ad 74 3d de af af 65-af 36 2e ea 85 2f 61 0f   N.t=...e.6.../a.
00b0 - 0b 85 12 bb 68 fa 8b 82-8c 47 7c 6a 9b e1 38 52   ....h....G|j..8R
00c0 - b9 f1 c1 2d 71 ed 1e 2a-f0 d7 85 b3 e0 62 55 ea   ...-q..*.....bU.
00d0 - eb 57 e1 fe a4 15 92 01-e5 54 7c 87 d0 6e 12 54   .W.......T|..n.T
00e0 - ca ad b7 c6 38 f5 39 cd-62 5a a6 7b db 5c 63 6d   ....8.9.bZ.{.\cm
00f0 - f0 ca 0f 1c 6e 35 e0 4c-43 16 e9 f6 b6 fa 93 72   ....n5.LC......r
0100 - 42 1b cc 25 0e 2b bf 31-24 d0 16 db b5 7a 1b 79   B..%.+.1$....z.y
0110 - db fe e8 04 05 14 cb 65-a0 df e1 1d af 09 37 3c   .......e......7<
0120 - 21 23 f0 35 01 a9 c8 88-03 2f 4d 49 22 0a 52 f9   !#.5...../MI".R.
0130 - 4a ec fc a8 9d de 7a bf-ea 9f b8 1a bc bb 1a 48   J.....z........H
0140 - 2a 54 83 48 03 17 2d c3-76 df 10 59 ed d1 4e cc   *T.H..-.v..Y..N.
0150 - 60 20 26 13 37 a4 ff 2a-86 85 ca 45 b3 0f 42 bf   ` &.7..*...E..B.
0160 - c2 1b b6 8c eb 30 0d 9d-f8 30 3a fa 29 01 78 0b   .....0...0:.).x.
0170 - 0b b5 25 73 3c d3 36 27-65 1c 4c 71 12 a8 c8 15   ..%s<.6'e.Lq....
0180 - 17 94 cb ec 4a 84 0c 72-f7 87 88 88 a6 d8 94 ed   ....J..r........
0190 - b1 cd 8e 00 20 da 5e 64-83 f2 fd a6 e5 ba db 1f   .... .^d........
01a0 - 73 ea 67 db 4b 7c 4c 8b-20 0c 1e 25 bd 3f ee 32   s.g.K|L. ..%.?.2
01b0 - f5 42 81 f4 4f b1 dd 16-cb fb 4f 8d 34 c9 6d 26   .B..O.....O.4.m&
01c0 - e3 b5 f3 29 71 a0 c9 c5-a5 f1 3b 81 67 ed f6 1d   ...)q.....;.g...
01d0 - 94 06 26 1e 2a e1 f1 1c-c5 f7 52 2b ef 97 f4 51   ..&.*.....R+...Q
01e0 - 28 c0 66 4e fd 1a c6 02-5e 10 80 be 6c 37 05 4d   (.fN....^...l7.M
01f0 - 04 f0 42 af 5f 20 9f 35-5a 2e ee 4f 19 55 ca 8a   ..B._ .5Z..O.U..
0200 - dd 2f 65 4a 7b e4 9b 1a-da bc fb d6 81 55 65 a1   ./eJ{........Ue.
0210 - 08 d2 e2 c4 ad e3 f1 7e-b4 18 95 69 3b 1c 35 ab   .......~...i;.5.
0220 - 3b 35 2c ae 1c d2 e6 b5-f1 de 77 92 b2 06 ab ee   ;5,.......w.....
0230 - 52 80 6e d1 8f 99 1e 94-0d 68 df be 30 7e 0e 02   R.n......h..0~..
0240 - 80 01 08 c8 89 8e 4e 77-fc b0 d6 a5 18 33 b4 9e   ......Nw.....3..
0250 - cc 8c 7d 77 c8 09 aa ea-6d 0a 2b 39 05 9f 39 14   ..}w....m.+9..9.
0260 - 7e cf f5 1e 9d dd e7 99-59 38 92 cb 06 48 3b a9   ~.......Y8...H;.
0270 - 0c 08 81 a9 97 13 9f f2-e0 37 5a 81 64 80 36 4a   .........7Z.d.6J
0280 - 9a 5e 87 92 d7 cb f0 9e-08 15 71 0e 18 9b a2 25   .^........q....%
0290 - 8d 93 2a 33 2f 00 41 ea-25 30 74 b8 07 b2 75 1d   ..*3/.A.%0t...u.
02a0 - a2 0e 30 4f ab d5 ba 55-64                        ..0O...Ud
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
read from 0x1fec8d40730 [0x1fec8d62e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 81                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 129
read from 0x1fec8d40730 [0x1fec8d62e28] (129 bytes => 129 (0x81))
0000 - 26 46 55 e5 a3 68 f8 1f-8d 48 6a 36 eb 5f 37 b9   &FU..h...Hj6._7.
0010 - b9 1a 50 83 88 94 47 d2-dd 99 c3 b6 f5 0e 72 48   ..P...G.......rH
0020 - ac 4a 04 25 e5 61 57 ac-66 06 09 7f b5 c4 23 a4   .J.%.aW.f.....#.
0030 - 93 ce e3 93 9f 4e cb 4d-90 00 b9 3c 91 ed f6 cf   .....N.M...<....
0040 - 03 16 20 50 f7 d8 a6 70-10 f9 84 54 3b c9 62 f9   .. P...p...T;.b.
0050 - 78 ac 4c 62 cb 9e 3d f4-59 44 49 30 20 7e 5f 03   x.Lb..=.YDI0 ~_.
0060 - d6 f2 66 6b 9f c5 30 43-bd c3 f2 04 5e 2a 97 ca   ..fk..0C....^*..
0070 - 2b a0 9d 49 54 f0 40 00-f5 fb d2 6b f3 9b 96 2f   +..IT.@....k.../
0080 - 17                                                .
  Inner Content Type = Handshake (22)
SSL_connect:SSLv3/TLS read server certificate
    CertificateVerify, Length=108
      Signature Algorithm: ecdsa_secp384r1_sha384 (0x0503)
      Signature (len=104): 3066023100C767942A21830E763253BE225CD20D603FD2A7031D4B4C2C50A7FA145AE15760728AAAA0E5D9EE4E7906F3871C31CC6D023100EB6B64AF3B35A4FCA1AA575CEBA58A63EE73779A844F626D52CEC0240F21ED7EB45CA021D8A36FECA5E176C22A47FD26

read from 0x1fec8d40730 [0x1fec8d62e23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x1fec8d40730 [0x1fec8d62e28] (53 bytes => 53 (0x35))
0000 - b3 56 bf bb 8e b4 d9 f2-52 9c c2 0e 1e 23 fe 12   .V......R....#..
0010 - 02 c9 3f f7 99 42 46 13-bd 3d 84 39 a6 31 7d e5   ..?..BF..=.9.1}.
0020 - d2 90 51 e5 c2 ae cd bf-4b 3a d3 25 d4 6a 8e e7   ..Q.....K:.%.j..
0030 - 05 d6 97 92 dc                                    .....
  Inner Content Type = Handshake (22)
SSL_connect:TLSv1.3 read server certificate verify
    Finished, Length=32
      verify_data (len=32): D395B077F06A4EE3BF75DA90CCD2E53D0C3A4338DD846649BDA0634B316205A1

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
      verify_data (len=32): E8FBEBAD2A28D2D73DB40B2E2ACB2FE843CDE262EFC4248A64A19823BDC7C184

write to 0x1fec8d40730 [0x1fec8d5dd50] (64 bytes => 64 (0x40))
0000 - 14 03 03 00 01 01 17 03-03 00 35 76 80 30 e7 e8   ..........5v.0..
0010 - 07 04 3e 72 0c 03 27 30-30 2c 82 6e 96 95 32 5c   ..>r..'00,.n..2\
0020 - 2a 86 33 cb 17 de 76 1f-71 d7 db ef df 31 74 47   *.3...v.q....1tG
0030 - 1d 21 3e 32 29 ea 5b aa-ad 8a 5e 7d 89 fc e6 30   .!>2).[...^}...0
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
read from 0x1fec8d40730 [0x1fec8d577e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 ea                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
read from 0x1fec8d40730 [0x1fec8d577e8] (234 bytes => 234 (0xEA))
0000 - bd f4 67 32 7a 7d c2 03-67 2e b4 72 c7 35 be 00   ..g2z}..g..r.5..
0010 - 33 a3 e5 3e 31 3d b4 71-25 94 5a 39 3f 51 5a 86   3..>1=.q%.Z9?QZ.
0020 - e9 e5 e2 e6 8c e0 71 df-e5 9a 11 2f 65 8b 4d 07   ......q..../e.M.
0030 - c6 19 ae aa 46 ef e5 32-59 91 40 34 97 b6 dc 84   ....F..2Y.@4....
0040 - 8c 40 95 0b c1 37 92 17-7d 60 3d 77 84 32 6d c3   .@...7..}`=w.2m.
0050 - 38 b8 d5 7c c9 9b 51 d5-b3 85 7d 80 1b 66 14 83   8..|..Q...}..f..
0060 - 19 08 9f 8f 0a d0 2c 85-df 93 bf 6e af 17 41 fb   ......,....n..A.
0070 - 49 a9 34 6f b2 2a 14 e1-2f cc 74 b8 98 48 ae 06   I.4o.*../.t..H..
0080 - bd 8c 22 62 8a b4 34 e7-fe e7 e4 df bb 3d 11 a3   .."b..4......=..
0090 - 5c b0 75 44 52 6c 7c c3-0e 1f 1d 43 b9 45 b1 8e   \.uDRl|....C.E..
00a0 - 56 7b 00 96 34 32 5c fd-b4 15 ca c9 83 74 e7 46   V{..42\......t.F
00b0 - 65 8b e4 4b cc 88 fa a9-1a fa 52 3f 1b 24 fe ef   e..K......R?.$..
00c0 - 58 8b 00 e1 19 22 99 9d-a0 74 44 e3 8e e2 4e b0   X...."...tD...N.
00d0 - 14 54 0b 59 f9 05 c2 7b-42 ae 95 ca d9 1f ec 14   .T.Y...{B.......
00e0 - 17 e6 2c 91 63 13 44 be-38 c8                     ..,.c.D.8.
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=4257693082
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 7EFEE4B6A072D84930F4F95CC0B71277194819C115A1579D7A1AD2A91FF9BA341E45C92146293F683498CE75E6A1A38064DF0BD5946DF3179D820EF7512FF7B091FBF952BFDE7A188CCCFB774DF80BB3FF64023D033CBE9F199D4D97E9790A07FD9B2B1BD5746C23009C393DFC6292902BE43361C70618E386101CB39933B6D91468C1CDF9BBEF3B869CB4ED95E5F19076B5AAA8E29EA58C3E374D6F53F999870C21159DB7B9916CA43C38A120C54A8B2BAAC3FF7EA89FD29F5BACEB64F352F6
        No extensions

---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_128_GCM_SHA256
    Session-ID: 6E3DFCE8446ED1A7B7F2C769A42D8F5A53318EE6E60C4D88DE28C96CE5B66150
    Session-ID-ctx:
    Resumption PSK: CDEBF04BCAC7F85F7FC3CD9D16B3273A419A7E7702543DF24F659FA7139B676F
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 7e fe e4 b6 a0 72 d8 49-30 f4 f9 5c c0 b7 12 77   ~....r.I0..\...w
    0010 - 19 48 19 c1 15 a1 57 9d-7a 1a d2 a9 1f f9 ba 34   .H....W.z......4
    0020 - 1e 45 c9 21 46 29 3f 68-34 98 ce 75 e6 a1 a3 80   .E.!F)?h4..u....
    0030 - 64 df 0b d5 94 6d f3 17-9d 82 0e f7 51 2f f7 b0   d....m......Q/..
    0040 - 91 fb f9 52 bf de 7a 18-8c cc fb 77 4d f8 0b b3   ...R..z....wM...
    0050 - ff 64 02 3d 03 3c be 9f-19 9d 4d 97 e9 79 0a 07   .d.=.<....M..y..
    0060 - fd 9b 2b 1b d5 74 6c 23-00 9c 39 3d fc 62 92 90   ..+..tl#..9=.b..
    0070 - 2b e4 33 61 c7 06 18 e3-86 10 1c b3 99 33 b6 d9   +.3a.........3..
    0080 - 14 68 c1 cd f9 bb ef 3b-86 9c b4 ed 95 e5 f1 90   .h.....;........
    0090 - 76 b5 aa a8 e2 9e a5 8c-3e 37 4d 6f 53 f9 99 87   v.......>7MoS...
    00a0 - 0c 21 15 9d b7 b9 91 6c-a4 3c 38 a1 20 c5 4a 8b   .!.....l.<8. .J.
    00b0 - 2b aa c3 ff 7e a8 9f d2-9f 5b ac eb 64 f3 52 f6   +...~....[..d.R.

    Start Time: 1796200314
    Timeout   : 7200 (sec)
    Verify return code: 21 (unable to verify the first certificate)
    Extended master secret: no
    Max Early Data: 0
---
SSL_connect:SSLv3/TLS read server session ticket
read R BLOCK
read from 0x1fec8d40730 [0x1fec8d577e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 ea                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
read from 0x1fec8d40730 [0x1fec8d577e8] (234 bytes => 234 (0xEA))
0000 - c2 10 29 33 32 3a 14 32-01 df 73 4e b6 fb ef 97   ..)32:.2..sN....
0010 - a4 d8 3f c9 b3 80 ea de-5b c0 59 e3 0e bd 26 dc   ..?.....[.Y...&.
0020 - ea ed 58 11 95 17 3c 49-09 5a 3a 79 e5 b9 72 21   ..X...<I.Z:y..r!
0030 - a9 20 28 9e fd ea a8 90-82 af c5 aa ed 48 dc 8c   . (..........H..
0040 - b4 9f ee 2c d6 ae 31 25-63 8a 86 7d ac c4 90 6c   ...,..1%c..}...l
0050 - d0 8c f7 9f ad c6 39 85-6f 50 80 2f 19 a1 89 da   ......9.oP./....
0060 - 8f 54 20 a3 c2 e2 9f 2c-16 f4 fa 0d f4 c5 57 ec   .T ....,......W.
0070 - 43 6b 55 02 d3 2a 09 b5-f2 99 e9 a2 e3 79 99 ea   CkU..*.......y..
0080 - fc 23 23 88 4e 82 84 69-f9 97 32 c1 9e 52 bc aa   .##.N..i..2..R..
0090 - 62 8b 70 83 86 77 7f 70-f5 4a 30 b6 13 54 b8 8d   b.p..w.p.J0..T..
00a0 - 48 49 e8 d8 ac 5d fd 6a-81 b3 e5 7a 1e d3 c7 9b   HI...].j...z....
00b0 - 4a e9 f9 3d df 64 b4 f8-d1 ad 2c 3f e8 b8 c5 39   J..=.d....,?...9
00c0 - 5f ab 6f e8 8f 2a b7 17-91 fb 78 dd d4 e3 5d 5b   _.o..*....x...][
00d0 - 3c 26 38 f1 30 60 e0 0d-1c f8 78 ae 32 2a d1 f1   <&8.0`....x.2*..
00e0 - 13 a9 bd 44 da f0 1e fa-db 10                     ...D......
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=152606066
        ticket_nonce (len=8): 0000000000000001
        ticket (len=192): 7EFEE4B6A072D84930F4F95CC0B7127762D6F92E973431AA28D0AF622F1D042D8D3ED5DC4FEF4A41235437ACDAC5AFFD1163ECD84E3C08AB69DF98F3DCDDFD9640792889BCC0102BD5C398AC8653C127B38CF20E9DC675B3F75CFDDDC2A78ACFBED4445F602E3A9E293ADA3C61514D8F7385CCDEF1CCA852EEF8AC8B5C5E04217AA1F90DC88CB37C7975B1337AF2EBE9D75F2DE8DD049927682A9B7A82A2554D8A7A28CCC3BBA5295D7725C0F1AD7006FF33B9995C5FE8FC74DB10740686D194
        No extensions

---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_128_GCM_SHA256
    Session-ID: A9DD00A8B3EE4BC72A03B35B94AB82C06D9F5DF4EF6E5E1FF637575620284AEE
    Session-ID-ctx:
    Resumption PSK: D1A02E31005E5490183D2CBF5C29F25930013B2F20E39C8D47D1F9B4F148B7D2
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 7200 (seconds)
    TLS session ticket:
    0000 - 7e fe e4 b6 a0 72 d8 49-30 f4 f9 5c c0 b7 12 77   ~....r.I0..\...w
    0010 - 62 d6 f9 2e 97 34 31 aa-28 d0 af 62 2f 1d 04 2d   b....41.(..b/..-
    0020 - 8d 3e d5 dc 4f ef 4a 41-23 54 37 ac da c5 af fd   .>..O.JA#T7.....
    0030 - 11 63 ec d8 4e 3c 08 ab-69 df 98 f3 dc dd fd 96   .c..N<..i.......
    0040 - 40 79 28 89 bc c0 10 2b-d5 c3 98 ac 86 53 c1 27   @y(....+.....S.'
    0050 - b3 8c f2 0e 9d c6 75 b3-f7 5c fd dd c2 a7 8a cf   ......u..\......
    0060 - be d4 44 5f 60 2e 3a 9e-29 3a da 3c 61 51 4d 8f   ..D_`.:.):.<aQM.
    0070 - 73 85 cc de f1 cc a8 52-ee f8 ac 8b 5c 5e 04 21   s......R....\^.!
    0080 - 7a a1 f9 0d c8 8c b3 7c-79 75 b1 33 7a f2 eb e9   z......|yu.3z...
    0090 - d7 5f 2d e8 dd 04 99 27-68 2a 9b 7a 82 a2 55 4d   ._-....'h*.z..UM
    00a0 - 8a 7a 28 cc c3 bb a5 29-5d 77 25 c0 f1 ad 70 06   .z(....)]w%...p.
    00b0 - ff 33 b9 99 5c 5f e8 fc-74 db 10 74 06 86 d1 94   .3..\_..t..t....

    Start Time: 1796200314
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
write to 0x1fec8d40730 [0x1fec8d5b943] (47 bytes => 47 (0x2F))
0000 - 17 03 03 00 2a a3 33 78-f9 ef 6e 1f 39 19 9b 4a   ....*.3x..n.9..J
0010 - 4e 2d 25 da 85 b2 53 33-94 52 fd 1f 90 65 81 db   N-%...S3.R...e..
0020 - 7f 3c 13 5c bd f8 9c 7a-9d 5d 46 ae e2 ed 05      .<.\...z.]F....
read from 0x1fec8d40730 [0x1fec8d577e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2a                                    ....*
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
read from 0x1fec8d40730 [0x1fec8d577e8] (42 bytes => 42 (0x2A))
0000 - 9f 1b 55 f3 99 c0 8d 13-65 be 7f 66 c6 c9 f4 71   ..U.....e..f...q
0010 - 2b 84 5a eb 2d 99 1f 5a-f1 d0 ac c1 da 52 b7 1d   +.Z.-..Z.....R..
0020 - 90 5f b8 cf 49 03 79 c3-36 17                     ._..I.y.6.
  Inner Content Type = ApplicationData (23)
server before keyupdate
k
KEYUPDATE
SSL_connect:SSL negotiation finished successfully
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
  Inner Content Type = Handshake (22)
    KeyUpdate, Length=1
      update_not_requested (0)

write to 0x1fec8d40730 [0x1fec8d64f70] (27 bytes => 27 (0x1B))
0000 - 17 03 03 00 16 61 f5 e9-29 ec a9 e2 be e2 8a ca   .....a..).......
0010 - b9 2c 41 a4 c3 05 90 5c-92 0d 61                  .,A....\..a
SSL_connect:TLSv1.3 write client key update
client after keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
  Inner Content Type = ApplicationData (23)
write to 0x1fec8d40730 [0x1fec8d5b943] (46 bytes => 46 (0x2E))
0000 - 17 03 03 00 29 f8 2c 76-46 9c f5 33 46 de 38 da   ....).,vF..3F.8.
0010 - 9a 93 55 b7 9b b8 5e 9d-31 16 93 5d f2 6a 8b 5a   ..U...^.1..].j.Z
0020 - 53 63 fc 88 20 28 98 30-cf 60 ec a5 28 89         Sc.. (.0.`..(.
read from 0x1fec8d40730 [0x1fec8d577e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 29                                    ....)
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
read from 0x1fec8d40730 [0x1fec8d577e8] (41 bytes => 41 (0x29))
0000 - b7 24 8a df 60 fa cb 66-24 9d 6c 95 fe 78 ac 27   .$..`..f$.l..x.'
0010 - b5 64 eb be 43 4a 72 bf-dd a2 28 78 ec a4 ee 1b   .d..CJr...(x....
0020 - b0 97 2c 8a 9b 0c ef d6-b3                        ..,......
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
write to 0x1fec8d40730 [0x1fec8d5b943] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 94 c5 66-4b e6 3e e5 bc 98 2f 90   .......fK.>.../.
0010 - a6 b3 5b ac 04 6b c2 62-                          ..[..k.b
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
read from 0x1fec8d40730 [0x1fec88c48f0] (16384 bytes => 24 (0x18))
0000 - 17 03 03 00 13 fa 03 76-05 a6 cc c2 6f 86 53 ad   .......v....o.S.
0010 - 41 1f 8d b7 5a 77 3d ec-                          A...Zw=.
read from 0x1fec8d40730 [0x1fec88c48f0] (16384 bytes => 0)
````

[TOC](README.md)

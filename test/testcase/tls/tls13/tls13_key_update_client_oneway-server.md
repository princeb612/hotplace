#### server

````
$ openssl s_server -accept 9000 -cert server-ecdsa.crt -key server-ecdsa.key -state -debug -trace -status_verbose -keylogfile server-sslkeylog -tls1_3
Using default temp DH parameters
ACCEPT
SSL_accept:before SSL initialization
read from 0x1c376312e10 [0x1c376349c93] (5 bytes => 5 (0x5))
0000 - 16 03 01 00 d5                                    .....
Received TLS Record
Header:
  Version = TLS 1.0 (0x301)
  Content Type = Handshake (22)
  Length = 213
read from 0x1c376312e10 [0x1c376349c98] (213 bytes => 213 (0xD5))
0000 - 01 00 00 d1 03 03 84 f4-2b 01 ed c6 11 bb 20 68   ........+..... h
0010 - 2a dc 5d 13 9d e8 cf 58-f6 4f b7 d3 b7 ec fc a1   *.]....X.O......
0020 - 48 29 6f bc d2 87 20 75-3b 9e e7 6f f1 0d 67 cf   H)o... u;..o..g.
0030 - 44 bb 17 e5 7c 51 62 5b-cb c2 ae 86 fd 3e 91 75   D...|Qb[.....>.u
0040 - 3c 4f 67 c6 59 0f 24 00-02 13 01 01 00 00 86 00   <Og.Y.$.........
0050 - 0b 00 02 01 00 00 0a 00-04 00 02 00 1d 00 23 00   ..............#.
0060 - 00 00 16 00 00 00 17 00-00 00 0d 00 2a 00 28 09   ............*.(.
0070 - 05 09 06 09 04 04 03 05-03 06 03 08 07 08 08 08   ................
0080 - 1a 08 1b 08 1c 08 09 08-0a 08 0b 08 04 08 05 08   ................
0090 - 06 04 01 05 01 06 01 00-2b 00 03 02 03 04 00 2d   ........+......-
00a0 - 00 02 01 01 00 33 00 26-00 24 00 1d 00 20 23 85   .....3.&.$... #.
00b0 - 6d d8 41 cc 9e af 73 17-e4 36 d2 eb 62 92 5d 08   m.A...s..6..b.].
00c0 - 5a 9d e3 1b fa 7e 7e 2c-47 e6 0b 21 ea 6f 00 1b   Z....~~,G..!.o..
00d0 - 00 03 02 00 01                                    .....
SSL_accept:before SSL initialization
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

SSL_accept:SSLv3/TLS read client hello
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = Handshake (22)
  Length = 122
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
      Signature (len=104): 3066023100C767942A21830E763253BE225CD20D603FD2A7031D4B4C2C50A7FA145AE15760728AAAA0E5D9EE4E7906F3871C31CC6D023100EB6B64AF3B35A4FCA1AA575CEBA58A63EE73779A844F626D52CEC0240F21ED7EB45CA021D8A36FECA5E176C22A47FD26

SSL_accept:TLSv1.3 write server certificate verify
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
  Inner Content Type = Handshake (22)
    Finished, Length=32
      verify_data (len=32): D395B077F06A4EE3BF75DA90CCD2E53D0C3A4338DD846649BDA0634B316205A1

write to 0x1c376312e10 [0x1c376348c80] (1061 bytes => 1061 (0x425))
0000 - 16 03 03 00 7a 02 00 00-76 03 03 73 f9 36 37 e4   ....z...v..s.67.
0010 - 48 a2 64 c2 c7 63 fe d4-78 c4 2a f7 fb e2 08 0e   H.d..c..x.*.....
0020 - e1 af 57 0b 9f d5 b1 a3-9d f0 02 20 75 3b 9e e7   ..W........ u;..
0030 - 6f f1 0d 67 cf 44 bb 17-e5 7c 51 62 5b cb c2 ae   o..g.D...|Qb[...
0040 - 86 fd 3e 91 75 3c 4f 67-c6 59 0f 24 13 01 00 00   ..>.u<Og.Y.$....
0050 - 2e 00 2b 00 02 03 04 00-33 00 24 00 1d 00 20 ea   ..+.....3.$... .
0060 - e7 a0 29 c4 84 90 d6 35-22 c7 19 8f 97 e1 3c ea   ..)....5".....<.
0070 - 82 82 0f 96 01 a3 25 84-18 45 da 61 b1 00 51 14   ......%..E.a..Q.
0080 - 03 03 00 01 01 17 03 03-00 2d 42 a2 60 7f 88 b8   .........-B.`...
0090 - 1c 16 18 f2 a4 02 a1 e1-2c 1f 0d ea 27 31 ef 88   ........,...'1..
00a0 - 50 65 1b a9 ef 6e ea cb-dd f7 69 b9 42 20 04 8f   Pe...n....i.B ..
00b0 - 7c 2c 77 c7 49 eb d3 17-03 03 02 a9 15 ec 38 2f   |,w.I.........8/
00c0 - cb 6b 50 bc 6f d3 98 bb-1d b5 e3 42 44 35 98 22   .kP.o......BD5."
00d0 - c4 8c 3e 62 85 8a de 6d-20 1d 97 a3 d9 3e 64 95   ..>b...m ....>d.
00e0 - 20 bc 4b bd 9d a3 56 d9-e8 f7 9d 8d 27 bb 13 c3    .K...V.....'...
00f0 - 49 5b 47 53 b6 4f 9a 5d-af 80 e2 ef a9 d1 a6 e5   I[GS.O.]........
0100 - f1 e2 1e c0 93 89 e9 87-28 41 0b 4f dd 9e 3c 32   ........(A.O..<2
0110 - c4 4d 2b 3a 7d 71 36 00-e9 16 d7 ff f9 fe 40 6e   .M+:}q6.......@n
0120 - 2b 49 53 09 20 5c eb e4-51 98 26 82 a9 3d ec 10   +IS. \..Q.&..=..
0130 - 51 53 af 11 65 2a fc 6c-7a d7 25 09 3b 3b 8a ac   QS..e*.lz.%.;;..
0140 - 46 c6 f6 a7 03 1f 8d 24-fe 40 47 4c 12 5d 13 04   F......$.@GL.]..
0150 - 28 76 2c ac a5 72 4c ef-7d 43 55 dc 4e ad 74 3d   (v,..rL.}CU.N.t=
0160 - de af af 65 af 36 2e ea-85 2f 61 0f 0b 85 12 bb   ...e.6.../a.....
0170 - 68 fa 8b 82 8c 47 7c 6a-9b e1 38 52 b9 f1 c1 2d   h....G|j..8R...-
0180 - 71 ed 1e 2a f0 d7 85 b3-e0 62 55 ea eb 57 e1 fe   q..*.....bU..W..
0190 - a4 15 92 01 e5 54 7c 87-d0 6e 12 54 ca ad b7 c6   .....T|..n.T....
01a0 - 38 f5 39 cd 62 5a a6 7b-db 5c 63 6d f0 ca 0f 1c   8.9.bZ.{.\cm....
01b0 - 6e 35 e0 4c 43 16 e9 f6-b6 fa 93 72 42 1b cc 25   n5.LC......rB..%
01c0 - 0e 2b bf 31 24 d0 16 db-b5 7a 1b 79 db fe e8 04   .+.1$....z.y....
01d0 - 05 14 cb 65 a0 df e1 1d-af 09 37 3c 21 23 f0 35   ...e......7<!#.5
01e0 - 01 a9 c8 88 03 2f 4d 49-22 0a 52 f9 4a ec fc a8   ...../MI".R.J...
01f0 - 9d de 7a bf ea 9f b8 1a-bc bb 1a 48 2a 54 83 48   ..z........H*T.H
0200 - 03 17 2d c3 76 df 10 59-ed d1 4e cc 60 20 26 13   ..-.v..Y..N.` &.
0210 - 37 a4 ff 2a 86 85 ca 45-b3 0f 42 bf c2 1b b6 8c   7..*...E..B.....
0220 - eb 30 0d 9d f8 30 3a fa-29 01 78 0b 0b b5 25 73   .0...0:.).x...%s
0230 - 3c d3 36 27 65 1c 4c 71-12 a8 c8 15 17 94 cb ec   <.6'e.Lq........
0240 - 4a 84 0c 72 f7 87 88 88-a6 d8 94 ed b1 cd 8e 00   J..r............
0250 - 20 da 5e 64 83 f2 fd a6-e5 ba db 1f 73 ea 67 db    .^d........s.g.
0260 - 4b 7c 4c 8b 20 0c 1e 25-bd 3f ee 32 f5 42 81 f4   K|L. ..%.?.2.B..
0270 - 4f b1 dd 16 cb fb 4f 8d-34 c9 6d 26 e3 b5 f3 29   O.....O.4.m&...)
0280 - 71 a0 c9 c5 a5 f1 3b 81-67 ed f6 1d 94 06 26 1e   q.....;.g.....&.
0290 - 2a e1 f1 1c c5 f7 52 2b-ef 97 f4 51 28 c0 66 4e   *.....R+...Q(.fN
02a0 - fd 1a c6 02 5e 10 80 be-6c 37 05 4d 04 f0 42 af   ....^...l7.M..B.
02b0 - 5f 20 9f 35 5a 2e ee 4f-19 55 ca 8a dd 2f 65 4a   _ .5Z..O.U.../eJ
02c0 - 7b e4 9b 1a da bc fb d6-81 55 65 a1 08 d2 e2 c4   {........Ue.....
02d0 - ad e3 f1 7e b4 18 95 69-3b 1c 35 ab 3b 35 2c ae   ...~...i;.5.;5,.
02e0 - 1c d2 e6 b5 f1 de 77 92-b2 06 ab ee 52 80 6e d1   ......w.....R.n.
02f0 - 8f 99 1e 94 0d 68 df be-30 7e 0e 02 80 01 08 c8   .....h..0~......
0300 - 89 8e 4e 77 fc b0 d6 a5-18 33 b4 9e cc 8c 7d 77   ..Nw.....3....}w
0310 - c8 09 aa ea 6d 0a 2b 39-05 9f 39 14 7e cf f5 1e   ....m.+9..9.~...
0320 - 9d dd e7 99 59 38 92 cb-06 48 3b a9 0c 08 81 a9   ....Y8...H;.....
0330 - 97 13 9f f2 e0 37 5a 81-64 80 36 4a 9a 5e 87 92   .....7Z.d.6J.^..
0340 - d7 cb f0 9e 08 15 71 0e-18 9b a2 25 8d 93 2a 33   ......q....%..*3
0350 - 2f 00 41 ea 25 30 74 b8-07 b2 75 1d a2 0e 30 4f   /.A.%0t...u...0O
0360 - ab d5 ba 55 64 17 03 03-00 81 26 46 55 e5 a3 68   ...Ud.....&FU..h
0370 - f8 1f 8d 48 6a 36 eb 5f-37 b9 b9 1a 50 83 88 94   ...Hj6._7...P...
0380 - 47 d2 dd 99 c3 b6 f5 0e-72 48 ac 4a 04 25 e5 61   G.......rH.J.%.a
0390 - 57 ac 66 06 09 7f b5 c4-23 a4 93 ce e3 93 9f 4e   W.f.....#......N
03a0 - cb 4d 90 00 b9 3c 91 ed-f6 cf 03 16 20 50 f7 d8   .M...<...... P..
03b0 - a6 70 10 f9 84 54 3b c9-62 f9 78 ac 4c 62 cb 9e   .p...T;.b.x.Lb..
03c0 - 3d f4 59 44 49 30 20 7e-5f 03 d6 f2 66 6b 9f c5   =.YDI0 ~_...fk..
03d0 - 30 43 bd c3 f2 04 5e 2a-97 ca 2b a0 9d 49 54 f0   0C....^*..+..IT.
03e0 - 40 00 f5 fb d2 6b f3 9b-96 2f 17 17 03 03 00 35   @....k.../.....5
03f0 - b3 56 bf bb 8e b4 d9 f2-52 9c c2 0e 1e 23 fe 12   .V......R....#..
0400 - 02 c9 3f f7 99 42 46 13-bd 3d 84 39 a6 31 7d e5   ..?..BF..=.9.1}.
0410 - d2 90 51 e5 c2 ae cd bf-4b 3a d3 25 d4 6a 8e e7   ..Q.....K:.%.j..
0420 - 05 d6 97 92 dc                                    .....
SSL_accept:SSLv3/TLS write finished
SSL_accept:TLSv1.3 early data
read from 0x1c376312e10 [0x1c376356633] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x1c376312e10 [0x1c376356638] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x1c376312e10 [0x1c376356633] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x1c376312e10 [0x1c376356638] (53 bytes => 53 (0x35))
0000 - 76 80 30 e7 e8 07 04 3e-72 0c 03 27 30 30 2c 82   v.0....>r..'00,.
0010 - 6e 96 95 32 5c 2a 86 33-cb 17 de 76 1f 71 d7 db   n..2\*.3...v.q..
0020 - ef df 31 74 47 1d 21 3e-32 29 ea 5b aa ad 8a 5e   ..1tG.!>2).[...^
0030 - 7d 89 fc e6 30                                    }...0
  Inner Content Type = Handshake (22)
SSL_accept:TLSv1.3 early data
    Finished, Length=32
      verify_data (len=32): E8FBEBAD2A28D2D73DB40B2E2ACB2FE843CDE262EFC4248A64A19823BDC7C184

SSL_accept:SSLv3/TLS read finished
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
  Inner Content Type = Handshake (22)
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=4257693082
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 7EFEE4B6A072D84930F4F95CC0B71277194819C115A1579D7A1AD2A91FF9BA341E45C92146293F683498CE75E6A1A38064DF0BD5946DF3179D820EF7512FF7B091FBF952BFDE7A188CCCFB774DF80BB3FF64023D033CBE9F199D4D97E9790A07FD9B2B1BD5746C23009C393DFC6292902BE43361C70618E386101CB39933B6D91468C1CDF9BBEF3B869CB4ED95E5F19076B5AAA8E29EA58C3E374D6F53F999870C21159DB7B9916CA43C38A120C54A8B2BAAC3FF7EA89FD29F5BACEB64F352F6
        No extensions

write to 0x1c376312e10 [0x1c376348c80] (239 bytes => 239 (0xEF))
0000 - 17 03 03 00 ea bd f4 67-32 7a 7d c2 03 67 2e b4   .......g2z}..g..
0010 - 72 c7 35 be 00 33 a3 e5-3e 31 3d b4 71 25 94 5a   r.5..3..>1=.q%.Z
0020 - 39 3f 51 5a 86 e9 e5 e2-e6 8c e0 71 df e5 9a 11   9?QZ.......q....
0030 - 2f 65 8b 4d 07 c6 19 ae-aa 46 ef e5 32 59 91 40   /e.M.....F..2Y.@
0040 - 34 97 b6 dc 84 8c 40 95-0b c1 37 92 17 7d 60 3d   4.....@...7..}`=
0050 - 77 84 32 6d c3 38 b8 d5-7c c9 9b 51 d5 b3 85 7d   w.2m.8..|..Q...}
0060 - 80 1b 66 14 83 19 08 9f-8f 0a d0 2c 85 df 93 bf   ..f........,....
0070 - 6e af 17 41 fb 49 a9 34-6f b2 2a 14 e1 2f cc 74   n..A.I.4o.*../.t
0080 - b8 98 48 ae 06 bd 8c 22-62 8a b4 34 e7 fe e7 e4   ..H...."b..4....
0090 - df bb 3d 11 a3 5c b0 75-44 52 6c 7c c3 0e 1f 1d   ..=..\.uDRl|....
00a0 - 43 b9 45 b1 8e 56 7b 00-96 34 32 5c fd b4 15 ca   C.E..V{..42\....
00b0 - c9 83 74 e7 46 65 8b e4-4b cc 88 fa a9 1a fa 52   ..t.Fe..K......R
00c0 - 3f 1b 24 fe ef 58 8b 00-e1 19 22 99 9d a0 74 44   ?.$..X...."...tD
00d0 - e3 8e e2 4e b0 14 54 0b-59 f9 05 c2 7b 42 ae 95   ...N..T.Y...{B..
00e0 - ca d9 1f ec 14 17 e6 2c-91 63 13 44 be 38 c8      .......,.c.D.8.
SSL_accept:SSLv3/TLS write session ticket
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
  Inner Content Type = Handshake (22)
    NewSessionTicket, Length=213
        ticket_lifetime_hint=7200
        ticket_age_add=152606066
        ticket_nonce (len=8): 0000000000000001
        ticket (len=192): 7EFEE4B6A072D84930F4F95CC0B7127762D6F92E973431AA28D0AF622F1D042D8D3ED5DC4FEF4A41235437ACDAC5AFFD1163ECD84E3C08AB69DF98F3DCDDFD9640792889BCC0102BD5C398AC8653C127B38CF20E9DC675B3F75CFDDDC2A78ACFBED4445F602E3A9E293ADA3C61514D8F7385CCDEF1CCA852EEF8AC8B5C5E04217AA1F90DC88CB37C7975B1337AF2EBE9D75F2DE8DD049927682A9B7A82A2554D8A7A28CCC3BBA5295D7725C0F1AD7006FF33B9995C5FE8FC74DB10740686D194
        No extensions

write to 0x1c376312e10 [0x1c376348c80] (239 bytes => 239 (0xEF))
0000 - 17 03 03 00 ea c2 10 29-33 32 3a 14 32 01 df 73   .......)32:.2..s
0010 - 4e b6 fb ef 97 a4 d8 3f-c9 b3 80 ea de 5b c0 59   N......?.....[.Y
0020 - e3 0e bd 26 dc ea ed 58-11 95 17 3c 49 09 5a 3a   ...&...X...<I.Z:
0030 - 79 e5 b9 72 21 a9 20 28-9e fd ea a8 90 82 af c5   y..r!. (........
0040 - aa ed 48 dc 8c b4 9f ee-2c d6 ae 31 25 63 8a 86   ..H.....,..1%c..
0050 - 7d ac c4 90 6c d0 8c f7-9f ad c6 39 85 6f 50 80   }...l......9.oP.
0060 - 2f 19 a1 89 da 8f 54 20-a3 c2 e2 9f 2c 16 f4 fa   /.....T ....,...
0070 - 0d f4 c5 57 ec 43 6b 55-02 d3 2a 09 b5 f2 99 e9   ...W.CkU..*.....
0080 - a2 e3 79 99 ea fc 23 23-88 4e 82 84 69 f9 97 32   ..y...##.N..i..2
0090 - c1 9e 52 bc aa 62 8b 70-83 86 77 7f 70 f5 4a 30   ..R..b.p..w.p.J0
00a0 - b6 13 54 b8 8d 48 49 e8-d8 ac 5d fd 6a 81 b3 e5   ..T..HI...].j...
00b0 - 7a 1e d3 c7 9b 4a e9 f9-3d df 64 b4 f8 d1 ad 2c   z....J..=.d....,
00c0 - 3f e8 b8 c5 39 5f ab 6f-e8 8f 2a b7 17 91 fb 78   ?...9_.o..*....x
00d0 - dd d4 e3 5d 5b 3c 26 38-f1 30 60 e0 0d 1c f8 78   ...][<&8.0`....x
00e0 - ae 32 2a d1 f1 13 a9 bd-44 da f0 1e fa db 10      .2*.....D......
SSL_accept:SSLv3/TLS write session ticket
-----BEGIN SSL SESSION PARAMETERS-----
MHICAQECAgMEBAITAQQggQt4+kiBowXl6r1Bow3y5bOiBq8Qzj55VMiv9nMp6TAE
INGgLjEAXlSQGD0sv1wp8lkwATsvIOOcjUfR+bTxSLfSoQYCBGsP13qiBAICHCCk
BgQEAQAAAK4GAgQJGJVyswMCAR0=
-----END SSL SESSION PARAMETERS-----
Shared ciphers:TLS_AES_128_GCM_SHA256
Signature Algorithms: id-ml-dsa-65:id-ml-dsa-87:id-ml-dsa-44:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:ecdsa_brainpoolP256r1_sha256:ecdsa_brainpoolP384r1_sha384:ecdsa_brainpoolP512r1_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512
Shared Signature Algorithms: id-ml-dsa-65:id-ml-dsa-87:id-ml-dsa-44:ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:ecdsa_brainpoolP256r1_sha256:ecdsa_brainpoolP384r1_sha384:ecdsa_brainpoolP512r1_sha512:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:RSA-PSS+SHA256:RSA-PSS+SHA384:RSA-PSS+SHA512:RSA+SHA256:RSA+SHA384:RSA+SHA512
Supported groups: x25519
Shared groups: x25519
CIPHER is TLS_AES_128_GCM_SHA256
This TLS version forbids renegotiation.
read from 0x1c376312e10 [0x1c376341963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2a                                    ....*
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
read from 0x1c376312e10 [0x1c376341968] (42 bytes => 42 (0x2A))
0000 - a3 33 78 f9 ef 6e 1f 39-19 9b 4a 4e 2d 25 da 85   .3x..n.9..JN-%..
0010 - b2 53 33 94 52 fd 1f 90-65 81 db 7f 3c 13 5c bd   .S3.R...e...<.\.
0020 - f8 9c 7a 9d 5d 46 ae e2-ed 05                     ..z.]F....
  Inner Content Type = ApplicationData (23)
client before keyupdate
server before keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 42
  Inner Content Type = ApplicationData (23)
write to 0x1c376312e10 [0x1c376356633] (47 bytes => 47 (0x2F))
0000 - 17 03 03 00 2a 9f 1b 55-f3 99 c0 8d 13 65 be 7f   ....*..U.....e..
0010 - 66 c6 c9 f4 71 2b 84 5a-eb 2d 99 1f 5a f1 d0 ac   f...q+.Z.-..Z...
0020 - c1 da 52 b7 1d 90 5f b8-cf 49 03 79 c3 36 17      ..R..._..I.y.6.
read from 0x1c376312e10 [0x1c376341963] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 16                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 22
read from 0x1c376312e10 [0x1c376341968] (22 bytes => 22 (0x16))
0000 - 61 f5 e9 29 ec a9 e2 be-e2 8a ca b9 2c 41 a4 c3   a..)........,A..
0010 - 05 90 5c 92 0d 61                                 ..\..a
  Inner Content Type = Handshake (22)
SSL_accept:SSL negotiation finished successfully
SSL_accept:SSL negotiation finished successfully
    KeyUpdate, Length=1
      update_not_requested (0)

SSL_accept:TLSv1.3 read client key update
Read BLOCK
read from 0x1c376312e10 [0x1c37637d423] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 29                                    ....)
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
read from 0x1c376312e10 [0x1c37637d428] (41 bytes => 41 (0x29))
0000 - f8 2c 76 46 9c f5 33 46-de 38 da 9a 93 55 b7 9b   .,vF..3F.8...U..
0010 - b8 5e 9d 31 16 93 5d f2-6a 8b 5a 53 63 fc 88 20   .^.1..].j.ZSc..
0020 - 28 98 30 cf 60 ec a5 28-89                        (.0.`..(.
  Inner Content Type = ApplicationData (23)
client after keyupdate
server after keyupdate
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 41
  Inner Content Type = ApplicationData (23)
write to 0x1c376312e10 [0x1c376356633] (46 bytes => 46 (0x2E))
0000 - 17 03 03 00 29 b7 24 8a-df 60 fa cb 66 24 9d 6c   ....).$..`..f$.l
0010 - 95 fe 78 ac 27 b5 64 eb-be 43 4a 72 bf dd a2 28   ..x.'.d..CJr...(
0020 - 78 ec a4 ee 1b b0 97 2c-8a 9b 0c ef d6 b3         x......,......
read from 0x1c376312e10 [0x1c37637d423] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 13                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 19
read from 0x1c376312e10 [0x1c37637d428] (19 bytes => 19 (0x13))
0000 - 94 c5 66 4b e6 3e e5 bc-98 2f 90 a6 b3 5b ac 04   ..fK.>.../...[..
0010 - 6b c2 62                                          k.b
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
write to 0x1c376312e10 [0x1c376356633] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 fa 03 76-05 a6 cc c2 6f 86 53 ad   .......v....o.S.
0010 - 41 1f 8d b7 5a 77 3d ec-                          A...Zw=.
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
CONNECTION CLOSED
````

[TOC](README.md)

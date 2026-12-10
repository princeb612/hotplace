#### server

````
$ openssl s_server -accept 9000 -cert server-ecdsa.crt -key server-ecdsa.key -state -debug -trace -status_verbose -keylogfile server-sslkeylog -tls1_3 -psk 1a2b3c4d
Using default temp DH parameters
PSK key given, setting server callback
ACCEPT
SSL_accept:before SSL initialization
read from 0x24235a66410 [0x24235a8db23] (5 bytes => 5 (0x5))
0000 - 16 03 01 01 13                                    .....
Received TLS Record
Header:
  Version = TLS 1.0 (0x301)
  Content Type = Handshake (22)
  Length = 275
read from 0x24235a66410 [0x24235a8db28] (275 bytes => 275 (0x113))
0000 - 01 00 01 0f 03 03 7f 87-b2 d9 05 47 dd ae 52 19   ...........G..R.
0010 - 39 56 da eb ba f9 a5 35-f7 ee f4 33 b7 41 0f 70   9V.....5...3.A.p
0020 - 4b 85 2f 03 9f b9 20 e0-19 ec cf 41 ec 06 db 72   K./... ....A...r
0030 - c6 57 bb 8d bd 69 6a 68-50 df 68 e6 6a e6 9c a1   .W...ijhP.h.j...
0040 - d8 50 bc c4 58 bc 76 00-02 13 01 01 00 00 c4 00   .P..X.v.........
0050 - 0b 00 02 01 00 00 0a 00-04 00 02 00 1d 00 23 00   ..............#.
0060 - 00 00 16 00 00 00 17 00-00 00 0d 00 2a 00 28 09   ............*.(.
0070 - 05 09 06 09 04 04 03 05-03 06 03 08 07 08 08 08   ................
0080 - 1a 08 1b 08 1c 08 09 08-0a 08 0b 08 04 08 05 08   ................
0090 - 06 04 01 05 01 06 01 00-2b 00 03 02 03 04 00 2d   ........+......-
00a0 - 00 02 01 01 00 33 00 26-00 24 00 1d 00 20 e0 ed   .....3.&.$... ..
00b0 - 3b 54 2b 08 3c 23 b9 c5-ee 84 5f 79 9e 86 d4 32   ;T+.<#...._y...2
00c0 - 6f 5a 94 03 eb 78 b1 91-d3 71 b9 40 35 0c 00 1b   oZ...x...q.@5...
00d0 - 00 03 02 00 01 00 29 00-3a 00 15 00 0f 43 6c 69   ......).:....Cli
00e0 - 65 6e 74 5f 69 64 65 6e-74 69 74 79 00 00 00 00   ent_identity....
00f0 - 00 21 20 5a 79 24 97 a5-fa df bd 80 da 39 d5 67   .! Zy$.......9.g
0100 - c5 4d 4e d7 6e cd a0 23-27 39 d5 2b 33 f0 30 6b   .MN.n..#'9.+3.0k
0110 - 82 90 56                                          ..V
SSL_accept:before SSL initialization
    ClientHello, Length=271
      client_version=0x303 (TLS 1.2)
      Random:
        gmt_unix_time=0x7F87B2D9
        random_bytes (len=28): 0547DDAE52193956DAEBBAF9A535F7EEF433B7410F704B852F039FB9
      session_id (len=32): E019ECCF41EC06DB72C657BB8DBD696A6850DF68E66AE69CA1D850BCC458BC76
      cipher_suites (len=2)
        {0x13, 0x01} TLS_AES_128_GCM_SHA256
      compression_methods (len=1)
        No Compression (0x00)
      extensions, length = 196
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
            key_exchange:  (len=32): E0ED3B542B083C23B9C5EE845F799E86D4326F5A9403EB78B191D371B940350C
        extension_type=compress_certificate(27), length=3
          zlib (1)
        extension_type=psk(41), length=58
          0000 - 00 15 00 0f 43 6c 69 65-6e 74 5f 69 64 65 6e   ....Client_iden
          000f - 74 69 74 79 00 00 00 00-00 21 20 5a 79 24 97   tity.....! Zy$.
          001e - a5 fa df bd 80 da 39 d5-67 c5 4d 4e d7 6e cd   ......9.g.MN.n.
          002d - a0 23 27 39 d5 2b 33 f0-30 6b 82 90 56         .#'9.+3.0k..V

SSL_accept:SSLv3/TLS read client hello
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = Handshake (22)
  Length = 128
    ServerHello, Length=124
      server_version=0x303 (TLS 1.2)
      Random:
        gmt_unix_time=0x2A7AA6BF
        random_bytes (len=28): 4175FD70B4BE444618D9F89F4D8A1DE159FB770FE4B3A344F0634803
      session_id (len=32): E019ECCF41EC06DB72C657BB8DBD696A6850DF68E66AE69CA1D850BCC458BC76
      cipher_suite {0x13, 0x01} TLS_AES_128_GCM_SHA256
      compression_method: No Compression (0x00)
      extensions, length = 52
        extension_type=supported_versions(43), length=2
            TLS 1.3 (772)
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_x25519 (29)
            key_exchange:  (len=32): 8857F291736E868A4BFF708C1ADB947AC5E9242951A3FB695AEE505BF7ACCC1C
        extension_type=psk(41), length=2
          0000 - 00 00                                          ..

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
  Length = 53
  Inner Content Type = Handshake (22)
    Finished, Length=32
      verify_data (len=32): 8A6A6E9D923326771143BA37847C5FF5ABDF8E660601B0E0A3EC22302BAA32A7

write to 0x24235a66410 [0x24235a8cb10] (247 bytes => 247 (0xF7))
0000 - 16 03 03 00 80 02 00 00-7c 03 03 2a 7a a6 bf 41   ........|..*z..A
0010 - 75 fd 70 b4 be 44 46 18-d9 f8 9f 4d 8a 1d e1 59   u.p..DF....M...Y
0020 - fb 77 0f e4 b3 a3 44 f0-63 48 03 20 e0 19 ec cf   .w....D.cH. ....
0030 - 41 ec 06 db 72 c6 57 bb-8d bd 69 6a 68 50 df 68   A...r.W...ijhP.h
0040 - e6 6a e6 9c a1 d8 50 bc-c4 58 bc 76 13 01 00 00   .j....P..X.v....
0050 - 34 00 2b 00 02 03 04 00-33 00 24 00 1d 00 20 88   4.+.....3.$... .
0060 - 57 f2 91 73 6e 86 8a 4b-ff 70 8c 1a db 94 7a c5   W..sn..K.p....z.
0070 - e9 24 29 51 a3 fb 69 5a-ee 50 5b f7 ac cc 1c 00   .$)Q..iZ.P[.....
0080 - 29 00 02 00 00 14 03 03-00 01 01 17 03 03 00 2d   )..............-
0090 - 44 49 40 e8 68 f7 c0 32-ad 3a 2f 69 3c b8 1a 12   DI@.h..2.:/i<...
00a0 - 07 84 73 92 34 43 37 ab-6d 34 61 23 1b ed 60 d9   ..s.4C7.m4a#..`.
00b0 - c9 db 9f fd 71 bb 57 c9-2e a2 c7 33 7c 17 03 03   ....q.W....3|...
00c0 - 00 35 cf c1 9e 5c 2f 16-dc f4 25 07 7b 54 2a c7   .5...\/...%.{T*.
00d0 - 76 f9 04 76 23 b5 ae 2b-b9 02 45 43 56 22 31 f3   v..v#..+..ECV"1.
00e0 - a1 a5 a8 5c 28 e4 b5 18-0f 72 4b 6a 53 1d 79 b8   ...\(....rKjS.y.
00f0 - ca f5 c7 06 ce cc c3                              .......
SSL_accept:SSLv3/TLS write finished
SSL_accept:TLSv1.3 early data
read from 0x24235a66410 [0x24235a8db23] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x24235a66410 [0x24235a8db28] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x24235a66410 [0x24235a8db23] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x24235a66410 [0x24235a8db28] (53 bytes => 53 (0x35))
0000 - f9 df c7 00 6a 0f 44 64-ed d5 46 fe b7 45 63 43   ....j.Dd..F..EcC
0010 - 98 c8 9a d9 0e c0 3e 71-24 c2 38 9d aa f5 70 dc   ......>q$.8...p.
0020 - 5f cf 68 a9 72 17 7b df-6c 81 7c 62 c5 e2 41 92   _.h.r.{.l.|b..A.
0030 - 1e 9f cf 2b 63                                    ...+c
  Inner Content Type = Handshake (22)
SSL_accept:TLSv1.3 early data
    Finished, Length=32
      verify_data (len=32): E4927D8F453A1A37E447D32191EC2FB30902541EA291988535685BBFF4AA8165

SSL_accept:SSLv3/TLS read finished
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
  Inner Content Type = Handshake (22)
    NewSessionTicket, Length=213
        ticket_lifetime_hint=304
        ticket_age_add=3196179368
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 2EF488C3F7CF4AEABE8865EE096B7B6989997ECC2061111B09F2C3008B69C3710DBDD2F7B64E0A1E33ADD1A019551C2659662C12551612EFB8A2AA6DE4DA33AC5CC2C34FB35E6D4ADA99C21A4CE2298E36B49C0E1701482F2EE49D36C3CB7FDF6497354484A47AC98B908C8897C2C36171025772B1C54C1C7EBEC87EFD181F01A340D726A6CC1106EACB0823DF5CFB67B2028438741956455B280C6CFC7BC0D3A2837C107383D5FD744C828D676302FE8304394B620AEFD4B3722F298BB46E8C
        No extensions

write to 0x24235a66410 [0x24235a8cb10] (239 bytes => 239 (0xEF))
0000 - 17 03 03 00 ea d0 cc 6d-aa 40 87 5d e3 22 a4 70   .......m.@.].".p
0010 - 1c b6 ae 75 bc 22 4e eb-6d 08 17 a2 5b d4 56 65   ...u."N.m...[.Ve
0020 - e0 4b bb 0c a5 c3 1a 3d-d6 41 cf 6b 7b 60 2e 50   .K.....=.A.k{`.P
0030 - fd bc cc e1 a6 41 fa c7-b0 9d 98 00 da 78 0c b6   .....A.......x..
0040 - e5 a0 93 b3 76 8e 09 0c-d1 02 5e 05 fc 2e 16 00   ....v.....^.....
0050 - 29 41 a0 55 a5 d4 59 af-5f 84 21 c7 f8 2d 27 95   )A.U..Y._.!..-'.
0060 - 1a 6f 58 ad b0 d0 e3 2d-25 13 cb 58 95 82 5f 4c   .oX....-%..X.._L
0070 - 6d a9 1a 4b 35 76 66 a7-2b d6 8c 83 91 f8 64 93   m..K5vf.+.....d.
0080 - 2a c4 08 b6 9d 5a 7e c0-92 42 f6 3d e9 9a ce 43   *....Z~..B.=...C
0090 - 1d 48 ee 05 56 e3 dd 06-f0 4f 66 8c 25 6f 77 6c   .H..V....Of.%owl
00a0 - 68 0b 8c 5b 41 aa 43 9e-de 43 7d 77 2c 99 c5 6d   h..[A.C..C}w,..m
00b0 - 8c 56 87 38 1a e6 82 b2-70 ef d0 c4 ae 3a 62 b3   .V.8....p....:b.
00c0 - 9f e2 03 19 ec 13 79 bf-e8 9d f4 72 99 ab 73 e3   ......y....r..s.
00d0 - 9e ed a5 41 c5 10 d6 9f-a5 58 a2 b8 4a d3 ef 7d   ...A.....X..J..}
00e0 - f6 00 22 a5 9e 89 c9 ff-de 96 de f5 84 0f 86      .."............
SSL_accept:SSLv3/TLS write session ticket
-----BEGIN SSL SESSION PARAMETERS-----
MHgCAQECAgMEBAITAQQgVo4DssvVMKNqoGfS55nDE+0XWWhYLUZQ7iza4LHt8pME
IKsOqYTu9S8+8Mhnzw7i0DehiPZ/wonipjD5ZaszfZWhoQYCBGsVHLiiBAICATCk
BgQEAQAAAKUDAgEBrgcCBQC+gdOoswMCAR0=
-----END SSL SESSION PARAMETERS-----
Shared ciphers:TLS_AES_128_GCM_SHA256
Supported groups: x25519
Shared groups: x25519
CIPHER is TLS_AES_128_GCM_SHA256
Reused session-id
This TLS version forbids renegotiation.
read from 0x24235a66410 [0x24235a94863] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 17                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 23
read from 0x24235a66410 [0x24235a94868] (23 bytes => 23 (0x17))
0000 - 85 06 7b bf 31 50 68 c5-82 62 55 04 33 f7 2f d0   ..{.1Ph..bU.3./.
0010 - 46 48 32 58 5e de 4a                              FH2X^.J
  Inner Content Type = ApplicationData (23)
test
test
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 23
  Inner Content Type = ApplicationData (23)
write to 0x24235a66410 [0x24235a8db23] (28 bytes => 28 (0x1C))
0000 - 17 03 03 00 17 39 0a 84-06 4a 8a 45 a1 ef c4 d0   .....9...J.E....
0010 - e0 ef a0 ae 71 cd d5 e7-5e 09 bd 5d               ....q...^..]
read from 0x24235a66410 [0x24235a94863] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 13                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 19
read from 0x24235a66410 [0x24235a94868] (19 bytes => 19 (0x13))
0000 - 13 3b 65 80 f4 a1 30 22-19 3e c9 b7 6a af 71 27   .;e...0".>..j.q'
0010 - 1f 4a a9                                          .J.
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
write to 0x24235a66410 [0x24235a8db23] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 db 2e 99-91 9c fd 91 55 1b 93 24   ............U..$
0010 - c5 6d 11 c1 ac 2d f3 05-                          .m...-..
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
CONNECTION CLOSED
````

[TOC](README.md)

#### client

````
$ openssl s_client -connect localhost:9000 -state -debug -trace -keylogfile client-sslkeylog -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -groups x25519 -psk 1a2b3c4d
PSK key given, setting client callback
Connecting to ::1
CONNECTED(00000214)
SSL_connect:before SSL initialization
Sent TLS Record
Header:
  Version = TLS 1.0 (0x301)
  Content Type = Handshake (22)
  Length = 275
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

write to 0x2392663bbc0 [0x23928248b50] (280 bytes => 280 (0x118))
0000 - 16 03 01 01 13 01 00 01-0f 03 03 7f 87 b2 d9 05   ................
0010 - 47 dd ae 52 19 39 56 da-eb ba f9 a5 35 f7 ee f4   G..R.9V.....5...
0020 - 33 b7 41 0f 70 4b 85 2f-03 9f b9 20 e0 19 ec cf   3.A.pK./... ....
0030 - 41 ec 06 db 72 c6 57 bb-8d bd 69 6a 68 50 df 68   A...r.W...ijhP.h
0040 - e6 6a e6 9c a1 d8 50 bc-c4 58 bc 76 00 02 13 01   .j....P..X.v....
0050 - 01 00 00 c4 00 0b 00 02-01 00 00 0a 00 04 00 02   ................
0060 - 00 1d 00 23 00 00 00 16-00 00 00 17 00 00 00 0d   ...#............
0070 - 00 2a 00 28 09 05 09 06-09 04 04 03 05 03 06 03   .*.(............
0080 - 08 07 08 08 08 1a 08 1b-08 1c 08 09 08 0a 08 0b   ................
0090 - 08 04 08 05 08 06 04 01-05 01 06 01 00 2b 00 03   .............+..
00a0 - 02 03 04 00 2d 00 02 01-01 00 33 00 26 00 24 00   ....-.....3.&.$.
00b0 - 1d 00 20 e0 ed 3b 54 2b-08 3c 23 b9 c5 ee 84 5f   .. ..;T+.<#...._
00c0 - 79 9e 86 d4 32 6f 5a 94-03 eb 78 b1 91 d3 71 b9   y...2oZ...x...q.
00d0 - 40 35 0c 00 1b 00 03 02-00 01 00 29 00 3a 00 15   @5.........).:..
00e0 - 00 0f 43 6c 69 65 6e 74-5f 69 64 65 6e 74 69 74   ..Client_identit
00f0 - 79 00 00 00 00 00 21 20-5a 79 24 97 a5 fa df bd   y.....! Zy$.....
0100 - 80 da 39 d5 67 c5 4d 4e-d7 6e cd a0 23 27 39 d5   ..9.g.MN.n..#'9.
0110 - 2b 33 f0 30 6b 82 90 56-                          +3.0k..V
SSL_connect:SSLv3/TLS write client hello
read from 0x2392663bbc0 [0x23928256373] (5 bytes => 5 (0x5))
0000 - 16 03 03 00 80                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = Handshake (22)
  Length = 128
read from 0x2392663bbc0 [0x23928256378] (128 bytes => 128 (0x80))
0000 - 02 00 00 7c 03 03 2a 7a-a6 bf 41 75 fd 70 b4 be   ...|..*z..Au.p..
0010 - 44 46 18 d9 f8 9f 4d 8a-1d e1 59 fb 77 0f e4 b3   DF....M...Y.w...
0020 - a3 44 f0 63 48 03 20 e0-19 ec cf 41 ec 06 db 72   .D.cH. ....A...r
0030 - c6 57 bb 8d bd 69 6a 68-50 df 68 e6 6a e6 9c a1   .W...ijhP.h.j...
0040 - d8 50 bc c4 58 bc 76 13-01 00 00 34 00 2b 00 02   .P..X.v....4.+..
0050 - 03 04 00 33 00 24 00 1d-00 20 88 57 f2 91 73 6e   ...3.$... .W..sn
0060 - 86 8a 4b ff 70 8c 1a db-94 7a c5 e9 24 29 51 a3   ..K.p....z..$)Q.
0070 - fb 69 5a ee 50 5b f7 ac-cc 1c 00 29 00 02 00 00   .iZ.P[.....)....
SSL_connect:SSLv3/TLS write client hello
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

read from 0x2392663bbc0 [0x23928256373] (5 bytes => 5 (0x5))
0000 - 14 03 03 00 01                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ChangeCipherSpec (20)
  Length = 1
read from 0x2392663bbc0 [0x23928256378] (1 bytes => 1 (0x1))
0000 - 01                                                .
    change_cipher_spec (1)

read from 0x2392663bbc0 [0x23928256373] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 2d                                    ....-
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 45
read from 0x2392663bbc0 [0x23928256378] (45 bytes => 45 (0x2D))
0000 - 44 49 40 e8 68 f7 c0 32-ad 3a 2f 69 3c b8 1a 12   DI@.h..2.:/i<...
0010 - 07 84 73 92 34 43 37 ab-6d 34 61 23 1b ed 60 d9   ..s.4C7.m4a#..`.
0020 - c9 db 9f fd 71 bb 57 c9-2e a2 c7 33 7c            ....q.W....3|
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
read from 0x2392663bbc0 [0x23928256373] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 35                                    ....5
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 53
read from 0x2392663bbc0 [0x23928256378] (53 bytes => 53 (0x35))
0000 - cf c1 9e 5c 2f 16 dc f4-25 07 7b 54 2a c7 76 f9   ...\/...%.{T*.v.
0010 - 04 76 23 b5 ae 2b b9 02-45 43 56 22 31 f3 a1 a5   .v#..+..ECV"1...
0020 - a8 5c 28 e4 b5 18 0f 72-4b 6a 53 1d 79 b8 ca f5   .\(....rKjS.y...
0030 - c7 06 ce cc c3                                    .....
  Inner Content Type = Handshake (22)
SSL_connect:TLSv1.3 read encrypted extensions
    Finished, Length=32
      verify_data (len=32): 8A6A6E9D923326771143BA37847C5FF5ABDF8E660601B0E0A3EC22302BAA32A7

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
      verify_data (len=32): E4927D8F453A1A37E447D32191EC2FB30902541EA291988535685BBFF4AA8165

write to 0x2392663bbc0 [0x23928248b50] (64 bytes => 64 (0x40))
0000 - 14 03 03 00 01 01 17 03-03 00 35 f9 df c7 00 6a   ..........5....j
0010 - 0f 44 64 ed d5 46 fe b7-45 63 43 98 c8 9a d9 0e   .Dd..F..EcC.....
0020 - c0 3e 71 24 c2 38 9d aa-f5 70 dc 5f cf 68 a9 72   .>q$.8...p._.h.r
0030 - 17 7b df 6c 81 7c 62 c5-e2 41 92 1e 9f cf 2b 63   .{.l.|b..A....+c
SSL_connect:SSLv3/TLS write finished
---
no peer certificate available
---
No client certificate CA names sent
Peer Temp Key: X25519, 253 bits
---
SSL handshake has read 247 bytes and written 344 bytes
Verification: OK
---
Reused, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
Protocol: TLSv1.3
This TLS version forbids renegotiation.
Compression: NONE
Expansion: NONE
No ALPN negotiated
Early data was not sent
Verify return code: 0 (ok)
---
read from 0x2392663bbc0 [0x239282425e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 ea                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 234
read from 0x2392663bbc0 [0x239282425e8] (234 bytes => 234 (0xEA))
0000 - d0 cc 6d aa 40 87 5d e3-22 a4 70 1c b6 ae 75 bc   ..m.@.].".p...u.
0010 - 22 4e eb 6d 08 17 a2 5b-d4 56 65 e0 4b bb 0c a5   "N.m...[.Ve.K...
0020 - c3 1a 3d d6 41 cf 6b 7b-60 2e 50 fd bc cc e1 a6   ..=.A.k{`.P.....
0030 - 41 fa c7 b0 9d 98 00 da-78 0c b6 e5 a0 93 b3 76   A.......x......v
0040 - 8e 09 0c d1 02 5e 05 fc-2e 16 00 29 41 a0 55 a5   .....^.....)A.U.
0050 - d4 59 af 5f 84 21 c7 f8-2d 27 95 1a 6f 58 ad b0   .Y._.!..-'..oX..
0060 - d0 e3 2d 25 13 cb 58 95-82 5f 4c 6d a9 1a 4b 35   ..-%..X.._Lm..K5
0070 - 76 66 a7 2b d6 8c 83 91-f8 64 93 2a c4 08 b6 9d   vf.+.....d.*....
0080 - 5a 7e c0 92 42 f6 3d e9-9a ce 43 1d 48 ee 05 56   Z~..B.=...C.H..V
0090 - e3 dd 06 f0 4f 66 8c 25-6f 77 6c 68 0b 8c 5b 41   ....Of.%owlh..[A
00a0 - aa 43 9e de 43 7d 77 2c-99 c5 6d 8c 56 87 38 1a   .C..C}w,..m.V.8.
00b0 - e6 82 b2 70 ef d0 c4 ae-3a 62 b3 9f e2 03 19 ec   ...p....:b......
00c0 - 13 79 bf e8 9d f4 72 99-ab 73 e3 9e ed a5 41 c5   .y....r..s....A.
00d0 - 10 d6 9f a5 58 a2 b8 4a-d3 ef 7d f6 00 22 a5 9e   ....X..J..}.."..
00e0 - 89 c9 ff de 96 de f5 84-0f 86                     ..........
  Inner Content Type = Handshake (22)
SSL_connect:SSL negotiation finished successfully
SSL_connect:SSL negotiation finished successfully
    NewSessionTicket, Length=213
        ticket_lifetime_hint=304
        ticket_age_add=3196179368
        ticket_nonce (len=8): 0000000000000000
        ticket (len=192): 2EF488C3F7CF4AEABE8865EE096B7B6989997ECC2061111B09F2C3008B69C3710DBDD2F7B64E0A1E33ADD1A019551C2659662C12551612EFB8A2AA6DE4DA33AC5CC2C34FB35E6D4ADA99C21A4CE2298E36B49C0E1701482F2EE49D36C3CB7FDF6497354484A47AC98B908C8897C2C36171025772B1C54C1C7EBEC87EFD181F01A340D726A6CC1106EACB0823DF5CFB67B2028438741956455B280C6CFC7BC0D3A2837C107383D5FD744C828D676302FE8304394B620AEFD4B3722F298BB46E8C
        No extensions

---
Post-Handshake New Session Ticket arrived:
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_128_GCM_SHA256
    Session-ID: 116FD83AD11E8A64BEDCECBDD65801D402291A29417F2F0EC9082C8CEFEC46C5
    Session-ID-ctx:
    Resumption PSK: AB0EA984EEF52F3EF0C867CF0EE2D037A188F67FC289E2A630F965AB337D95A1
    PSK identity: None
    PSK identity hint: None
    SRP username: None
    TLS session ticket lifetime hint: 304 (seconds)
    TLS session ticket:
    0000 - 2e f4 88 c3 f7 cf 4a ea-be 88 65 ee 09 6b 7b 69   ......J...e..k{i
    0010 - 89 99 7e cc 20 61 11 1b-09 f2 c3 00 8b 69 c3 71   ..~. a.......i.q
    0020 - 0d bd d2 f7 b6 4e 0a 1e-33 ad d1 a0 19 55 1c 26   .....N..3....U.&
    0030 - 59 66 2c 12 55 16 12 ef-b8 a2 aa 6d e4 da 33 ac   Yf,.U......m..3.
    0040 - 5c c2 c3 4f b3 5e 6d 4a-da 99 c2 1a 4c e2 29 8e   \..O.^mJ....L.).
    0050 - 36 b4 9c 0e 17 01 48 2f-2e e4 9d 36 c3 cb 7f df   6.....H/...6....
    0060 - 64 97 35 44 84 a4 7a c9-8b 90 8c 88 97 c2 c3 61   d.5D..z........a
    0070 - 71 02 57 72 b1 c5 4c 1c-7e be c8 7e fd 18 1f 01   q.Wr..L.~..~....
    0080 - a3 40 d7 26 a6 cc 11 06-ea cb 08 23 df 5c fb 67   .@.&.......#.\.g
    0090 - b2 02 84 38 74 19 56 45-5b 28 0c 6c fc 7b c0 d3   ...8t.VE[(.l.{..
    00a0 - a2 83 7c 10 73 83 d5 fd-74 4c 82 8d 67 63 02 fe   ..|.s...tL..gc..
    00b0 - 83 04 39 4b 62 0a ef d4-b3 72 2f 29 8b b4 6e 8c   ..9Kb....r/)..n.

    Start Time: 1796545720
    Timeout   : 304 (sec)
    Verify return code: 1 (unspecified certificate verification error)
    Extended master secret: no
    Max Early Data: 0
---
SSL_connect:SSLv3/TLS read server session ticket
read R BLOCK
test
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 23
  Inner Content Type = ApplicationData (23)
write to 0x2392663bbc0 [0x239282522b3] (28 bytes => 28 (0x1C))
0000 - 17 03 03 00 17 85 06 7b-bf 31 50 68 c5 82 62 55   .......{.1Ph..bU
0010 - 04 33 f7 2f d0 46 48 32-58 5e de 4a               .3./.FH2X^.J
read from 0x2392663bbc0 [0x239282425e3] (5 bytes => 5 (0x5))
0000 - 17 03 03 00 17                                    .....
Received TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 23
read from 0x2392663bbc0 [0x239282425e8] (23 bytes => 23 (0x17))
0000 - 39 0a 84 06 4a 8a 45 a1-ef c4 d0 e0 ef a0 ae 71   9...J.E........q
0010 - cd d5 e7 5e 09 bd 5d                              ...^..]
  Inner Content Type = ApplicationData (23)
test
Q
DONE
Sent TLS Record
Header:
  Version = TLS 1.2 (0x303)
  Content Type = ApplicationData (23)
  Length = 19
  Inner Content Type = Alert (21)
write to 0x2392663bbc0 [0x239282522b3] (24 bytes => 24 (0x18))
0000 - 17 03 03 00 13 13 3b 65-80 f4 a1 30 22 19 3e c9   ......;e...0".>.
0010 - b7 6a af 71 27 1f 4a a9-                          .j.q'.J.
    Level=warning(1), description=close notify(0)

SSL3 alert write:warning:close notify
read from 0x2392663bbc0 [0x23926574930] (16384 bytes => 24 (0x18))
0000 - 17 03 03 00 13 db 2e 99-91 9c fd 91 55 1b 93 24   ............U..$
0010 - c5 6d 11 c1 ac 2d f3 05-                          .m...-..
read from 0x2392663bbc0 [0x23926574930] (16384 bytes => 0)
````

[TOC](README.md)

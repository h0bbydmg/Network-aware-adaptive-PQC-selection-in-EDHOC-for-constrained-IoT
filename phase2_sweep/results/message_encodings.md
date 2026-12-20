# Message encodings (CoAP payloads, RFC 9528 Appendix A.2)

## ECDH-P256: Phase 1 / static arms (no EAD_1)

message_1 / message_2 / message_3 = 38 / 102 / 78 B

| Message | Field | Bytes | Encoding | Note |
|---|---|---|---|---|
| message_1 | CoAP prefix (CBOR true, App. A.2) | 1 | `f5` |  |
| message_1 | METHOD | 1 | `00` | = 0 |
| message_1 | SUITES_I | 1 | `02` | = 2 |
| message_1 | G_X: bstr header | 2 | `58 20` |  |
| message_1 | G_X: x-coordinate | 32 | `00 6a 04 33 ... (32 B)` |  |
| message_1 | C_I | 1 | `28` | = -9 |
| message_1 | total CoAP payload | 38 | `f5 00 02 58 ... (38 B)` |  |
| message_2 | G_Y_CIPHERTEXT_2: bstr header | 2 | `58 64` |  |
| message_2 | G_Y: x-coordinate | 32 | `bf f3 4c a3 ... (32 B)` |  |
| message_2 | CIPHERTEXT_2 = PLAINTEXT_2 XOR KEYSTREAM_2 | 68 | `47 aa 4d ae ... (68 B)` | PLAINTEXT_2 below |
| message_2 |   C_R | 1 | `30` | = -17 |
| message_2 |   ID_CRED_R (compact kid) | 1 | `32` | = -19 |
| message_2 |   Signature_or_MAC_2 (ES256, bstr) | 66 | `58 40 4a 27 ... (66 B)` | 64 B signature + header |
| message_2 | total CoAP payload | 102 | `58 64 bf f3 ... (102 B)` |  |
| message_3 | C_R prefix (App. A.2) | 1 | `30` | = -17 |
| message_3 | CIPHERTEXT_3: bstr header | 2 | `58 4b` |  |
| message_3 | CIPHERTEXT_3 (AES-CCM-16-64-128) | 75 | `dd 26 a7 7e ... (75 B)` | PLAINTEXT_3 + 8-byte tag |
| message_3 |   ID_CRED_I (compact kid) | 1 | `2b` | = -12 |
| message_3 |   Signature_or_MAC_3 (ES256, bstr) | 66 | `58 40 45 28 ... (66 B)` | 64 B signature + header |
| message_3 |   AEAD tag | 8 | `97 ab d6 fb 08 52 f1 32` | 8 B |
| message_3 | total CoAP payload | 78 | `30 58 4b dd ... (78 B)` |  |

## ML-KEM-512: Phase 1 / static arms (no EAD_1)

message_1 / message_2 / message_3 = 807 / 839 / 78 B

| Message | Field | Bytes | Encoding | Note |
|---|---|---|---|---|
| message_1 | CoAP prefix (CBOR true, App. A.2) | 1 | `f5` |  |
| message_1 | METHOD | 1 | `00` | = 0 |
| message_1 | SUITES_I | 1 | `37` | = -24 |
| message_1 | G_X: bstr header | 3 | `59 03 20` |  |
| message_1 | G_X: KEM encapsulation key | 800 | `fb c8 ac da ... (800 B)` |  |
| message_1 | C_I | 1 | `12` | = 18 |
| message_1 | total CoAP payload | 807 | `f5 00 37 59 ... (807 B)` |  |
| message_2 | G_Y_CIPHERTEXT_2: bstr header | 3 | `59 03 44` |  |
| message_2 | G_Y: KEM ciphertext | 768 | `1e 48 37 8d ... (768 B)` |  |
| message_2 | CIPHERTEXT_2 = PLAINTEXT_2 XOR KEYSTREAM_2 | 68 | `81 94 bc af ... (68 B)` | PLAINTEXT_2 below |
| message_2 |   C_R | 1 | `27` | = -8 |
| message_2 |   ID_CRED_R (compact kid) | 1 | `32` | = -19 |
| message_2 |   Signature_or_MAC_2 (ES256, bstr) | 66 | `58 40 ab 65 ... (66 B)` | 64 B signature + header |
| message_2 | total CoAP payload | 839 | `59 03 44 1e ... (839 B)` |  |
| message_3 | C_R prefix (App. A.2) | 1 | `27` | = -8 |
| message_3 | CIPHERTEXT_3: bstr header | 2 | `58 4b` |  |
| message_3 | CIPHERTEXT_3 (AES-CCM-16-64-128) | 75 | `17 21 0a 94 ... (75 B)` | PLAINTEXT_3 + 8-byte tag |
| message_3 |   ID_CRED_I (compact kid) | 1 | `2b` | = -12 |
| message_3 |   Signature_or_MAC_3 (ES256, bstr) | 66 | `58 40 eb ee ... (66 B)` | 64 B signature + header |
| message_3 |   AEAD tag | 8 | `db 2d c9 19 98 20 5a c4` | 8 B |
| message_3 | total CoAP payload | 78 | `27 58 4b 17 ... (78 B)` |  |

## ML-KEM-768: Phase 1 / static arms (no EAD_1)

message_1 / message_2 / message_3 = 1191 / 1159 / 78 B

| Message | Field | Bytes | Encoding | Note |
|---|---|---|---|---|
| message_1 | CoAP prefix (CBOR true, App. A.2) | 1 | `f5` |  |
| message_1 | METHOD | 1 | `00` | = 0 |
| message_1 | SUITES_I | 1 | `36` | = -23 |
| message_1 | G_X: bstr header | 3 | `59 04 a0` |  |
| message_1 | G_X: KEM encapsulation key | 1184 | `32 b7 7b 9b ... (1184 B)` |  |
| message_1 | C_I | 1 | `20` | = -1 |
| message_1 | total CoAP payload | 1191 | `f5 00 36 59 ... (1191 B)` |  |
| message_2 | G_Y_CIPHERTEXT_2: bstr header | 3 | `59 04 84` |  |
| message_2 | G_Y: KEM ciphertext | 1088 | `3a e8 ae 52 ... (1088 B)` |  |
| message_2 | CIPHERTEXT_2 = PLAINTEXT_2 XOR KEYSTREAM_2 | 68 | `24 26 62 12 ... (68 B)` | PLAINTEXT_2 below |
| message_2 |   C_R | 1 | `02` | = 2 |
| message_2 |   ID_CRED_R (compact kid) | 1 | `32` | = -19 |
| message_2 |   Signature_or_MAC_2 (ES256, bstr) | 66 | `58 40 db 41 ... (66 B)` | 64 B signature + header |
| message_2 | total CoAP payload | 1159 | `59 04 84 3a ... (1159 B)` |  |
| message_3 | C_R prefix (App. A.2) | 1 | `02` | = 2 |
| message_3 | CIPHERTEXT_3: bstr header | 2 | `58 4b` |  |
| message_3 | CIPHERTEXT_3 (AES-CCM-16-64-128) | 75 | `4e 97 ee d3 ... (75 B)` | PLAINTEXT_3 + 8-byte tag |
| message_3 |   ID_CRED_I (compact kid) | 1 | `2b` | = -12 |
| message_3 |   Signature_or_MAC_3 (ES256, bstr) | 66 | `58 40 2b 6e ... (66 B)` | 64 B signature + header |
| message_3 |   AEAD tag | 8 | `42 81 55 cc 1c f3 f4 ae` | 8 B |
| message_3 | total CoAP payload | 78 | `02 58 4b 4e ... (78 B)` |  |

## ML-KEM-1024: Phase 1 / static arms (no EAD_1)

message_1 / message_2 / message_3 = 1575 / 1639 / 78 B

| Message | Field | Bytes | Encoding | Note |
|---|---|---|---|---|
| message_1 | CoAP prefix (CBOR true, App. A.2) | 1 | `f5` |  |
| message_1 | METHOD | 1 | `00` | = 0 |
| message_1 | SUITES_I | 1 | `35` | = -22 |
| message_1 | G_X: bstr header | 3 | `59 06 20` |  |
| message_1 | G_X: KEM encapsulation key | 1568 | `3a 8b 48 0d ... (1568 B)` |  |
| message_1 | C_I | 1 | `25` | = -6 |
| message_1 | total CoAP payload | 1575 | `f5 00 35 59 ... (1575 B)` |  |
| message_2 | G_Y_CIPHERTEXT_2: bstr header | 3 | `59 06 64` |  |
| message_2 | G_Y: KEM ciphertext | 1568 | `62 63 f7 32 ... (1568 B)` |  |
| message_2 | CIPHERTEXT_2 = PLAINTEXT_2 XOR KEYSTREAM_2 | 68 | `91 31 f1 60 ... (68 B)` | PLAINTEXT_2 below |
| message_2 |   C_R | 1 | `0a` | = 10 |
| message_2 |   ID_CRED_R (compact kid) | 1 | `32` | = -19 |
| message_2 |   Signature_or_MAC_2 (ES256, bstr) | 66 | `58 40 5b a7 ... (66 B)` | 64 B signature + header |
| message_2 | total CoAP payload | 1639 | `59 06 64 62 ... (1639 B)` |  |
| message_3 | C_R prefix (App. A.2) | 1 | `0a` | = 10 |
| message_3 | CIPHERTEXT_3: bstr header | 2 | `58 4b` |  |
| message_3 | CIPHERTEXT_3 (AES-CCM-16-64-128) | 75 | `99 33 58 58 ... (75 B)` | PLAINTEXT_3 + 8-byte tag |
| message_3 |   ID_CRED_I (compact kid) | 1 | `2b` | = -12 |
| message_3 |   Signature_or_MAC_3 (ES256, bstr) | 66 | `58 40 dd e9 ... (66 B)` | 64 B signature + header |
| message_3 |   AEAD tag | 8 | `28 49 74 ca 7f e8 aa dc` | 8 B |
| message_3 | total CoAP payload | 78 | `0a 58 4b 99 ... (78 B)` |  |

## ML-KEM-512: Phase 2 adaptive arms, with EAD_1 network hint

message_1 / message_2 / message_3 = 817 / 839 / 78 B

| Message | Field | Bytes | Encoding | Note |
|---|---|---|---|---|
| message_1 | CoAP prefix (CBOR true, App. A.2) | 1 | `f5` |  |
| message_1 | METHOD | 1 | `00` | = 0 |
| message_1 | SUITES_I | 1 | `37` | = -24 |
| message_1 | G_X: bstr header | 3 | `59 03 20` |  |
| message_1 | G_X: KEM encapsulation key | 800 | `a1 58 33 97 ... (800 B)` |  |
| message_1 | C_I | 1 | `06` | = 6 |
| message_1 | EAD_1: ead_label (network hint) | 3 | `19 03 e8` | = 1000 |
| message_1 | EAD_1: ead_value bstr header | 1 | `46` |  |
| message_1 | EAD_1: ead_value = [RTT x10, loss permille] | 6 | `82 19 01 f7 18 53` | = [503, 83] |
| message_1 | total CoAP payload | 817 | `f5 00 37 59 ... (817 B)` |  |
| message_2 | G_Y_CIPHERTEXT_2: bstr header | 3 | `59 03 44` |  |
| message_2 | G_Y: KEM ciphertext | 768 | `13 69 a7 24 ... (768 B)` |  |
| message_2 | CIPHERTEXT_2 = PLAINTEXT_2 XOR KEYSTREAM_2 | 68 | `04 6a a4 21 ... (68 B)` | PLAINTEXT_2 below |
| message_2 |   C_R | 1 | `04` | = 4 |
| message_2 |   ID_CRED_R (compact kid) | 1 | `32` | = -19 |
| message_2 |   Signature_or_MAC_2 (ES256, bstr) | 66 | `58 40 40 38 ... (66 B)` | 64 B signature + header |
| message_2 | total CoAP payload | 839 | `59 03 44 13 ... (839 B)` |  |
| message_3 | C_R prefix (App. A.2) | 1 | `04` | = 4 |
| message_3 | CIPHERTEXT_3: bstr header | 2 | `58 4b` |  |
| message_3 | CIPHERTEXT_3 (AES-CCM-16-64-128) | 75 | `6f 9b aa 5f ... (75 B)` | PLAINTEXT_3 + 8-byte tag |
| message_3 |   ID_CRED_I (compact kid) | 1 | `2b` | = -12 |
| message_3 |   Signature_or_MAC_3 (ES256, bstr) | 66 | `58 40 86 82 ... (66 B)` | 64 B signature + header |
| message_3 |   AEAD tag | 8 | `3d 27 c6 52 1d 8c 54 e0` | 8 B |
| message_3 | total CoAP payload | 78 | `04 58 4b 6f ... (78 B)` |  |

## ML-KEM-768: Phase 2 adaptive arms, with EAD_1 network hint

message_1 / message_2 / message_3 = 1201 / 1159 / 78 B

| Message | Field | Bytes | Encoding | Note |
|---|---|---|---|---|
| message_1 | CoAP prefix (CBOR true, App. A.2) | 1 | `f5` |  |
| message_1 | METHOD | 1 | `00` | = 0 |
| message_1 | SUITES_I | 1 | `36` | = -23 |
| message_1 | G_X: bstr header | 3 | `59 04 a0` |  |
| message_1 | G_X: KEM encapsulation key | 1184 | `08 cc 11 b6 ... (1184 B)` |  |
| message_1 | C_I | 1 | `10` | = 16 |
| message_1 | EAD_1: ead_label (network hint) | 3 | `19 03 e8` | = 1000 |
| message_1 | EAD_1: ead_value bstr header | 1 | `46` |  |
| message_1 | EAD_1: ead_value = [RTT x10, loss permille] | 6 | `82 19 01 f7 18 53` | = [503, 83] |
| message_1 | total CoAP payload | 1201 | `f5 00 36 59 ... (1201 B)` |  |
| message_2 | G_Y_CIPHERTEXT_2: bstr header | 3 | `59 04 84` |  |
| message_2 | G_Y: KEM ciphertext | 1088 | `5f 55 43 14 ... (1088 B)` |  |
| message_2 | CIPHERTEXT_2 = PLAINTEXT_2 XOR KEYSTREAM_2 | 68 | `ab fe 53 05 ... (68 B)` | PLAINTEXT_2 below |
| message_2 |   C_R | 1 | `2f` | = -16 |
| message_2 |   ID_CRED_R (compact kid) | 1 | `32` | = -19 |
| message_2 |   Signature_or_MAC_2 (ES256, bstr) | 66 | `58 40 01 6e ... (66 B)` | 64 B signature + header |
| message_2 | total CoAP payload | 1159 | `59 04 84 5f ... (1159 B)` |  |
| message_3 | C_R prefix (App. A.2) | 1 | `2f` | = -16 |
| message_3 | CIPHERTEXT_3: bstr header | 2 | `58 4b` |  |
| message_3 | CIPHERTEXT_3 (AES-CCM-16-64-128) | 75 | `b6 1f 7f 87 ... (75 B)` | PLAINTEXT_3 + 8-byte tag |
| message_3 |   ID_CRED_I (compact kid) | 1 | `2b` | = -12 |
| message_3 |   Signature_or_MAC_3 (ES256, bstr) | 66 | `58 40 db 92 ... (66 B)` | 64 B signature + header |
| message_3 |   AEAD tag | 8 | `e5 02 3f 0f 05 6c f9 d3` | 8 B |
| message_3 | total CoAP payload | 78 | `2f 58 4b b6 ... (78 B)` |  |

## Size of the EAD_1 network hint (label + value)

| RTT estimate (ms) | Loss estimate | EAD_1 bytes |
|---|---|---|
| None | 0.0 | 7 |
| 1.5 | 0.0 | 7 |
| 10.2 | 0.02 | 8 |
| 50.0 | 0.1 | 10 |
| 160.4 | 0.3 | 11 |

/*
 * Standalone OpenSSL TLS 1.3 SHA-384 external-PSK session fixture generator.
 *
 * Build:
 *   cc -Wall -Wextra -o make_psk_session make_psk_session.c $(pkg-config --cflags --libs openssl)
 *
 * Usage:
 *   ./make_psk_session <psk-hex> <output.pem>
 *
 * The PSK identity is not part of SSL_SESSION; pass the same identity separately
 * with openssl s_client/s_server -psk_identity. Use only test credentials here.
 */
#include <openssl/ssl.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#include <stdio.h>
#include <string.h>

static int hex_value(char value) {
    if ((value >= '0') && (value <= '9')) return value - '0';
    if ((value >= 'a') && (value <= 'f')) return value - 'a' + 10;
    if ((value >= 'A') && (value <= 'F')) return value - 'A' + 10;
    return -1;
}

static void print_openssl_errors(void) {
    unsigned long error_code = 0;
    char message[256] = {0};

    while (0 != (error_code = ERR_get_error())) {
        ERR_error_string_n(error_code, message, sizeof(message));
        fprintf(stderr, "%s\n", message);
    }
}

int main(int argc, char** argv) {
    unsigned char key[256] = {0};
    const unsigned char suite_id[] = {0x13, 0x02}; /* TLS_AES_256_GCM_SHA384 */
    size_t key_len = 0;
    SSL_CTX* ctx = NULL;
    SSL* ssl = NULL;
    SSL_SESSION* session = NULL;
    const SSL_CIPHER* cipher = NULL;
    BIO* output = NULL;
    int written = 0;
    int result = 1;

    if ((3 != argc) || (0 == strlen(argv[1])) || (0 != (strlen(argv[1]) & 1)) || (256 < strlen(argv[1]) / 2)) {
        fprintf(stderr, "usage: %s <psk-hex> <output.pem>\n", argv[0]);
        return 2;
    }

    key_len = strlen(argv[1]) / 2;
    if (16 > key_len) {
        fprintf(stderr, "PSK must be at least 16 bytes\n");
        return 2;
    }

    for (size_t i = 0; i < key_len; ++i) {
        int high = hex_value(argv[1][2 * i]);
        int low = hex_value(argv[1][2 * i + 1]);
        if ((0 > high) || (0 > low)) {
            fprintf(stderr, "invalid hexadecimal PSK\n");
            return 2;
        }
        key[i] = (unsigned char)((high << 4) | low);
    }

    ctx = SSL_CTX_new(TLS_client_method());
    ssl = ctx ? SSL_new(ctx) : NULL;
    cipher = ssl ? SSL_CIPHER_find(ssl, suite_id) : NULL;
    session = SSL_SESSION_new();
    if ((NULL == ctx) || (NULL == ssl) || (NULL == cipher) || (NULL == session) ||
        (1 != SSL_SESSION_set1_master_key(session, key, key_len)) ||
        (1 != SSL_SESSION_set_cipher(session, cipher)) ||
        (1 != SSL_SESSION_set_protocol_version(session, TLS1_3_VERSION))) {
        print_openssl_errors();
        goto cleanup;
    }

    /*
     * Use a filename-backed BIO rather than passing FILE* across the
     * application/OpenSSL DLL boundary. This avoids the Windows
     * OPENSSL_Applink requirement for BIO/PEM FILE* interfaces.
     */
    output = BIO_new_file(argv[2], "wb");
    if (NULL == output) {
        perror(argv[2]);
        print_openssl_errors();
        goto cleanup;
    }
    written = PEM_write_bio_SSL_SESSION(output, session);
    if ((1 != written) || (1 != BIO_flush(output))) {
        written = 0;
        print_openssl_errors();
        goto cleanup;
    }
    BIO_free(output);
    output = NULL;
    if (1 != written) {
        goto cleanup;
    }

    fprintf(stdout, "wrote TLS 1.3 SHA-384 PSK session: %s (%zu-byte PSK)\n", argv[2], key_len);
    result = 0;

cleanup:
    if (output) BIO_free(output);
    SSL_SESSION_free(session);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    OPENSSL_cleanse(key, sizeof(key));
    return result;
}

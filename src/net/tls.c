/* Listener TLS contexts belong to their configuration generation. */
#include "internal.h"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void tls_error(apex_config_error_t *error, const apex_config_t *config, const apex_server_config_t *server,
                      apex_config_status_t code, const char *format, ...) {
    if (error == NULL) return;
    memset(error, 0, sizeof(*error));
    error->code = code;
    error->line = server->line;
    snprintf(error->file, sizeof(error->file), "%s", config->source);

    char detail[APEX_CONFIG_MESSAGE_MAX];
    va_list arguments;
    va_start(arguments, format);
    int written = vsnprintf(detail, sizeof(detail), format, arguments);
    va_end(arguments);
    if (written < 0 || (size_t)written >= sizeof(detail)) {
        snprintf(error->message, sizeof(error->message), "tls configuration failed");
        return;
    }

    const unsigned long ssl_error = ERR_peek_last_error();
    if (ssl_error != 0) {
        char reason[128];
        ERR_error_string_n(ssl_error, reason, sizeof(reason));
        snprintf(error->message, sizeof(error->message), "%s: %s", detail, reason);
    } else {
        snprintf(error->message, sizeof(error->message), "%s", detail);
    }
}

/* RFC 9114 §3.1: 'h3' MUST NOT be negotiated on TLS over TCP.
 * We strictly separate TCP TLS ALPN (h2, http/1.1) from QUIC TLS ALPN (h3).
 * QUIC connections set app_data on SSL, while standard TCP connections do not. */
static const unsigned char tls_alpn_tcp_protocols[] = {
    2u, 'h', '2', 8u, 'h', 't', 't', 'p', '/', '1', '.', '1',
};
static const unsigned char tls_alpn_quic_protocols[] = {
    2u, 'h', '3',
};

static int tls_alpn_select(SSL *ssl, const unsigned char **out, unsigned char *out_length,
                           const unsigned char *client, unsigned int client_length, void *argument) {
    (void)argument;
    const unsigned char *proto_list = tls_alpn_tcp_protocols;
    unsigned int proto_list_len = (unsigned int)sizeof(tls_alpn_tcp_protocols);

    if (ssl != NULL && SSL_get_app_data(ssl) != NULL) {
        proto_list = tls_alpn_quic_protocols;
        proto_list_len = (unsigned int)sizeof(tls_alpn_quic_protocols);
    }

    const unsigned char *selected = NULL;
    if (SSL_select_next_proto((unsigned char **)&selected, out_length, proto_list,
                              proto_list_len, client, client_length) ==
        OPENSSL_NPN_NEGOTIATED) {
        *out = selected;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

SSL_CTX *apex_tls_context_create(const apex_config_t *config, const apex_server_config_t *server,
                                 apex_config_error_t *error) {
    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    if (context == NULL) {
        tls_error(error, config, server, APEX_CONFIG_ERR_RUNTIME, "cannot allocate tls context");
        return NULL;
    }
    SSL_CTX_set_options(context, SSL_OP_NO_COMPRESSION);
#if defined(SSL_OP_ENABLE_KTLS)
    SSL_CTX_set_options(context, SSL_OP_ENABLE_KTLS);
#endif
#if defined(SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE)
    SSL_CTX_set_options(context, SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE);
#endif
    SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_SERVER);
    static const unsigned char APEX_SID_CTX[] = "apex_v1";
    SSL_CTX_set_session_id_context(context, APEX_SID_CTX, sizeof(APEX_SID_CTX) - 1);
    SSL_CTX_set_timeout(context, 300);

    /* OpenSSL generates independent session ticket keys for each context. */
    /* The HTTP/2 send callback may complete an SSL_write across calls with
     * different buffers (nghttp2 retries pending data from its own internal
     * buffer), so partial writes and moving write buffers must be allowed.
     * The h1 path already copes with partial writes via write_offset. */
    SSL_CTX_set_mode(context, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_alpn_select_cb(context, tls_alpn_select, NULL);
    if (SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION) != 1) {
        tls_error(error, config, server, APEX_CONFIG_ERR_RUNTIME, "cannot set minimum tls version");
        SSL_CTX_free(context);
        return NULL;
    }

    if (server->tls.protocol_count > 0) {
        bool has_tls12 = false;
        bool has_tls13 = false;
        for (size_t index = 0; index < server->tls.protocol_count; index++) {
            const char *protocol = server->tls.protocols[index];
            if (strcmp(protocol, "TLSv1.2") == 0) {
                has_tls12 = true;
            } else if (strcmp(protocol, "TLSv1.3") == 0) {
                has_tls13 = true;
            } else {
                tls_error(error, config, server, APEX_CONFIG_ERR_SEMANTIC,
                          "tls protocols accepts TLSv1.2 or TLSv1.3, not '%s'", protocol);
                SSL_CTX_free(context);
                return NULL;
            }
        }
        if (has_tls12 && has_tls13) {
            if (SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION) != 1 ||
                SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) != 1) {
                tls_error(error, config, server, APEX_CONFIG_ERR_RUNTIME, "cannot configure TLSv1.2 + TLSv1.3");
                SSL_CTX_free(context);
                return NULL;
            }
        } else if (has_tls12) {
            if (SSL_CTX_set_min_proto_version(context, TLS1_2_VERSION) != 1 ||
                SSL_CTX_set_max_proto_version(context, TLS1_2_VERSION) != 1) {
                tls_error(error, config, server, APEX_CONFIG_ERR_RUNTIME, "cannot restrict tls to TLSv1.2");
                SSL_CTX_free(context);
                return NULL;
            }
        } else if (has_tls13) {
            if (SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) != 1 ||
                SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) != 1) {
                tls_error(error, config, server, APEX_CONFIG_ERR_RUNTIME, "cannot restrict tls to TLSv1.3");
                SSL_CTX_free(context);
                return NULL;
            }
        }
    }

    if (server->tls.ciphers != NULL) {
        if (SSL_CTX_set_cipher_list(context, server->tls.ciphers) != 1) {
            tls_error(error, config, server, APEX_CONFIG_ERR_SEMANTIC, "tls ciphers rejected by openssl");
            SSL_CTX_free(context);
            return NULL;
        }
    }

    if (server->tls.client_auth == APEX_TLS_CLIENT_AUTH_REQUIRED) {
        SSL_CTX_set_verify(context, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        (void)SSL_CTX_set_default_verify_paths(context);
    } else if (server->tls.client_auth == APEX_TLS_CLIENT_AUTH_OPTIONAL) {
        SSL_CTX_set_verify(context, SSL_VERIFY_PEER, NULL);
        (void)SSL_CTX_set_default_verify_paths(context);
    } else {
        SSL_CTX_set_verify(context, SSL_VERIFY_NONE, NULL);
    }

    ERR_clear_error();
    if (SSL_CTX_use_certificate_chain_file(context, server->tls.certificate) != 1) {
        tls_error(error, config, server, APEX_CONFIG_ERR_IO, "cannot load certificate '%s'",
                  server->tls.certificate);
        SSL_CTX_free(context);
        return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(context, server->tls.private_key, SSL_FILETYPE_PEM) != 1) {
        tls_error(error, config, server, APEX_CONFIG_ERR_IO, "cannot load private key '%s'", server->tls.private_key);
        SSL_CTX_free(context);
        return NULL;
    }
    if (SSL_CTX_check_private_key(context) != 1) {
        tls_error(error, config, server, APEX_CONFIG_ERR_SEMANTIC, "private key does not match the certificate");
        SSL_CTX_free(context);
        return NULL;
    }
    return context;
}

void apex_tls_context_destroy(SSL_CTX *context) {
    SSL_CTX_free(context);
}

bool apex_tls_config_has_listener(const apex_config_t *config) {
    for (size_t index = 0; index < config->server_count; index++) {
        if (config->servers[index].listen_tls) {
            return true;
        }
    }
    return false;
}

static const char *listener_host(const char *host) {
    return host[0] ? host : "0.0.0.0";
}

bool apex_tls_same_policy(const apex_tls_config_t *a, const apex_tls_config_t *b) {
    if (strcmp(a->certificate, b->certificate) || strcmp(a->private_key, b->private_key) ||
        a->client_auth != b->client_auth || a->protocol_count != b->protocol_count ||
        strcmp(a->ciphers ? a->ciphers : "", b->ciphers ? b->ciphers : "")) {
        return false;
    }
    for (size_t i = 0; i < a->protocol_count; i++) {
        if (strcmp(a->protocols[i], b->protocols[i])) return false;
    }
    return true;
}

bool apex_tls_init_listeners(apex_generation_t *generation, const apex_config_t *config,
                             apex_config_error_t *error) {
    for (size_t i = 0; i < config->server_count; i++) {
        const apex_server_config_t *server = &config->servers[i];
        bool duplicate = false;
        for (size_t j = 0; j < i; j++) {
            const apex_server_config_t *other = &config->servers[j];
            if (server->listen_port != other->listen_port) continue;
            bool same_host = strcmp(listener_host(server->listen_host), listener_host(other->listen_host)) == 0;
            if (same_host && server->listen_tls != other->listen_tls) {
                tls_error(error, config, server, APEX_CONFIG_ERR_SEMANTIC,
                          "cannot mix tls and plaintext servers on one listen endpoint");
                return false;
            }
            /* HTTP routes are selected by port and transport, then Host. */
            if (server->listen_tls && other->listen_tls && !apex_tls_same_policy(&server->tls, &other->tls)) {
                tls_error(error, config, server, APEX_CONFIG_ERR_SEMANTIC,
                          "TLS servers on port %u must use identical certificates and TLS settings; use separate ports",
                          (unsigned)server->listen_port);
                return false;
            }
            duplicate |= same_host;
        }
        if (!server->listen_tls || duplicate) continue;
        if (generation->tls_count == APEX_CONFIG_MAX_LISTENERS) {
            tls_error(error, config, server, APEX_CONFIG_ERR_SEMANTIC, "too many TLS listen endpoints");
            return false;
        }
        SSL_CTX *context = apex_tls_context_create(config, server, error);
        if (context == NULL) return false;
        generation->tls[generation->tls_count].server = server;
        generation->tls[generation->tls_count++].context = context;
    }
    return true;
}

SSL *apex_listener_ssl_new(apex_generation_t *generation, const char *host, uint16_t port) {
    if (generation == NULL || host == NULL) return NULL;
    for (size_t i = 0; i < generation->tls_count; i++) {
        const apex_server_config_t *server = generation->tls[i].server;
        if (server->listen_port == port && strcmp(listener_host(server->listen_host), listener_host(host)) == 0) {
            pthread_rwlock_rdlock(&generation->tls_lock);
            SSL *ssl = SSL_new(generation->tls[i].context);
            pthread_rwlock_unlock(&generation->tls_lock);
            return ssl;
        }
    }
    return NULL;
}

bool apex_tls_validate_config(const apex_config_t *config, apex_config_error_t *error) {
    apex_generation_t validation = {0};
    bool valid = apex_tls_init_listeners(&validation, config, error);
    for (size_t i = 0; i < validation.tls_count; i++) {
        SSL_CTX_free(validation.tls[i].context);
    }
    return valid;
}

bool apex_tls_reload_context(SSL_CTX *context, const char *cert_path, const char *key_path,
                             char *err_buf, size_t err_cap) {
    if (context == NULL || cert_path == NULL || key_path == NULL) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "invalid arguments");
        return false;
    }
    ERR_clear_error();
    if (SSL_CTX_use_certificate_chain_file(context, cert_path) != 1) {
        if (err_buf && err_cap > 0) {
            unsigned long err = ERR_get_error();
            snprintf(err_buf, err_cap, "failed to load certificate chain '%s': %s",
                     cert_path, err != 0 ? ERR_reason_error_string(err) : "unknown error");
        }
        return false;
    }
    if (SSL_CTX_use_PrivateKey_file(context, key_path, SSL_FILETYPE_PEM) != 1) {
        if (err_buf && err_cap > 0) {
            unsigned long err = ERR_get_error();
            snprintf(err_buf, err_cap, "failed to load private key '%s': %s",
                     key_path, err != 0 ? ERR_reason_error_string(err) : "unknown error");
        }
        return false;
    }
    if (SSL_CTX_check_private_key(context) != 1) {
        if (err_buf && err_cap > 0) {
            snprintf(err_buf, err_cap, "private key '%s' does not match certificate '%s'",
                     key_path, cert_path);
        }
        return false;
    }
    return true;
}

SSL_CTX *apex_tls_context_create_from_files(const char *cert_path, const char *key_path,
                                           char *err_buf, size_t err_cap) {
    if (cert_path == NULL || key_path == NULL) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "invalid arguments");
        return NULL;
    }
    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    if (context == NULL) {
        if (err_buf && err_cap > 0) snprintf(err_buf, err_cap, "cannot allocate tls context");
        return NULL;
    }
    SSL_CTX_set_options(context, SSL_OP_NO_COMPRESSION);
#if defined(SSL_OP_ENABLE_KTLS)
    SSL_CTX_set_options(context, SSL_OP_ENABLE_KTLS);
#if defined(SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE)
    SSL_CTX_set_options(context, SSL_OP_ENABLE_KTLS_TX_ZEROCOPY_SENDFILE);
#endif
#endif
    SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_SERVER);
    SSL_CTX_sess_set_cache_size(context, 32768);
    SSL_CTX_set_timeout(context, 3600);
    SSL_CTX_set_alpn_select_cb(context, tls_alpn_select, NULL);

    ERR_clear_error();
    if (SSL_CTX_use_certificate_chain_file(context, cert_path) != 1) {
        if (err_buf && err_cap > 0) {
            unsigned long err = ERR_get_error();
            snprintf(err_buf, err_cap, "failed to load certificate chain '%s': %s",
                     cert_path, err != 0 ? ERR_reason_error_string(err) : "unknown error");
        }
        SSL_CTX_free(context);
        return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(context, key_path, SSL_FILETYPE_PEM) != 1) {
        if (err_buf && err_cap > 0) {
            unsigned long err = ERR_get_error();
            snprintf(err_buf, err_cap, "failed to load private key '%s': %s",
                     key_path, err != 0 ? ERR_reason_error_string(err) : "unknown error");
        }
        SSL_CTX_free(context);
        return NULL;
    }
    if (SSL_CTX_check_private_key(context) != 1) {
        if (err_buf && err_cap > 0) {
            snprintf(err_buf, err_cap, "private key '%s' does not match certificate '%s'",
                     key_path, cert_path);
        }
        SSL_CTX_free(context);
        return NULL;
    }
    return context;
}

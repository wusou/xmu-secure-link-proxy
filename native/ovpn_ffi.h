/* C ABI over the OpenVPN3 core ClientAPI with a userspace memory TUN backend,
 * consumed by the Rust FFI layer.
 * Implemented in ovpn_shim.cpp. All strings are UTF-8, NUL-terminated.
 * Strings returned via char** out-params are heap-allocated and must be
 * released with ovpn_string_free(). */
#ifndef XMU_OVPN_FFI_H
#define XMU_OVPN_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ovpn_client ovpn_client;

/* Delivered for every core log line. */
typedef void (*ovpn_log_cb)(void *user, const char *text);

/* Delivered for every connection event (CONNECTED, DISCONNECTED, AUTH_FAILED, ...). */
typedef void (*ovpn_event_cb)(void *user,
                              int error,
                              int fatal,
                              const char *name,
                              const char *info);

/* Delivered when the virtual memory TUN comes up with the server-assigned IPv4 config. */
typedef void (*ovpn_tun_up_cb)(void *user,
                               const char *ipv4,
                               int prefix_len,
                               const char *gateway,
                               int mtu);

/* Delivered for every decrypted L3 IP packet arriving from the VPN tunnel. */
typedef void (*ovpn_pkt_cb)(void *user, const uint8_t *data, size_t len);

/* Create a client. user is passed back to the callbacks. Returns NULL on OOM. */
ovpn_client *ovpn_client_new(void *user,
                             ovpn_log_cb log_cb,
                             ovpn_event_cb event_cb,
                             ovpn_tun_up_cb tun_up_cb,
                             ovpn_pkt_cb pkt_cb);

void ovpn_client_free(ovpn_client *client);

/* Parse the profile and (unless autologin) install username/password.
 * peer_keys/peer_vals are peer_count parallel arrays of key/value pairs sent
 * to the server as peer-info; pass 0/NULL for none.
 * Returns 0 on success, 1 on error with *msg_out set to a message. */
int ovpn_client_prepare(ovpn_client *client,
                        const char *profile,
                        const char *username,
                        const char *password,
                        const char *const *peer_keys,
                        const char *const *peer_vals,
                        int peer_count,
                        char **msg_out);

/* Blocks until the session disconnects. Returns 0 on clean exit, 1 on error
 * with *msg_out set. Safe to call ovpn_client_stop() from another thread. */
int ovpn_client_connect(ovpn_client *client, char **msg_out);

/* Inject a raw L3 IP packet from the Rust userspace TCP/IP stack into the
 * OpenVPN3 tunnel. Thread-safe. Returns 0 if queued, 1 if not connected. */
int ovpn_client_send_packet(ovpn_client *client, const uint8_t *data, size_t len);

/* Request an orderly disconnect of a running ovpn_client_connect(). */
void ovpn_client_stop(ovpn_client *client);

/* Platform description string from the core. Caller frees with ovpn_string_free. */
char *ovpn_platform(void);

void ovpn_string_free(char *s);

#ifdef __cplusplus
}
#endif

#endif /* XMU_OVPN_FFI_H */

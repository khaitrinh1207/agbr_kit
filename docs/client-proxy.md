# HTTPS/WSS gateway connections through an HTTP proxy

The `https` client transport (including `wss://` gateway endpoints) uses the
Go standard HTTP proxy environment selection. HTTPS and WSS consult
`HTTPS_PROXY` / `https_proxy`; `NO_PROXY` / `no_proxy` is interpreted by
the standard library, including its localhost and loopback rules.
The SSH and local transports retain their existing behavior.
A malformed or unsupported nonempty selected proxy setting fails closed,
even if NO_PROXY would otherwise exclude the gateway; fix the proxy setting
in accordance with the network policy. A valid setting still uses the
standard library's NO_PROXY behavior.

The selected HTTP or HTTPS proxy must permit CONNECT to the gateway's host
and port. The client sends a CONNECT request and then validates TLS **to the
gateway through that tunnel**, before the ordinary AGBR HTTP Upgrade or
WebSocket Upgrade. The gateway connect key, reconnect token and gateway
client certificate stay inside the target TLS connection; they are never
added to CONNECT or to the proxy TLS handshake.

For HTTPS proxies, proxy TLS is validated with system trust and the proxy's
own hostname. The AGBR profile's TLS CA and mTLS files configure gateway
TLS only, not proxy TLS. Standard proxy URL user information is supported
for Basic proxy authentication and is used only on CONNECT. A plaintext HTTP
proxy connection does not protect proxy authentication from observers on that
connection; use an HTTPS proxy for confidential proxy authentication if the
network provides one.

Proxy refusal, authentication failure, malformed response, timeout and
unsupported proxy scheme stop the attempt. There is no automatic direct
fallback, proxy redirect, or TLS-verification bypass. Follow the network's
approved proxy policy rather than changing proxy or exclusion settings to
circumvent a denial. Connecting and both TLS handshakes share the existing
10-second connection budget (or a shorter caller deadline). The established
tunnel retains its own existing upgrade and reconnect behavior.

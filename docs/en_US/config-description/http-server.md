# HTTP Server

The following configuration sets up an HTTP server for NanoMQ, including the server port, connection limit, authentication type, and JWT public key file if JWT authentication is used.

## REST over a Unix domain socket

`uds_url` replaces the IP and port for this HTTP server. An invalid socket path or mode disables this listener without falling back to TCP. You can also set `NANOMQ_HTTP_SERVER_ENABLE=true` and `NANOMQ_HTTP_SERVER_UDS_URL` together. See [MQTT listeners](./listener.md) for path and permission rules.

```hcl
http_server {
    uds_url = "/tmp/nanomq-uds/rest.sock"
    permissions = "0600"
    auth_type = "basic"
    username = "admin"
    password = "change-me"
}
```

Run curl from another terminal using the configured password.

```sh
curl --unix-socket /tmp/nanomq-uds/rest.sock -u admin:change-me http://localhost/api/v4/clients
```

## Example Configuration

```hcl
http_server = {
  port = 8081               # HTTP server port
  ip_addr = "0.0.0.0"       # IP ADDR of HTTP server
  limit_conn = 32           # Maximum number of outstanding requests NanoMQ can handle
  users = [                 # Basic authentication credentials
    { username = "admin", password = "public" }
    { username = "ops",   password = "s3cret" }
  ]
  # username = "admin"      # Compatibility form, prefer users
  # password = "public"     # Compatibility form, prefer users
  max_body = 65535          # Max size of HTTP body server can accept
  auth_type = "basic"       # Authentication type, "basic" or "jwt"
  jwt = {
    public.keyfile = "/etc/certs/jwt/jwtRS256.key.pub"   # Path to the JWT public key file, used if auth_type is "jwt"
  }
}
```

## Configuration Items

- `port`: Specifies the port on which the HTTP server will listen. Value range: 0 ~ 65535.
- `ip_addr`: Specifies the IP address on which the HTTP server will listen. default value: 0.0.0 .
- `limit_conn`: Specifies the maximum number of outstanding requests that the server can handle at once. Value range: 1 ~ infinity.
- `users`: The list of Basic authentication credentials, each entry shaped
  `{ username = "...", password = "..." }`. Every credential present in the
  config is valid and any match grants access. This key is only supported by the
  HOCON config format. Entries with missing fields, empty strings or a `:` in
  the username are skipped with a warning; a duplicate username keeps the first
  entry. A `users` key with no valid entry and no `username`/`password`
  configured makes every request return 401.
- `username`: **Compatibility form**, still fully supported; prefer `users` for
  new configurations. It stays valid when present and forms a union with every
  `users` entry.
- `password`: **Compatibility form**, still fully supported. See `username`.
- `max_body`: Specifies the max size of HTTP body allowed by the HTTP server (Bytes).
- `auth_type`: Specifies the type of authentication used by the HTTP server. Values:
  - "basic"
  - "jwt": If "jwt" is to be used, make sure JWT dependencies have been built with the `-DENABLE_JWT=ON` option. For details, see [Build from Source Code](../installation/build-options.md)
- `jwt.public.keyfile`: Specifies the path to the public key file used for JWT authentication, used if `http_server.auth_type` is set to `jwt`. 

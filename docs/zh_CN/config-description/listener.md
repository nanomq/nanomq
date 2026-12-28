# 监听器（ Listener ） 

NanoMQ 支持 TCP、TLS、WebSocket、Secure WebSocket 和 Unix 域套接字（UDS）监听器。

## MQTT over Unix 域套接字

在支持文件系统套接字的 POSIX 系统上，使用开启 `NNG_TRANSPORT_IPC` 的 NNG 构建 NanoMQ。客户端通过 Unix 字节流直接收发 MQTT 报文，支持 MQTT 3.1.1 和 5.0。监听与客户端地址使用不同的协议名。

| 用途 | 地址示例 |
| --- | --- |
| NanoMQ 命令行 `--url` | `nmq-uds:///tmp/nanomq-uds/mqtt.sock` |
| NNG MQTT 客户端或 NanoMQ 桥接 | `mqtt-uds:///tmp/nanomq-uds/mqtt.sock` |
| NNG HTTP 服务端或客户端 | `http+uds:///tmp/nanomq-uds/rest.sock` |

从仓库根目录启动 `etc/nanomq_uds.conf` 示例。首次运行前请修改 REST 示例密码。

```sh
mkdir -p -m 700 /tmp/nanomq-uds
nanomq start --conf etc/nanomq_uds.conf
```

示例的 MQTT 配置如下。

```hcl
listeners.tcp.enable = false
listeners.uds {
    uds_url = "/tmp/nanomq-uds/mqtt.sock"
    permissions = "0600"
}
```

要同时监听 TCP，将 `listeners.tcp.enable = false` 替换为 `listeners.tcp.bind = "127.0.0.1:1883"`。UDS 配置会保留其他显式启用的 TCP、TLS 和 WebSocket 监听器。需要纯本地通信时，请检查全部监听器以及桥接和 WebHook 的出站地址。

- `uds_url` 使用绝对文件路径，各服务分配不同的文件名。路径需要符合系统 `sun_path` 的长度限制，且不能包含 `?`、`#` 或以 `/` 结尾。启用的 MQTT UDS 地址无效时启动失败。
- `permissions` 默认为 `"0600"`。建议使用带引号的八进制字符串，数字按十进制解析。如需同组的不同用户共享，可使用 `"0660"`，并预先配置目录属组、访问权限和套接字的组继承。NanoMQ 为 MQTT 和 REST 新建的父目录权限为 `0700`。
- 也可使用 `nanomq start --url nmq-uds:///tmp/nanomq-uds/mqtt.sock` 或通过 `NANOMQ_UDS_URL` 和 `NANOMQ_UDS_ENABLE` 设置默认 UDS 监听器。未配置任何监听器时仍沿用原有 TCP 默认值。
- 多个监听器使用 `listeners.uds.<名称>` 分别配置。`enable = false` 可关闭单个监听器。`mount_point` 会自动追加分隔符，下例将传入的 `speed` 映射为 `tenant/speed`。

```hcl
listeners.uds.sensors {
    uds_url = "/tmp/nanomq-uds/sensors.sock"
    mount_point = "tenant"
    permissions = "0660"
}
```

[REST](./http-server.md)、[WebHook](./webhook.md) 和 [MQTT 桥接](./bridges.md) 分别配置。内部命令和事件通道使用 `system.cmd_ipc_url` 和 `system.hook_ipc_url`，使用自定义路径时请在启动前准备好父目录。

在 Linux 上，可从源码根目录运行以下集成测试。它将启动临时实例并检查 MQTT、REST、桥接、WebHook 和实际监听端口。请将最后一个参数替换为本机的 NanoMQ 可执行文件路径。

```sh
python3 nanomq/tests/broker_uds_test.py build/nanomq/nanomq
```

## MQTT/TCP 监听器 - 1883

### **配置示例**

```hcl
listeners.tcp {
  bind = "0.0.0.0:1883"     # 绑定 1883 端口
}

listeners.tcp.listener_1 {
  bind = "0.0.0.0:1884"     # 绑定 1884 端口
}

listeners.tcp.listener_2 {
  bind = "0.0.0.0:1885"     # 绑定 1885 端口
}
```
NanoMQ 现已支持多监听器。 

### **配置项**

- `bind`：指定监听器应绑定的 IP 地址和端口。格式：`<ip:port>`

## MQTT/SSL 监听器 - 8883

### **配置示例**

```hcl
listeners.ssl {
  bind = "0.0.0.0:8883"                # 绑定 8883 端口
  # key_password = <yourpass>          # 解密私钥文件所需的密码字符串
  keyfile = "/etc/certs/key.pem"       # 密钥文件路径
  certfile = "/etc/certs/cert.pem"     # 用户证书文件路径
  cacertfile = "/etc/certs/cacert.pem" # CA 证书文件路径
  verify_peer = false					  		   # 是否从客户端请求证书	
  fail_if_no_peer_cert = false			   # 如客户端未提供证书，是否拒绝连接
  # 启用证书用户名之前，请先设置 verify_peer = true。
  # peer_cert_as_username = cn         # 使用客户端证书的 CN 作为 MQTT 用户名
}
```

### **配置项**

- `bind`：指定监听器应绑定的 IP 地址和端口。
- `key_password`：包含解密私钥文件所需的密码字符串，只需在私钥文件已加密的情况下设置。 
- `keyfile`：经 PEM 格式编码的私钥文件路径。
- `certfile`：用户证书文件路径。
- `cacertfile`：经 PEM 格式编码 CA 证书文件路径。
- `verify_peer`: 是否验证客户端证书，可选值：
  - `true`：verify_peer
  - `false `：verify_none
- `fail_if_no_peer_cert`：是否拒绝无证书连接，仅在 `verify_peer` 设置为 true 的情况下生效，可选值：
  - `true`：如客户端发送空证书，拒绝连接。
  - `false`：仅当客户端发送无效证书时拒绝连接。
- `peer_cert_as_username`：使用客户端证书中的字段作为 MQTT 用户名，而不是 CONNECT 报文中的用户名，可选值：
  - `disable`（默认）：保留客户端发送的用户名。
  - `cn`：使用客户端证书主题中的第一个通用名称（CN）属性，其类型须为 UTF8String、PrintableString 或 IA5String，且不得包含 NUL 字符。
  - `dn`：使用客户端证书完整的主题可分辨名称（DN）。格式取决于 TLS 引擎：mbedTLS 为 `C=SE, O=Example, CN=alice`，OpenSSL 为 RFC 2253 格式 `CN=alice,O=Example,C=SE`。

  需要设置 `verify_peer = true`，否则 NanoMQ 将拒绝启动，因为不会向客户端请求证书。启用后，客户端发送的用户名和密码将被丢弃；如客户端未提供经 `cacertfile` 验证且包含所选字段的证书，则以未授权为由拒绝连接。经过验证的证书将替代用户名/密码检查；HTTP 认证仍会执行，并通过 `%u` 获得证书用户名，以便实施进一步的策略。如设置 `fail_if_no_peer_cert = true`，没有有效证书的客户端在 TLS 握手阶段即被拒绝。与其他 TLS 配置一样，Secure WebSocket 监听器使用单个 `listeners.ssl` 配置块中的值。

## MQTT/WebSocket 监听器 - 8083

### **配置示例**

```hcl
listeners.ws {
  bind = "0.0.0.0:8083/mqtt"			# 绑定 8083 端口
}
```

### **配置项**

- `bind`：指定监听器应绑定的 IP 地址和端口。

## MQTT/Secure WebSocket 监听器 - 8084

### **配置示例**

```hcl
listeners.wss {
  bind = "0.0.0.0:8084"           	# 绑定 8084 端口
}
```

### **配置项**

- `bind`：指定监听器应绑定的 IP 地址和端口。

::: tip

Secure WebSocket 监听器与 SSL 监听器共用 `keyfile`、`certfile` 和 `cacertfile` 配置。因此，如已在 SSL 监听器部分完成相应配置，则无需重复配置。 如尚未配置 SSL 监听器，则需要为 Secure WebSocket 监听器进行以下配置：

- `keyfile`
- `certfile`
- `cacertfile`

:::
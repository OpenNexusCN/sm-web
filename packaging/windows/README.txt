wukong-knock (Windows x86)
==========================

1. 将 knock.example.json 复制为 %AppData%\wukong\knock.json
2. 填入服务器/设置助手提供的 server、client_id、key、profile。
3. 敲门：
   wukong-knock.exe send --action ssh
4. 敲门没有网络响应；随后在 TTL 内连接 SSH。

网关服务端是 Linux 专属（nftables / AF_PACKET / systemd），
Windows 包仅包含 SPA 敲门客户端。

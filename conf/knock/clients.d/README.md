# 敲门客户端密钥

每个客户端一个 JSON 文件（0600），由 `wukong-knock init` 输出后放入本目录：

```json
{
  "id": "ops-01",
  "key": "base64-32-byte-key",
  "profile": "sm",
  "allow_actions": ["ssh"],
  "allow_cidrs": ["10.0.0.0/8"]
}
```

- `key` 为 32 字节随机密钥的 base64；不要提交到 git。
- `profile`：`sm`（SM3-HMAC + SM4-GCM）或 `standard`（HMAC-SHA256 + AES-256-GCM）。
- `allow_cidrs` 为空表示允许任意来源；生产建议按运维网段收紧。
- 吊销：删除对应 JSON 文件并重启/重载 knockd。
- 轮换：客户端 `wukong-knock rotate` 后，用新 key 更新本目录中的文件。

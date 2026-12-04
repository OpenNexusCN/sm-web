# wukong

基于 nginx + Tongsuo 的内网安全网关：国密 TLCP / 国际 TLS 双栈、去指纹、路径分流、
WebSocket、SPA 敲门、内置防护与设置助手。

> 当前进度：**P0–P8 已完成**：脚手架、国密构建、去指纹、配置转发、njs Shield、防火墙/SPA 敲门、设置助手、systemd/目录规范、打包与 CI。
> 方案见 `docs/方案.md`（按约定不提交）。本仓库的 `docs/` 与 `参考代码以及文档/` 均不提交 git；
> 第三方源码固定在 `third_party/src/`。

## 目录

```
build/            构建脚本、补丁、依赖锁定
third_party/src/  固定提交的第三方源码包（nginx/Tongsuo/PCRE2/zlib/njs）
cmd/              wukong-setup（配置/证书/防火墙/控制台）、knock、knockd、guard
internal/config   JSON 配置模型与校验
internal/nginx    nginx 配置渲染、staging/快照/reload/回滚
internal/setup    设置助手 Web/API、认证/CSRF/审计
internal/certs    证书包生成/检查
internal/fw       防火墙双后端
internal/knock    SPA 协议/抓包/处理器
internal/guard    日志驱动封禁
conf/             nginx 模板、错误页、示例配置、防护/敲门/防火墙/systemd
packaging/        deb/rpm/tar.gz/Windows 打包
test/fixtures/    模拟 Java 后端 + WebSocket 客户端
test/integration/ 冒烟与验收脚本
docs/             方案与实施记录（不提交）
```

## 构建（无 sudo、无网络）

源码已全部固定在 `third_party/src/`，构建脚本会校验 SHA256。

```bash
make pcre2      # PCRE2 10.39（静态）
make zlib       # zlib 1.3.1（静态）
make tongsuo    # Tongsuo 8.5.0（enable-ntls，静态）
make njs        # njs 0.8.9（仅规则引擎，关闭 OpenSSL/XSLT/zlib/QuickJS）
make nginx      # nginx 1.31.10 + 4 个 NTLS/品牌补丁 + njs
```

产物：`build/out/wukong`。`ldd` 只依赖 glibc/libm，不依赖系统 OpenSSL/PCRE/zlib。

## 本机 P1 验证

```bash
# 1) 安装到 /opt/apps/wukong（本机 P1 临时布局）
make nginx
install -m 0755 build/out/wukong /opt/apps/wukong/bin/wukong
install -m 0755 build/work/tongsuo-install/bin/openssl /opt/apps/wukong/tools/openssl
install -m 0644 build/work/nginx-build/html/*.html /opt/apps/wukong/share/html/
install -m 0644 build/work/Tongsuo-8.5.0/apps/openssl.cnf /opt/apps/wukong/conf/openssl.cnf

# 2) 首次安装证书包（SM2 sign/enc + RSA，SAN 自动含本机 IPv4/IPv6）
make certs

# 3) 启动测试实例（18443/18080，非特权端口）
/opt/apps/wukong/bin/wukong -c /opt/apps/wukong/conf/nginx/test-p1.conf

# 4) 验收
make smoke
make brand-audit

# 5) 停止
/opt/apps/wukong/bin/wukong -s stop -c /opt/apps/wukong/conf/nginx/test-p1.conf
```

## P3 配置与转发

```bash
make go fixtures
# 示例：生产 443/80（需要 root）；测试配置见 test/fixtures/p3-config.json
./build/out/wukong-setup config generate -config conf/wukong.example.json \
  -out /opt/apps/wukong/conf/nginx/wukong.conf

# 生成 -> 校验 -> 快照 -> 原子替换 -> reload（失败自动回滚）
./build/out/wukong-setup config apply -config conf/wukong.example.json

# 恢复最近快照
./build/out/wukong-setup config rollback

# 端到端（18443/18080，自动起 mock 后端与 nginx）
make p3-e2e
```

支持：

- `mode: ip | path | alias | host | stream`
- 路径前缀分流与 `strip_prefix`
- WebSocket/WSS（独立 location、upgrade、关闭缓冲、长超时）
- 多上游命名 upstream、被动健康检查、限速/限连/访问 CIDR
- 80 → 443 跳转（无 Host 用 `$server_addr`）
- 自定义 404/50x 错误页
- TCP/UDP stream 四层转发

## P4 njs Shield

```bash
make p4-e2e
```

- 规则：`conf/shield/rules.json`（low/medium/high/java-strict/paranoid）。
- 请求：方法、URI/参数长度、扫描器 UA、JSP/actuator/.env 探测、SQLi 特征、重复 Host、
  CL/TE 冲突、绝对 URI；命中断开 444 或 403。
- 响应：产品指纹头清洗、Cookie 双向改名（`wk_sid` ↔ `JSESSIONID`）、Java/Spring/Tomcat 栈脱敏、
  安全响应头；错误页通过 `proxy_intercept_errors` 统一。
- njs 0.8.9 无 HTTP `js_access`，使用 `js_set $wukong_verdict` + `if` 判定；
  body filter 必须 `r.sendBuffer`，正文长度变化时删除 `Content-Length`。

## P5 防火墙 / SPA 敲门

```bash
make p5-e2e

# 真实应用需要 root：生成规则、签发客户端、启动 knockd
./build/out/wukong-setup fw apply -config conf/wukong.example.json --safe-seconds 600
./build/out/wukong-knock init --server 10.0.0.5 --port 62201 --client-id ops-01 --profile sm
./build/out/wukong-knock send --action ssh
./build/out/wukong-knockd -config conf/wukong.example.json
```

- 防火墙：nftables（默认）/ iptables+ipset（CentOS 7 回退），默认 drop，仅 80/443；
  敲门后对源 IP 开放管理端口（默认 22）TTL 到期自动回收；`fw confirm` 否则 watchdog 自动回滚。
- SPA：SM3-HMAC + SM4-GCM（`sm`）或 HMAC-SHA256 + AES-256-GCM（`standard`）；
  ±60s 时间窗 + nonce 重放缓存；客户端/动作 CIDR 约束。
- 动作：`conf/knock/actions.json`，脚本只负责启动 sshd 等服务，端口由 knockd 放行。
- 动态封禁：`wukong-guard` 读取 nginx JSON 日志，阈值触发 `fw ban`。
- 特权 E2E：`test/integration/p5-privileged.sh`（需 root 的 AF_PACKET + nftables）。

## P6 设置助手

```bash
make p6-e2e

# 生产启动（只监听回环，建议 SSH 隧道）
./build/out/wukong-setup serve -prefix /opt/apps/wukong -addr 127.0.0.1:8443
# 首次启动会打印 setup token；浏览器打开 http://127.0.0.1:8443
```

- 首次令牌 + PBKDF2 管理口令、会话 Cookie、CSRF、登录限速、JSONL 审计。
- 页面：总览、站点/转发、证书（生成 + 原子替换）、防护规则、防火墙、敲门客户端/动作、日志。
- API 覆盖配置校验/应用/回滚、站点 CRUD、证书生成、防火墙 apply/confirm/rollback/allow/ban、
  敲门客户端/动作、日志尾部。
- 管理面默认 HTTP + 回环；生产用 SSH 隧道或 P7 接 TLS。

## P7 安装 / systemd

```bash
# 本机临时前缀（非 root，不安装 systemd）
deploy/install.sh --prefix /tmp/wk --no-systemd

# 生产（root；默认不启用默认拒绝防火墙）
sudo deploy/install.sh --prefix /opt/apps/wukong

# 确认管理网段后再启用防火墙
sudo /opt/apps/wukong/bin/wukong-setup fw apply --safe-seconds 600
sudo /opt/apps/wukong/bin/wukong-setup fw confirm

# 卸载（默认保留配置/证书/数据/日志）
sudo deploy/uninstall.sh [--purge]
```

- 目录、日志、配置、证书、数据全部在 `/opt/apps/wukong`；systemd 单元实体在 `conf/systemd/`。
- 单元：wukong / wukong-setup / wukong-knockd / wukong-guard / wukong-fw / wukong-logs.timer。
- 日志轮转：`wukong-setup logs rotate`（nginx rename+USR1，Go 日志 copy-truncate）。
- `wukong-fw.service` 只有存在 `conf/firewall.enabled` 时才执行，避免装机即失联。

## P8 打包 / CI

```bash
make dist
# dist/wukong-<ver>-linux-amd64.tar.gz
# dist/wukong_<ver>_amd64.deb
# dist/wukong-<ver>-windows-x86.zip
```

- tar.gz 含 install.sh/uninstall.sh；deb 含 postinst/prerm；rpm spec 在 `packaging/rpm/`。
- Windows 包仅敲门客户端。
- GitHub Actions：`.github/workflows/ci.yml`（测试/构建）、`release.yml`（tag `v*` 自动 + 手动触发，矩阵 amd64/arm64/armv7/rpm/windows）。

## 已验证

- `wukong -V`：Tongsuo 8.5.0 / OpenSSL 3.5.4，`--with-ntls`。
- TLCP：`NTLSv1.1`、`ECC-SM2-SM4-CBC-SM3` / `ECC-SM2-SM4-GCM-SM3`、`SM3`、`sm2sig_sm3`。
- 双栈：TLS1.3 + RSA 回退；HTTP/2；IPv6 直连。
- 80：仅 301 到 443。
- 去指纹：HTTP/1.1、HTTP/2、TLCP 响应均为 `Server: wukong`；二进制无独立 `nginx` 字符串；进程标题 `wukong: master process`。
- 证书：自建 SM2 CA + RSA CA + sign/enc + RSA；`trust.crt` 一次导入；SAN 含 `127.0.0.1`、`::1` 与本机地址。
- 配置：`go test ./...` 通过（config/nginx 覆盖率 90%+）；`make p3-e2e` 21 项全过
  （路径分流/WS/404/80/apply/rollback/代理上下文头透传）。
- Shield：`make p4-e2e` 20 项全过（扫描器/JSP/actuator/SQLi/TRACE 拦截、Cookie 双向映射、
  错误页/栈脱敏、安全头、WSS 共存）。
- 防火墙/敲门：`make p5-e2e` 13 项全过（客户端 SM/standard、knockd 配置、nft 规则）；
  特权 E2E 脚本已提供，本机无 CAP_NET_RAW/CAP_NET_ADMIN 未执行。
- 设置助手：`make p6-e2e` 15 项全过（首次令牌、CSRF、状态、站点 + 真实 `nginx -t`、
  证书生成、敲门客户端、审计、退出）；setup 覆盖率 83.2%，certs 81.0%。
- 安装/打包：install 到临时前缀成功（证书生成、路径替换）；logs rotate 成功；
  tar/deb/windows 包生成；rpm 需在 CI manylinux2014 环境构建。
- 代理上下文头：`X-Real-IP`、`X-Forwarded-For/Proto/Host/Port` 完整传给可信后端；
  XFF/Real-IP 取直连地址，覆盖外部伪造值；不做请求侧屏蔽。

## 说明

- 测试配置使用 18443/18080，避免占用特权端口；正式配置由设置助手生成，使用 443/80。
- 私钥在 `/opt/apps/wukong/certs/`（0600），不进入 git。
- `build/gen-cert-bundle.sh` 是首次安装证书生成的参考实现；P6 已提供 UI/API 生成与原子替换，CLI 的 import/renew 列为后续增强。
- 本机未安装 `libpcre2-dev`，构建使用项目内 PCRE2 源码；未使用系统 OpenSSL。

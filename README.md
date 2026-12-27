# SFA-1.14.5-cn

sing-box for Android（SFA）定制构建：**内置两个规则集**（`geoip-cn` + `gfwlist`）、修复热重载 fd 泄漏与首次导入校验、并新增 **hysteria v1 定制版（`wechat-video` + 协议 v5（含 Cauchy RS FEC） + 0-RTT）** 支持。

仓库名 `SFA-1.14.5-cn` 为历史命名，当前构建版本如下：

| 组件 | 版本 |
|---|---|
| sing-box 内核 | `v1.14.11`（显示名 `v1.14.11-hy2`） |
| SFA | `80b0d5b`（1.14.8 / versionCode 754） |
| sing-quic / quic-go | 自动跟随 `sing-box/go.mod`（无版本锁定） |
| Go | `1.26.8` |
| gomobile | `sagernet/gomobile v0.1.12` |
| NDK | `27.2.12479018` |
| build tags | `with_gvisor,with_quic` |

配套规则集仓库：

| 仓库 | 内容 |
|---|---|
| [sing-geoip-cn](https://github.com/PHCSJC/sing-geoip-cn) | 国内 IPv4 段 → `geoip-cn.srs` |
| [sing-gfwlist](https://github.com/PHCSJC/sing-gfwlist) | gfwlist 转 sing-box 域名规则集 → `gfwlist.srs` |

---

## 内置规则集与注入行为

| 标签 | 文件 | 类型 | 作用 |
|---|---|---|---|
| `geoip-cn` | `assets/geoip-cn.srs` | IP | 解析出来是国内 IP → 直连 |
| `gfwlist` | `assets/gfwlist.srs` | 域名 | 命中即走代理，**不做本地解析** |

两者在 APK 内各带一份，首次启动提取到 libbox 工作目录（`getExternalFilesDir(null)`；不可用时回退 `filesDir` 并自动改用绝对路径）。支持手动及按 24/72/168 小时自动更新，经由 `raw.githubusercontent.com` → `cdn.jsdelivr.net` → `gcore.jsdelivr.net` 回退拉取。

`GeoIPProfileInjector` 在内存中改写 profile（**不落盘**）：

1. `geoip-cn` / `gfwlist` 规则集引用 → 改写为 `type: "local"` + 本机文件（工作目录内用相对名，回退 `filesDir` 时用绝对路径）
2. 裸 `sniff` 规则补 `port: 53` + `timeout: 300ms`（已指定 `port` / `port_range` 或包含 `http` / `tls` / `quic` 等非 DNS sniffer 的规则保持原样）
3. `default_domain_resolver`（支持字符串和对象形式）若指向带非 `direct` `detour` 的 DNS 服务器 → 切换为优先 IP 字面量的无 `detour` 服务器，避免启动死循环
4. **不再强制改写 tun `stack`**：当前构建已移除自排除补丁，`system` / `mixed` / `gvisor` 均正常；留空时由 sing-box 默认选择 `mixed`

---

## 主要定制改动

### 1. hysteria v1 定制版（`scripts/apply-hysteria1.sh` + `scripts/wechat.go`）
- `wechat-video` 13 字节微信视频头 + 内联 XPlus（CSPRNG 随机 salt，保持数据报边界）
- 协议 v5（含 Cauchy RS FEC）（`ProtocolVersion = 5` + `ClientRequest.UDPSessionID`）
- 0-RTT `ListenPacket`：客户端本地分配唯一非零 `sessionID`，会话结束才释放 stream pin
- 外层开销完整预留：开启 `obfs` 时按 **13 + 16 = 29 字节外层混淆 + 10 字节 FEC** 扣减 `InitialPacketSize`、`udpMTU` 和 `DatagramTooLargeError` 回退分片预算

### 2. SFA Kotlin 定制（`scripts/patch.py` + `overlay/`）
- 内置双规则集管理与设置页（`GeoIPRuleSet.kt` / `GeoIPSettingsScreen.kt`，所有文件操作经 `Mutex` 串行化，自动校验 SRS 魔数、升级时刷新未覆盖的内置副本、原子 `renameTo` 替换、重置时正确清除远程版本/时间并上报异常）
- 启动与重载注入规则集（`BoxService.kt`）；`serviceReload0()` 在新配置校验并注入完成后关闭旧 `fileDescriptor`
- 导入配置前预先提取并注入规则集（`ProfileImportHandler.kt`）
- 适配 libbox 1.14.9 `underAppStore()` 与 1.14.11 `stderrFD()`（`PlatformInterfaceWrapper.kt`）
- `overlay/app/proguard-rules.pro` 保留 gomobile JNI 桥接符号，支持 R8 release 双变体构建

### 3. CI 双变体构建（`.github/workflows/build.yml`）
- 自动从 `sing-box/go.mod` 解析 `sing-quic` 版本，不再硬编码
- 同时产出同签名的 `debug`（DEBUG 日志）与 `release`（R8 压缩，INFO 日志）两个 APK
- 自动校验：两变体签名 SHA-256 **必须一致**、`release` 非 debuggable、`debug` 保持 debuggable、`libbox.so` 中 JNI 符号完好

---

## 推荐 profile 规则顺序

```json
"rules": [
  { "action": "sniff", "port": 53, "timeout": "300ms" },
  { "protocol": "dns", "action": "hijack-dns" },
  { "ip_is_private": true, "outbound": "direct" },
  { "network": ["udp"], "port": [443], "action": "reject", "method": "drop",
    "rule_set": ["gfwlist", "proxy-extra"] },
  { "rule_set": ["gfwlist", "proxy-extra"], "outbound": "proxy" },
  { "action": "resolve" },
  { "rule_set": "geoip-cn", "outbound": "direct" },
  { "network": ["udp"], "port": [443], "action": "reject", "method": "drop" }
]
```

- 建议境外 DNS 使用 `type: "tcp"`（走 QUIC stream，有重传）。
- 如需让 `gfwlist` 中被父域后缀覆盖的 `@@` 例外（如 `fonts.gstatic.com`）强制直连，请在 `gfwlist` 规则之前手动加一条 `direct` 规则。

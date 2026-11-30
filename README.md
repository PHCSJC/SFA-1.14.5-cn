# SFA-1.14.5-cn

sing-box for Android（SFA）定制构建：**内置两个规则集**，修掉"代理挂了国内站也打不开"，并让 sing-box 支持自建的 hysteria v1 定制服务端。

配套规则集仓库：

| 仓库 | 内容 |
|---|---|
| [sing-geoip-cn](https://github.com/PHCSJC/sing-geoip-cn) | 国内 IPv4 段 → `geoip-cn.srs` |
| [sing-gfwlist](https://github.com/PHCSJC/sing-gfwlist) | gfwlist 转 sing-box 域名规则集 → `gfwlist.srs` |

---

## 内置的两个规则集

| 标签 | 文件 | 类型 | 作用 |
|---|---|---|---|
| `geoip-cn` | `assets/geoip-cn.srs` | IP | 解析出来是国内 IP → 直连 |
| `gfwlist` | `assets/gfwlist.srs` | 域名 | 命中即走代理，**不做本地解析** |

两者都在 APK 里各带一份，首次启动抽到 `files/rules/`，profile 里用 `"type":"local"` 指向该文件。可以手动触发更新，也可以按 24/72/168 小时自动更新。

**内置而不是写链接**的原因：`type: remote` 首次下载失败会让 sing-box 在 tun 已经起来之后才 abort，结果是整机黑洞，只能手动停服务。内置一份意味着断网也能启动。

### 启动时的注入

`GeoIPProfileInjector` 在内存里重写 profile（**不落盘**，用户手改的配置不会被覆盖）：

1. `geoip-cn` / `gfwlist` 两个 tag → 改写成 `local` + 本机路径
2. `sniff` 无 `port` 时补 `port: 53` + `timeout: 300ms`
3. tun `stack` 为 `system` 或空 → 改 `gvisor`
4. `default_domain_resolver` 指向带 `detour` 的服务器 → 换成不带 detour 的

---

## 为什么必须改这几处

### 1. app 必须排除出 VPN

`auto_route` 会装 `ip rule ... fwmark 0x0/0x20000 lookup tun0`，把**所有 uid 的未标记包**送进 tun，包括 sing-box 自己的出站 socket（core 跑在本 app 进程里，带本 app 的 uid）。于是 `direct` 出站拨出去的包又被 tun 抓回来，形成环路。代理活着时环路最终从代理泄出去，看着只是慢；代理一死包就无处可去，国内站彻底打不开。

`exclude_package` → `addDisallowedApplication()`。上游只在分应用代理模式里设这个列表，默认设置下 app 在自己 VPN 里面。补上 else 分支即可。

### 2. `stack` 必须是 `gvisor`

`system` 由内核协议栈驱动 tun，自排除之后出站包仍会被 tun 重捕获：日志里 `route(direct)` 打完就没有下文，无错误、无 close。同配置实测 `system` 89 条命中 / 0 条出站，`gvisor` 22 条命中 / 22 条出站。

### 3. `sniff` 必须限端口

`sniff` 走 `sniff.PeekStream`，在本机 tun TCP 上 deadline 不被遵守，读永不返回，规则链卡在 `pre-match`。加 `timeout` 无效（被忽略的正是 deadline 本身）。限到 `port: 53` 只保留 `hijack-dns` 需要的嗅探结果，走 UDP/packet 路径，不碰 TCP。实测 430 sniff / 0 match → 0 sniff / 50 match。

### 4. `serviceReload0()` 要先关旧 tun fd

`startOrReloadService()` 拆掉旧 core 再要新隧道，`fileDescriptor` 被直接覆盖而不 close，孤儿 fd 继续排空接口而它的出站已经没了，新隧道收不到流量。重载前 `close()`。

### 5. 导入选择器 MIME 必须通配

MIUI/Android 14 的 MediaStore 把 `.json` 索引成 `text/plain`。`application/json` 和 `application/octet-stream` 都显示"无文件"，`*/*` 才有。另外 `GetContent()` 无参发的也是 `*/*`，但 DocumentsUI 在 Download 目录下把它渲染成空列表，改用 `OpenDocument()` 并在 `launch()` 传显式类型。

---

## profile 规则顺序（不能乱）

```json
"rules": [
  { "action": "sniff", "port": 53, "timeout": "300ms" },
  { "protocol": "dns", "action": "hijack-dns" },
  { "ip_is_private": true, "outbound": "direct" },
  { "rule_set": ["gfwlist", "proxy-extra"], "outbound": "proxy" },
  { "action": "resolve" },
  { "rule_set": "geoip-cn", "outbound": "direct" }
]
```

- 域名规则**必须在 `resolve` 之前**：命中即送代理，域名根本不需要解析。
- `resolve` 不能带 `server`，否则绕过 `dns.rules`。
- sing-box 1.12+ 不再自动解析域名，没有 `resolve` 的话 IP 规则集永远不匹配。
- `route.final` 是 `proxy`；`dns.final` 是 `remote` 且**不设 timeout**——代理挂了就要让国外域名解析不出来，这是刻意的。

---

## 构建

GitHub Actions，推 `main` 即出包，产物同时上传 artifact 和 release。

| 项 | 值 |
|---|---|
| sing-box | `v1.14.5` |
| SFA | `ae93152`（Bump version 1.14.3） |
| Go | `1.26.8` |
| gomobile | `sagernet/gomobile v0.1.12` |
| NDK | `27.2.12479018` |
| tag 集 | `with_gvisor,with_quic` |

签名固定（`scripts/sfa-release.keystore.b64` + `LOCAL_PROPERTIES`），每次构建签名一致，可以直接覆盖安装。换签名会让所有已装设备无法 `-r` 升级。

### hysteria v1 定制支持

目标服务端是打过补丁的 v1.3.5（UDP 0-RTT），两个独立缺口都要补，只补一个仍会失败：

1. `protocol: wechat-video` —— sing-quic 完全没有微信视频混淆；服务端不回普通 QUIC 握手，客户端只报 `timeout: no recent network activity`
2. 协议版本 4 —— v1.3.5 把 3 提到 4 并加了 `UDPSessionID`

由 `scripts/apply-hysteria1.sh` 打补丁到本地 `sing-quic` 副本，`go.mod` 里 `replace` 到该副本。**这个 replace 必须在补丁脚本自己的校验之前写好**，否则 `go build` 从 module cache 取未打补丁的版本，报 `unknown field Protocol`。

### 定制改动怎么落到上游代码上

`scripts/patch.py` 做**锚点替换**，不用 unified diff：

```bash
python3 scripts/patch.py <sfa-checkout>
```

每处改动锚定一段上游原文，并断言**恰好出现一次**。上游改了相邻行时，`.patch` 会留下半应用的树（可能还能编译），锚点替换则直接报出文件和意图并整体失败。`overlay/` 那部分是纯文件拷贝，不会冲突。

`scripts/adapt-libbox-1.14.5.py` 单独处理 `useProcFS` 覆盖：sing-box 1.14.5 把这个方法从 `PlatformInterface` 删了，而 SFA `ae93152` 还在 override，Kotlin 报 `'useProcFS' overrides nothing`。

---

## 踩过的坑（构建侧）

| 症状 | 原因 | 处理 |
|---|---|---|
| `setup-android@v3` 失败 | 它装已下线的 `tools` 包 | 直接用 `$ANDROID_SDK_ROOT/cmdline-tools/latest/bin/sdkmanager` |
| cronet `unknown relocation (315)` | `with_naive_outbound` 与当前 toolchain 冲突 | 去掉该 tag |
| `checkout@v4` 解析不了裸 SHA | 只解析分支和 tag | 先 checkout `main` 再 `git checkout --force $SFA_REF` |
| release 403 | 默认 token 只读 | `permissions: contents: write` |
| `Timeout waiting to lock journal cache` | 本地 gradle 残留 daemon | 按 PID 杀 java 进程，删 `journal-1.lock` |
| `pkill -f gradle` 把 ssh 会话也杀了 | 匹配到自己的命令行 | 用 `ps -eo pid,comm` 筛 `java` |
| 重装后 `SQLiteCantOpenDatabaseException` | uid 变了 | `chown` 到新 uid + `chcon` 对齐 SELinux 分类 |
| `inspect.py` 遮蔽标准库 | 同名文件在 cwd | `python -P` |
| `sing-box rule-set match` 永远不命中 | 判定写在 **stderr**，退出码恒 0 | 读 stderr，别只看 stdout |

---

## 本地构建

```bash
cd <sfa-checkout>
cp <libbox.aar> <libbox-legacy.aar> app/libs/
export JAVA_HOME=/path/to/jdk17
export ANDROID_SDK_ROOT=/path/to/android-sdk
export ANDROID_NDK_HOME=$ANDROID_SDK_ROOT/ndk/28.0.13004108
./gradlew :app:assembleOtherDebug --no-daemon -x lint
```

产物：`app/build/outputs/apk/other/debug/SFA-1.14.3-arm64-v8a-debug.apk`。

注意 `libbox.aar` 必须是**打了 hysteria v1 补丁**的那份，否则 profile 里的 `"protocol": "wechat-video"` 会报 `json: unknown field "protocol"`。

# Surge 6 模块同步

[安装 Sky 4.89 全量聚合模块](https://raw.githubusercontent.com/HypnosysNyx/surge6-module-sync/main/dist/all-in-one.sgmodule)

从 `sources.json` 拉取公开 QX 重写和 Loon 插件，再用固定版本的 Script-Hub 转为
Surge 6 静态模块。需要 Linux、Python 3.10 或更新版、Node.js 20 或更新版。运行无需
pip、npm、Script-Hub 服务或上一轮缓存。

## 本地运行

```sh
cd ~/Documents/surge6-module-sync
python3 sync_modules.py
python3 build_bundle.py
python3 sync_modules.py --verify
python3 build_bundle.py --verify
```

生成的 `dist/*.sgmodule` 可作为 Surge 本地模块导入，或放到静态 HTTPS 站点后按 URL
安装。源 URL、状态、时间、有效段和 SHA-256 记录在 `dist/manifest.json`。
HTTPS 下载结束后，Node 只读取内存中的源正文，额外 URL 请求会使该项失败。
Linux 安装 Bubblewrap 后，可用以下命令在无网卡出口的网络命名空间内执行转换阶段。

```sh
SURGE_SYNC_ISOLATE_NETWORK=1 python3 sync_modules.py
```

失败的模块保留上一次成功生成的文件，失败原因进入 manifest。默认退出 1，
`--allow-partial` 允许记录失败后退出 0，`--verify` 仍会拒绝不完整的一批。
`--dist` 可以指定临时输出目录，`--sources` 可以选择另一份来源表。
同步使用目录锁和逐文件原子替换。若从来源表停用或删除条目，可先把其旧发布文件移出
`dist/`，使 `--verify` 能确保文件集合与启用清单一致。

`arguments` 保存原模块的参数。需要映射规则策略时，`policy_argument` 指定对应参数名，
编译器检查策略已应用到输出。DNS 防泄露模块的策略值应对应 Surge 主配置里的既有策略组。

## 聚合清单

在 `bundle_sources.json` 用 `enabled` 开关管理来源，原生模块填 HTTPS URL，自建模块填
`dist/` 路径。`arguments` 覆盖上游默认值，`policy_map` 对齐主配置策略，`record_ids` 保留
迁移记录编号。策略名新增时，同步更新 `bundle_policies.json`。列表顺序决定同一匹配规则的优先级。
构建失败时，上次通过验证的总模块仍可用。`dist/bundle-manifest.json` 记录来源、实际跳过的
内容、策略映射、各段行数、脚本 HTTP 状态和模块 SHA-256。TAG 的非标准端口上游临时
不可用时，会使用经过 SHA-256 校验的上次快照，并在清单中标注。

`python3 build_bundle.py --profile "$PROFILE"` 可针对本机主配置复验。脚本在内存里替换
订阅 URL、Wi-Fi 名称并去掉注释，随后验证主配置与叠加结果。Actions 使用含映射策略的
最小配置，每次发布前都向 Surge 官方解析器提交完整叠加结果。

Turrit 统一处理 Telegram 链接。GitHub 镜像、旧彩云死脚本和小红书来源替换见聚合清单。
APP 启动页去广告 ultra+ 的 Script 和 Map Local 留在原入口，其他段并入总包。
Surge 官方校验服务的请求上限为 524,288 字节。

## GitHub Actions

将工程文件放到自有仓库默认分支根目录。Workflow 每日 UTC 09:23 运行，也支持
`Run workflow`。仓库需允许 Actions 写入内容，默认分支规则须允许 Bot 提交。
验证通过后才提交并推送 `dist/`。失败的 manifest 可从运行页下载。
如使用 GitHub Pages，另在仓库中配置从 `dist/` 发布静态内容，或使用公开仓库中
模块文件的 Raw HTTPS 地址。将实际发布后的地址填入 Surge，逐项确认模块可下载。

## Linux cron 与静态 HTTPS

以维护用户将工程放在服务器的应用目录，首次从该目录运行 `./deploy-cron.example.sh`。
例如把下列条目加到该用户的 crontab，按实际安装位置替换路径。cron 使用服务器时区。

```cron
23 9 * * * /opt/surge6-module-sync/deploy-cron.example.sh >> /opt/surge6-module-sync/sync.log 2>&1
```

Caddy/Nginx 的站点根目录指向实际的 `dist/`，配置真实域名和 TLS，仅对外提供
`*.sgmodule` 与需要的 `manifest.json`。日志和工程源码在站点目录外。
如需独立输出目录，可在运行脚本前设置 `SURGE_SYNC_DIST`。首次运行应检查
cron 账号有写权限且 Web 服务可读，然后用 `curl -fS` 获取首个已发布模块并比对 SHA-256。

## 范围与依赖

模块本身是静态文本，仍可能包含原模块的 `script-path` 或 `Map Local` 远程资源。
Surge 实机还需验证 MITM、指定策略、脚本上下文及 App 请求命中。
`--verify` 检查名称、非空、非 HTML、有效段、摘要、文件集合和常见凭据模式。

`vendor/Rewrite-Parser.js` 来自 Script-Hub 提交 `cb3c51468862a4b1bbf3c56911b57f3f5fba7688`，
原样保留，适配器在执行前检查 SHA-256。Script-Hub 以 GPL-3.0 授权，许可证见
`vendor/LICENSE`。发布工程前也应核对各上游模块内容的再分发许可。
[Script-Hub 转换器源码](https://github.com/Script-Hub-Org/Script-Hub/blob/cb3c51468862a4b1bbf3c56911b57f3f5fba7688/Rewrite-Parser.js)

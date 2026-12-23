# 风控采集运行手册

Python 读取 Nginx 完成日志，发布分钟统计和实时 QPS 计数；按 Java 下发的目标调度本地／远程资源采集。字段、数据库保留策略及大屏口径以[系统访问与安全态势跨端契约](../../docs/risk-monitor-v1-contract.md)为准。

## 配置和部署

1. 按[快速启动](../README.md#本地运行)安装 Python 和运行依赖，参考 [.env.example](../.env.example) 或 [JSON 样例](../examples/config.example.json)填写私有文件。`--config` 使用显式文件，文件由程序解析。
2. Redis 的主机、端口、DB 和认证应与 Java 风控实际配置一致。为当前进程填写稳定、唯一的 `COLLECTOR_ID`，与管理端下发的目标归属一致。同一采集器 ID 和同一日志源各部署一个进程。
3. 先启动 Java scheduler，确认 Redis Hash `risk:monitor:targets` 已有 `@initialized` 字段并查看配置同步状态。只有初始化字段时表示当前无启用目标。配置读取失败时，采集器继续使用最近一次有效配置并在心跳上报。
4. 使用 [systemd 单元样例](../deploy/systemd/be-data-risk.service)部署。样例工作目录为 `/data/content/be-data-risk`，配置文件为该目录中私有的 `.env.prod`，输出写入 `/data/logs/be-data-risk/service.log`。部署时创建日志目录，确认实际服务账号可读取 Nginx 文件、私有配置和 SSH 主机公钥文件。修改服务配置后由运维重新加载并重启。

`python -m risk --check-config <配置文件>` 仅验证配置结构，成功输出 `CONFIG_OK`。`--config <配置文件> --once` 读取当前完整日志并执行一轮资源采集，然后退出。

### 查看服务日志

使用样例单元时，执行 `tail -n 50 -F /data/logs/be-data-risk/service.log` 查看最近记录并跟踪新日志。运行事件每行一条 JSON，带北京时间、级别、采集器 ID 和事件码。无需新增配置。

- 首次成功写入 Redis 心跳后记录 `REDIS_CONNECTED`。正常启动还会记录 `CONFIG_SYNCED` 和 `SERVICE_STARTED`。若配置尚未初始化，启动事件的 `configState` 为 `UNAVAILABLE`，本地日志采集仍可运行。已初始化且 `targetCount=0` 表示当前采集器没有启用的资源目标。
- 后续仅在本采集器的目标配置变化时记录 `CONFIG_SYNCED`。同步失败时查看 `CONFIG_UNAVAILABLE` 或 `CONFIG_INVALID`，`STALE` 表示继续使用上次有效配置。即使配置内容未变，重新读到有效配置也会记录 `CONFIG_RECOVERED`。
- 约每 5 分钟输出一条 `COLLECTION_SUMMARY`，空闲时也输出。按检查点完成时间统计本周期处理的请求数 `httpRequests` 和聚合行数 `httpRows`，两者均不代表历史队列的最终入库量。`samples` 区分成功、部分可用和失败，首次采样缺少速率基线时可能为 `PARTIAL`。资源写入失败单列为 `sampleWriteErrors`。
- 同一环节、同一目标的持续故障仅在首次出现或错误码变化时告警。主循环 Redis 心跳写入恢复、资源探测恢复和资源写入恢复分别记录 `REDIS_RECOVERED`、`RESOURCE_PROBE_RECOVERED` 和 `RESOURCE_WRITE_RECOVERED`。摘要中的 `activeErrors` 统计仍未恢复的故障，`suppressed` 为合并的重复日志条数。日志质量告警按来源和错误码每周期最多输出一次，累计数量见 `warnings`。

### Nginx 和地域

- 单日志源配置稳定的 `SOURCE_ID` 和日志绝对路径 `SOURCE_LOG_PATH`。多源用 `SOURCES` 声明各自的 `alias` 和 `path`。日志采集随本机配置启动，资源目标的启停独立生效。参考 [Nginx 日志格式样例](../examples/nginx-risk.conf.example)。
- 只在确认 Nginx RealIP 已按实际代理拓扑规范化 `$remote_addr` 后设置 `DIRECT_PEER_TRUSTED=true`。雷池回源参见 [RealIP 样例](../examples/nginx-waf-realip.conf.example)。未受信的客户端 XFF 不能作为可信来源。
- Java 内部 Geo 接口使用 `/scheduler/api/internal/risk/geo/resolve-batch`，实际服务地址和前缀按部署填写；`GEO_SERVICE_TOKEN` 与 Java 私有令牌一致。未配置服务时仍可读取已有共享 Geo 缓存，无法定位的事件计入 UNKNOWN。
- 统计覆盖 API、PAGE、STATIC 和 OTHER；SSE 完成日志计入 OTHER。内部 Geo 请求照常计数，解析时跳过其地域查询以避免递归。路径移除查询参数并脱敏，交付数据只保留统计需要的字段。详见 [GeoIP 契约](../../docs/geoip-v1-contract.md)。

### 服务器资源

LOCAL 使用本机采样，直接读取资源。REMOTE 使用 Java 下发的 SM4 密文，在采样时按原有 `Sm4Utils` 的 ECB/PKCS5Padding 格式解密。私有 `SM4_KEY` 填写 Java 所用 16 字节 UTF-8 密钥的 Base64 表示。密码认证需安装 `sshpass`，并通过可信渠道核对主机公钥后登记到服务账号的 `~/.ssh/known_hosts`。SSH 严格校验主机公钥，通过文件描述符传递密码，只执行固定的只读命令。旧私有配置中的 `SSH_SERVERS`／`sshServers` 应移除。

资源样本按目标覆盖写入 `risk:monitor:resource:current:{targetId}` 并设置 TTL。缺失字段为 null，按 CPU、内存、磁盘、网络、负载和运行时长分组给出诊断。首次采样及计数器回退时，网络速率等待下一次可比较采样。

资源样本的 `configVersion` 是采集端点的 SHA-256 摘要，使用 UTF-8 编码和小写十六进制。LOCAL 输入为 `LOCAL`，REMOTE 输入为 `REMOTE\n主机原文\n十进制端口`，用两个换行符分隔。名称、凭据和采集周期不参与计算。Java 同时核对目标 ID、采集器 ID 和端点摘要，切换主机后旧样本暂不可用，直到收到新主机的样本。

## 写入和恢复

- 日志读取支持半行、轮转和截断。正常运行按最多 10 秒或 500 条统计记录交付。按事件时间归分钟，QPS 计数随 `risk:checkpoints` 读取位置一起提交；分钟结束且所有日志源到达文件尾、计数已提交时才写入 `ready=1`。有标记且无计数字段表示 0；没有标记表示该分钟尚无可信样本。分钟键在结束后保留 10 分钟。
- 检查点提交后将独立统计记录推入有界队列 `risk:http:pending`，结果不确定时不重投。运行中若 Redis 丢失检查点，则恢复读取位置并跳过待提交批次，受影响的分钟保持不可用，防止重复累计。心跳位于 `risk:heartbeat`。
- 资源不可用时先检查管理端目标是否启用、同步和归属，再查看样本及心跳时间。日志缺少数据时检查日志格式、轮转后权限、心跳和 Redis 连接，再区分 QPS 分钟未就绪与历史队列消费滞后。

## Redis 重建

按[现有环境重建与验收](../../docs/risk-monitor-v1-contract.md#重建与验收)协调 Java 和 Python 停写并核对实例和 DB。预览命令中的地址不含认证信息，实际身份从私有配置读取，两个目标必须一致。

```sh
.venv/bin/python tools/rebuild_redis.py --config /path/to/.env.prod --target 'redis://HOST:6379/2'
```

默认只报告 `risk:*` 与 `geoip:*` 的匹配数量。显式添加 `--execute --writers-stopped` 才删除这两个命名空间，包括检查点。重建后从当前配置指向的可读日志开头重新采集。

## 离线验证

在独立开发虚拟环境安装 `requirements-runtime.txt` 和 `requirements-test.txt` 后运行：

```sh
.venv/bin/python -m unittest discover -s tests
.venv/bin/python -m compileall -q risk tests
.venv/bin/python -m risk --check-file examples/sanitized.jsonl
```

需要生成供 Java 消费端回归的样例时，使用以下脚本。样例输入和 Redis 为合成数据。

```sh
.venv/bin/python scripts/export_fixture.py /tmp/risk-producer.json
.venv/bin/python scripts/export_current_resource.py /tmp/risk-current-resource.json
.venv/bin/python scripts/export_collector_status.py /tmp/risk-collector-status.json
```

构建并验证 wheel 时，包版本以 [pyproject.toml](../pyproject.toml) 为准。风控及 GeoIP schema 随包交付。

```sh
.venv/bin/python -m build --no-isolation --outdir /tmp/risk-dist
.venv/bin/python scripts/verify_package.py /tmp/risk-dist/be_data_risk-0.1.1-py3-none-any.whl
```

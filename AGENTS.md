# 风控采集服务

安装与运行见 [README](README.md)。复用已有权限、状态和配置，只在采集或交付实际需要时检查条件。保留 SSH 主机身份和采集数据完整性校验。

保护已有未提交修改，私有 `.env` 文件与密钥不入库，未经要求不提交或部署。

## 数据与安全边界

- Python 采集本地 Nginx 日志和服务器资源，Spring Boot 下发目标、提供 GeoIP 解析并消费 HTTP 统计。变更 Redis 数据时按实际键核对 `be-data-stock` 的读写逻辑，交接脱敏样例。仅当修改 `risk/assets` 下的 schema 文件时，同步更新对应目录的 `sha256.json`，供 `risk/protocol.py` 的 `verify_assets` 校验。
- 日志处理保留半行、轮转和截断恢复，仅采信已核验的来源 IP。去除查询参数并脱敏路径，日志和测试样例不含凭据或真实访问明细。
- `risk/service.py` 与 `risk/storage.py` 将 QPS 计数和检查点一起提交。未就绪的分钟不能记为零。历史统计单独进入有界队列，交付结果不确定时不重复投递。
- `risk/monitor.py` 按目标归属和启停状态采样，资源仅保留有时效的 Redis 最新值。LOCAL 不读密码。REMOTE 在采样时用私有 SM4 密钥解密，`risk/ssh.py` 严格核验主机公钥，只执行固定只读命令，密码不进入命令行或日志。

## 离线验证

测试环境同时需要 [运行依赖](requirements-runtime.txt) 和 [测试依赖](requirements-test.txt)。在仓库根目录运行 `.venv/bin/python -m unittest discover -s tests`。改动日志解析时再执行 `.venv/bin/python -m risk --check-file examples/sanitized.jsonl`。使用模拟 Redis 和 SSH，跨端样例生成见[运行手册](docs/risk-monitor-python.md)。

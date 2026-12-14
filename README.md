# be-data-risk

采集本地 Nginx 访问日志和本地／远程 Linux 资源。Python 将分钟统计、实时请求计数、资源最新值和采集状态写入 Redis。Spring Boot 下发目标配置、提供 GeoIP 解析并消费 HTTP 统计；Vue 读取管理端接口。

## 本地运行

要求 Python 3.11 及以上。Debian 使用 Python 3.13 时先安装 `python3.13-venv`。

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-runtime.txt
cp -n .env.example .env.dev
```

在私有文件配置 Redis、采集器 ID 和日志源。需要远程采集时继续完成密码密钥和 SSH 主机公钥配置。

```sh
.venv/bin/python -m risk --check-config .env.dev
.venv/bin/python -m risk --check-file examples/sanitized.jsonl
.venv/bin/python -m risk --config .env.dev
```

部署、日志、资源配置和离线测试见[风控采集运行手册](docs/risk-monitor-python.md)。Redis 键、HTTP 统计与页面字段见[项目文档](docs/README.md)。

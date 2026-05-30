# Cloud Security Scanner

一个安全的命令行工具，用于扫描公司多租户云环境下的配置风险。

## 功能特性

- **多云平台支持**: AWS、Azure、GCP、阿里云
- **多租户管理**: 支持扫描多个租户的云环境
- **多线程扫描**: 高效并发执行扫描任务
- **风险等级**: 四级风险评级（critical/high/medium/low）
- **多格式输出**: 终端表格、JSON、CSV
- **灵活过滤**: 按租户、云平台、风险等级过滤
- **安全设计**: 凭证不在日志中明文显示

## 项目结构

```
ao10/
├── cli.py              # 命令行入口
├── auth.py             # 凭证读取模块
├── scanner.py          # 安全扫描模块
├── reporter.py         # 报告生成模块
├── credentials.yaml    # 租户凭证配置
├── requirements.txt    # Python依赖
└── README.md
```

## 安装

```bash
# 安装依赖
pip install -r requirements.txt

# 设置可执行权限
chmod +x cli.py
```

## 快速开始

### 1. 配置凭证

复制示例配置并编辑：

```bash
cp credentials.yaml.example credentials.yaml
vim credentials.yaml
```

支持的凭证配置方式：

- 自定义 YAML 配置文件（推荐）
- AWS: `~/.aws/credentials`
- Azure: `~/.azure/config` 或环境变量
- GCP: `GOOGLE_APPLICATION_CREDENTIALS` 或 `~/.config/gcloud/`
- 阿里云: `~/.aliyun/config.json` 或环境变量

### 2. 查看已配置租户

```bash
./cli.py --list-tenants
./cli.py -f credentials.yaml --list-tenants
```

### 3. 执行扫描

```bash
# 扫描所有租户，显示中等及以上风险
./cli.py --tenant all --level medium

# 扫描指定租户，高风险以上，JSON输出
./cli.py --tenant acme-aws-prod,acme-azure --level high --output json

# 仅扫描AWS，输出到文件
./cli.py --cloud aws --output json --outfile report.json

# CSV格式导出
./cli.py --output csv --outfile findings.csv

# 更多线程加速扫描
./cli.py --threads 10
```

## 命令行参数

| 参数 | 简写 | 说明 | 默认值 |
|------|------|------|--------|
| `--tenant` | `-t` | 租户名称，逗号分隔，all表示全部 | all |
| `--level` | `-l` | 最低风险等级: low/medium/high/critical | medium |
| `--cloud` | `-c` | 云平台: aws,azure,gcp,aliyun | 全部 |
| `--output` | `-o` | 输出格式: table/json/csv | table |
| `--config` | `-f` | 凭证配置文件路径 | 自动搜索 |
| `--threads` | `-n` | 并发线程数 | 5 |
| `--outfile` | `-O` | 输出文件路径 | 标准输出 |
| `--verbose` | `-v` | 详细日志 | 关闭 |
| `--list-tenants` | | 列出配置的租户 | 关闭 |

### 紧急冻结参数（主动防御）

| 参数 | 简写 | 说明 | 默认值 |
|------|------|------|--------|
| `--freeze` | | 启用紧急冻结模式 | 关闭 |
| `--freeze-level` | | 冻结风险阈值: high/critical | critical |
| `--freeze-action` | | 冻结动作: disable_key/deny_policy/read_only | disable_key |
| `--freeze-target` | | 指定冻结目标 tenant:type:name | 全部 |
| `--dry-run` | | 演练模式，不实际修改 | 关闭 |
| `--yes` | | 自动确认，跳过交互提示 | 关闭 |
| `--freeze-reason` | | 冻结原因（审计用） | 紧急安全响应 |
| `--audit-log` | | 审计日志路径 | freeze_audit.log |

## 冻结动作说明

| 动作 | 说明 | 适用资源 |
|------|------|----------|
| `disable_key` | 禁用用户的所有活跃访问密钥 | IAM 用户、访问密钥 |
| `deny_policy` | 附加 Deny-All 策略，阻止所有操作 | IAM 用户、角色 |
| `read_only` | 附加只读策略，允许查看禁止修改 | IAM 用户、角色 |

## 扫描规则

### AWS 扫描项
- IAM 用户策略检查（管理员策略、通配符权限）
- IAM 角色策略分析
- IAM 用户组权限检查
- 访问密钥生命周期检查

### Azure 扫描项
- 服务主体角色检查
- 订阅所有者角色分配
- 全局管理员权限检测

### GCP 扫描项
- 服务账号权限检查
- Project Owner/Editor 角色检测
- 组织管理员权限

### 阿里云扫描项
- RAM 用户策略检查
- RAM 角色权限分析
- 管理员策略检测

## 风险等级说明

| 等级 | 颜色 | 说明 |
|------|------|------|
| CRITICAL | 红色 | 严重风险，需立即处理 |
| HIGH | 黄色 | 高风险，尽快修复 |
| MEDIUM | 黄色 | 中等风险，计划修复 |
| LOW | 绿色 | 低风险，关注即可 |

## 安全注意事项

1. **凭证安全**:
   - 不要将 credentials.yaml 提交到版本控制
   - 设置文件权限: `chmod 600 credentials.yaml`
   - 考虑使用密钥管理服务（KMS）加密

2. **最小权限原则**:
   - 扫描使用的凭证应仅具有只读权限
   - 不要使用管理员凭证进行扫描

3. **审计日志**:
   - 所有扫描操作应被记录和审计
   - 定期审查扫描活动

4. **冻结操作安全**:
   - 始终先用 `--dry-run` 预览将要执行的操作
   - 默认需要输入确认码（`FREEZE-N`）防止误操作
   - 冻结操作会写入审计日志，便于追溯
   - 建议先冻结，再排查问题，最后手动解封
   - 如需自动化调用，使用 `--yes` 参数前请确保筛选逻辑正确

## 使用示例

### 示例1: 快速扫描所有租户

```bash
$ ./cli.py -f credentials.yaml --level high
```

### 示例2: JSON输出到文件

```bash
$ ./cli.py -f credentials.yaml --tenant all --level critical --output json -O critical.json
```

### 示例3: 详细模式调试

```bash
$ ./cli.py -f credentials.yaml --tenant acme-aws-prod -v
```

## 常见问题

**Q: 如何添加新的云平台支持?**
A: 在 scanner.py 中继承 BaseCloudScanner 类，实现 scan() 方法。

**Q: 如何自定义扫描规则?**
A: 在各平台 Scanner 类中添加新的检测方法即可。

**Q: 可以集成到 CI/CD 流水线吗?**
A: 可以，使用 JSON/CSV 输出，配合 `--outfile` 参数。

## License

MIT

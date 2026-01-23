# PADD Web Server 开发文档集

欢迎使用PADD Web Server完整开发文档！本文档集旨在帮助您深入理解项目架构、学习核心技术、进行二次开发和扩展。

## 📚 文档导航

### 总览文档

| 文档 | 描述 | 适用场景 |
|------|------|----------|
| [00-项目总览](./00-项目总览.md) | 项目基本信息、功能特性、快速开始 | 初次接触项目 |
| [01-核心架构解析](./01-核心架构解析.md) | 架构图、设计模式、数据流分析 | 理解系统设计 |
| [02-技术栈分析](./02-技术栈分析.md) | 技术选型、依赖分析、环境要求 | 技术选型决策 |
| [03-配置与部署指南](./03-配置与部署指南.md) | 开发环境、生产部署、容器化 | 部署运维 |
| [04-二次开发指南](./04-二次开发指南.md) | 开发准备、修改策略、代码示例 | 功能扩展 |
| [05-常见问题与扩展思路](./05-常见问题与扩展思路.md) | 问题排查、性能优化、扩展方案 | 问题解决 |
| [HTTP_API文档](./HTTP_API文档.md) | 完整的HTTP接口规范、请求响应格式 | API集成调用 |

### 组件文档

| 组件 | 文档 | 核心功能 |
|------|------|----------|
| HTTP服务器 | [组件1-HTTP服务器](./组件文档/组件1-HTTP服务器.md) | RESTful API、请求处理、JSON序列化 |
| PADD协议 | [组件2-PADD协议实现](./组件文档/组件2-PADD协议实现.md) | 密钥生成、文件签名、证明生成与验证 |
| Merkle树 | [组件3-Merkle树实现](./组件文档/组件3-Merkle树实现.md) | 数据完整性证明、批量验证 |
| SecureUSB | [组件4-SecureUSB密钥存储](./组件文档/组件4-SecureUSB密钥存储.md) | 安全密钥存储抽象 |

## 🚀 快速开始

### 1. 项目概览

如果您是第一次接触PADD Web Server，建议按以下顺序阅读：

```
00-项目总览.md (5分钟)
    ↓
01-核心架构解析.md (15分钟)
    ↓
选择感兴趣的组件文档深入阅读
```

### 2. 环境搭建

快速搭建开发环境：

```bash
# 安装依赖
sudo apt-get install -y build-essential cmake libpbc-dev libgmp-dev libssl-dev nlohmann-json3-dev

# 编译项目
mkdir build && cd build
cmake -DCMAKE_BUILD_TYPE=Debug ..
make -j4

# 运行服务器
./bin/crypto_httpd
```

详细步骤参见 [03-配置与部署指南](./03-配置与部署指南.md)


- 表格化配置说明

## 🛠️ 主要技术栈

| 类别 | 技术 | 版本 |
|------|------|------|
| 语言 | C++ | 17 |
| 构建系统 | CMake | 3.10+ |
| 密码学库 | PBC | 0.5.14+ |
| HTTP库 | CPP-HTTPLIB | latest |
| JSON库 | nlohmann/json | 3.9.0+ |
| 哈希算法 | OpenSSL | 1.1.1+ |

## 🔑 核心功能

### 密码学原语

- ✅ **BLS签名**: Boneh-Lynn-Shacham签名方案
- ✅ **VRF**: 可验证随机函数
- ✅ **Merkle树**: 高效完整性验证
- ✅ **配对密码学**: 基于PBC库

### API端点

| 端点 | 功能 | 优先级 |
|------|------|--------|
| `/api/v1/keygen` | 生成BLS密钥对 | 高 |
| `/api/v1/vrfkeygen` | 生成VRF密钥对 | 中 |
| `/api/v1/file/siggen` | 文件签名 | 高 |
| `/api/v1/file/genproof` | 生成证明 | 高 |
| `/api/v1/file/verify` | 验证证明 | 高 |
| `/api/v1/vrfchalgen` | VRF挑战生成 | 中 |
| `/api/v1/vrfverify` | 验证VRF证明 | 中 |

## 🎓 学习资源

### 内部资源

- 项目README.md: [项目根目录/README.md](../README.md)
- 源代码: [src/](../src/)
- 头文件: [include/](../include/)

### 外部资源

- **PBC Library**: https://crypto.stanford.edu/pbc/
- **BLS签名**: Boneh-Lynn-Shacham (2003)
- **VRF标准**: IETF RFC 9381
- **Merkle树**: Merkle (1987)
- **CPP-HTTPLIB**: https://github.com/yhirose/cpp-httplib

## 🤝 贡献指南

欢迎贡献代码和文档！

### 代码贡献

1. Fork项目
2. 创建特性分支: `git checkout -b feature/your-feature`
3. 提交代码: `git commit -m "Add: your feature"`
4. 推送分支: `git push origin feature/your-feature`
5. 创建Pull Request

### 文档贡献

1. 发现文档错误或需要补充的内容
2. 编辑对应的markdown文件
3. 提交PR

详细指南参见 [04-二次开发指南](./04-二次开发指南.md)

## 📧 联系方式

- **问题反馈**: 提交GitHub Issue
- **功能建议**: 提交GitHub Issue或PR
- **技术讨论**: 参考社区资源

## 📄 许可证

MIT License - 详见 [LICENSE](../LICENSE) 文件

---

**文档版本**: 1.0
**最后更新**: 2025-01-15
**维护者**: PADD Team

## 🔍 快速查找

### 按场景查找

| 我想... | 参考文档 |
|---------|---------|
| 了解项目是什么 | [00-项目总览](./00-项目总览.md) |
| 理解系统架构 | [01-核心架构解析](./01-核心架构解析.md) |
| 搭建开发环境 | [03-配置与部署指南](./03-配置与部署指南.md) |
| 添加新功能 | [04-二次开发指南](./04-二次开发指南.md) |
| 解决bug | [05-常见问题与扩展思路](./05-常见问题与扩展思路.md) |
| 调用HTTP接口 | [HTTP_API文档](./HTTP_API文档.md) |
| 修改HTTP API | [组件1-HTTP服务器](./组件文档/组件1-HTTP服务器.md) |
| 理解PADD协议 | [组件2-PADD协议实现](./组件文档/组件2-PADD协议实现.md) |
| 修改Merkle树 | [组件3-Merkle树实现](./组件文档/组件3-Merkle树实现.md) |
| 更换密钥存储 | [组件4-SecureUSB密钥存储](./组件文档/组件4-SecureUSB密钥存储.md) |


**祝您使用愉快！** 🚀

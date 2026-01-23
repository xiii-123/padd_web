# PADD Web服务 HTTP API 文档

## 文档概述

本文档详细描述了PADD（Proof of Allocable Data Deduplication）Web服务的所有HTTP接口。该服务提供基于配对密码学的数据完整性证明和可验证去重功能。

**服务地址**: `http://<host>:8080`

**数据格式**: 所有接口使用 `application/json` 格式进行数据交换

**编码方式**: 二进制数据使用 Base64 编码传输

---

## 目录

1. [密钥管理接口](#1-密钥管理接口)
2. [文件操作接口](#2-文件操作接口)
3. [VRF操作接口](#3-vrf操作接口)
4. [错误码说明](#错误码说明)
5. [数据结构说明](#数据结构说明)

---

## 1. 密钥管理接口

### 1.1 生成BLS密钥对

生成用于PADD签名的BLS密钥对，私钥安全存储在SecureUSB中。

**接口地址**: `POST /api/v1/keygen`

**请求头**:
```
Content-Type: application/json
```

**请求体**:
```json
{
}
```

**响应体**:
```json
{
  "key_id": "Z3x2fXx8c3BrfHx8Zz4="
}
```

**字段说明**:

| 字段 | 类型 | 说明 |
|------|------|------|
| key_id | string | Base64编码的密钥标识符，包含公钥信息(g\|\|v\|\|spk) |

**示例**:

```bash
curl -X POST http://localhost:8080/api/v1/keygen \
  -H "Content-Type: application/json" \
  -d '{}'
```

**响应示例**:
```json
{
  "key_id": "gAAAABzLjY4MjczMjY4NjczNjg2MTY4NjU2MTY4NjczNjg2MzY4NjQ2MTY4NjU2MTY4NmMyNjU2ODYzNjg2MzY4NjQ2MTY4NjU2MTY4AAAAbAAAACzLjY4MjczMjY4NjczNjg2MTY4NjU2MTY4NjczNjg2MzY4NjQ2MTY4NjU2MTY4NmMyNjU2ODYzNjg2MzY4NjQ2MTY4NjU2MTY4AAA="
}
```

---

### 1.2 生成VRF密钥对

生成用于可验证随机函数的VRF密钥对。

**接口地址**: `POST /api/v1/vrfkeygen`

**请求头**:
```
Content-Type: application/json
```

**请求体**:
```json
{
}
```

**响应体**:
```json
{
  "key_id": "Z3xwa2EAAAAA"
}
```

**字段说明**:

| 字段 | 类型 | 说明 |
|------|------|------|
| key_id | string | Base64编码的VRF密钥标识符，包含公钥信息(g\|\|pk) |

**示例**:

```bash
curl -X POST http://localhost:8080/api/v1/vrfkeygen \
  -H "Content-Type: application/json" \
  -d '{}'
```

---

## 2. 文件操作接口

### 2.1 文件签名

对指定文件进行PADD签名，生成完整性证明的签名数据。

**接口地址**: `POST /api/v1/file/siggen`

**请求头**:
```
Content-Type: application/json
```

**请求体**:
```json
{
  "key_id": "base64_encoded_key_id",
  "file_name": "/path/to/file",
  "shard_size": 512
}
```

**字段说明**:

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| key_id | string | 是 | Base64编码的BLS密钥标识符 |
| file_name | string | 是 | 待签名的文件绝对路径 |
| shard_size | int | 否 | 分片大小（字节），默认512 |

**响应体**:
```json
{
  "signature": {
    "t": "1698765432",
    "mht_sig": "YWJjZGVmZ2hpams="
  },
  "phi": "cGhpX3ZhbHVl",
  "file_hash": "a1b2c3d4e5f6g7h8i9j0"
}
```

**字段说明**:

| 字段 | 类型 | 说明 |
|------|------|------|
| signature.t | string | 时间戳值 |
| signature.mht_sig | string | Base64编码的MHT签名 |
| phi | string | Base64编码的φ值（随机数） |
| file_hash | string | Merkle树根哈希（用于文件完整性验证） |

**示例**:

```bash
curl -X POST http://localhost:8080/api/v1/file/siggen \
  -H "Content-Type: application/json" \
  -d '{
    "key_id": "Z3x2fXx8c3BrfHx8Zz4=",
    "file_name": "/data/documents/file.pdf",
    "shard_size": 512
  }'
```

**注意事项**:
- 文件必须存在于服务器上，且进程有读取权限
- 大文件会自动分片处理
- 私钥从SecureUSB中读取，无需传输

---

### 2.2 生成证明

为已签名文件生成PADD证明，用于验证数据完整性。

**接口地址**: `POST /api/v1/file/genproof`

**请求头**:
```
Content-Type: application/json
```

**请求体**:
```json
{
  "key_id": "base64_encoded_key_id",
  "file_name": "/path/to/file",
  "t": "1698765432",
  "chal": "base64_challenge",
  "mht_sig": "base64_mht_signature",
  "shard_size": 512
}
```

**字段说明**:

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| key_id | string | 是 | Base64编码的BLS密钥标识符 |
| file_name | string | 是 | 文件绝对路径 |
| t | string | 是 | 签名时生成的时间戳 |
| chal | string | 是 | Base64编码的挑战（索引-元素对序列化） |
| mht_sig | string | 是 | Base64编码的MHT签名 |
| shard_size | int | 否 | 分片大小，需与签名时一致，默认512 |

**响应体**:
```json
{
  "proof": "eyJtdSI6ICJtdV92YWx1ZSIsICJzaWdtYSI6ICJzaWdtYV92YWx1ZSJ9"
}
```

**字段说明**:

| 字段 | 类型 | 说明 |
|------|------|------|
| proof | string | Base64编码的PADD证明对象（包含μ、σ、Merkle证明等） |

**示例**:

```bash
curl -X POST http://localhost:8080/api/v1/file/genproof \
  -H "Content-Type: application/json" \
  -d '{
    "key_id": "Z3x2fXx8c3BrfHx8Zz4=",
    "file_name": "/data/documents/file.pdf",
    "t": "1698765432",
    "chal": "eyJjaGFsIjogW3swLCAiZWxlbWVudDAifSwgezEwLCAiZWxlbWVudDEwIn1dfQ==",
    "mht_sig": "YWJjZGVmZ2hpams=",
    "shard_size": 512
  }'
```

**注意事项**:
- 挑战（chal）通常由VRF接口生成
- 证明生成需要读取原始文件
- 挑战中的索引必须在文件分片范围内

---

### 2.3 验证证明

验证PADD证明的有效性，确认数据完整性。

**接口地址**: `POST /api/v1/file/verify`

**请求头**:
```
Content-Type: application/json
```

**请求体**:
```json
{
  "key_id": "base64_encoded_key_id",
  "t": "1698765432",
  "chal": "base64_challenge",
  "proof": "base64_proof"
}
```

**字段说明**:

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| key_id | string | 是 | Base64编码的BLS密钥标识符（包含公钥） |
| t | string | 是 | 签名时的时间戳 |
| chal | string | 是 | Base64编码的挑战 |
| proof | string | 是 | Base64编码的证明 |

**响应体**:
```json
{
  "result": 1
}
```

**字段说明**:

| 字段 | 类型 | 说明 |
|------|------|------|
| result | int | 验证结果：1=成功，0=失败 |

**示例**:

```bash
curl -X POST http://localhost:8080/api/v1/file/verify \
  -H "Content-Type: application/json" \
  -d '{
    "key_id": "Z3x2fXx8c3BrfHx8Zz4=",
    "t": "1698765432",
    "chal": "eyJjaGFsIjogW3swLCAiZWxlbWVudDAifSwgezEwLCAiZWxlbWVudDEwIn1dfQ==",
    "proof": "eyJtdSI6ICJtdV92YWx1ZSIsICJzaWdtYSI6ICJzaWdtYV92YWx1ZSJ9"
  }'
```

**验证逻辑**:
1. 验证配对方程 `e(σ, g) ?= e(∏H(chal[i].second)^chal[i].first, v) * e(μ, spk)`
2. 验证Merkle证明路径
3. 验证签名时效性

---

## 3. VRF操作接口

### 3.1 VRF生成挑战

使用可验证随机函数（VRF）生成随机挑战。

**接口地址**: `POST /api/v1/vrfchalgen`

**请求头**:
```
Content-Type: application/json
```

**请求体**:
```json
{
  "vrfseed": "random_seed_12345",
  "key_id": "base64_vrf_key_id",
  "n": 1000,
  "m": 10
}
```

**字段说明**:

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| vrfseed | string | 是 | VRF随机种子字符串 |
| key_id | string | 是 | Base64编码的VRF密钥标识符 |
| n | int | 是 | 索引上限范围[0, n-1] |
| m | int | 是 | 生成的挑战数量 |

**响应体**:
```json
{
  "y": "YWJjZGVmZ2hpams=",
  "pi": "cHJvb2ZfdmFsdWU=",
  "chal": "Y2hhbGxlbmdlX2RhdGE="
}
```

**字段说明**:

| 字段 | 类型 | 说明 |
|------|------|------|
| y | string | Base64编码的VRF输出（哈希值） |
| pi | string | Base64编码的VRF证明 |
| chal | string | Base64编码的挑战数据（m个索引-元素对） |

**VRF特性**:
- **确定性**: 相同的seed和key_id产生相同的输出
- **不可预测性**: 不知道私钥无法预测输出
- **可验证性**: 证明π可以被公开验证

**示例**:

```bash
curl -X POST http://localhost:8080/api/v1/vrfchalgen \
  -H "Content-Type: application/json" \
  -d '{
    "vrfseed": "audit_session_20240116",
    "key_id": "Z3xwa2EAAAAA",
    "n": 1000,
    "m": 10
  }'
```

**使用场景**:
- 审计挑战生成（随机选择待验证分片）
- 抽样验证（从N个项目中随机选择M个）
- 公平随机数生成（可验证的随机性）

---

### 3.2 VRF验证证明

验证VRF证明的有效性。

**接口地址**: `POST /api/v1/vrfverify`

**请求头**:
```
Content-Type: application/json
```

**请求体**:
```json
{
  "vrfseed": "random_seed_12345",
  "y": "base64_vrf_output",
  "pi": "base64_vrf_proof",
  "key_id": "base64_vrf_key_id"
}
```

**字段说明**:

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| vrfseed | string | 是 | VRF随机种子（与生成时相同） |
| y | string | 是 | Base64编码的VRF输出 |
| pi | string | 是 | Base64编码的VRF证明 |
| key_id | string | 是 | Base64编码的VRF密钥标识符（包含公钥） |

**响应体**:
```json
{
  "result": 1
}
```

**字段说明**:

| 字段 | 类型 | 说明 |
|------|------|------|
| result | int | 验证结果：1=成功，0=失败 |

**示例**:

```bash
curl -X POST http://localhost:8080/api/v1/vrfverify \
  -H "Content-Type: application/json" \
  -d '{
    "vrfseed": "audit_session_20240116",
    "y": "YWJjZGVmZ2hpams=",
    "pi": "cHJvb2ZfdmFsdWU=",
    "key_id": "Z3xwa2EAAAAA"
  }'
```

**验证逻辑**:
- 验证证明π的正确性
- 验证输出y与seed的对应关系
- 使用公钥进行验证，无需私钥

---

## 错误码说明

### HTTP状态码

| 状态码 | 说明 |
|--------|------|
| 200 | 请求成功 |
| 400 | 请求参数错误 |
| 404 | 接口不存在 |
| 500 | 服务器内部错误 |

### 错误响应格式

```json
{
  "error": "error message"
}
```

### 常见错误信息

| 错误信息 | 原因 | 解决方案 |
|----------|------|----------|
| "Invalid JSON format" | 请求体不是有效的JSON | 检查JSON格式 |
| "Missing required field: xxx" | 缺少必填字段 | 补充必填字段 |
| "Invalid key_id format" | key_id格式错误 | 使用正确的keygen接口生成 |
| "File not found: xxx" | 文件不存在 | 检查文件路径 |
| "Invalid challenge format" | 挑战格式错误 | 检查chal是否为有效的Base64编码 |
| "Verification failed" | 证明验证失败 | 检查proof、chal、key_id是否匹配 |
| "SecureUSB not available" | 安全密钥存储不可用 | 检查SecureUSB设备连接 |

---

## 数据结构说明

### key_id结构

**BLS key_id**: `g || v || spk`

```
g:      [element_length] bytes  (生成元)
v:      [element_length] bytes  (公钥v部分)
spk:    [element_length] bytes  (公钥spk部分)
```

**VRF key_id**: `g || pk`

```
g:      [element_length] bytes  (生成元)
pk:     [element_length] bytes  (公钥)
```

### challenge结构

挑战是索引-元素对的序列化数组：

```json
[
  {"index": 0, "element": "element_data_0"},
  {"index": 10, "element": "element_data_10"},
  {"index": 23, "element": "element_data_23"},
  ...
]
```

序列化后进行Base64编码。

### Proof结构

证明对象包含以下字段：

```cpp
class Proof {
    element_t mu;                    // μ值（GT元素）
    element_t sigma;                 // σ值（G1元素）
    merkle_proofs;                   // Merkle证明路径
    required_elements;               // 挑战对应的元素
    indices;                         // 元素索引
    sig_mht;                         // MHT签名
    root_hash;                       // Merkle树根哈希
};
```

Base64编码的proof包含以上所有信息。

---

## 完整使用流程示例

### 场景：文件去重存储验证

```bash
# 1. 生成BLS密钥对
curl -X POST http://localhost:8080/api/v1/keygen \
  -H "Content-Type: application/json" \
  -d '{}'

# 响应: {"key_id": "Z3x2fXx8c3BrfHx8Zz4="}

# 2. 对文件签名
curl -X POST http://localhost:8080/api/v1/file/siggen \
  -H "Content-Type: application/json" \
  -d '{
    "key_id": "Z3x2fXx8c3BrfHx8Zz4=",
    "file_name": "/data/storage/file1.dat",
    "shard_size": 512
  }'

# 响应: {"signature": {"t": "1698765432", "mht_sig": "..."}, "phi": "...", "file_hash": "..."}

# 3. 生成VRF挑战
curl -X POST http://localhost:8080/api/v1/vrfchalgen \
  -H "Content-Type: application/json" \
  -d '{
    "vrfseed": "audit_20240116",
    "key_id": "Z3xwa2EAAAAA",
    "n": 1000,
    "m": 10
  }'

# 响应: {"y": "...", "pi": "...", "chal": "..."}

# 4. 生成PADD证明
curl -X POST http://localhost:8080/api/v1/file/genproof \
  -H "Content-Type: application/json" \
  -d '{
    "key_id": "Z3x2fXx8c3BrfHx8Zz4=",
    "file_name": "/data/storage/file1.dat",
    "t": "1698765432",
    "chal": "Y2hhbGxlbmdlX2RhdGE=",
    "mht_sig": "YWJjZGVmZ2hpams="
  }'

# 响应: {"proof": "..."}

# 5. 验证证明
curl -X POST http://localhost:8080/api/v1/file/verify \
  -H "Content-Type: application/json" \
  -d '{
    "key_id": "Z3x2fXx8c3BrfHx8Zz4=",
    "t": "1698765432",
    "chal": "Y2hhbGxlbmdlX2RhdGE=",
    "proof": "..."
  }'

# 响应: {"result": 1}
```

---

## 性能参数

| 参数 | 默认值 | 说明 |
|------|--------|------|
| 分片大小 | 512字节 | 影响Merkle树深度和证明大小 |
| 挑战数量 | 可配置 | m越大验证越准确但性能越低 |
| 线程数 | 硬件并发数 | HTTP服务器线程池大小 |
| 配对参数 | Type A | PBC库配对类型 |

---

## 安全建议

1. **密钥管理**:
   - 私钥通过SecureUSB安全存储，永不离开设备
   - 定期轮换密钥对
   - 不同的应用场景使用不同的密钥

2. **传输安全**:
   - 生产环境建议使用HTTPS
   - 验证请求来源的合法性
   - 实施速率限制防止DDoS攻击

3. **存储安全**:
   - 妥善保管key_id，虽然包含公钥但泄露可能帮助攻击者
   - 定期审计访问日志
   - 实施最小权限原则

4. **算法参数**:
   - 根据安全需求调整挑战数量m
   - 定期更新密码学参数
   - 关注密码学库的安全公告

---

## 附录

### A. 配对密码学基础

PADD基于双线性配对实现：

- **G1, G2**: 椭圆曲线的点群
- **GT**: 目标群（有限域的乘法群）
- **e**: 双线性配对 e: G1 × G2 → GT

**配对性质**:
- 双线性: e(aP, bQ) = e(P, Q)^(ab)
- 非退化: e(P, P) ≠ 1
- 可计算: 存在高效算法计算配对

### B. Merkle哈希树

用于高效证明数据完整性：

```
        Root
       /    \
     H1      H2
    /  \    /  \
   H3  H4  H5  H6
  /\   /\  /\   /\
 D0 D1 D2 D3 D4 D5 D6 D7
```

每个叶子节点是数据块的哈希，内部节点是子节点哈希的哈希。

### C. VRF算法

基于ECVRF的不可预测随机数生成：

1. **密钥生成**: 生成私钥sk和公钥pk
2. **评估**: VRF_eval(sk, seed) → (y, π)
3. **验证**: VRF_verify(pk, seed, y, π) → true/false

---

## 更新日志

| 版本 | 日期 | 说明 |
|------|------|------|
| 1.0.0 | 2024-01-16 | 初始版本 |

---

## 技术支持

如有问题或建议，请联系开发团队或提交Issue。

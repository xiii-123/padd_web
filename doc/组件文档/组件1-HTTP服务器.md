# HTTP服务器组件 (HTTP Server)

## 组件概述

- **位置**: `src/main.cc` (974行)
- **职责**: 提供RESTful API接口，处理HTTP请求和响应，协调各密码学模块
- **依赖**:
  - CPP-HTTPLIB (HTTP库)
  - nlohmann/json (JSON处理)
  - crypto_core (PADD协议实现)
  - secure_usb (密钥存储)
- **被依赖**: 客户端应用

## 接口定义

### 输入接口

#### 1. POST /api/v1/keygen

**功能**: 生成BLS密钥对

**请求格式**:
```http
POST /api/v1/keygen
Content-Type: application/json

{}
```

**请求参数**: 空

#### 2. POST /api/v1/vrfkeygen

**功能**: 生成VRF密钥对

**请求格式**:
```http
POST /api/v1/vrfkeygen
Content-Type: application/json

{}
```

#### 3. POST /api/v1/file/siggen

**功能**: 对文件进行签名

**请求格式**:
```http
POST /api/v1/file/siggen
Content-Type: application/json

{
  "key_id": "base64_encoded_key_id",
  "file_name": "/path/to/file",
  "shard_size": 512
}
```

**请求参数**:
| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| key_id | string | 是 | Base64编码的密钥ID |
| file_name | string | 是 | 文件绝对路径 |
| shard_size | int | 否 | 分片大小，默认512 |

#### 4. POST /api/v1/file/genproof

**功能**: 生成PADD证明

**请求格式**:
```http
POST /api/v1/file/genproof
Content-Type: application/json

{
  "key_id": "base64_encoded_key_id",
  "file_name": "/path/to/file",
  "t": "t_value_string",
  "chal": "base64_challenge",
  "mht_sig": "base64_mht_sig",
  "shard_size": 512
}
```

**请求参数**:
| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| key_id | string | 是 | Base64编码的密钥ID |
| file_name | string | 是 | 文件绝对路径 |
| t | string | 是 | t值（从签名阶段获取） |
| chal | string | 是 | Base64编码的挑战 |
| mht_sig | string | 是 | Base64编码的MHT签名 |
| shard_size | int | 否 | 分片大小，默认512 |

#### 5. POST /api/v1/file/verify

**功能**: 验证PADD证明

**请求格式**:
```http
POST /api/v1/file/verify
Content-Type: application/json

{
  "key_id": "base64_encoded_key_id",
  "t": "t_value_string",
  "chal": "base64_challenge",
  "proof": "base64_proof"
}
```

#### 6. POST /api/v1/vrfchalgen

**功能**: 使用VRF生成挑战

**请求格式**:
```http
POST /api/v1/vrfchalgen
Content-Type: application/json

{
  "vrfseed": "random_seed_string",
  "key_id": "base64_encoded_key_id",
  "n": 1000,
  "m": 10
}
```

**请求参数**:
| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| vrfseed | string | 是 | VRF种子字符串 |
| key_id | string | 是 | Base64编码的VRF密钥ID |
| n | int | 是 | 索引范围[0, n-1] |
| m | int | 是 | 挑战数量 |

#### 7. POST /api/v1/vrfverify

**功能**: 验证VRF证明

**请求格式**:
```http
POST /api/v1/vrfverify
Content-Type: application/json

{
  "vrfseed": "random_seed_string",
  "y": "base64_vrf_output",
  "pi": "base64_vrf_proof",
  "key_id": "base64_encoded_key_id"
}
```

### 输出接口

所有接口统一返回JSON格式：

**成功响应**:
```json
{
  "key_id": "base64_key_id",
  "public_key": "base64_public_key"
}
```

**错误响应**:
```json
{
  "error": "Error message"
}
```

**HTTP状态码**:
- 200: 成功
- 400: 请求格式错误
- 404: 资源未找到（密钥不存在）
- 500: 服务器内部错误

## 核心实现

### 关键类/函数

#### 1. main() 函数

**位置**: `src/main.cc:55-973`

**功能**: HTTP服务器主入口

**流程**:
```cpp
int main() {
    // 1. 初始化PBC pairing
    pairing_init_set_buf(PAIRING, TYPEA_PARAMS, sizeof(TYPEA_PARAMS));

    // 2. 初始化secure_usb
    if (!SecureUSB::init()) {
        std::cerr << "secure_usb init failed\n";
        return 1;
    }

    // 3. 创建HTTP服务器
    Server svr;

    // 4. 注册API端点
    svr.Post("/api/v1/keygen", ...);
    svr.Post("/api/v1/file/siggen", ...);
    // ... 其他端点

    // 5. 启动服务器
    std::cout << "HTTP server listening on 0.0.0.0:8080\n";
    svr.listen("0.0.0.0", 8080);

    // 6. 清理资源
    SecureUSB::close();
    return 0;
}
```

**关键参数**:
- `PAIRING`: PBC配对全局变量
- `TYPEA_PARAMS`: Type A配对参数
- 监听地址: `0.0.0.0:8080`

#### 2. json_error() 辅助函数

**位置**: `src/main.cc:45-49`

**功能**: 返回JSON格式的错误响应

**签名**:
```cpp
static void json_error(Response& res, int status, const std::string& msg)
```

**参数**:
- `res`: HTTP响应对象
- `status`: HTTP状态码
- `msg`: 错误消息

**实现**:
```cpp
static void json_error(Response& res, int status, const std::string& msg) {
    res.status = status;
    res.set_header("Content-Type", "application/json");
    res.body = R"({"error": ")" + msg + R"("})";
}
```

#### 3. /api/v1/keygen 端点处理器

**位置**: `src/main.cc:80-136`

**功能**: 生成BLS密钥对并存储私钥

**核心逻辑**:
```cpp
svr.Post("/api/v1/keygen", [](const Request& req, Response& res) {
    bls_pkc* pkc = nullptr;

    try {
        // 1. 生成BLS密钥对
        pkc = key_gen();
        if (!pkc) {
            json_error(res, 500, "key_gen failed");
            return;
        }

        // 2. 序列化私钥，存入secure_usb
        auto sk_buf = bls_sk_serialize(pkc->sk);
        auto pk_buf = bls_keyid_serialize(pkc->pk, pkc->g);
        std::string key_id = base64_encode(std::string(
            reinterpret_cast<const char*>(pk_buf.data()), pk_buf.size()
        ));

        // 转换std::byte -> uint8_t
        SecureUSB::ByteArray sk_bytes;
        sk_bytes.reserve(sk_buf.size());
        for (auto b : sk_buf) {
            sk_bytes.push_back(static_cast<uint8_t>(b));
        }

        // 存储私钥
        if (!SecureUSB::put(key_id, sk_bytes)) {
            free_pkc(pkc);
            json_error(res, 500, "secure_usb_put failed");
            return;
        }

        // 3. 序列化g
        u_char* g_buf = (u_char*)malloc(element_length_in_bytes(pkc->g));
        int g_len = element_to_bytes(g_buf, pkc->g);
        std::string g_base64 = base64_encode(std::string(
            reinterpret_cast<char*>(g_buf), g_len
        ));
        free(g_buf);

        // 4. 释放密钥
        free_pkc(pkc);

        // 5. 返回key_id
        res.set_header("Content-Type", "application/json");
        res.body = "{\"key_id\":\"" + key_id + "\"}";

    } catch (const std::exception& e) {
        if (pkc) free_pkc(pkc);
        json_error(res, 500, std::string("internal error: ") + e.what());
    }
});
```

**关键步骤**:
1. 调用`key_gen()`生成密钥对
2. 序列化私钥和公钥
3. 使用公钥的Base64编码作为key_id
4. 将私钥存储到SecureUSB
5. 返回key_id给客户端

**资源管理**:
- 使用RAII模式的cleanup lambda
- 异常安全的资源释放
- 所有PBC元素正确初始化和清理

#### 4. /api/v1/file/siggen 端点处理器

**位置**: `src/main.cc:255-380`

**功能**: 对文件进行签名

**核心逻辑**:
```cpp
svr.Post("/api/v1/file/siggen", [](const Request& req, Response& res) {
    // ... 资源管理cleanup lambda

    try {
        auto body = nlohmann::json::parse(req.body);
        std::string key_id = body["key_id"];
        std::string file_name = body["file_name"];
        size_t shard_size = 512;

        if (body.contains("shard_size")) {
            shard_size = body["shard_size"];
        }

        // 1. 从secure_usb取私钥
        SecureUSB::ByteArray sk_bytes;
        if (!SecureUSB::get(key_id, sk_bytes)) {
            cleanup();
            json_error(res, 404, "key not found");
            return;
        }

        // 2. 反序列化密钥
        pkc = (bls_pkc*)malloc(sizeof(bls_pkc));
        pkc->pk = (bls_pk*)malloc(sizeof(bls_pk));
        pkc->sk = (bls_sk*)malloc(sizeof(bls_sk));
        if (!bls_sk_deserialize(pkc->sk, sk_buf)) {
            cleanup();
            json_error(res, 500, "sk deserialize failed");
            return;
        }

        // 3. 打开文件
        std::fstream f(file_name, std::ios::binary | std::ios::in);
        if (!f.is_open()) {
            cleanup();
            json_error(res, 404, "file not found");
            return;
        }

        // 4. 构建Merkle树
        MerkleTree tree;
        tree.build_from_file(f, shard_size);

        // 5. 签名
        auto [pair_result, phi_vec] = sig_gen(*pkc, file_name, f, tree, shard_size);
        phi = phi_vec;
        auto [t, mht_sig_ptr] = pair_result;
        mht_sig = mht_sig_ptr;

        // 6. 序列化mht_sig和phi
        serialized_mht_sig = (u_char*)malloc(element_length_in_bytes(*mht_sig));
        int serialized_mht_sig_len = element_to_bytes(serialized_mht_sig, *mht_sig);

        serialized_phi = (u_char*)malloc(elements_length_in_bytes(phi));
        int serialized_phi_len = elements_to_bytes(serialized_phi, phi);

        // 7. 返回结果
        res.set_header("Content-Type", "application/json");
        res.body = "{"
            "\"signature\":{"
                "\"t\":\"" + t + "\","
                "\"mht_sig\":\"" + base64_encode(...) + "\""
            "},"
            "\"phi\":\"" + base64_encode(...) + "\","
            "\"file_hash\":\"" + tree.get_root_hash() + "\""
        "}";

        cleanup();
    } catch (...) {
        cleanup();
        json_error(res, 500, "unknown internal error");
    }
});
```

**关键步骤**:
1. 解析请求JSON
2. 从SecureUSB获取私钥
3. 反序列化密钥
4. 打开文件并构建Merkle树
5. 调用`sig_gen()`生成签名
6. 序列化结果并Base64编码
7. 返回JSON响应

**错误处理**:
- 密钥不存在: 404
- 文件不存在: 404
- 反序列化失败: 500
- 其他错误: 400或500

## 算法/逻辑流程

### 请求处理流程

```
客户端请求 → HTTP解析 → JSON解析 → 业务逻辑 → 响应构建 → HTTP响应
                                     ↓
                          密钥获取/反序列化
                          文件操作
                          密码学计算
                          结果序列化
```

### 资源管理模式

所有端点使用统一的资源管理模式：

```cpp
auto cleanup = [&]() {
    if (!phi.empty()) free_phi(phi);
    if (!chal.empty()) free_chal(chal);
    if (mht_sig) free_element_ptr(mht_sig);
    if (pkc) {
        if (pkc->pk) free(pkc->pk);
        if (pkc->sk) free(pkc->sk);
        free(pkc);
    }
    // ... 其他资源
};

try {
    // 业务逻辑
    // 遇到错误时调用cleanup()并返回
} catch (...) {
    cleanup();  // 异常时也清理
}
```

**优点**:
- RAII模式
- 异常安全
- 防止资源泄漏

## 配置项

### 当前硬编码配置

| 配置项 | 值 | 位置 | 修改方式 |
|--------|-----|------|----------|
| 监听地址 | 0.0.0.0 | main.cc:969 | 修改代码 |
| 监听端口 | 8080 | main.cc:969 | 修改代码 |
| 配对参数 | TYPE A | padd.h:23-34 | 修改宏定义 |
| 默认分片大小 | 512 | file_utils.hpp:19 | 修改常量 |

### 推荐改进

**添加配置文件**:
```cpp
struct ServerConfig {
    std::string host = "0.0.0.0";
    int port = 8080;
    int threads = 4;
    int timeout = 30;
};

// 从配置文件加载
Config config = Config::load("/etc/padd/config.yml");
svr.listen(config.host.c_str(), config.port);
```

## 测试用例

### 单元测试示例

```cpp
// 使用Google Test框架
TEST(HttpServerTest, KeyGenEndpoint) {
    Server svr;
    bool called = false;

    svr.Post("/api/v1/keygen", [&](const Request& req, Response& res) {
        called = true;
        // 模拟调用key_gen并验证响应
    });

    // 发送测试请求
    Request req;
    req.body = "{}";
    Response res;

    // 验证
    EXPECT_TRUE(called);
    EXPECT_EQ(res.status, 200);
}

TEST(HttpServerTest, InvalidKey) {
    // 测试密钥不存在的场景
    // ...
}

TEST(HttpServerTest, FileNotFound) {
    // 测试文件不存在的场景
    // ...
}
```

### 集成测试示例

```bash
#!/bin/bash
# test_api.sh

BASE_URL="http://localhost:8080"

# 1. 测试密钥生成
echo "Testing key generation..."
KEY_ID=$(curl -s -X POST $BASE_URL/api/v1/keygen \
    -H "Content-Type: application/json" \
    -d '{}' | jq -r '.key_id')

if [ -z "$KEY_ID" ]; then
    echo "FAIL: key generation failed"
    exit 1
fi
echo "PASS: key_id=$KEY_ID"

# 2. 测试文件签名
echo "Testing file signing..."
RESULT=$(curl -s -X POST $BASE_URL/api/v1/file/siggen \
    -H "Content-Type: application/json" \
    -d "{
        \"key_id\": \"$KEY_ID\",
        \"file_name\": \"/tmp/test.txt\",
        \"shard_size\": 512
    }")

T=$(echo $RESULT | jq -r '.signature.t')
if [ -z "$T" ]; then
    echo "FAIL: file signing failed"
    exit 1
fi
echo "PASS: t=$T"

# ... 更多测试
```

## 扩展点

### 1. 添加新的API端点

**步骤**:
1. 在`main()`函数中注册路由
2. 实现处理函数
3. 添加错误处理和资源清理
4. 编写测试

**示例**:
```cpp
svr.Post("/api/v1/custom_endpoint", [](const Request& req, Response& res) {
    try {
        auto body = nlohmann::json::parse(req.body);

        // 业务逻辑

        res.set_header("Content-Type", "application/json");
        res.body = "{\"status\":\"success\"}";
    } catch (const std::exception& e) {
        json_error(res, 500, e.what());
    }
});
```

### 2. 添加中间件

**认证中间件**:
```cpp
// 在处理请求前验证API密钥
svr.set_pre_handler([](const Request& req, Response& res) {
    auto api_key = req.get_header_value("X-API-Key");
    if (api_key != EXPECTED_API_KEY) {
        res.status = 401;
        res.body = R"({"error":"Unauthorized"})";
        return Server::HandlerResponse::Done;
    }
    return Server::HandlerResponse::Unhandled;
});
```

**日志中间件**:
```cpp
svr.set_pre_handler([](const Request& req, Response& res) {
    spdlog::info("{} {} from {}", req.method, req.path, req.remote_addr);
    return Server::HandlerResponse::Unhandled;
});

svr.set_post_handler([](const Request& req, Response& res) {
    spdlog::info("{} {} -> {}", req.method, req.path, res.status);
    return Server::HandlerResponse::Unhandled;
});
```

### 3. 支持HTTPS

**方式1: 使用CPP-HTTPLIB内置SSL支持**

```cpp
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
    httplib::SSLServer svr("./cert.pem", "./key.pem");

    if (!svr.is_valid()) {
        std::cerr << "SSL certificate error\n";
        return 1;
    }

    svr.Post("/api/v1/keygen", ...);
    svr.listen("0.0.0.0", 8443);
#endif
```

**方式2: 使用Nginx反向代理**

参见 `03-配置与部署指南.md`

### 4. 添加健康检查端点

```cpp
svr.Get("/health", [](const Request& req, Response& res) {
    nlohmann::json health;
    health["status"] = "ok";
    health["timestamp"] = std::time(nullptr);

    // 检查依赖服务
    health["secure_usb"] = SecureUSB::health_check();
    health["pairing"] = (PAIRING != nullptr);

    res.set_header("Content-Type", "application/json");
    res.body = health.dump();
});
```

### 5. 添加指标端点（Prometheus）

```cpp
svr.Get("/metrics", [](const Request& req, Response& res) {
    std::stringstream metrics;
    metrics << "# HELP http_requests_total Total HTTP requests\n";
    metrics << "# TYPE http_requests_total counter\n";
    metrics << "http_requests_total{method=\"POST\",endpoint=\"/api/v1/keygen\"} " << keygen_count << "\n";
    // ... 其他指标

    res.set_header("Content-Type", "text/plain");
    res.body = metrics.str();
});
```

## 性能考虑

### 并发处理

- CPP-HTTPLIB内置线程池
- 默认线程数：硬件并发数
- 每个请求在独立线程处理

**调整线程池大小**:
```cpp
unsigned int threads = std::thread::hardware_concurrency();
svr.new_task_queue = [threads] { return new httplib::ThreadPool(threads); };
```

### 超时设置

```cpp
svr.set_read_timeout(60, 0);  // 60秒
svr.set_write_timeout(60, 0);
svr.set_idle_seconds(300);     // 5分钟
```

### 请求大小限制

```cpp
svr.set_payload_max_length(10 * 1024 * 1024);  // 10MB
```

## 安全建议

### 1. 输入验证

**当前状态**: 基本验证

**改进建议**:
```cpp
// 验证key_id格式
if (key_id.empty() || key_id.length() > 1024) {
    json_error(res, 400, "Invalid key_id");
    return;
}

// 验证文件路径（防止路径遍历）
if (file_name.find("..") != std::string::npos) {
    json_error(res, 400, "Invalid file path");
    return;
}

// 验证分片大小
if (shard_size < 64 || shard_size > 1024 * 1024) {
    json_error(res, 400, "Invalid shard_size");
    return;
}
```

### 2. 速率限制

**实现示例**:
```cpp
#include <unordered_map>
#include <chrono>

std::unordered_map<std::string, std::vector<std::chrono::system_clock::time_point>> rate_limits;

svr.set_pre_handler([](const Request& req, Response& res) {
    std::string ip = req.remote_addr;
    auto now = std::chrono::system_clock::now();

    // 清理旧记录
    auto& timestamps = rate_limits[ip];
    timestamps.erase(
        std::remove_if(timestamps.begin(), timestamps.end(),
            [now](const auto& t) { return std::chrono::duration_cast<std::chrono::seconds>(now - t).count() > 60; }),
        timestamps.end()
    );

    // 检查速率限制（60秒内100次请求）
    if (timestamps.size() >= 100) {
        res.status = 429;
        res.body = R"({"error":"Too many requests"})";
        return Server::HandlerResponse::Done;
    }

    timestamps.push_back(now);
    return Server::HandlerResponse::Unhandled;
});
```

### 3. 认证和授权

**API密钥认证**:
```cpp
const std::string API_KEY = "your-secret-api-key";

svr.set_pre_handler([](const Request& req, Response& res) {
    auto auth_header = req.get_header_value("Authorization");
    if (auth_header != "Bearer " + API_KEY) {
        res.status = 401;
        res.body = R"({"error":"Unauthorized"})";
        return Server::HandlerResponse::Done;
    }
    return Server::HandlerResponse::Unhandled;
});
```

## 调试技巧

### 1. 日志记录

```cpp
#include <spdlog/spdlog.h>

// 在处理函数中添加日志
svr.Post("/api/v1/keygen", [](const Request& req, Response& res) {
    spdlog::info("Received key generation request from {}", req.remote_addr);

    // ...

    spdlog::info("Key generated successfully, key_id={}", key_id);
});
```

### 2. 请求转储

```cpp
svr.set_logger([](const Request& req, const Response& res) {
    std::cout << "=== Request ===" << std::endl;
    std::cout << req.method << " " << req.path << std::endl;
    std::cout << "Headers:" << std::endl;
    for (auto& h : req.headers) {
        std::cout << "  " << h.first << ": " << h.second << std::endl;
    }
    std::cout << "Body: " << req.body << std::endl;
    std::cout << "=== Response ===" << std::endl;
    std::cout << "Status: " << res.status << std::endl;
    std::cout << "Body: " << res.body << std::endl;
});
```

### 3. GDB调试

```bash
# 启动服务器
gdb ./build/bin/crypto_httpd

# 设置断点
(gdb) break main.cc:85

# 运行
(gdb) run

# 查看变量
(gdb) print key_id
(gdb) print pkc

# 继续执行
(gdb) continue
```

## 总结

HTTP服务器组件是整个项目的入口层，负责：
- ✅ 提供7个RESTful API端点
- ✅ 处理HTTP请求和JSON序列化
- ✅ 协调密码学模块和密钥存储
- ✅ 资源管理和错误处理

**改进方向**:
1. 添加配置文件支持
2. 实现认证和授权
3. 添加速率限制
4. 支持HTTPS
5. 添加日志和监控
6. 完善单元测试

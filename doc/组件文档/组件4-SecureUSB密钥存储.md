# SecureUSB密钥存储组件 (SecureUSB Key Storage)

## 组件概述

- **位置**: `src/secure_usb/secure_usb.cpp`, `include/secure_usb/secure_usb.h`
- **职责**: 提供安全的密钥存储抽象层
- **依赖**: 文件系统（当前实现）
- **被依赖**: HTTP服务器组件

## 接口定义

### 输入接口

#### 1. 初始化

```cpp
/**
 * @brief 初始化SecureUSB存储后端
 * @return 成功返回true，失败返回false
 */
bool init();
```

**功能**: 初始化存储后端，创建必要的目录结构

**当前实现**:
```cpp
bool init() {
    // 创建存储目录
    std::string dir = "/var/lib/padd/keys";
    if (!fs::exists(dir)) {
        fs::create_directories(dir);
    }

    return true;
}
```

#### 2. 存储密钥

```cpp
/**
 * @brief 存储键值对
 * @param key 键（字符串）
 * @param value 值（字节数组）
 * @return 成功返回true，失败返回false
 */
bool put(const std::string& key, const ByteArray& value);
```

**输入**:
- `key`: 密钥标识符（通常为Base64编码的公钥）
- `value`: 密钥数据（通常为私钥的字节表示）

**存储位置**: `/var/lib/padd/keys/<key>`

**安全性**:
- 当前：明文存储（不安全）
- 改进：应加密存储

#### 3. 获取密钥

```cpp
/**
 * @brief 获取值
 * @param key 键
 * @param value_out 输出值
 * @return 成功返回true，键不存在返回false
 */
bool get(const std::string& key, ByteArray& value_out);
```

**输入**: `key` - 键标识符

**输出**: `value_out` - 存储的值（字节数组）

**返回**: 键不存在时返回false

#### 4. 删除密钥

```cpp
/**
 * @brief 删除指定key
 * @param key 键
 * @return 成功返回true，键不存在返回false
 */
bool del(const std::string& key);
```

#### 5. 清空所有密钥

```cpp
/**
 * @brief 清除所有键值对
 * @return 成功返回true，失败返回false
 */
bool clean();
```

**警告**: 此操作会删除所有存储的密钥，不可恢复！

#### 6. 关闭连接

```cpp
/**
 * @brief 关闭存储连接，释放资源
 */
void close();
```

## 核心实现

### 当前实现（文件系统）

```cpp
namespace SecureUSB {

using byte = std::uint8_t;
using ByteArray = std::vector<byte>;

// 存储目录
const std::string STORAGE_DIR = "/var/lib/padd/keys";

bool init() {
    try {
        if (!fs::exists(STORAGE_DIR)) {
            fs::create_directories(STORAGE_DIR);
        }
        return true;
    } catch (const std::exception& e) {
        std::cerr << "SecureUSB init failed: " << e.what() << std::endl;
        return false;
    }
}

bool put(const std::string& key, const ByteArray& value) {
    try {
        std::string filename = STORAGE_DIR + "/" + key;
        std::ofstream f(filename, std::ios::binary);
        f.write((char*)value.data(), value.size());
        return f.good();
    } catch (const std::exception& e) {
        std::cerr << "SecureUSB put failed: " << e.what() << std::endl;
        return false;
    }
}

bool get(const std::string& key, ByteArray& value_out) {
    try {
        std::string filename = STORAGE_DIR + "/" + key;
        std::ifstream f(filename, std::ios::binary | std::ios::ate);

        if (!f.is_open()) {
            return false;  // 键不存在
        }

        size_t size = f.tellg();
        f.seekg(0, std::ios::beg);

        value_out.resize(size);
        f.read((char*)value_out.data(), size);

        return f.good();
    } catch (const std::exception& e) {
        std::cerr << "SecureUSB get failed: " << e.what() << std::endl;
        return false;
    }
}

bool del(const std::string& key) {
    try {
        std::string filename = STORAGE_DIR + "/" + key;
        return fs::remove(filename);
    } catch (const std::exception& e) {
        std::cerr << "SecureUSB del failed: " << e.what() << std::endl;
        return false;
    }
}

bool clean() {
    try {
        for (auto& file : fs::directory_iterator(STORAGE_DIR)) {
            fs::remove(file.path());
        }
        return true;
    } catch (const std::exception& e) {
        std::cerr << "SecureUSB clean failed: " << e.what() << std::endl;
        return false;
    }
}

void close() {
    // 文件系统实现无需显式关闭
}

} // namespace SecureUSB
```

## 扩展实现

### 1. 加密文件系统

**改进**: 在存储前加密密钥

```cpp
class EncryptedSecureUSB {
    std::string master_key;

    std::vector<byte> encrypt(const ByteArray& data) {
        // 使用AES-256-GCM加密
        // ...
    }

    ByteArray decrypt(const std::vector<byte>& encrypted) {
        // 解密
        // ...
    }

public:
    bool put(const std::string& key, const ByteArray& value) {
        auto encrypted = encrypt(value);
        return SecureUSB::put(key, encrypted);
    }

    bool get(const std::string& key, ByteArray& value_out) {
        ByteArray encrypted;
        if (!SecureUSB::get(key, encrypted)) {
            return false;
        }
        value_out = decrypt(encrypted);
        return true;
    }
};
```

### 2. Redis后端

**实现**: 使用Redis作为密钥存储

```cpp
#include <sw/redis++/redis++.h>

class RedisSecureUSB {
    sw::redis::Redis redis;

public:
    bool init() {
        redis = sw::redis::Redis("tcp://127.0.0.1:6379");
        return true;
    }

    bool put(const std::string& key, const ByteArray& value) {
        try {
            redis.set(key, std::string(value.begin(), value.end()));
            return true;
        } catch (...) {
            return false;
        }
    }

    bool get(const std::string& key, ByteArray& value_out) {
        try {
            auto val = redis.get(key);
            if (!val) return false;

            value_out.assign(val->begin(), val->end());
            return true;
        } catch (...) {
            return false;
        }
    }

    bool del(const std::string& key) {
        try {
            return redis.del(key) > 0;
        } catch (...) {
            return false;
        }
    }

    bool clean() {
        try {
            redis.flushdb();
            return true;
        } catch (...) {
            return false;
        }
    }

    void close() {
        // Redis连接自动管理
    }
};
```

### 3. 真实HSM支持

**实现**: 使用PKCS#11接口访问HSM

```cpp
#include <pkcs11.h>

class HSMSecureUSB {
    CK_FUNCTION_LIST_PTR p11;
    CK_SESSION_HANDLE session;

public:
    bool init() {
        // 加载PKCS#11库
        // 初始化HSM
        // 打开会话
        // ...
    }

    bool put(const std::string& key, const ByteArray& value) {
        // 在HSM中创建密钥对象
        CK_OBJECT_HANDLE hKey;
        CK_ATTRIBUTE attrs[] = {
            {CKA_VALUE, (void*)value.data(), value.size()},
            {CKA_LABEL, (void*)key.c_str(), key.size()}
        };

        p11->C_CreateObject(session, attrs, 2, &hKey);
        // ...
    }

    bool get(const std::string& key, ByteArray& value_out) {
        // 从HSM查找密钥对象
        CK_OBJECT_HANDLE hKey = find_key(key);

        // 读取密钥值
        // ...
    }

    // ...
};
```

## 测试用例

### 单元测试

```cpp
TEST(SecureUSBTest, Init) {
    ASSERT_TRUE(SecureUSB::init());
}

TEST(SecureUSBTest, PutAndGet) {
    SecureUSB::ByteArray value = {1, 2, 3, 4, 5};

    ASSERT_TRUE(SecureUSB::put("test_key", value));

    SecureUSB::ByteArray retrieved;
    ASSERT_TRUE(SecureUSB::get("test_key", retrieved));

    ASSERT_EQ(retrieved, value);
}

TEST(SecureUSBTest, GetNonExistent) {
    SecureUSB::ByteArray value;
    ASSERT_FALSE(SecureUSB::get("nonexistent", value));
}

TEST(SecureUSBTest, Delete) {
    SecureUSB::ByteArray value = {1, 2, 3};

    ASSERT_TRUE(SecureUSB::put("to_delete", value));
    ASSERT_TRUE(SecureUSB::del("to_delete"));

    SecureUSB::ByteArray retrieved;
    ASSERT_FALSE(SecureUSB::get("to_delete", retrieved));
}

TEST(SecureUSBTest, Clean) {
    SecureUSB::ByteArray value = {1, 2, 3};

    ASSERT_TRUE(SecureUSB::put("key1", value));
    ASSERT_TRUE(SecureUSB::put("key2", value));

    ASSERT_TRUE(SecureUSB::clean());

    SecureUSB::ByteArray retrieved;
    ASSERT_FALSE(SecureUSB::get("key1", retrieved));
    ASSERT_FALSE(SecureUSB::get("key2", retrieved));
}
```

### 性能测试

```cpp
TEST(SecureUSBPerformance, BulkOperations) {
    const int N = 1000;

    auto start = std::chrono::high_resolution_clock::now();

    for (int i = 0; i < N; i++) {
        SecureUSB::ByteArray value(1024, i);
        SecureUSB::put("key_" + std::to_string(i), value);
    }

    auto end = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);

    std::cout << "Store " << N << " keys: " << duration.count() << " ms" << std::endl;
}
```

## 配置项

### 存储目录

**默认**: `/var/lib/padd/keys`

**修改**: 修改`STORAGE_DIR`常量

### 权限设置

**推荐**:
```bash
# 创建专用目录
sudo mkdir -p /var/lib/padd/keys

# 设置所有者
sudo chown padd:padd /var/lib/padd/keys

# 设置权限（只有所有者可访问）
sudo chmod 700 /var/lib/padd/keys

# 验证
ls -ld /var/lib/padd/keys
# drwx------ 2 padd padd 4096 ...
```

## 安全建议

### 当前问题

1. ⚠️ 密钥明文存储
2. ⚠️ 无访问控制
3. ⚠️ 无审计日志
4. ⚠️ 无备份机制

### 改进建议

#### 1. 加密存储

```cpp
// 使用系统密钥派生
std::string derive_master_key() {
    // 从TPM或密钥文件派生
    // ...
}

// 加密每个私钥
SecureUSB::ByteArray encrypt_key(const SecureUSB::ByteArray& plaintext) {
    // AES-256-GCM
    // ...
}
```

#### 2. 访问控制

```cpp
bool check_permission(const std::string& key, const std::string& user) {
    // 检查用户是否有权访问该密钥
    // ...
}

bool get(const std::string& key, ByteArray& value_out, const std::string& user) {
    if (!check_permission(key, user)) {
        return false;
    }
    // ...
}
```

#### 3. 审计日志

```cpp
void audit_log(const std::string& action, const std::string& key, const std::string& user) {
    std::ofstream log("/var/log/padd/audit.log", std::ios::app);
    auto timestamp = std::chrono::system_clock::now();
    log << timestamp << " " << user << " " << action << " " << key << std::endl;
}
```

#### 4. 备份机制

```cpp
bool backup(const std::string& dest_dir) {
    // 复制所有密钥到备份目录
    // 使用加密备份
    // ...
}

bool restore(const std::string& backup_dir) {
    // 从备份恢复
    // ...
}
```

## 扩展点

### 1. 支持密钥版本管理

```cpp
bool put_versioned(const std::string& key, const ByteArray& value, int version) {
    std::string versioned_key = key + "_v" + std::to_string(version);
    return put(versioned_key, value);
}

bool get_latest(const std::string& key, ByteArray& value_out) {
    // 获取最新版本
    // ...
}
```

### 2. 支持密钥过期

```cpp
struct KeyMetadata {
    std::time_t created_at;
    std::time_t expires_at;
    bool is_expired() const {
        return std::time(nullptr) > expires_at;
    }
};

bool put_with_expiry(const std::string& key, const ByteArray& value,
                     int ttl_seconds) {
    // 存储密钥和元数据
    // ...
}
```

### 3. 支持密钥轮换

```cpp
class KeyRotation {
public:
    bool rotate(const std::string& key) {
        // 1. 生成新密钥
        // 2. 标记旧密钥为过期
        // 3. 更新引用
        // ...
    }
};
```

## 总结

SecureUSB组件提供密钥存储抽象：
- ✅ 简单的键值接口
- ✅ 易于切换后端实现
- ✅ 支持多种存储方式

**当前状态**: 原型实现（文件系统）

**生产就绪**: 需要添加加密、访问控制、审计等功能

**推荐升级路径**:
1. 短期：添加加密文件系统
2. 中期：迁移到Redis
3. 长期：集成真实HSM

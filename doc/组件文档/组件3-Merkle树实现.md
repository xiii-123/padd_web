# Merkle树实现组件 (Merkle Tree Implementation)

## 组件概述

- **位置**: `include/crypto/file_utils.hpp`, `src/crypto/utils.cpp`
- **职责**: 实现Merkle树数据结构，支持高效的数据完整性证明
- **依赖**:
  - OpenSSL (SHA-256)
  - C++ STL (vector, shared_ptr, unordered_map)
- **被依赖**: PADD协议实现组件

## 接口定义

### 输入接口

#### 1. 构建Merkle树

```cpp
/**
 * @brief 从文件构建Merkle树
 * @param f 文件流
 * @param shard_size 分片大小
 */
void build_from_file(std::fstream& f, size_t shard_size);
```

**输入**:
- `f`: 已打开的二进制文件流
- `shard_size`: 分片大小（字节）

**处理流程**:
1. 读取文件所有分片
2. 对每个分片计算SHA-256哈希
3. 从叶子节点开始向上构建树
4. 计算根哈希

#### 2. 获取单个证明

```cpp
/**
 * @brief 获取指定索引的Merkle证明
 * @param index 叶子节点索引（从0开始）
 * @return 证明路径，每项包含{兄弟节点哈希, 是否为右节点}
 */
std::vector<std::pair<std::string, bool>> get_proof(size_t index) const;
```

**输入**:
- `index`: 叶子节点索引

**输出**:
- 返回从叶子到根的证明路径
- 每个元素: `{兄弟节点哈希, is_right}`
  - `is_right=false`: 兄弟节点在左侧
  - `is_right=true`: 兄弟节点在右侧

**示例**:
```
树结构:
        Root
       /    \
     H12    H34
    /  \    /  \
  H1  H2  H3  H4

index=1 (H2)的证明:
- [{H1, false}, {H12, true}, {H34, false}]
- H1在左侧 (is_right=false)
- H12在右侧 (相对于H34，is_right=true)
```

#### 3. 批量获取证明

```cpp
/**
 * @brief 批量获取多个索引的Merkle证明
 * @param indices 索引向量
 * @return 索引到证明的映射
 */
std::unordered_map<size_t, std::vector<std::pair<std::string, bool>>>
batch_get_proofs(const std::vector<size_t>& indices) const;
```

**输入**:
- `indices`: 需要证明的索引列表

**输出**:
- 返回每个索引对应的证明路径

**优势**:
- 一次函数调用获取多个证明
- 减少重复遍历

#### 4. 验证证明

```cpp
/**
 * @brief 验证Merkle证明
 * @param proof 证明路径
 * @param rootHash 根哈希（十六进制字符串）
 * @return 验证成功返回true
 */
static bool verify_proof(const std::vector<std::pair<std::string, bool>>& proof,
                         const std::string& rootHash);
```

**输入**:
- `proof`: 从`get_proof()`获取的证明
- `rootHash`: 期望的根哈希

**验证算法**:
```cpp
bool verify_proof(const std::vector<std::pair<std::string, bool>>& proof,
                  const std::string& rootHash) {
    // 从叶子哈希开始
    std::vector<std::byte> current = leaf_hash;

    // 向上计算
    for (auto [sibling_hash, is_right] : proof) {
        auto sibling = from_hex(sibling_hash);

        if (is_right) {
            // 当前节点在左，兄弟在右
            current = sha256(join(current, sibling));
        } else {
            // 当前节点在右，兄弟在左
            current = sha256(join(sibling, current));
        }
    }

    // 比较最终哈希
    return to_hex(current) == rootHash;
}
```

#### 5. 批量验证证明

```cpp
/**
 * @brief 批量验证多个Merkle证明
 * @param proofs 索引到证明的映射
 * @param root_hash 根哈希
 * @return 所有证明都有效返回true
 */
static bool batch_verify_proofs(
    const std::unordered_map<size_t, std::vector<std::pair<std::string, bool>>>& proofs,
    std::string root_hash);
```

### 输出接口

#### 1. 获取根哈希

```cpp
/**
 * @brief 获取Merkle树根哈希
 * @return 根哈希的十六进制字符串表示
 */
std::string get_root_hash() const;
```

**返回格式**: 64个十六进制字符（SHA-256=256位=32字节=64个十六字符）

## 核心实现

### 关键类/函数

#### 1. MerkleNode类

**位置**: `include/crypto/file_utils.hpp:72-97`

**定义**:
```cpp
class MerkleNode : public std::enable_shared_from_this<MerkleNode> {
public:
    std::vector<std::byte> hash;              // 节点哈希
    std::shared_ptr<MerkleNode> left;         // 左子节点
    std::shared_ptr<MerkleNode> right;        // 右子节点
    std::weak_ptr<MerkleNode> parent;         // 父节点（弱引用防止循环）
    bool is_leaf;                             // 是否为叶子节点

    // 叶子节点构造函数
    MerkleNode(const std::vector<std::byte>& data, bool leaf = true)
        : hash(data), left(nullptr), right(nullptr), is_leaf(leaf) {}

    // 内部节点构造函数（私有）
    static std::shared_ptr<MerkleNode> create_node(
        std::shared_ptr<MerkleNode> left,
        std::shared_ptr<MerkleNode> right) {
        auto node = std::shared_ptr<MerkleNode>(new MerkleNode(left, right));
        if (left) left->parent = node;
        if (right) right->parent = node;
        return node;
    }

    // 计算哈希（内部节点）
    void compute_hash();

private:
    MerkleNode(std::shared_ptr<MerkleNode> left, std::shared_ptr<MerkleNode> right)
        : left(left), right(right), is_leaf(false) {
        compute_hash();
    }
};
```

**哈希计算** (compute_hash):
```cpp
void MerkleNode::compute_hash() {
    // 拼接左右子节点的哈希
    std::vector<std::byte> combined;
    combined.insert(combined.end(), left->hash.begin(), left->hash.end());
    combined.insert(combined.end(), right->hash.begin(), right->hash.end());

    // 计算SHA-256
    this->hash = sha256(combined);
}
```

**设计亮点**:
- 使用`shared_ptr`自动管理内存
- 使用`weak_ptr`指向父节点，避免循环引用
- 工厂模式创建节点，确保正确设置父指针

#### 2. MerkleTree类

**位置**: `include/crypto/file_utils.hpp:99-198`

**成员变量**:
```cpp
class MerkleTree {
private:
    std::shared_ptr<MerkleNode> root;                    // 根节点
    std::vector<std::shared_ptr<MerkleNode>> leaves;    // 所有叶子节点
};
```

**核心方法**:

##### 2.1 build_from_file()

```cpp
void MerkleTree::build_from_file(std::fstream& f, size_t shard_size) {
    clear();

    // 1. 获取文件大小和分片数量
    auto [file_size, num_shards] = get_file_size_and_shard_count(f, shard_size);

    // 2. 读取所有分片并创建叶子节点
    f.clear();
    f.seekg(0, std::ios::beg);

    for (size_t i = 0; i < num_shards; i++) {
        auto shard_data = read_file_segment(f, i * shard_size, shard_size);

        // 将数据转换为字符串并哈希
        std::string shard_str(shard_data.begin(), shard_data.end());
        auto hash = sha256(shard_str);

        // 创建叶子节点
        leaves.push_back(std::make_shared<MerkleNode>(hash, true));
    }

    // 3. 构建树
    root = build_tree(leaves);
}
```

**性能**:
- 时间: O(n)
- 空间: O(n)
- n = 分片数量

##### 2.2 build_tree()

```cpp
std::shared_ptr<MerkleNode> MerkleTree::build_tree(
    const std::vector<std::shared_ptr<MerkleNode>>& nodes) {

    if (nodes.empty()) return nullptr;
    if (nodes.size() == 1) return nodes[0];  // 已是根节点

    // 递归构建
    std::vector<std::shared_ptr<MerkleNode>> next_level;

    for (size_t i = 0; i < nodes.size(); i += 2) {
        if (i + 1 < nodes.size()) {
            // 有右兄弟，创建父节点
            next_level.push_back(MerkleNode::create_node(nodes[i], nodes[i+1]));
        } else {
            // 奇数个节点，最后一个向上提升
            next_level.push_back(nodes[i]);
        }
    }

    // 递归构建上一层
    return build_tree(next_level);
}
```

**树结构示例** (7个分片):
```
Level 0: [H1] [H2] [H3] [H4] [H5] [H6] [H7]
Level 1:   [H12]   [H34]   [H56]   [H7]
Level 2:     [H1234]     [H567]
Level 3:         [Root]
```

##### 2.3 get_proof()

```cpp
std::vector<std::pair<std::string, bool>> MerkleTree::get_proof(size_t index) const {
    std::vector<std::pair<std::string, bool>> proof;

    if (index >= leaves.size()) {
        throw std::out_of_range("Leaf index out of range");
    }

    // 从叶子节点开始向上遍历
    std::shared_ptr<MerkleNode> current = leaves[index];
    std::shared_ptr<MerkleNode> parent = current->parent.lock();

    while (parent) {
        // 判断当前节点是左还是右
        bool is_right = (parent->right == current);

        // 获取兄弟节点
        std::shared_ptr<MerkleNode> sibling;
        if (is_right) {
            sibling = parent->left;
        } else {
            sibling = parent->right;
        }

        // 添加到证明
        if (sibling) {
            proof.push_back({to_hex(sibling->hash), is_right});
        }

        // 向上移动
        current = parent;
        parent = current->parent.lock();
    }

    return proof;
}
```

**示例追踪** (验证索引2):
```
树结构:
        Root
       /    \
     H12    H34
    /  \    /  \
  H1  H2  H3  H4

索引2 (H3) 的证明生成过程:
1. current=H3, parent=H34, is_right=false
   → sibling=H4, proof=[{H4_hash, false}]

2. current=H34, parent=Root, is_right=true
   → sibling=H12, proof=[{H4_hash, false}, {H12_hash, true}]

3. current=Root, parent=nullptr
   → 结束

最终证明: [{H4_hash, false}, {H12_hash, true}]
```

##### 2.4 batch_get_proofs()

```cpp
std::unordered_map<size_t, std::vector<std::pair<std::string, bool>>>
MerkleTree::batch_get_proofs(const std::vector<size_t>& indices) const {

    std::unordered_map<size_t, std::vector<std::pair<std::string, bool>>> proofs;

    for (auto idx : indices) {
        if (idx < leaves.size()) {
            proofs[idx] = get_proof(idx);
        }
    }

    return proofs;
}
```

**优化空间**: 可以为公共祖先路径去重，减少冗余哈希。

##### 2.5 batch_verify_proofs()

```cpp
bool MerkleTree::batch_verify_proofs(
    const std::unordered_map<size_t, std::vector<std::pair<std::string, bool>>>& proofs,
    std::string root_hash) {

    // 并行验证所有证明
    std::vector<bool> results;
    results.reserve(proofs.size());

    for (const auto& [index, proof] : proofs) {
        results.push_back(verify_proof(proof, root_hash));
    }

    // 所有证明都必须有效
    return std::all_of(results.begin(), results.end(), [](bool r) { return r; });
}
```

## 算法/逻辑流程

### Merkle树构建流程

```
文件 → 分片 → SHA-256 → 叶子哈希 → 构建树 → 根哈希
  │
  ├─→ 分片1 → SHA-256 → H1
  ├─→ 分片2 → SHA-256 → H2
  ├─→ 分片3 → SHA-256 → H3
  ├─→ 分片4 → SHA-256 → H4
  │                      │
  │                      ▼
  │              ┌───────┴───────┐
  │              │               │
  │           H12 = H(H1‖H2)  H34 = H(H3‖H4)
  │              │               │
  │              └───────┬───────┘
  │                      ▼
  │              Root = H(H12‖H34)
  │
  └─→ 返回: Root
```

### 证明生成流程

```
输入: 叶子索引 i

1. 定位叶子节点 leaves[i]

2. 向上遍历到根:
   while current != root:
     - 找到父节点 parent
     - 判断是左还是右 (is_right)
     - 获取兄弟节点 sibling
     - 添加 {sibling.hash, is_right} 到证明
     - current = parent

3. 返回证明路径

输出: [{hash1, is_right1}, {hash2, is_right2}, ...]
```

### 证明验证流程

```
输入: 证明 proof, 叶子哈希 leaf_hash, 根哈希 root_hash

1. current = leaf_hash

2. 对每个证明步骤 (sibling_hash, is_right):
   if is_right:
     current = H(current ‖ sibling_hash)
   else:
     current = H(sibling_hash ‖ current)

3. if current == root_hash:
     return true
   else:
     return false
```

## 配置项

### 哈希算法

**当前**: SHA-256 (OpenSSL)

**位置**: `include/crypto/file_utils.hpp:67-70`

```cpp
std::vector<std::byte> sha256(const std::string& str) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, str.c_str(), str.size());
    SHA256_Final(hash, &sha256);

    return std::vector<std::byte>(hash, hash + SHA256_DIGEST_LENGTH);
}
```

**替代方案**:
- SHA-3 (更安全)
- BLAKE2b (更快)
- SHA-1 (不推荐，已被碰撞)

**修改方法**:
```cpp
// 改用BLAKE2b
#include <crypto/blake2.h>

std::vector<std::byte> blake2b(const std::string& str) {
    std::vector<std::byte> hash(32);
    blake2b(hash.data(), hash.size(), str.data(), str.size(), nullptr, 0);
    return hash;
}
```

### 分片大小

**默认**: 512字节（API可配置）

**影响**:
- 较小分片 → 更多叶子 → 更深的树 → 更长的证明
- 较大分片 → 更少叶子 → 更浅的树 → 更短的证明

**权衡建议**:
- 小文件 (MB级): 512字节 - 4KB
- 大文件 (GB级): 4KB - 64KB
- 巨文件 (TB级): 64KB - 1MB

## 测试用例

### 单元测试

```cpp
// 测试树构建
TEST(MerkleTreeTest, BuildTree) {
    MerkleTree tree;

    // 准备测试数据
    std::vector<std::string> data = {"data1", "data2", "data3", "data4"};
    tree.build(data);

    // 验证根哈希
    std::string root = tree.get_root_hash();
    ASSERT_FALSE(root.empty());
    ASSERT_EQ(root.length(), 64);  // SHA-256 = 32字节 = 64个十六字符
}

// 测试证明生成
TEST(MerkleTreeTest, GenerateProof) {
    MerkleTree tree;
    std::vector<std::string> data = {"data1", "data2", "data3", "data4"};
    tree.build(data);

    auto proof = tree.get_proof(0);  // 第一个叶子

    // 证明应该包含log2(n)个哈希
    ASSERT_EQ(proof.size(), 2);  // 4个叶子 → 树深度2
}

// 测试证明验证
TEST(MerkleTreeTest, VerifyProof) {
    MerkleTree tree;
    std::vector<std::string> data = {"data1", "data2", "data3", "data4"};
    tree.build(data);

    std::string root = tree.get_root_hash();
    auto proof = tree.get_proof(2);  // 第三个叶子

    bool valid = MerkleTree::verify_proof(proof, root);
    ASSERT_TRUE(valid);
}

// 测试篡改检测
TEST(MerkleTreeTest, DetectTampering) {
    MerkleTree tree;
    std::vector<std::string> data = {"data1", "data2", "data3", "data4"};
    tree.build(data);

    std::string root = tree.get_root_hash();
    auto proof = tree.get_proof(0);

    // 篡改证明中的某个哈希
    proof[0].first = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    bool valid = MerkleTree::verify_proof(proof, root);
    ASSERT_FALSE(valid);  // 验证应该失败
}

// 测试批量证明
TEST(MerkleTreeTest, BatchProofs) {
    MerkleTree tree;
    std::vector<std::string> data = {"data1", "data2", "data3", "data4", "data5"};
    tree.build(data);

    std::vector<size_t> indices = {0, 2, 4};
    auto proofs = tree.batch_get_proofs(indices);

    ASSERT_EQ(proofs.size(), 3);
    ASSERT_TRUE(proofs.find(0) != proofs.end());
    ASSERT_TRUE(proofs.find(2) != proofs.end());
    ASSERT_TRUE(proofs.find(4) != proofs.end());

    // 批量验证
    std::string root = tree.get_root_hash();
    bool valid = MerkleTree::batch_verify_proofs(proofs, root);
    ASSERT_TRUE(valid);
}
```

### 性能测试

```cpp
// 测试大规模Merkle树
TEST(MerkleTreePerformance, LargeTree) {
    MerkleTree tree;

    // 生成10000个分片
    std::vector<std::string> data;
    for (int i = 0; i < 10000; i++) {
        data.push_back("shard_" + std::to_string(i));
    }

    auto start = std::chrono::high_resolution_clock::now();
    tree.build(data);
    auto end = std::chrono::high_resolution_clock::now();

    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    std::cout << "Build 10000-leaf tree: " << duration.count() << " ms" << std::endl;

    // 测试证明生成
    start = std::chrono::high_resolution_clock::now();
    auto proof = tree.get_proof(5000);
    end = std::chrono::high_resolution_clock::now();

    duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start);
    std::cout << "Generate proof: " << duration.count() << " μs" << std::endl;
}
```

## 扩展点

### 1. 支持动态Merkle树

**场景**: 节点可动态添加/删除

```cpp
class DynamicMerkleTree : public MerkleTree {
public:
    void append_leaf(const std::string& data) {
        // 添加新叶子
        leaves.push_back(std::make_shared<MerkleNode>(sha256(data), true));

        // 只重新计算受影响的路径
        // ...
    }

    void update_leaf(size_t index, const std::string& new_data) {
        if (index >= leaves.size()) return;

        // 更新叶子哈希
        leaves[index]->hash = sha256(new_data);

        // 向上传播更新
        auto current = leaves[index];
        while (auto parent = current->parent.lock()) {
            parent->compute_hash();
            current = parent;
        }
    }
};
```

### 2. 支持Merkle证明压缩

**场景**: 减少证明传输大小

```cpp
class CompressedProof {
    std::vector<std::byte> bitmap;  // 位图标记哪些节点包含
    std::vector<std::vector<std::byte>> hashes;  // 实际哈希

public:
    static CompressedProof compress(
        const std::vector<std::pair<std::string, bool>>& proof) {
        // 压缩算法：去除公共前缀等
        // ...
    }

    std::vector<std::pair<std::string, bool>> decompress() const {
        // 解压回标准格式
        // ...
    }
};
```

### 3. 支持稀疏Merkle树

**场景**: 大量空白位置（如区块链状态树）

```cpp
class SparseMerkleTree {
    std::map<size_t, std::shared_ptr<MerkleNode>> nodes;

public:
    void insert(size_t index, const std::string& data);
    void remove(size_t index);
    std::vector<std::pair<std::string, bool>> get_proof(size_t index);
};
```

### 4. 支持Merkle-Patricia Trie

**场景**: 以太坊风格的状态树

```cpp
template<size_t N>
class MPTNode {
    std::array<std::shared_ptr<MPTNode>, N> children;
    std::vector<std::byte> value;
};
```

## 性能优化

### 1. 缓存哈希计算

```cpp
class CachedMerkleTree : public MerkleTree {
    std::unordered_map<std::shared_ptr<MerkleNode>, std::vector<std::byte>> hash_cache;

public:
    void invalidate_cache(std::shared_ptr<MerkleNode> node) {
        hash_cache.erase(node);
        if (auto parent = node->parent.lock()) {
            invalidate_cache(parent);
        }
    }
};
```

### 2. 并行构建

```cpp
void build_parallel(const std::vector<std::string>& data) {
    #pragma omp parallel for
    for (size_t i = 0; i < data.size(); i++) {
        leaves[i] = std::make_shared<MerkleNode>(sha256(data[i]), true);
    }

    // 然后并行构建每层
    // ...
}
```

### 3. 批量证明去重

```cpp
std::unordered_map<size_t, std::vector<std::pair<std::string, bool>>>
batch_get_proofs_optimized(const std::vector<size_t>& indices) const {

    // 1. 收集所有需要的节点（去重）
    std::set<std::shared_ptr<MerkleNode>> required_nodes;

    for (auto idx : indices) {
        auto current = leaves[idx];
        while (auto parent = current->parent.lock()) {
            required_nodes.insert(parent->left);
            required_nodes.insert(parent->right);
            current = parent;
        }
    }

    // 2. 只返回去重后的节点
    // ...
}
```

## 调试技巧

### 1. 可视化Merkle树

```cpp
void print_tree(std::shared_ptr<MerkleNode> node, int depth = 0) {
    if (!node) return;

    print_tree(node->right, depth + 1);

    for (int i = 0; i < depth; i++) std::cout << "  ";
    std::cout << to_hex(node->hash).substr(0, 16) << "..." << std::endl;

    print_tree(node->left, depth + 1);
}
```

### 2. 导出为Graphviz

```cpp
void export_graphviz(std::shared_ptr<MerkleNode> root, std::ostream& out) {
    out << "digraph MerkleTree {" << std::endl;

    std::queue<std::shared_ptr<MerkleNode>> q;
    q.push(root);

    while (!q.empty()) {
        auto node = q.front();
        q.pop();

        out << "  \"" << to_hex(node->hash) << "\";" << std::endl;

        if (node->left) {
            out << "  \"" << to_hex(node->hash) << "\" -> \""
                << to_hex(node->left->hash) << "\";" << std::endl;
            q.push(node->left);
        }

        if (node->right) {
            out << "  \"" << to_hex(node->hash) << "\" -> \""
                << to_hex(node->right->hash) << "\";" << std::endl;
            q.push(node->right);
        }
    }

    out << "}" << std::endl;
}
```

## 总结

Merkle树实现组件提供了高效的数据完整性证明：
- ✅ O(n)构建复杂度
- ✅ O(log n)证明生成
- ✅ O(log n)证明验证
- ✅ 支持批量证明
- ✅ 内存安全（智能指针）

**应用场景**:
1. 文件完整性验证
2. 区块链交易默克尔证明
3. 分布式系统数据同步
4. PADD协议中的分片证明

**关键特性**:
1. 完整性：任何篡改都能被检测
2. 高效性：证明大小远小于原始数据
3. 可扩展性：支持大规模数据

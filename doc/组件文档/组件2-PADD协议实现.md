# PADD协议实现组件 (PADD Protocol Implementation)

## 组件概述

- **位置**: `src/crypto/padd_01.cpp`, `include/crypto/padd.h`
- **职责**: 实现PADD（Proof of Allocable Data Deduplication）核心协议逻辑
- **依赖**:
  - PBC Library (配对密码学)
  - OpenSSL (SHA-256)
  - file_utils (Merkle树)
- **被依赖**: HTTP服务器组件

## 接口定义

### 输入接口

#### 1. 密钥生成

```cpp
/**
 * @brief 生成BLS密钥对
 * @return bls_pkc指针，包含公钥、私钥和生成元g
 */
bls_pkc* key_gen();
```

**输入**: 无

**输出**:
```cpp
typedef struct {
    bls_pk *pk;    // 公钥 {v, spk}
    bls_sk *sk;    // 私钥 {alpha, ssk}
    element_t g;   // 生成元
} bls_pkc;
```

#### 2. 文件签名

```cpp
/**
 * @brief 生成文件签名
 * @param pkc BLS密钥对
 * @param file_name 文件名（绝对路径）
 * @param f 文件流
 * @param tree Merkle树引用
 * @param shard_size 分片大小
 * @return pair< pair<t值, MHT签名>, Φ向量>
 */
std::pair<std::pair<std::string, element_t*>, std::vector<element_t*>>
sig_gen(bls_pkc& pkc, std::string file_name, std::fstream& f,
        MerkleTree& tree, size_t shard_size);
```

**输入**:
- `pkc`: BLS密钥对
- `file_name`: 文件名（用于构造t值）
- `f`: 已打开的文件流
- `tree`: Merkle树对象（需已构建）
- `shard_size`: 分片大小（字节）

**输出**:
- `t`: Base64编码的t值字符串
- `mht_sig`: MHT签名（G1元素）
- `phi`: Φ向量 = [σ₁, σ₂, ..., σₙ]

#### 3. 证明生成

```cpp
/**
 * @brief 生成PADD证明
 * @param f 文件流
 * @param phi Φ向量
 * @param chal 挑战向量
 * @param sig_mht MHT签名
 * @param tree Merkle树
 * @param shard_size 分片大小
 * @return Proof对象
 */
Proof gen_proof(std::fstream& f,
    std::vector<element_t*>& phi,
    std::vector<std::pair<size_t, element_t*>>& chal,
    element_t* sig_mht,
    MerkleTree& tree,
    size_t shard_size);
```

**输入**:
- `f`: 文件流（位置需在起始位置）
- `phi`: Φ向量（从签名阶段获得）
- `chal`: 挑战向量 = [(idx₁, v₁), (idx₂, v₂), ...]
- `sig_mht`: MHT签名
- `tree`: Merkle树对象
- `shard_size`: 分片大小

**输出**:
```cpp
class Proof {
public:
    element_t mu;                                      // 聚合值
    element_t sigma;                                   // 索引加权和
    std::unordered_map<size_t, std::vector<std::pair<std::string, bool>>> merkle_proofs;
    std::vector<element_t*> required_elements;          // 需要的Φ元素
    std::vector<size_t> indices;                        // 索引列表
    element_t sig_mht;                                  // MHT签名
    std::string root_hash;                              // Merkle树根哈希
};
```

#### 4. 证明验证

```cpp
/**
 * @brief 验证PADD证明
 * @param pkc BLS密钥对
 * @param chal 挑战向量
 * @param proof 证明对象
 * @param u 元素u（从t值反序列化得到）
 * @return 验证成功返回true，失败返回false
 */
bool verify(bls_pkc& pkc,
    std::vector<std::pair<size_t, element_t*>>& chal,
    Proof& proof,
    element_t u);
```

**输入**:
- `pkc`: BLS公钥（用于验证）
- `chal`: 挑战向量
- `proof`: 待验证的证明
- `u`: 从t值反序列化得到的元素u

**输出**: bool（true=验证成功，false=验证失败）

### 辅助接口

#### 5. Φ值计算

```cpp
/**
 * @brief 计算Φ向量
 * @param f 文件流
 * @param pkc BLS密钥对
 * @param u 元素u
 * @param shard_size 分片大小
 * @return Φ向量
 */
std::vector<element_t*> calculate_phi(std::fstream& f, bls_pkc& pkc,
                                       element_t u, size_t shard_size);
```

#### 6. 挑战生成

```cpp
/**
 * @brief 随机生成挑战
 * @param n 挑战数量（索引范围[0, n-1]）
 * @return 挑战向量
 */
std::vector<std::pair<size_t, element_t*>> gen_chal_randomly(size_t n);

/**
 * @brief 从给定索引生成挑战
 * @param indices 索引向量
 * @return 挑战向量
 */
std::vector<std::pair<size_t, element_t*>> gen_chal_from_indices(std::vector<size_t> indices);
```

## 核心实现

### 关键类/函数

#### 1. key_gen() - 密钥生成

**位置**: `src/crypto/padd_01.cpp`

**算法**:
```cpp
bls_pkc* key_gen() {
    // 1. 分配内存
    bls_pkc* pkc = (bls_pkc*)malloc(sizeof(bls_pkc));
    pkc->pk = (bls_pk*)malloc(sizeof(bls_pk));
    pkc->sk = (bls_sk*)malloc(sizeof(bls_sk));

    // 2. 初始化生成元g（G1群）
    element_init_G1(pkc->g, PAIRING);
    element_random(pkc->g);

    // 3. 生成私钥
    element_init_Zr(pkc->sk->alpha, PAIRING);
    element_random(pkc->sk->alpha);

    element_init_Zr(pkc->sk->ssk, PAIRING);
    element_random(pkc->sk->ssk);

    // 4. 计算公钥
    element_init_G1(pkc->pk->v, PAIRING);
    element_pow_zn(pkc->pk->v, pkc->g, pkc->sk->alpha);  // v = g^alpha

    element_init_G1(pkc->pk->spk, PAIRING);
    element_pow_zn(pkc->pk->spk, pkc->g, pkc->sk->ssk); // spk = g^ssk

    return pkc;
}
```

**关键参数**:
- `alpha`: 签名主密钥（用于对Merkle根签名）
- `ssk`: 分片签名密钥（用于对文件分片签名）
- `v`: `v = g^alpha`（主公钥）
- `spk`: `spk = g^ssk`（签名公钥）
- `g`: G1群生成元

**安全性**:
- α和ssk是随机数，必须保密
- 公钥{v, spk}可以公开
- 生成元g可以公开或固定

#### 2. calculate_phi() - 计算Φ向量

**位置**: `src/crypto/padd_01.cpp`

**算法**:
```cpp
std::vector<element_t*> calculate_phi(std::fstream& f, bls_pkc& pkc,
                                       element_t u, size_t shard_size) {
    std::vector<element_t*> phi;
    f.clear();
    f.seekg(0, std::ios::beg);

    // 获取文件大小和分片数量
    auto [file_size, num_shards] = get_file_size_and_shard_count(f, shard_size);

    // 为每个分片计算签名
    for (size_t i = 0; i < num_shards; i++) {
        // 1. 读取分片
        auto shard_data = read_file_segment(f, i * shard_size, shard_size);

        // 2. 计算分片哈希
        auto hash = sha256(shard_data);

        // 3. 将哈希映射到群元素（G1）
        element_t h;
        element_init_G1(h, PAIRING);
        element_from_hash(h, hash.data(), hash.size());

        // 4. 计算签名: σ_i = H(data_i)^{ssk * u}
        element_t sigma_i;
        element_init_G1(sigma_i, PAIRING);

        element_t exponent;
        element_init_Zr(exponent, PAIRING);
        element_mul(exponent, pkc.sk->ssk, u);  // ssk * u

        element_pow_zn(sigma_i, h, exponent);   // h^(ssk*u)

        // 5. 添加到Φ向量
        phi.push_back(&sigma_i);

        // 清理临时元素
        element_clear(h);
        element_clear(exponent);
    }

    return phi;
}
```

**关键步骤**:
1. 读取文件分片
2. 计算SHA-256哈希
3. 将哈希映射到G1群元素
4. 使用私钥ssk和u计算签名
5. 返回Φ向量

**优化点**:
- 可以并行计算各分片签名
- Φ向量可以缓存避免重复计算

#### 3. sig_gen() - 文件签名

**位置**: `src/crypto/padd_01.cpp`

**算法**:
```cpp
std::pair<std::pair<std::string, element_t*>, std::vector<element_t*>>
sig_gen(bls_pkc& pkc, std::string file_name, std::fstream& f,
        MerkleTree& tree, size_t shard_size) {

    // 1. 计算u = H(filename)
    auto filename_hash = sha256(file_name);
    element_t u;
    element_init_G1(u, PAIRING);
    element_from_hash(u, filename_hash.data(), filename_hash.size());

    // 2. 计算Φ向量
    std::vector<element_t*> phi = calculate_phi(f, pkc, u, shard_size);

    // 3. 获取Merkle树根哈希
    std::string root_hash = tree.get_root_hash();

    // 4. 对根哈希签名: sig_mht = H(root_hash)^alpha
    element_t sig_mht;
    element_init_G1(sig_mht, PAIRING);

    auto root_hash_bytes = from_hex(root_hash);
    element_t h_root;
    element_init_G1(h_root, PAIRING);
    element_from_hash(h_root, root_hash_bytes.data(), root_hash_bytes.size());

    element_pow_zn(sig_mht, h_root, pkc.sk->alpha);

    // 5. 构造t值
    std::string t = construct_t(pkc, file_name, phi.size(), u);

    // 6. 返回结果
    return {{t, &sig_mht}, phi};
}
```

**t值构造** (construct_t):
```cpp
std::string construct_t(bls_pkc& pkc, const std::string& file_name,
                         size_t n, element_t u) {
    // t = g^u * spk^n
    element_t t;
    element_init_G1(t, PAIRING);

    // 1. 计算 g^u
    element_t gu;
    element_init_G1(gu, PAIRING);
    element_pow_zn(gu, pkc.g, u);

    // 2. 计算 n
    element_t n_elem;
    element_init_Zr(n_elem, PAIRING);
    element_set_si(n_elem, n);

    // 3. 计算 spk^n
    element_t spkn;
    element_init_G1(spkn, PAIRING);
    element_pow_zn(spkn, pkc.pk->spk, n_elem);

    // 4. 计算 t = g^u * spk^n
    element_mul(t, gu, spkn);

    // 5. 序列化为Base64字符串
    unsigned char* buf = (unsigned char*)malloc(element_length_in_bytes(t));
    int len = element_to_bytes(buf, t);
    std::string t_base64 = base64_encode(std::string((char*)buf, len));
    free(buf);

    return t_base64;
}
```

**t值作用**:
- 绑定文件名、公钥和分片数量
- 验证时反序列化得到u
- 防止签名被挪用

#### 4. gen_proof() - 证明生成

**位置**: `src/crypto/padd_01.cpp`

**算法**:
```cpp
Proof gen_proof(std::fstream& f,
    std::vector<element_t*>& phi,
    std::vector<std::pair<size_t, element_t*>>& chal,
    element_t* sig_mht,
    MerkleTree& tree,
    size_t shard_size) {

    // 1. 提取挑战索引
    std::vector<size_t> indices;
    for (auto [idx, v] : chal) {
        indices.push_back(idx);
    }

    // 2. 计算聚合值 μ = ∏(σ_i^v_i)
    element_t mu;
    element_init_GT(mu, PAIRING);
    element_set1(mu);  // 初始化为1

    for (auto [idx, v] : chal) {
        element_t temp;
        element_pow_zn(temp, *phi[idx], *v);  // σ_i^v_i
        element_mul(mu, mu, temp);           // 累乘
    }

    // 3. 计算索引加权和 σ = ∑(idx_i * v_i)
    element_t sigma;
    element_init_Zr(sigma, PAIRING);
    element_set0(sigma);  // 初始化为0

    for (auto [idx, v] : chal) {
        element_t idx_elem;
        element_init_Zr(idx_elem, PAIRING);
        element_set_si(idx_elem, idx);

        element_t temp;
        element_mul(temp, idx_elem, *v);  // idx * v_i
        element_add(sigma, sigma, temp);  // 累加

        element_clear(idx_elem);
    }

    // 4. 生成Merkle证明
    auto merkle_proofs = tree.batch_get_proofs(indices);

    // 5. 收集需要的Φ元素
    std::vector<element_t*> required_elements;
    for (auto idx : indices) {
        required_elements.push_back(phi[idx]);
    }

    // 6. 构造Proof对象
    Proof proof(mu, sigma, merkle_proofs, required_elements,
                tree.get_root_hash(), sig_mht, indices);

    return proof;
}
```

**证明组成**:
- `mu`: 聚合签名值，证明被挑战分片的签名正确性
- `sigma`: 索引加权和，用于验证挑战索引
- `merkle_proofs`: Merkle树证明，证明分片在树中的位置
- `required_elements`: 被挑战分片的Φ元素
- `sig_mht`: MHT签名，证明Merkle树根的完整性

**复杂度**:
- 时间: O(k)，k为挑战数量
- 空间: O(k)

#### 5. verify() - 证明验证

**位置**: `src/crypto/padd_01.cpp`

**算法**:
```cpp
bool verify(bls_pkc& pkc,
    std::vector<std::pair<size_t, element_t*>>& chal,
    Proof& proof,
    element_t u) {

    // 1. 验证Merkle证明
    std::string root_hash = proof.root_hash;
    bool merkle_valid = MerkleTree::batch_verify_proofs(
        proof.merkle_proofs, root_hash);
    if (!merkle_valid) {
        return false;
    }

    // 2. 验证聚合签名
    // 检查: e(μ, g) = e(σ^u, g^α) * ∏e(σ_i, g^v_i)
    element_t left;
    element_init_GT(left, PAIRING);
    element_pairing(left, proof.mu, pkc.g);  // e(μ, g)

    element_t right;
    element_init_GT(right, PAIRING);
    element_set1(right);  // 初始化为1

    // 计算 σ^u
    element_t sigma_pow_u;
    element_init_G1(sigma_pow_u, PAIRING);
    element_pow_zn(sigma_pow_u, proof.sigma, u);

    // 计算 e(σ^u, g^α)
    element_t term1;
    element_init_GT(term1, PAIRING);
    element_pairing(term1, sigma_pow_u, pkc.pk->v);
    element_mul(right, right, term1);

    // 计算 ∏e(σ_i, g^v_i)
    for (size_t i = 0; i < proof.required_elements.size(); i++) {
        element_t v_i = chal[i].second;
        element_t sigma_i = *proof.required_elements[i];

        // 计算 g^{v_i}
        element_t gv;
        element_init_G1(gv, PAIRING);
        element_pow_zn(gv, pkc.g, v_i);

        // 计算 e(σ_i, g^{v_i})
        element_t term;
        element_init_GT(term, PAIRING);
        element_pairing(term, sigma_i, gv);

        element_mul(right, right, term);

        element_clear(gv);
        element_clear(term);
    }

    // 3. 比较 left 和 right
    bool sig_valid = (element_cmp(left, right) == 0);

    // 4. 验证MHT签名
    // 检查: e(sig_mht, g) = e(H(root_hash), pk)
    element_t mht_left, mht_right;
    element_init_GT(mht_left, PAIRING);
    element_init_GT(mht_right, PAIRING);

    element_pairing(mht_left, proof.sig_mht, pkc.g);

    auto root_hash_bytes = from_hex(root_hash);
    element_t h_root;
    element_init_G1(h_root, PAIRING);
    element_from_hash(h_root, root_hash_bytes.data(), root_hash_bytes.size());

    element_pairing(mht_right, h_root, pkc.pk->spk);

    bool mht_valid = (element_cmp(mht_left, mht_right) == 0);

    // 5. 返回验证结果
    return merkle_valid && sig_valid && mht_valid;
}
```

**验证步骤**:
1. **Merkle证明验证**: 验证分片确实在树中
2. **聚合签名验证**: 验证分片签名的正确性
3. **MHT签名验证**: 验证Merkle树根的完整性

**验证公式**:
```
e(μ, g) = e(σ^u, g^α) * ∏e(σ_i, g^{v_i})
```

**安全保证**:
- 无法伪造证明（基于配对密码学安全性）
- 无法选择性伪造Merkle证明（抗碰撞性）
- 无法重放证明（t值绑定）

## 算法/逻辑流程

### 完整PADD流程

```
┌─────────────────────────────────────────────────────────────┐
│  阶段1: Setup（系统初始化）                                  │
├─────────────────────────────────────────────────────────────┤
│  1. 生成密钥对                                              │
│     - 随机选择 α, ssk ∈ Zr                                  │
│     - 随机选择 g ∈ G1                                       │
│     - 计算 v = g^α, spk = g^ssk                             │
│  2. 公开参数 {g, v, spk}                                    │
│  3. 保密 {α, ssk}                                           │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  阶段2: SignFile（文件签名）                                │
├─────────────────────────────────────────────────────────────┤
│  1. 计算u = H(filename)                                     │
│  2. 分片文件: F = {F₁, F₂, ..., Fₙ}                         │
│  3. 计算Φ向量:                                              │
│     - 对每个分片F_i:                                        │
│       σ_i = H(F_i)^{ssk*u}                                 │
│  4. 构建Merkle树:                                           │
│     - 叶子: h_i = H(F_i)                                   │
│     - 根: R = MerkleRoot({h₁, ..., hₙ})                   │
│  5. 对根签名: sig_mht = H(R)^α                             │
│  6. 构造t值: t = g^u * spk^n                               │
│  7. 输出: {t, sig_mht, Φ}                                   │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  阶段3: GenChallenge（生成挑战）                            │
├─────────────────────────────────────────────────────────────┤
│  1. 随机选择k个索引: I = {i₁, i₂, ..., i_k} ⊆ [1, n]       │
│  2. 为每个索引选择随机挑战值: v_i ∈ Zr                       │
│  3. 输出: Chal = {(i₁, v₁), (i₂, v₂), ..., (i_k, v_k)}    │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  阶段4: GenProof（生成证明）                                │
├─────────────────────────────────────────────────────────────┤
│  1. 从Φ中提取需要的元素: {σ_i | i ∈ I}                      │
│  2. 计算聚合值: μ = ∏(σ_i^v_i)                             │
│  3. 计算加权和: σ = ∑(i * v_i)                             │
│  4. 生成Merkle证明: {π_i | i ∈ I}                          │
│  5. 输出: Proof = {μ, σ, {π_i}, {σ_i}, sig_mht, R}         │
└─────────────────────────────────────────────────────────────┘
                           ↓
┌─────────────────────────────────────────────────────────────┐
│  阶段5: Verify（验证证明）                                  │
├─────────────────────────────────────────────────────────────┤
│  1. 验证Merkle证明:                                         │
│     - 使用{π_i}重构叶到根的路径                              │
│     - 验证最终哈希等于R                                     │
│  2. 验证聚合签名:                                           │
│     - 检查 e(μ, g) = e(σ^u, g^α) * ∏e(σ_i, g^v_i)         │
│  3. 验证MHT签名:                                            │
│     - 检查 e(sig_mht, g) = e(H(R), spk)                    │
│  4. 如果所有验证通过，返回true                              │
└─────────────────────────────────────────────────────────────┘
```

### 数据流图

```
文件F
  │
  ├─→ 分片 ──→ {F₁, F₂, ..., Fₙ}
  │                  │
  │                  ├─→ SHA-256 ──→ {h₁, h₂, ..., hₙ}
  │                  │                  │
  │                  │                  └─→ Merkle树 ──→ R (根哈希)
  │                  │                                   │
  │                  └─→ H(F_i)^{ssk*u} ──→ Φ向量       │
  │                                                  │
  └─→ u = H(F) ──────────────────────────────────────┤
                                                     │
                                             H(R)^α
                                                     │
                                                  sig_mht

t = g^u * spk^n

输出: {t, sig_mht, Φ}
```

## 配置项

### PBC配对参数

**当前**: Type A参数（`include/crypto/padd.h:23-34`）

```cpp
#define TYPEA_PARAMS \
    "type a\n" \
    "q 87807107996633125224377819847540498158068831994142082..." \
    "h 12016012264891146079388821366740534204802954401251311..." \
    "r 730750818665451621361119245571504901405976559617\n" \
    "exp2 159\n" \
    "exp1 107\n" \
    "sign1 1\n" \
    "sign0 1\n"
```

**参数说明**:
- `q`: 群阶数
- `h`: 多项式系数
- `r`: 子群阶数
- `exp2`, `exp1`: 曲线参数
- `sign1`, `sign0`: 符号位

**修改为Type F** (更安全但性能较低):
```cpp
#define TYPEF_PARAMS \
    "type f\n" \
    "q 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031858186486050853753882811946569946433649006084095\n" \
    // ... 更多参数
```

### 分片大小

**默认**: 512字节

**位置**: `include/crypto/file_utils.hpp:19`

```cpp
const long DEFAULT_SHARD_SIZE = 1024 * 4;  // 实际是4KB
```

**API可配置**: 通过`shard_size`参数

**影响**:
- 较小的分片: Merkle树更深，证明更大
- 较大的分片: Merkle树更浅，证明更小，但灵活性降低

## 测试用例

### 单元测试

```cpp
TEST(PADDTest, KeyGeneration) {
    bls_pkc* pkc = key_gen();

    ASSERT_NE(pkc, nullptr);
    ASSERT_NE(pkc->pk, nullptr);
    ASSERT_NE(pkc->sk, nullptr);

    // 验证公钥计算正确
    element_t expected_v;
    element_init_G1(expected_v, PAIRING);
    element_pow_zn(expected_v, pkc->g, pkc->sk->alpha);
    ASSERT_EQ(element_cmp(pkc->pk->v, expected_v), 0);

    free_pkc(pkc);
}

TEST(PADDTest, PhiCalculation) {
    // 准备测试文件
    std::ofstream f("/tmp/test.txt");
    f << "Hello, PADD!";
    f.close();

    // 生成密钥
    bls_pkc* pkc = key_gen();

    // 计算u
    element_t u;
    element_init_G1(u, PAIRING);
    auto hash = sha256("/tmp/test.txt");
    element_from_hash(u, hash.data(), hash.size());

    // 打开文件
    std::fstream file("/tmp/test.txt", std::ios::binary | std::ios::in);

    // 计算Φ
    auto phi = calculate_phi(file, *pkc, u, 512);

    ASSERT_GT(phi.size(), 0);

    free_phi(phi);
    free_pkc(pkc);
}

TEST(PADDTest, ProofGeneration) {
    // 完整的证明生成测试
    // ...
}

TEST(PADDTest, ProofVerification) {
    // 完整的证明验证测试
    // ...
}
```

### 集成测试

```cpp
TEST(PADDIntegrationTest, FullWorkflow) {
    // 1. 密钥生成
    bls_pkc* pkc = key_gen();

    // 2. 文件签名
    std::fstream f("/tmp/test.dat", std::ios::binary | std::ios::in);
    MerkleTree tree;
    tree.build_from_file(f, 512);
    auto [sig_pair, phi] = sig_gen(*pkc, "/tmp/test.dat", f, tree, 512);
    auto [t, mht_sig] = sig_pair;

    // 3. 生成挑战
    auto chal = gen_chal_randomly(10);

    // 4. 生成证明
    Proof proof = gen_proof(f, phi, chal, mht_sig, tree, 512);

    // 5. 验证证明
    element_t u;
    element_init_G1(u, PAIRING);
    auto hash = sha256("/tmp/test.dat");
    element_from_hash(u, hash.data(), hash.size());

    bool valid = verify(*pkc, chal, proof, u);

    ASSERT_TRUE(valid);

    // 清理
    free_pkc(pkc);
}
```

## 扩展点

### 1. 支持批量文件签名

**当前**: 一次签名一个文件

**改进**:
```cpp
std::unordered_map<std::string, SigResult> sig_gen_batch(
    bls_pkc& pkc,
    std::vector<std::string> file_names,
    size_t shard_size) {

    std::unordered_map<std::string, SigResult> results;

    // 并行处理
    #pragma omp parallel for
    for (size_t i = 0; i < file_names.size(); i++) {
        auto& file_name = file_names[i];

        std::fstream f(file_name, std::ios::binary | std::ios::in);
        MerkleTree tree;
        tree.build_from_file(f, shard_size);

        auto [sig_pair, phi] = sig_gen(pkc, file_name, f, tree, shard_size);

        #pragma omp critical
        {
            results[file_name] = {sig_pair, phi};
        }
    }

    return results;
}
```

### 2. 支持增量更新

**场景**: 文件追加内容后更新签名

```cpp
class IncrementalSigner {
    bls_pkc& pkc;
    std::string file_name;
    std::vector<element_t*> phi;
    MerkleTree tree;

public:
    void update(const std::vector<std::byte>& new_data) {
        // 1. 追加数据到文件
        std::ofstream f(file_name, std::ios::binary | std::ios::app);
        f.write((char*)new_data.data(), new_data.size());
        f.close();

        // 2. 为新数据分片计算签名
        element_t u = get_u();
        auto new_phi = calculate_phi_for_new_data(new_data, pkc, u);

        // 3. 更新Φ向量
        phi.insert(phi.end(), new_phi.begin(), new_phi.end());

        // 4. 重建Merkle树
        std::fstream file(file_name, std::ios::binary | std::ios::in);
        tree.clear();
        tree.build_from_file(file, shard_size);

        // 5. 重新签名根
        // ...
    }
};
```

### 3. 支持部分证明

**场景**: 客户端只请求证明某些分片

```cpp
Proof gen_partial_proof(
    std::fstream& f,
    std::vector<element_t*>& phi,
    std::vector<size_t>& requested_indices,
    element_t* sig_mht,
    MerkleTree& tree) {

    // 直接使用请求的索引，不需要生成挑战
    auto proofs = tree.batch_get_proofs(requested_indices);

    std::vector<element_t*> required_elements;
    for (auto idx : requested_indices) {
        required_elements.push_back(phi[idx]);
    }

    return Proof(/* ... */);
}
```

### 4. 支持证明聚合

**场景**: 聚合多个文件的证明

```cpp
Proof aggregate_proofs(std::vector<Proof>& proofs) {
    Proof aggregated;

    // 聚合μ值
    element_init_GT(aggregated.mu, PAIRING);
    element_set1(aggregated.mu);
    for (auto& proof : proofs) {
        element_mul(aggregated.mu, aggregated.mu, proof.mu);
    }

    // ... 聚合其他字段

    return aggregated;
}
```

## 调试技巧

### 1. 打印PBC元素

```cpp
void print_element(const char* name, element_t e) {
    unsigned char* buf = (unsigned char*)malloc(element_length_in_bytes(e));
    int len = element_to_bytes(buf, e);

    std::cout << name << " = ";
    for (int i = 0; i < len; i++) {
        printf("%02x", buf[i]);
    }
    std::cout << std::endl;

    free(buf);
}
```

### 2. 验证配对运算

```cpp
void test_pairing() {
    element_t g, h;
    element_init_G1(g, PAIRING);
    element_init_G1(h, PAIRING);
    element_random(g);
    element_random(h);

    element_t result;
    element_init_GT(result, PAIRING);
    element_pairing(result, g, h);

    print_element("g", g);
    print_element("h", h);
    print_element("e(g,h)", result);
}
```

### 3. 性能分析

```cpp
#include <chrono>

auto start = std::chrono::high_resolution_clock::now();

// 执行操作
auto phi = calculate_phi(f, pkc, u, shard_size);

auto end = std::chrono::high_resolution_clock::now();
auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);

std::cout << "Φ calculation took " << duration.count() << " ms" << std::endl;
std::cout << "Φ size: " << phi.size() << " elements" << std::endl;
```

## 总结

PADD协议实现组件是整个项目的核心，负责：
- ✅ BLS密钥生成
- ✅ 文件签名和Φ值计算
- ✅ PADD证明生成
- ✅ PADD证明验证

**关键算法**:
- 配对运算: `e(g1, g2) -> GT`
- 聚合签名: `μ = ∏(σ_i^v_i)`
- Merkle树: 高效的批量证明

**安全性**:
- 基于配对密码学的困难问题
- 抗碰撞性（SHA-256）
- 不可伪造性（BLS签名）

**性能**:
- 签名: O(n)，n为分片数
- 证明生成: O(k)，k为挑战数
- 证明验证: O(k)

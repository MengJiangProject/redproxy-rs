# 详细设计：基于 Milu 静态 Record / Schema / ADT 的动态 Connector 构造

- **状态**：Finalized & LGTM（已通过 Claude 三轮代码级审阅并修补全部语义与边界细节，可进入分阶段实施）
- **涉及模块**：
  - 脚本引擎：`milu/src/parser/`、`milu/src/script/`
  - 代理引擎：`src/main.rs`、`src/connectors/`、`src/rules/`、`src/server.rs`、`src/context.rs`、`src/config.rs`、`src/metrics.rs`、`src/listeners/socks.rs`

---

## 1. 背景、目标、信任假设与非目标

### 1.1 背景
当前 `redproxy-rs` 中所有 Connector 必须在 YAML `connectors:` 段静态声明并在启动/热重载时初始化；规则（`rules:`）只能将匹配的请求路由到固定的静态 `target` 名称或 `"deny"`。

实际使用中存在以下典型需求：
1. **动态上游映射**：根据请求目标、来源 IP、Listener、认证用户（`extra`）动态选择上游 `server:port`、出口绑定 IP（`direct.bind`）或代理认证凭据（支持从环境变量 `env("KEY")` 读取）。
2. **模板派生（Clone & Override）**：在 YAML 中预定义携带复杂 TLS/mTLS 证书、CA、连接池或 SSH 私钥的“基类 Connector”，脚本动态覆盖任意可变字段（如 `server`、`port`、`auth`、`bind`、`fwmark`）。
3. **统一路由表达**：用单段强类型表达式同时表达条件判断、负载均衡选择、静态引用与动态构造，并在 `redproxy-rs -t` / 热重载前完成**加载期编译检查**。

### 1.2 信任模型与设计边界
- **完全信任配置与脚本作者**：脚本与 YAML 配置同属管理员控制，**不假设配置/脚本本身是恶意的**。
- **完全信任控制台 API 访问者**：能访问管理/控制台 API（如 `/api/rules`、`/api/config`）的调用方即视为拥有权限；保持 `/api/rules` 现有路由与权限模型不变，不做额外同源拦截或密码脱敏限制。
- **环境变量支持**：允许脚本通过 `env("KEY") -> Option<string>` 读取环境变量，便于将密码、token 等凭据与配置解耦。
- **工程防线聚焦稳定性与资源控制**（而非防内部攻击）：
  - 防止内存与 FD 泄漏（有状态池容量上限、空闲 TTL 回收、Single-Flight 去重）；
  - 防止热重载死锁/阻塞（规则求值与实例初始化锁外解耦）；
  - 防止 Prometheus 指标高基数 OOM（低基数 `connector` label 与高基数 `connector_detail` 解耦）；
  - 保持 Milu 现有的资源上界保护（AST 深度、类型大小、值深度/大小、步数预算）；
  - 保持 TLS 本地证书/私钥通过 `tlsProfiles` 或 `template` 预加载，避免热路径反复读盘解析 PEM（SSH 私钥沿用 `SshConnector` 现有异步读取行为，通过 `Derive` 继承模板路径）。

### 1.3 目标（Goals）
1. **Milu 语言端**：引入**统一的结构化静态 Record（含可选 `Option<T>` 字段与 `literal_only` 约束）**、**宿主注册与脚本顶层声明的代数数据类型（ADT / Tagged Enum）与 Record 类型别名**、**内置 `Option<T>`** 以及带 **Maranget usefulness 穷尽性检查**的 `match` 表达式。
2. **引擎端**：实现 **Spec 与 Instance 分离** 的动态 Connector 构造机制：
   - 规则求值仅产出纯数据 `RuleDecision`（`Deny | Static | Dynamic`），不持锁执行 I/O；
   - 轻量无状态 Connector（`Direct`/`Socks`/`Http`/`Ssh`）复用共享已初始化资源（DNS resolver、TLS `ClientConfig`、UDP bind 粘性表）按请求直建；
   - 重资源有状态 Connector（`Httpx`/`Quic`）由 `DynamicConnectorPool` 负责 Single-Flight 初始化、LRU/TTL 回收与热重载/停机清理。

### 1.4 非目标（Non-Goals）
1. **不支持递归用户类型、用户泛型类型或局部 `let` 块内类型声明**（如 `type Tree<T> = ...` 或 `let type T = ... in ...`）：用户 `type` 声明限定于脚本顶层的非递归、非泛型 Record 别名与 Enum（ADT）。
2. **不支持脚本修改全局 `ConnectorRegistry` 或持久写回 YAML**。
3. **不支持脚本动态构造 `LoadBalanceConnector`**：Milu 本身已支持条件、哈希与数组索引。
4. **本期不暴露 HTTP 请求头/Path 上下文**：CONNECT 隧道无头部且 `HttpContext` 生命周期与规则求值解耦；预留未来以 `request.http : Option<object>` 扩展。
5. **不支持脚本中执行任意网络 I/O**。

---

## 2. 总体架构与端到端数据流

```mermaid
flowchart TD
    A["Config Load / Hot Reload / -t (validate_config)"] --> B["Init Static Connectors & Templates (validate_dry_run) + Shared DNS/TLS Cache"]
    B --> C["Compile Rule Scripts (Record/ADT Type Check + literal_only + Exhaustive Match)"]
    C --> D["prepare_rules: Validate Literal Refs & Bind Per-Rule Arc Snapshots"]

    E["Incoming Request (ContextRef)"] --> F["RulesManager::eval_rules (Read Lock Held Only During Eval)"]
    F --> G["Return RuleDecision & Release Locks Immediately"]
    G --> H{"Decision Kind"}
    H -- "Deny / Eval Error (fail-closed)" --> I["Reject Request & Record Rule Stats"]
    H -- "Static(Arc)" --> J["Use Bound Static Connector Snapshot"]
    H -- "Spec (Lightweight: Direct/Socks/Http/Ssh)" --> K["Construct Per-Request with Shared DNS/TLS/UDP-Bind"]
    H -- "Spec (Stateful: Httpx/Quic)" --> L["DynamicConnectorPool::get_or_init (Single-Flight + Spawned Timeout + LRU/TTL)"]
    J --> M["ProxyServer::process_request (Feature Check + Low-Cardinality Metric Label + Connect)"]
    K --> M
    L --> M
```

> **锁纪律**：`RulesManager::eval_rules` 仅执行纯内存 Milu 求值并立即释放 `ctx` 与 `rules` 读锁；任何初始化/建连操作都在锁外由 `ProxyServer::process_request` 驱动，避免阻塞热重载（`commit_rules` 写锁）与新请求。

---

## 3. Part A：Milu 语言与编译器详细设计

### 3.1 语法扩展（`milu/src/parser/`）

基于 [`milu/src/parser/pratt.rs`](file:///Users/bearice/Working/github/redproxy-rs/milu/src/parser/pratt.rs#L6-L19) 增量扩展（`*` 为新增）：

```ebnf
root         := type_decl* expr ";;"? EOF                                    (* 新增：顶层非递归、非泛型用户类型声明 *)

type_decl    := "type" IDENT "=" type_rhs ";"
type_rhs     := "|" variant_decl ("|" variant_decl)*                         (* 单变体或多变体 Enum *)
              | variant_decl ("|" variant_decl)+                             (* 多变体 Enum，前导 `|` 可选 *)
              | type_expr                                                    (* Record / 复合类型别名 *)
variant_decl := IDENT ("(" type_expr ")")?

type_expr    := "string" | "integer" | "boolean"
              | "Option" "<" type_expr ">"
              | "[" type_expr "]"
              | "(" ")"                                                      (* Unit 空元组 *)
              | "(" type_expr ")"                                            (* 分组，与表达式语法一致 *)
              | "(" type_expr "," (type_expr ("," type_expr)*)? ","? ")"     (* 1+ 元组，1 元组须带尾逗号 `(T,)` *)
              | "{" (type_field ("," type_field)* ","?)? "}"
              | IDENT                                                        (* 引用宿主已注册类型或先前声明的顶层用户类型 *)
type_field   := field_key "?"? ":" type_expr                                 (* `k?: T` 等价于 optional: true, ty: Option<T>；禁止 `k?: Option<T>` *)

expr         := "if" expr "then" expr "else" expr
              | "let" (assign (";" assign)*)? ";"? "in" expr
              | "match" expr "with" ("|"? match_arm ("|" match_arm)*)? "end" (* 新增，ML + end 风格，位于 expr 顶层 *)
              | binary ("?" expr ":" expr)?

primary      := ...                                                          (原有)
              | "{" record_items? "}"                                        (* 新增：Record / Spread *)
              | IDENT "::" IDENT ("(" expr ")")?                             (* 新增：限定变体构造 *)

record_items := record_item ("," record_item)* ","?
record_item  := ".." expr                                                    (* 展开/浅拷贝，后者覆盖前者 *)
              | field_key ":" expr
              | IDENT                                                        (* 简写，等价于 name: name；禁止保留字 *)
field_key    := IDENT | RESERVED_WORD                                        (* 与 `.field` 一致，允许保留字作显式键 *)

match_arm    := match_pat ("if" expr)? "->" expr
match_pat    := "_"
              | INTEGER | BOOLEAN | STRING
              | IDENT                                                        (* 优先按构造器命名空间解析 prelude 如 None，否则为变量绑定 *)
              | IDENT "(" match_pat ")"                                      (* prelude 构造器解构，如 Some(v) *)
              | IDENT "::" IDENT ("(" match_pat ")")?                        (* 限定变体解构 *)
              | "{" pat_fields? "}"                                          (* Record 解构 *)
              | "(" (match_pat ("," match_pat)* ","?)? ")"                   (* Tuple 解构 *)

pat_fields   := pat_field ("," pat_field)* ","?
pat_field    := ".."                                                         (* 忽略剩余字段 *)
              | field_key ":" match_pat
              | IDENT                                                        (* 简写绑定；禁止保留字 *)
```

#### 词法、语法与命名空间约定（[`milu/src/parser/lexer.rs`](file:///Users/bearice/Working/github/redproxy-rs/milu/src/parser/lexer.rs)）
1. **符号与前瞻**：
   - `{` / `}` 在独立表达式位置空闲，与 `${...}` 及三元 `? :` 无冲突；
   - 新增 `::`、`..`、`->`；`peek_binop` 在 `->` 处停止扫描，在 `match` 分支体顶层（括号外）将单个 `|` 视为分支分隔符（`||` 仍为逻辑或，按位或写 `(a | b)`）；`lookahead_assign_eq` 排除 `=>` 以免误报赋值；
   - **明确禁止未来引入 `Name { ... }` 具名记录字面量**，保持记录字面量语法简洁。
2. **保留字与语法约束**：
   - `match`、`with`、`end` 设为保留字（加到 `RESERVED_WORDS`），在 `.field` 和显式 `field_key:` 位置仍允许使用；
   - **`type` 不设为全局保留字**（保持 100% 向后兼容，不影响 `request.target.type`、`{ type: ... }` 或变量名 `type`）：仅在 `root` 顶层（位于 `stray_assignment` 检查之前，且 `${...}` 插值内部不允许出现 `type_decl`）前瞻命中 `type <IDENT> =` 时解析为 `type_decl`；其中第三个 token 必须是单独的 `=`（排除 `==`、`=~`、`=>`）；
   - **`type_rhs` 确定性判定规则**：
     - 以 `|` 开头：解析为单变体或多变体 Enum；
     - 否则若以 `IDENT` 开头：先读取 `IDENT` 及可选的 `(type_expr)`；若紧跟 `|` 则解析为多变体 Enum；若仅为裸 `IDENT` 且紧跟 `;` 则解析为类型别名；若带 `(type_expr)` 却不跟 `|` 则直接报语法错误并提示 `"single-variant enum needs a leading '|'"`；
     - 变体名**禁止**使用 `string`、`integer`、`boolean`、`Option`（避免 `type T = string | integer;` 被误解为联合类型）；
     - `variant_decl` 仅接受单个 payload，若写出 `V(string, integer)` 报错并提示改写为 `V((string, integer))`（与 `Enum::V(expr)` 单实参构造保持一致）；
     - 括号类型与表达式语法对齐：`()` 为空元组、`(T)` 为分组、`(T,)` 为 1-tuple；
     - `Option<T>` 的 `<` 与 `>` 必须**逐字节**消费，不可复用二元运算符扫描（防止 `Option<Option<string>>` 被 `>>`/`>>>` 吞掉），并需专项单测；
     - `k?: Option<T>` 报编译错误 `"field is already optional"`（避免双重 `Option<Option<T>>`）；不带 `?` 的 `k: Option<T>` 表示字段必填，但值可为 `None`；
     - 公开解析 API 兼容性：现有 `milu::parser::parse` 返回 `Expr`、`compile_expr` 接收 `&Expr`；新增 `Script { types: Vec<TypeDecl>, body: Expr }` 与 `parse_script` / `compile_script`（或统一升级并在 `CHANGELOG.md` 标注破坏性变更）。
   - Record 简写 `{ a }` 与模式简写 `{ a }` 遇到任何保留字（含大小写不敏感的 `and`/`or`/`xor`）报语法错误；
   - `match` 与 `if`/`let` 一样只出现在 `expr` 顶层，`1 + (match ...)` 需加括号。
3. **构造器命名空间与顶层用户类型规则**：
   - `Connector::*`、`HttpProtocol::*` 及用户声明的 `Route::*` 等枚举**强制使用限定名 `Enum::Variant`**，在独立的构造器/类型命名空间解析，不被 `let Connector = 1` 遮蔽；
   - `Some(x)` / `None` 作为内置 prelude 构造器导出（`Option::Some(x)` / `Option::None` 同样合法）；在模式匹配中，裸 `None` 优先解析为构造器而非变量绑定；
   - 顶层 `type_decl` 按声明顺序依次 lower 为 `Arc<RecordDef>` / `Arc<EnumDef>` 注册进本次编译的局部环境（与宿主类型底层完全同构）：
     - 只能引用宿主已注册类型或**排在自身之前**的顶层用户类型，天然禁止自引用/互递归，无 `Arc` 环引用风险；
     - **禁止对 Enum 建类型别名**（如 `type C = Connector;` 编译报错，避免引入 `C::Deny` 别名构造器歧义）；
     - 禁止重名声明或遮蔽宿主已注册类型；未被引用的顶层 Record 别名可提示 warning（或死声明提示）；
     - **防 DAG 指数展开**：每次 lower 一个 `type_decl` 时立即执行 `exceeds_size(MAX_TYPE_SIZE)`；`RecordDef.fingerprint` 必须由子节点 fingerprint 组合计算（不得展开遍历整棵树）；`PartialEq` 先比 `Arc::ptr_eq` / `fingerprint` 再回退结构比较；
     - 用户类型的 `FieldDef.literal_only` 恒为 `false`；
     - 宿主在编译结束时校验 `program.output_type()`（如 `Boolean` / `String` / `Connector`），确保用户类型只在脚本内部流转；同时约定带 `Any` 形参的宿主函数需容忍未知 `enum_id` 的 `Value::Variant`。
4. **AST 命名与深度限制**：
   - 因 [`milu/src/script/ir.rs`](file:///Users/bearice/Working/github/redproxy-rs/milu/src/script/ir.rs#L95) 已有正则 `Pattern`，模式匹配 IR 命名为 `MatchPat`；
   - `{ ... }`、`match ... with ... end` 与嵌套 `MatchPat` 均受 `MAX_DEPTH = 256` 和 `MAX_AST_DEPTH = 320` 约束。

---

### 3.2 统一类型系统设计（`milu/src/script/types.rs` & `env.rs`）

#### 3.2.1 统一用 `Arc<RecordDef>` / `Arc<EnumDef>`（无 `Env` ID 注册表）

与现有 `Type::Object(Arc<ObjectType>)` 保持一致，彻底避免 `Env::clone()` 共享 `env_id` 导致的类型混淆：

```rust
#[derive(Debug, Clone)]
pub struct FieldDef {
    pub ty: Type,
    /// 可省略字段：当且仅当 optional == true 时，ty 必须为 Type::Option(inner)。
    /// 宿主构造时允许省略该字段（conform 自动补 None），也允许传裸 inner（自动包 Some）或显式传 Option<inner>。
    pub optional: bool,
    /// 若为 true，该字段值必须是构造器实参中可静态判定的字符串字面量（见 §3.3.3）。
    pub literal_only: bool,
}

#[derive(Debug, Clone)]
pub struct RecordDef {
    /// 仅用于错误消息与展示（匿名记录为 None，宿主 Schema 记录为 Some("SocksConfig")）
    pub name: Option<Arc<str>>,
    pub fields: BTreeMap<Arc<str>, FieldDef>,
    pub allow_unknown: bool,
    /// 预计算结构指纹，加速 InstKey Hash/Eq
    pub fingerprint: u64,
}

#[derive(Debug, Clone)]
pub struct VariantDef {
    pub name: Arc<str>,
    pub payload: Option<Type>,
    /// 单参构造器的字面量约束（例如 Connector::Static(string)）
    pub literal_only: bool,
}

#[derive(Debug, Clone)]
pub struct EnumDef {
    /// 全局单调分配的唯一定义 ID（AtomicU64），Eq/Hash O(1)
    pub id: u64,
    pub name: Arc<str>,
    pub variants: Vec<VariantDef>,
}
```

#### 3.2.2 `Type` 枚举扩展

```rust
pub enum Type {
    String,
    Integer,
    Boolean,
    Array(Box<Type>),
    Tuple(Vec<Type>),
    /// 内置泛型可选类型（运行时复用 VariantVal，零额外堆分配）
    Option(Box<Type>),
    /// 统一的结构化记录类型（涵盖匿名 Record 字面量与宿主带 Schema 约束的记录）
    Record(Arc<RecordDef>),
    /// 宿主注册的代数数据类型（Tagged Enum，按 EnumDef.id 比较）
    Enum(Arc<EnumDef>),
    Object(Arc<ObjectType>),
    Function(Arc<FunctionType>),
    Any,
    Never,
}
```

> **类型大小与防御**：
> - `Type::Option(t)` 计 `1 + size(t)`；
> - `Type::Record(r)` 计 `1 + sum(size(f.ty))`；
> - `Type::Enum(_)` 计 `1`（与 `Object` 一致）。
> - 同步修复 [`compile.rs:1084`](file:///Users/bearice/Working/github/redproxy-rs/milu/src/script/compile.rs#L1082-L1084) 的 `NodeKind::Const(_) => Ok(Type::String)` 兜底分支，改为穷尽匹配所有 `Value` 变体。

---

### 3.3 静态类型检查与规范化规则（`milu/src/script/compile.rs`）

#### 3.3.1 可选字段的规范化模型（解决共享 IR 实例化冲突）

因 Milu 先 lower 后按调用点多次实例化同一棵共享 IR，**IR 不区分 `Field` 与 `OptionalField`**，而是将可选性完全规范化进值里：
- **规则**：RecordDef（含宿主 Schema 与用户顶层 `type` 声明）中凡可省略字段，声明为 `optional: true, ty: Type::Option(T)`；
- **跨边界 `conform`**：当值跨入**所有 Variant 构造（宿主 Enum 与用户 Enum 均适用）、HostFn 形参、程序输出**边界时，`conform` 按目标类型**递归**执行规范化（进入 `Option`、`Array`、`Tuple` 与嵌套 `Record`）：
  1. 省略的可选字段补 `None`；
  2. 传入裸 `T` 的可选字段自动包装为 `Some(T)`；
  3. 显式传入 `Option<T>` 的保持原样；
  4. 字段内的带值 `HostObject`（如 `request.target`）按声明类型强制转为基础值。
- **递归触发条件**：现有 `conform` 仅在 `mentions_objects()` 时递归，新增 `Type::needs_conform(&self) -> bool`（`mentions_objects()` 或类型内部包含带 `optional: true` 字段的 `RecordDef`），确保纯数据嵌套 Record 也能触发规范化。
- **读取字段**：经 `conform` 后的 Record 所有已声明字段均已存在，字段访问统一走 `NodeKind::Field`，可选字段天然得到 `Option<T>` 值，运行时无需任何字段元数据查询。
- `Code` 持有所有 Variant（含宿主与用户 Enum）及 HostFn 边界所需的 `Type` 定义（`Arc<RecordDef>` / `Arc<EnumDef>`），以支持运行时 `conform` 与 `Any` 边界上的 `has_type` 检查。

#### 3.3.2 `compatible`、`explain_mismatch` 与 `join`

- **热路径 `compatible(actual, want) -> bool`** 保持零分配；仅在失败时调用冷路径 `explain_mismatch(actual, want) -> String` 生成带嵌套字段路径（如 `auth.username`）的错误信息。
- **`compatible(Record(a), Record(b))`**：
  - 遍历 `b.fields`：
    - 若 `!f.optional`：要求 `a` 中必有键 `k` 且 `compatible(a[k].ty, f.ty)`；
    - 若 `f.optional`（`f.ty == Option(inner)`）：若 `a` 省略 `k` 合法；若存在则要求 `compatible(a[k].ty, Option(inner)) || compatible(a[k].ty, inner)`；
  - 遍历 `a.fields`：若 `k` 不在 `b.fields` 且 `!b.allow_unknown`，返回 `false`（冷路径报 `unknown field '{k}'`）；
  - **含 `literal_only` 字段的目标 `RecordDef`**：在纯类型层面的 `compatible` 路径中（例如 `let` 绑定的整条 Record、函数返回值）一律判为不兼容并给出明确报错；此类目标**只能**经由 §3.3.3 的内联 Record 构造器路径接受。
- **`compatible(Option(a), Option(b))`**：`compatible(a, b)`（`None` 为 `Option(Never)`，兼容任意 `Option(T)`）。
- **`compatible(Enum(a), Enum(b))`**：`a.id == b.id`。
- **`join(a, b)`**：
  - `Option(x), Option(y)` => `join(x, y).map(Type::option_of)`；
  - `Record(a), Record(b)`：若指向同一 `RecordDef`（`Arc::ptr_eq` 或完全相同的定义）直接返回原 `RecordDef`（保留类型名与 `optional` 标记）；否则若键集合完全相同且逐字段可 `join` 返回匿名 `Record`（否则返回 `None`）；
  - `Enum(a), Enum(b)`：`if a.id == b.id { Some(Enum(a)) } else { None }`。

#### 3.3.3 `literal_only` 节点级约束与字面量收集

用于 `Connector::Static(name)`、`Connector::Derive({ base, tag, .. })`、`tlsProfile`、`tag` 等需在加载期静态校验引用存在性与指标基数有界的字段：

- **允许形式（仅在 expected 下推路径上的构造器直接实参检查）**：
  - 若构造器 payload 是 Record，则实参**必须是内联 Record 字面量**，且 `literal_only` 字段必须作为显式键值对给出（不能来自 Spread、不能来自 `let` 绑定的整条 Record 或函数返回值）；
  - 字段值（或单参 Variant 如 `Connector::Static(arg)` 的 `arg`）节点只允许：
    1. `NodeKind::Const(Value::String(s))`；
    2. `NodeKind::If(c, a, b)`（含三元 `? :`）且 `a`、`b` 均满足本规则；
    3. `NodeKind::Match` 且所有 arm body 均满足本规则；
    4. `NodeKind::Slot`（`let` 绑定）且该槽的值节点递归满足本规则（受 `check_cycles` 无环与 `MAX_CHECK_DEPTH` 保证终止）。
  - 遇到 `Arg`、`Global`、`Call`、`Template`（含插值）或非内联 Record，报编译错误：
    `field 'base' of Connector::Derive must be a string literal written in the constructor`。
- **与实例化/回滚的交互**：
  - 收集结果存入 `Checker` 的 `BTreeMap<LiteralSlotKey, BTreeSet<Arc<str>>>`（**不进 `journal`**，重复实例化和 fixpoint 回滚时做集合并集天然幂等）；
  - **未调用的辅助函数（死代码）中的字面量引用同样会被校验**；
  - 辅助函数体内写内联字面量合法（如 `let mk(h) = Connector::Derive({ base: "tpl", server: h }) in mk(x)`），仅当 `base` 来自函数形参时报错。
- **暴露给宿主**：`Program::referenced_literals(&self, key: &LiteralSlotKey) -> &BTreeSet<Arc<str>>`。

#### 3.3.4 轻量双向类型检查（Expected Type 下推）

`Checker::check_expected(node, env, expected: Option<&Type>)` 在以下节点透传 `expected`：
1. **所有** `Variant` 构造实参（宿主 Enum 与用户 Enum 均透传 `variant.payload`）；
2. `CallHost` 实参（透传 `params[i]`）；
3. `If(c, a, b)`（两分支透传 `expected`，均兼容则返回 `expected`）；
4. `Match` 各 arm body；
5. `Let` 的 `body` 与括号表达式；
6. `Record` 字面量（当 `expected == Some(Type::Record(def))` 时，对每个字段下推 `def.fields[k].ty`，支持嵌套 `if`）。

> **已知边界**：`expected` 不进入函数实例化缓存键 `InstKey`，也不改变 `let` 绑定在定义处的推导类型。因此 `let mk(a) = if a then { server: h, port: 1, auth: u } else { server: h, port: 1 } in Connector::Socks(mk(x))` 会在 `mk` 内部的 `if` 处报 `join` 失败；改为在 `if` 内直接构造 `Connector::Socks(...)`，或让两分支统一写 `auth: Some(u)` / `auth: None` 即可。

#### 3.3.5 Record Spread (`{ ..base, k: v }`) 规则
- **v1（Phase 1a）**：Spread 源必须是匿名 `Type::Record`；
- **v1.1（规范化值就位后可放开）**：宿主 Record 经 `conform` 后所有可选字段均为显式 `Option<T>`，Spread 展开语义完全确定；
- 同一 Record 字面量中显式写出重复键（`{ a: 1, a: 2 }`）报编译错误；Spread 后显式写同名键表示覆盖（但 `literal_only` 字段不能由 Spread 提供）。

#### 3.3.6 `match` 模式检查与 Maranget Usefulness 穷尽性算法

采用标准 **Maranget usefulness 算法**（处理嵌套、元组、Record 解构与重复分支）：
1. **具象类型（`Enum`/`Option`/`Boolean`/`Tuple`/`Record`/标量）**：
   - 逐个 arm 检查 `useful(previous_unconditional_patterns, current_pattern)`：若 `!useful` => 报编译错误 `unreachable match arm`；含 `if` 守卫的 arm 不加入无条件集合。
   - 全部 arm 检查完后，若 `useful(previous_unconditional_patterns, Wildcard)` => 报编译错误 `non-exhaustive match` 并输出算法生成的缺失见证模式（如 `Connector::Deny`、`(true, None)`）。
2. **`Type::Any`（未调用函数 `check_uncalled` 与 `find` 结果）**：
   - 收集所有 arm 的头构造器（忽略 `_` 和变量绑定）：
     - 全属于同一 ADT（`Option` 或同一 `Enum`）=> 将 scrutinee 反推为该 ADT 做模式类型检查与 usefulness 穷尽检查；
     - 全为 `Boolean` 字面量 => 按 `Boolean` 做穷尽检查；
     - 全为 `Integer` 或全为 `String` 字面量 => 要求有通配分支；
     - 只有通配/绑定 => 无约束，视为穷尽；
     - **构造器家族混用**（如 `Some(1) -> ... | "x" -> ...`）=> 报编译错误 `match patterns have incompatible types`。
   - **运行时护栏**：对 `Any` 反推的 `match`，入口插入一次 `has_type` 校验（类型不符直接报错）；每个 `match` 末尾保留兜底错误 `no arm matched for <value>`。
3. **`Type::Never`**：跳过穷尽性检查（不可达代码）。

---

### 3.4 IR、运行时值与内置函数审计（`ir.rs` / `value.rs` / `eval.rs` / `builtins.rs`）

- **`Value` 新增（轻量、O(1) clone）**：
  - `Value::Record(RecordVal)`：`Arc<RecordInner>`，内部按字段名升序存 `Vec<(Arc<str>, Value)>` + `depth` / `size` / `objects`；
  - `Value::Variant(VariantVal)`：`Arc<VariantInner>`，存 `{ enum_id, enum_name, tag, tag_name, payload: Option<Value>, depth, size, objects }`；
  - **`Option` 运行时复用 `VariantVal`**（内建 `OPTION_ENUM_ID`，`tag = 0` 为 `None`、`tag = 1` 为 `Some(v)`）。
- **同步审计路径**：
  - `eval.rs`：`has_type`、`conform`、`force_deep`、`Eq`/`Hash`；
  - `compile.rs`：`interpolation_error`（`Record`/`Enum`/`Option` 提示使用 `to_string`）；
  - `builtins.rs`：审查 `==`、`to_string`、`hash`、`sort`、`elem`/`_:`、`find` 等按 `Type` 分派分支；
  - `HostObject`：新增默认方法 `type_name(&self) -> Option<&str>` 与 `as_any(&self) -> Option<&(dyn Any + Send + Sync)>`。

---

## 4. Part B：redproxy-rs 引擎端详细设计

### 4.1 宿主 `Connector` ADT 与字段 Schema

引擎在 `src/connectors/script_schema.rs` 定义向 Milu 注册的 `Connector` ADT，并通过轻量的 `milu::Value -> serde_yaml_ng::Value` 转换器对接现有 [`connectors::from_value`](file:///Users/bearice/Working/github/redproxy-rs/src/connectors/mod.rs#L57-L84) 作为唯一反序列化与校验真源。

```text
enum Connector {
    Deny,
    Static(String /* literal_only */),
    Derive(DeriveConfig),
    Direct(DirectDynamicConfig),
    Socks(SocksDynamicConfig),
    Http(HttpDynamicConfig),
    Httpx(HttpxDynamicConfig),
    Quic(QuicDynamicConfig),          // #[cfg(feature = "quic")]
    Ssh(SshDynamicConfig),            // #[cfg(feature = "ssh")]
}
```

#### 各变体字段与运行策略表

| 变体 | 脚本可见字段（`?` 表示 `Option<T>` 可省略，`*` 表示 `literal_only`） | 说明 |
| :--- | :--- | :--- |
| `Deny` | 无 | 显式拒绝请求 |
| `Static` | `string*` | 引用静态非模板 Connector；加载期绑定 `Arc` 快照 |
| `Derive` | `base: string*`, `server?: string`, `port?: int`, `bind?: string`, `overrideBindAddress?: string`, `fwmark?: int`, `keepalive?: bool`, `auth?: Auth`, `username?: string`, `password?: string`, `forceConnect?: bool`, `version?: int`, `fingerprint?: string`, `tag?: string*` | 基于静态模板（`template: true`）或普通静态 Connector，通过**按基座类型的显式“脚本字段 → YAML 路径”映射表**合并覆盖（不依赖 `serde` 未知字段报错，因各 Connector 未开 `deny_unknown_fields`）；不在映射表中的键在 `prepare_rules` 加载期直接报错（Phase 2 禁止在 `Derive` 实参中使用 Spread，保证键集合静态已知）；`base` 不可为 `LoadBalanceConnector`；**Phase 2 仅开放 `Direct`/`Socks`/`Http`/`Ssh` 作为基座，`Httpx`/`Quic` 待 Phase 3 池化就绪后开放** |
| `Direct` | `bind?: string`, `overrideBindAddress?: string`, `keepalive?: bool`, `fwmark?: int`, `tag?: string*` | **保留完整能力**（含 `TcpBind`/`UdpBind`、`bind`、`fwmark`）；按请求直建，注入共享 DNS resolver 与共享 `udp_binds` |
| `Socks` | `server: string`, `port: int`, `version?: int`, `auth?: Auth`, `tlsProfile?: string*`, `tag?: string*` | 按请求直建；TLS 通过预声明 `tlsProfile` 复用已初始化 `Arc<ClientConfig>` |
| `Http` | `server: string`, `port: int`, `forceConnect?: bool`, `auth?: Auth`, `tlsProfile?: string*`, `tag?: string*` | 按请求直建；TLS 通过 `tlsProfile` 复用 |
| `Httpx` | `server: string`, `port: int`, `protocol?: HttpProtocol`, `enableForwardProxy?: bool`, `interceptWebsocketUpgrades?: bool`, `auth?: Auth`, `tlsProfile?: string*`, `connectTimeoutSecs?: int`, `tag?: string*` | 入 `DynamicConnectorPool`；`HttpProtocol` 为嵌套 ADT：`Http1({ keepAlive? }) \| H2({ maxConcurrentStreams? }) \| H3({})`；TLS 走 `(tlsProfile, ALPN)` 缓存 |
| `Quic` | `server: string`, `port: int`, `tlsProfile: string*`, `bbr?: bool`, `inlineUdp?: bool`, `tag?: string*` | 入 `DynamicConnectorPool`；强制 `bind = "[::]:0"`（避免端口冲突）；前置修复 `QuicConnector` 阻塞 DNS 为异步 |
| `Ssh` | `server: string`, `port?: int`, `username: string`, `password: string`, `fingerprint?: string`, `inactivityTimeoutSecs?: int`, `tag?: string*` | 按请求直建（SSH 本来即每请求建 session）；直接构造时 `password` **必填**（私钥认证走 `Derive` 继承静态模板）；沿用现有 `SshConnectorConfig` 语义（未传 `fingerprint` 时默认 `InsecureAcceptAny`） |

> **Derive 显式字段映射表示例**（解决各 Connector YAML 嵌套结构不一致且缺少 `deny_unknown_fields` 的问题）：
> - `Direct`：`bind` → `bind`、`overrideBindAddress` → `overrideBindAddress`、`fwmark` → `fwmark`、`keepalive` → `keepalive`
> - `Socks`：`server` → `server`、`port` → `port`、`version` → `version`、`auth` → `auth`（`{username, password}`）
> - `Http`：`server` → `server`、`port` → `port`、`forceConnect` → `forceConnect`、`auth` → `auth`（`{username, password}`）
> - `Ssh`：`server` → `server`、`port` → `port`、`username` → `username`、`password` → `auth: { type: "password", password }`、`fingerprint` → `serverKeyVerification: { type: "fingerprint", fingerprint }`
> - `Httpx`（Phase 3）：`server`、`port`、`auth`
> - `Quic`（Phase 3）：`server`、`port`（`bind` 强制 `[::]:0`）
> - 合并后一律移除 `template` 键，并将 `name` 覆写为内部自增名 `dyn#<N>`。

> **公用辅助 Schema**：`Auth = { username: string, password: string }`。

---

### 4.2 静态模板（`template: true`）与共享只读资源（TLS / DNS / UDP-Bind）

#### 4.2.1 极简模板配置

在 YAML `connectors:` 中仅需增加布尔字段 `template: true`（默认 `false`），模板本身必须是**完整、可独立通过 `from_value` + `validate_dry_run()` 的合法配置**（例如占位 `server: "127.0.0.1", port: 1`）：

```yaml
connectors:
  - name: corp_socks_tpl
    type: socks
    template: true          # 不建长连接池/不绑固定端口，不允许静态规则或 LB 直接引用；可供 Derive 覆盖可变字段
    server: 127.0.0.1
    port: 1080
    tls:
      ca: /etc/redproxy/corp-ca.pem
      auth:
        cert: /etc/redproxy/client.pem
        key: /etc/redproxy/client.key
```

#### 4.2.2 加载期急切初始化与资源共享（零热路径文件 I/O）

1. **模板加载直接复用 `validate_dry_run()`**：
   - 加载/热重载时对模板执行 `from_value` + `validate_dry_run()`（对 `Socks`/`Http`/`Direct`/`Ssh` 与 `init()` 等价；对 `Quic`/`Httpx` 仅初始化 TLS 凭据而不绑 UDP 端口或创建连接池），证书路径错/PEM 损坏在 `-t` 与加载期即刻暴露；
   - `setup_connector_registry_for` 禁止 `LoadBalanceConnector` 引用 `template: true` 的 Connector；`build_validated_components` 与 `prepare_rules` 均禁止静态规则 `target: <template>`；
   - 保留已验证的模板实例及其原始 `serde_yaml_ng::Value` 快照，并纳入 [`server.rs:395-418`](file:///Users/bearice/Working/github/redproxy-rs/src/server.rs#L395-L418) 的 `can_reuse` 逻辑（YAML 未变且非 `force_refresh` 时保留同一实例与实例序号）；
   - 为 `HttpxConnector` 覆写 `validate_dry_run()`，使其仅校验配置与 `tls.init()`，不创建连接池也不 `spawn` h1 cleanup task；同时在 Phase 0 为 `TlsClientConfig` 加上 `#[serde(deny_unknown_fields)]`，防止证书字段拼错静默失效。
2. **`tlsProfiles` 按 `(profile, ALPN)` 缓存 `Arc<ClientConfig>`**：
   - 在 `config.yaml` 新增可选顶层 `tlsProfiles: HashMap<String, TlsClientConfig>`；
   - 加载期校验全部 profile，按 `(profile_name, alpn_protocols)` 缓存已初始化的 `Arc<rustls::ClientConfig>`，`force_refresh` 时重建。
3. **DNS Resolver 共享与 `init()` 幂等化**：
   - `AddressFamily` 为 `V4Only / V6Only / V4First / V6First`（默认 `V6First`），`DnsConfig` 内部持有 `resolver: Option<Arc<Resolver>>`，`clone()` 廉价共享 resolver；
   - 引擎按 `servers` 配置缓存已初始化的 `DnsConfig`；按请求构造 `Direct` 时 `clone` 一份、按 `bind` 地址族覆写 `family`、包入新 `Arc`；
   - **幂等化三处 `init()`**：
     - [`DirectConnector::init`](file:///Users/bearice/Working/github/redproxy-rs/src/connectors/direct.rs#L104)：`Arc::get_mut(&mut self.dns).unwrap()` 改为 `Arc::make_mut(&mut self.dns)`；
     - `DnsConfig::init`：若 `resolver.is_some()` 直接返回 `Ok(())`；
     - `TlsClientConfig::init`：若 `client_config.is_some()` 且 ALPN 未变直接返回 `Ok(())`。
4. **Derive 混合实现**：
   - 语义上以“覆盖字段合并到模板原始 YAML -> `from_value`”为唯一真源；
   - 资源上为 `Connector` trait 增加可选方法 `fn derive_with(&self, merged_yaml: &Value) -> Result<ConnectorRef>`（默认回退 `from_value`），带 TLS/DNS 的 Connector 覆写它以直接注入基座已初始化的 `Arc<ClientConfig>` / `DnsConfig`。
5. **动态 `Direct` 的 `udp_binds` 粘性**：
   - 引擎维护按 `Option<IpAddr>`（`bind` IP）分组的共享 `Arc<CHashMap<String, SocketAddr>>`，构造动态 `DirectConnector` 时注入，保留 TPROXY full-cone UDP 端口粘性。

---

### 4.3 分层实例化策略：轻量直建 vs 有状态池化（`DynamicConnectorPool`）

#### 4.3.1 按状态分层
- **轻量无状态（`Direct`、`Socks`、`Http`、`Ssh`）**：不进入动态池，注入共享 DNS/TLS/`udp_binds` 后按请求直接构造，请求结束随 `Arc` 释放。
- **有状态重资源（`Httpx`、`Quic`）**：进入 `DynamicConnectorPool`，复用 H1/H2/H3 连接池与 QUIC Endpoint/连接。

#### 4.3.2 `DynamicConnectorPool` 机制（`src/connectors/dynamic_pool.rs`）

配置保持极简（仅关注内存/FD 防泄漏）：

```yaml
dynamicConnectors:
  enabled: true                # 设为 false 时，含 Static/Deny 以外变体的规则在加载期报错
  maxEntries: 256              # 有状态池容量上限（防内存与 FD 泄漏）
  idleTimeoutSecs: 300         # 空闲自动淘汰时间
  initTimeoutSecs: 10          # 单个有状态 connector init() 超时
```

1. **缓存键（`CanonicalSpecKey`）**：
   - 归一化默认值（如 `Httpx.protocol` 缺省补 `Http1 { keepAlive: true }`、`Quic.bbr` 缺省补 `true`），所有字段有序参与 Hash/Eq；
   - `Derive` 派生条目将**基座实例序号（`base_instance_id: u64`）**纳入键中（不用全局 `config_generation`）：仅当模板 YAML 修改或 `force_refresh` 重建模板时旧池条目失活，改规则/改 access log 不会误清空池；
   - 所有动态构造的 Connector（池化与轻量直建共用同一全局原子计数器）内部 `name()` 统一使用单调自增序号（如 `dyn#42`）。
2. **Single-Flight + 独立任务超时**：
   - 多个请求并发命中同一个未缓存键时，仅由首个任务 `tokio::spawn` 独立初始化任务执行 `build -> init() -> verify()`（带 `initTimeoutSecs` 超时，避免发起方取消拖死等待者）；
   - 初始化失败**不写入缓存**，允许上游恢复后立即重试。
3. **淘汰与优雅停机（无 Draining 状态机）**：
   - `QuicConnector::shutdown` 仅清缓存连接句柄不中断在途流，`HttpxConnector` 依赖 `Slots::orphaned + LINGER` 自然排空，“**`shutdown()` 不破坏在途会话**”确立为 `Connector` trait 契约（为各 Connector 补回归测试）；
   - 淘汰时直接从 map 移除并 drop（必要时异步调用 `shutdown()`）；优雅停机 Phase 5 统一调用 `dynamic_pool.shutdown_all().await`。

---

### 4.4 规则引擎接入、快照绑定与热重载

#### 4.4.1 单一形态：`Rule` 扩展 `targetScript`

统一在 [`Rule`](file:///Users/bearice/Working/github/redproxy-rs/src/rules/mod.rs#L30-L42) 上扩展，不引入 `type: script` Connector：

```yaml
rules:
  # 现有静态规则（100% 兼容）
  - filter: request.target.port == 443
    target: my_https_proxy

  # 动态路由规则（target 与 targetScript 互斥，必填其一；filter 可选）
  - name: tenant_router            # 可选，若提供需在 rules 内唯一，用作默认 metric_label
    filter: request.listener == "socks_in"
    targetScript: |
      let pwd = match env("UPSTREAM_PROXY_PASS") with
      | Some(p) -> p
      | None -> ""
      end in
      match extra(request, "user") with
      | Some(u) -> Connector::Derive({
          base: "corp_socks_tpl",
          server: `egress-${u}.internal`,
          port: 1080,
          auth: { username: u, password: pwd }
        })
      | None -> Connector::Deny
      end
```

#### 4.4.2 规则快照绑定与热重载去重
- 在 `RulesManager::prepare_rules` 阶段：
  1. 校验 `target` 与 `targetScript` 互斥、校验 `name` 唯一性；
  2. 编译 `targetScript`，确认 `output_type() == Type::Enum(connector_enum)`；若 `dynamicConnectors.enabled == false` 且脚本构造了除 `Deny`/`Static` 外的变体，加载期报错；
  3. 从 `Program::referenced_literals(...)` 取出该规则引用的所有 `Static`、`Derive.base`、`tlsProfile` 名称并一次性校验存在性（`Static` 不可指向 `template: true`；`Derive.base` 不可为 `LoadBalanceConnector`；按基座类型静态校验 `Derive` 覆盖键集合都在对应映射表内）；
  4. 将这些引用绑定为该规则私有的不可变快照 `RuleBindings`，运行时完全不查 `ProxyServer::connectors`，消除热重载切换窗口竞态。
- 修复 [`build_validated_components`](file:///Users/bearice/Working/github/redproxy-rs/src/server.rs#L435-L446) 直接对 `validated.connectors` 执行完整的 `RulesManager::prepare_rules`，使 [`apply_config_locked`](file:///Users/bearice/Working/github/redproxy-rs/src/server.rs#L274-L278) 可直接 `commit_rules(validated.rules)`，避免二次编译规则。
- 保持 `/api/rules`（GET/POST）路由与权限现状不变；`/api/scripts/test` 新增可选 `kind` 参数（区分 `filter` / `accessLog` / `hashBy` 走 `base_env`，`targetScript` 走 `routing_env`），以纯干跑模式执行并返回 `ConnectorSpec` 预览，不创建池条目也不建连。

#### 4.4.3 两阶段求值与错误语义（Fail-Closed）
- `RulesManager::eval_rules(&self, ctx: &ContextRef) -> Result<RuleDecision>`：
  - 持读锁遍历规则，命中后立即返回 `RuleDecision` 并释放锁；
  - `targetScript` 求值报错或 `ConnectorSpec` 校验失败时 **fail-closed**（拒绝该请求并记录规则错误，不静默落入下一条规则）。
- `ProxyServer::process_request` 在无锁状态下将 `RuleDecision::Dynamic` 解析为 `Arc<dyn Connector>`，再统一执行 `has_feature(feature)`、`set_connector(metric_label)`、`set_connector_detail(detail)` 与 `connect(ctx)`。

---

### 4.5 请求上下文、环境变量与可观测性

1. **新增宿主函数（[`src/rules/script_ext.rs`](file:///Users/bearice/Working/github/redproxy-rs/src/rules/script_ext.rs)）**：
   - `extra(request, key) -> Option<string>`：读取 [`ContextProps::extra`](file:///Users/bearice/Working/github/redproxy-rs/src/context.rs#L305)，同步修正 [`src/listeners/socks.rs:221-224`](file:///Users/bearice/Working/github/redproxy-rs/src/listeners/socks.rs#L219-L224) 未认证时不写入 `user = ""`，保持 `None` 语义一致；
   - `env(key) -> Option<string>`：读取进程环境变量 `std::env::var(key).ok()`，方便在脚本中注入凭据或部署参数；
   - 拆分两个 Milu `Env`：`base_env`（用于 `filter`、`access_log`、`hashBy`，含 `request`、`cidr_match`、`extra`、`env`、`Option`）与 `routing_env`（继承 `base_env`，额外注册 `Connector` 等路由 ADT）。
2. **Prometheus 低基数保护**：
   - `ContextProps::connector`（进入 Prometheus `context_state_time` label）保持有界低基数：优先级为 `tag`（`literal_only` 字面量） > `rule.name` > `dynamic:<kind>` 或 `dynamic:derive:<base>`；
   - 新增 `ContextProps::connector_detail: Option<String>` 记录实际目标摘要（如 `socks://egress-alice.internal:1080`），暴露给 AccessLog（`request.connector_detail`）、`/api/live`、`/api/history` 及 Web UI，不进入 Prometheus label；
   - 新增动态池 Prometheus 指标：`dynamic_connector_pool_entries`、`dynamic_connector_cache_total{result="hit|miss|error"}`、`dynamic_connector_evictions_total{reason="lru|idle|shutdown"}`、`dynamic_connector_init_seconds`。

---

## 5. 分阶段实施路线与测试策略

### Phase 0：前置修复与基础解耦（独立 PR）
1. **`-t` 修复**：[`src/main.rs`](file:///Users/bearice/Working/github/redproxy-rs/src/main.rs#L12-L20) 的 `args.config_test` 改为调用 `server.validate_config(...)`，真正执行规则编译与干跑校验。
2. **规则求值与热重载整理**：重构 `RulesManager::eval_rules` 返回 `RuleDecision` 并立即释放锁；`build_validated_components` 内调用完整 `prepare_rules`，使 `apply_config_locked` 直接 `commit_rules(validated.rules)` 避免二次编译；新增可选 `Rule.name` 并完善 `rules_to_sequence`。
3. **底层健壮性修复**：
   - `QuicConnector::create_connection` 的阻塞 `to_socket_addrs()` 改为异步 `tokio::net::lookup_host`；
   - `DirectConnector::init` 改用 `Arc::make_mut`、`DnsConfig::init` 与 `TlsClientConfig::init` 幂等化、`HttpxConnector` 覆写 `validate_dry_run()`、`TlsClientConfig` 加上 `#[serde(deny_unknown_fields)]`；
   - 清理 `listeners/socks.rs` 未认证写空串 `user`，并为各 Connector 补齐“`shutdown()` 不中断在途会话”回归测试。

### Phase 1a：Milu Record / ADT / Option 核心（不含 `match`）
- Parser：`{ ... }` Record 字面量、Spread `..`、`Enum::Variant`、`Some`/`None` prelude、`lookahead_assign_eq` 排除 `=>`。
- Type System：`Arc<RecordDef>`、`Arc<EnumDef>`、`Type::Option`、`compatible` + `explain_mismatch`、`literal_only` 节点检查与字面量收集、轻量 `expected` 下推；修复 `NodeKind::Const(_)` 兜底；`needs_conform()` 与 `join` 保留同 `RecordDef`。
- Runtime：`Value::Record`、`Value::Variant`（`Option` 复用）、递归规范化 `conform`（缺省补 `None` + 裸值包 `Some`）、`HostObject::type_name/as_any`、全量审计 `builtins.rs` / `eval.rs`。

### Phase 1b：Milu `match`、Maranget Usefulness 穷尽性与顶层用户 `type` 声明（顺序在 Phase 2 之前完成）
- Parser：`match` 保留字与 `MatchPat`；顶层 `type_decl`（`type <IDENT> = ...;`，上下文识别且排除 `==`/`=~`/`=>`，位于 `stray_assignment` 之前，禁 `${...}` 内声明）、`Option<T>` 逐字节消费 `>`、`()`/`(T)`/`(T,)` 与表达式对齐、`k?: Option<T>` 报错、单变体前导 `|` 提示；新增 `Script` 解析 API。
- Checker：顶层 `type_decl` 顺序 lower 为 `Arc<RecordDef>` / `Arc<EnumDef>`（禁止递归、禁止重名/遮蔽宿主类型、禁止 Enum 别名、`exceeds_size` + 组合 `fingerprint` 防 DAG 爆炸、用户 Variant 纳入 `conform` 与 `expected` 下推）；Maranget usefulness 算法（穷尽性 + 不可达分支 + witness）、`Type::Any` 构造器反推与混用报错、`Type::Never` 跳过。
- Runtime：`match` 求值、`Any` 反推入口 `has_type` 护栏、兜底错误与 step budget 计费。

### Phase 2：引擎动态路由 MVP（`Deny / Static / Derive` + 轻量直建，依赖 Phase 1b）
- 暴露 `extra(request, key)`、`env(key)` 与 `routing_env`。
- 实现 `Rule.targetScript`、规则私有 `RuleBindings` 快照、fail-closed 求值错误语义、`dynamicConnectors.enabled: false` 加载期校验。
- 实现 `template: true`（复用 `validate_dry_run()` 与 `can_reuse`，禁止静态规则与 LB 引用）、按基座类型的显式“脚本字段 → YAML 路径”映射表（加载期校验键集合，Phase 2 禁止 Derive 使用 Spread）、`derive_with` 资源复用。
- 实现 `Connector::Deny / Static / Derive`（Phase 2 的 `Derive.base` 仅开放 `Direct`/`Socks`/`Http`/`Ssh`）；轻量 Connector 共享 DNS resolver / 基座 TLS / `udp_binds` 按请求直建；落地 `ContextProps::connector_detail` 与低基数指标隔离。

### Phase 3：直接动态构造与有状态池化（`Direct / Socks / Http / Httpx / Quic / Ssh`）
- 实现 `tlsProfiles` 按 `(profile, ALPN)` 缓存 `Arc<ClientConfig>`。
- 实现 `DynamicConnectorPool`（Single-Flight + 独立 spawn 超时 + LRU/TTL + 指标 + 优雅停机），接入 `Httpx` 与 `Quic`（同时开放 `Httpx`/`Quic` 作为 `Derive.base`）。
- 开放 `Direct`（完整能力）/ `Socks` / `Http` / `Httpx` / `Quic` / `Ssh`（直接构造 `password` 必填，沿用默认 `InsecureAcceptAny`）；`/api/scripts/test` 支持 `kind` 参数干跑预览。

### Phase 4：Web UI 与文档完善
- Web UI 规则面板兼容 `targetScript` 展示与编辑；活跃/历史连接面板展示 `connector_detail`；
- 更新 `CONFIG_GUIDE.md`、`milu/MILU_LANG_GUIDE.md` 与 `CHANGELOG.md`。

---

## 6. 最终设计决议汇总

| 议题 | 最终决议 |
| :--- | :--- |
| 1. 信任与安全边界 | 信任配置/脚本作者及控制台 API 访问者；保持 `/api/rules` 现状；支持 `env("KEY") -> Option<string>` 读取环境变量；不做强制 `overridable`/`allowedServers`/密码脱敏拦截 |
| 2. 接入形态 | **只选 `Rule.targetScript`**，保留 `connect()` 前精确 `has_feature()` 与未来扩展 `Pass` 能力 |
| 3. Schema、Record 与用户类型 | **单一 `Type::Record(Arc<RecordDef>)` + `Arc<EnumDef>`**；可选字段统一为 `Option<T>` 并在边界 `conform` 规范化；支持脚本顶层非递归、非泛型 `type` 声明（`type` 上下文识别不占保留字，直接复用底层 `RecordDef`/`EnumDef`） |
| 4. `literal_only` 与快照 | `Static` / `Derive.base` / `tlsProfile` / `tag` 强制内联字面量（支持 `if`/`match`/常量 `let` 槽），`prepare_rules` 绑定规则私有 `Arc` 快照 |
| 5. `match` 与 `Any` | Maranget usefulness 算法；对 `Any` 从头构造器反推类型并加运行时 `has_type` 护栏，混用构造器家族报编译错 |
| 6. 池化与资源共享 | 仅 `Httpx`/`Quic` 入 `DynamicConnectorPool`（容量上限 + idle TTL + Single-Flight，无 Draining/无限流）；轻量 Connector 注入共享 DNS/TLS/`udp_binds` 按请求直建 |
| 7. 模板与 Derive | 极简 `template: true`（完整可校验配置，加载期复用 `validate_dry_run()` 与 `can_reuse`），默认允许覆盖所有可变字段；YAML 合并 + `derive_with` 复用基座 TLS/DNS |
| 8. Direct / SSH 能力 | 动态 `Direct` 保留完整能力（`bind`/`fwmark`/`TcpBind`/`UdpBind`）；动态 `SSH` 沿用现有语义（不强制 `fingerprint`）；TLS/SSH 文件凭据通过 `tlsProfiles` 或 `template` 预加载 |

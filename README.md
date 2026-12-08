# adc-002 Chunk Protocol Workbench

Local run

```bash
npm ci
npm run dev
```

Container run

```bash
docker compose up --build
```

The parser accepts UTF-8 JSON Lines input and lets you compare deterministic byte chunk boundaries.

## 长度前缀帧 + SHA-256 摘要协议（`src/frame.ts`）

### 线格式

```
┌────────┬──────────────┬──────────────────────────────────────────────┐
│ 0x1E   │ LENGTH       │ FRAME BODY（LENGTH 字节）                    │
│ 1 字节 │ 4 字节大端   │  JSON UTF-8 字节 ‖ SHA-256(JSON)（末尾32B）  │
└────────┴──────────────┴──────────────────────────────────────────────┘
```

- `LENGTH = JSON 字节数 + 32`，包含 JSON 字节与摘要，**不含长度字段自身**，也不含 `0x1E` 标记。
- 帧体末尾 32 字节为 `SHA-256(JSON 字节)`，使用 Web Crypto `crypto.subtle`。
- 摘要不匹配的帧**不得进入记录**，整体丢弃。
- 恢复：扫描下一个单字节 `0x1E` 重新同步。帧体中的同值字节（U+001E）必须按 JSON
  转义 `\u001e` 表示（见 `encodeJsonBytes`），因此合法帧体内不出现裸 `0x1E`，恢复点唯一。
- 流式接口 `FrameStreamParser.feed()/finish()` 支持任意大小分块到达；`parseFrameStream()` 为一次性入口。

### 检查顺序（顺序短路）

1. **marker**：首字节必须为 `0x1E`，否则丢弃到下一个 `0x1E` 前的全部杂散字节。
2. **length**：读取 4 字节大端长度；要求 `32 ≤ LENGTH ≤ 64 MiB`（长度偏差在此拦截，不进入摘要检查）。
3. **framing**：流中必须存在完整的 `LENGTH` 字节帧体；不足则等待后续数据，EOF 仍不足报截断。
4. **digest**：帧体末尾 32 字节必须等于 `SHA-256(帧体其余 JSON 字节)`，常量时间比较。
5. **json**：摘要通过后才解析 JSON；通过才进入 `records`。

### 错误范围

| 阶段 | 错误范围（markerOffset 为帧标记绝对偏移） |
| --- | --- |
| marker | 错误字节本身 + 到下一 `0x1E` 前的杂散字节 |
| length | `[markerOffset, markerOffset+5)`（marker 1B + 长度 4B）及恢复前杂散字节 |
| framing | 整帧 `[markerOffset, markerOffset+1+4+LENGTH)`；EOF 截断覆盖到流末尾 |
| digest | 帧体全部 `LENGTH` 字节 `[bodyOffset, bodyOffset+LENGTH)` |
| json | 帧体 JSON 部分（`LENGTH-32` 字节） |

### 测试与核验

```bash
npm test            # 13 项单元测试（node:test，Node 22 类型剥离，无需额外构建）
npm run verify      # 三类必测场景的中文核验报告
npm run typecheck:test
```

核验场景：

1. **声明长度偏差**：`LENGTH=5 < 32`，首错偏移 0、恢复位置 5、记录数 1、丢弃 5B。
2. **摘要错误**：合法长度但篡改摘要末字节，首错偏移 0、恢复位置为第二帧 marker、
   摘要帧 2（含坏帧）、记录数 1、丢弃整帧字节。
3. **首帧 marker 损坏后接有效帧**：首错偏移 0、恢复位置为杂散字节后的 `0x1E`、记录数 1。

另含分块不变性（1/2/3/5/8/13 字节切块结果一致）、EOF 截断、同值字节转义往返、
摘要区随机含 `0x1E` 不误同步等测试。

`ParseSummary` 同时报告：摘要帧数 `digestFrameCount`、记录数 `recordCount`、
被丢弃字节数 `discardedBytes`、首错偏移与恢复位置。

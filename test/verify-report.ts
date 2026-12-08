/**
 * 需求核验报告：声明长度偏差 / 摘要错误 / 首帧损坏后接有效帧
 * 运行：node --experimental-strip-types test/verify-report.ts
 */
import assert from 'node:assert/strict'
import {
  buildFrame,
  parseFrameStream,
  concatBytes,
  CHECK_ORDER,
  ERROR_RANGES,
  DIGEST_BYTES,
  LENGTH_PREFIX_BYTES,
  type FrameStreamResult,
} from '../src/frame.ts'

const line = (title: string) => {
  console.log(`\n${'═'.repeat(72)}\n ${title}\n${'═'.repeat(72)}`)
}
const hex = (b: Uint8Array, max = 24) =>
  [...b.slice(0, max)].map((x) => x.toString(16).padStart(2, '0')).join(' ') +
  (b.length > max ? ` … (+${b.length - max} 字节)` : '')
const statusZh: Record<string, string> = {
  accepted: '接受',
  marker_error: '标记错误',
  length_deviation: '长度偏差',
  truncated: 'EOF截断',
  digest_error: '摘要错误',
  json_error: 'JSON错误',
}

function printEvents(res: FrameStreamResult) {
  console.log('  帧事件：')
  for (const e of res.events) {
    console.log(
      `   - [${statusZh[e.status]}] marker@${e.markerOffset} body@${e.bodyOffset} ` +
        `声明长度=${e.declaredLength ?? '—'} 丢弃=${e.discarded}B ` +
        `恢复位置=${e.recoveryOffset ?? '无'}`,
    )
    console.log(`     ${e.message}`)
  }
  const s = res.summary
  console.log('  汇总：')
  console.log(
    `   - 摘要帧 digestFrameCount = ${s.digestFrameCount}（到达 SHA-256 检查的帧，含失败帧）`,
  )
  console.log(`   - 记录数 recordCount       = ${s.recordCount}（校验全部通过、实际入库）`)
  console.log(`   - 丢弃字节 discardedBytes  = ${s.discardedBytes}`)
  console.log(
    `   - 首错偏移 firstErrorOffset=${s.firstErrorOffset}，恢复位置 firstRecoveryOffset=${s.firstRecoveryOffset}，错误事件 ${s.errorCount} 个`,
  )
}

async function main() {
  const v2 = { type: 'metric', seq: 2, ok: true }
  const v3 = { type: 'close', seq: 3 }

  // ── 场景 1：声明长度偏差（LENGTH=5 < 32B 最小摘要）────────────────────────
  line('场景 1 / 声明长度偏差')
  const badLength = Uint8Array.of(0x1e, 0x00, 0x00, 0x00, 0x05)
  const frameB = await buildFrame(v2)
  console.log(`  坏帧头（${badLength.length}B）: ${hex(badLength)}  → 声明 LENGTH=5，小于 32 字节摘要`)
  console.log(`  有效帧 B（${frameB.length}B）: ${hex(frameB)}`)
  const r1 = await parseFrameStream(concatBytes([badLength, frameB]))
  printEvents(r1)
  assert.equal(r1.events[0].status, 'length_deviation')
  assert.equal(r1.summary.firstErrorOffset, 0)
  assert.equal(r1.summary.firstRecoveryOffset, 5)
  assert.equal(r1.summary.recordCount, 1)
  assert.equal(r1.summary.digestFrameCount, 1)
  assert.equal(r1.summary.discardedBytes, 5)
  console.log('  断言：首错偏移=0 ✓ 恢复位置=5 ✓ 记录数=1 ✓ 丢弃=5B ✓ 坏头未进入摘要检查 ✓')

  // ── 场景 2：摘要错误（合法长度，帧尾摘要被篡改）──────────────────────────
  line('场景 2 / 摘要错误')
  const frameA = await buildFrame({ type: 'hello', seq: 1 })
  const frameAEnd = frameA.length - 1
  frameA[frameAEnd] = frameA[frameAEnd] ^ 0xff
  const frameC = await buildFrame(v3)
  console.log(`  帧 A（${frameA.length}B，末字节已篡改）: ${hex(frameA)}`)
  console.log(`  帧 C（${frameC.length}B，有效）       : ${hex(frameC)}`)
  const r2 = await parseFrameStream(concatBytes([frameA, frameC]))
  printEvents(r2)
  assert.equal(r2.events[0].status, 'digest_error')
  assert.equal(r2.summary.firstErrorOffset, 0)
  assert.equal(r2.summary.firstRecoveryOffset, frameA.length)
  assert.equal(r2.summary.recordCount, 1)
  assert.equal(r2.summary.digestFrameCount, 2)
  assert.equal(r2.summary.discardedBytes, frameA.length)
  console.log(
    `  断言：首错偏移=0 ✓ 恢复位置=${frameA.length} ✓ 记录数=1 ✓ 摘要帧=2 ✓ 丢弃=${frameA.length}B ✓ 坏帧未入库 ✓`,
  )

  // ── 场景 3：首帧 marker 损坏，后接有效帧 ─────────────────────────────────
  line('场景 3 / 首帧损坏（marker 错误）后接有效帧')
  const stray = Uint8Array.of(0x7b, 0x22, 0x78, 0x22, 0x3a, 0x31, 0x7d) // {"x":1}，无 0x1E
  console.log(`  杂散字节（${stray.length}B）: ${hex(stray)}`)
  console.log(`  有效帧 B（${frameB.length}B）: ${hex(frameB)}`)
  const r3 = await parseFrameStream(concatBytes([stray, frameB]))
  printEvents(r3)
  assert.equal(r3.events[0].status, 'marker_error')
  assert.equal(r3.summary.firstErrorOffset, 0)
  assert.equal(r3.summary.firstRecoveryOffset, stray.length)
  assert.equal(r3.summary.recordCount, 1)
  assert.equal(r3.summary.digestFrameCount, 1)
  assert.equal(r3.summary.discardedBytes, stray.length)
  console.log(
    `  断言：首错偏移=0 ✓ 恢复位置=${stray.length}（下一帧单字节 0x1E）✓ 记录数=1 ✓ 丢弃=${stray.length}B ✓`,
  )

  // ── 检查顺序与错误范围 ───────────────────────────────────────────────────
  line('检查顺序（顺序短路，前一阶段失败不进入后续阶段）')
  for (const item of CHECK_ORDER) console.log(`  ${item}`)
  line('错误范围（偏移均相对流起点；markerOffset = 帧标记 0x1E 的绝对偏移）')
  for (const [name, desc] of Object.entries(ERROR_RANGES)) console.log(`  [${name}] ${desc}`)
  console.log(`\n  帧结构：0x1E(1B) + LENGTH(${LENGTH_PREFIX_BYTES}B 大端) + 帧体(JSON + 末尾 ${DIGEST_BYTES}B SHA-256)；LENGTH 不含长度字段自身`)

  line('核验结论：全部断言通过')
}

main().catch((err) => {
  console.error('\n核验失败：', err)
  process.exit(1)
})

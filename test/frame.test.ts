import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  FrameStreamParser,
  buildFrame,
  parseFrameStream,
  concatBytes,
  decodeLength,
  encodeJsonBytes,
  encodeLength,
  sha256,
  FRAME_MARKER,
  LENGTH_PREFIX_BYTES,
  DIGEST_BYTES,
  CHECK_ORDER,
  ERROR_RANGES,
} from '../src/frame.ts'

const V = (i: number) => ({ type: 'frame', seq: i, ts: 1700000000 + i })

test('线格式：0x1E 起始，长度含 JSON+32B 摘要但不含自身', async () => {
  const value = { type: 'hello', n: 1 }
  const jsonBytes = encodeJsonBytes(value)
  const frame = await buildFrame(value)

  assert.equal(frame[0], FRAME_MARKER, '首字节必须为单字节 0x1E')
  const declared = decodeLength(frame.slice(1, 1 + LENGTH_PREFIX_BYTES))
  assert.equal(declared, jsonBytes.length + DIGEST_BYTES, 'LENGTH = JSON 字节 + 32')
  assert.equal(frame.length, 1 + LENGTH_PREFIX_BYTES + declared, '整帧 = 1 + 4 + LENGTH')
  assert.equal(frame.length - declared, 5, '长度字段不含自身与 marker（差值恒为 5）')

  const digestAtTail = frame.slice(frame.length - DIGEST_BYTES)
  assert.deepEqual(digestAtTail, await sha256(jsonBytes), '帧体末尾 32 字节为 SHA-256(JSON)')
})

test('全部合法：三帧全部进入记录，无丢弃', async () => {
  const stream = concatBytes([await buildFrame(V(1)), await buildFrame(V(2)), await buildFrame(V(3))])
  const res = await parseFrameStream(stream)

  assert.equal(res.records.length, 3)
  assert.deepEqual(res.records.map((r) => r.seq), [1, 2, 3])
  assert.equal(res.summary.digestFrameCount, 3)
  assert.equal(res.summary.recordCount, 3)
  assert.equal(res.summary.discardedBytes, 0)
  assert.equal(res.summary.errorCount, 0)
  assert.equal(res.summary.firstErrorOffset, null)
  assert.ok(res.events.every((e) => e.status === 'accepted'))
})

test('同值字节转义：帧体不得出现裸 0x1E / 0x1F，按 \\u001e 表示且可还原', async () => {
  const value = { type: 'ctl', s: 'a\u001eb\u001fc', key: { '\u001e': 'x' } }
  const jsonBytes = encodeJsonBytes(value)

  assert.equal(jsonBytes.includes(0x1e), false, 'JSON 字节中无裸 0x1E')
  assert.equal(jsonBytes.includes(0x1f), false, 'JSON 字节中无裸 0x1F')
  const jsonText = new TextDecoder().decode(jsonBytes)
  assert.ok(jsonText.includes('\\u001e'), '同值字节按 JSON 转义 \\u001e 表示')
  assert.ok(jsonText.includes('\\u001f'))

  const frame = await buildFrame(value)
  const body = frame.slice(1 + LENGTH_PREFIX_BYTES)
  assert.equal(body.includes(FRAME_MARKER), false, '整个帧体内无裸帧标记，恢复点唯一')

  const res = await parseFrameStream(frame)
  assert.equal(res.summary.recordCount, 1)
  assert.deepEqual(res.records[0], value, '转义字节经 JSON 解析后原样还原')
})

test('摘要区随机出现 0x1E 不影响正常帧解析（扫描只在帧边界外）', async () => {
  let picked: Uint8Array | null = null
  for (let i = 0; i < 256 && !picked; i++) {
    const candidate = await buildFrame({ probe: i })
    if (candidate.slice(candidate.length - DIGEST_BYTES).includes(0x1e)) picked = candidate
  }
  assert.ok(picked, '探针应能找到摘要含 0x1E 的样本')
  const res = await parseFrameStream(concatBytes([picked!, await buildFrame(V(9))]))
  assert.equal(res.summary.recordCount, 2)
  assert.equal(res.summary.errorCount, 0)
})

test('声明长度偏差（过小 <32）：帧被丢弃，下一帧 0x1E 处恢复', async () => {
  const badHead = Uint8Array.of(0x1e, 0, 0, 0, 5) // 声明 LENGTH=5，小于 32B 摘要
  const frameB = await buildFrame(V(2))
  const res = await parseFrameStream(concatBytes([badHead, frameB]))

  const ev0 = res.events[0]
  assert.equal(ev0.status, 'length_deviation')
  assert.equal(ev0.markerOffset, 0)
  assert.equal(ev0.declaredLength, 5)
  assert.equal(ev0.discarded, 5)
  assert.equal(ev0.recoveryOffset, 5, '恢复位置为下一帧 marker 偏移')

  assert.equal(res.events[1].status, 'accepted')
  assert.equal(res.events[1].markerOffset, 5)
  assert.equal(res.records.length, 1)
  assert.deepEqual(res.records[0], V(2))
  assert.equal(res.summary.digestFrameCount, 1, '坏头不进入摘要检查；其后的有效帧 B 进入')
  assert.equal(res.summary.discardedBytes, 5)
  assert.equal(res.summary.firstErrorOffset, 0)
  assert.equal(res.summary.firstRecoveryOffset, 5)
})

test('声明长度偏差（超上限 0xFFFFFFFF）：按长度错误恢复而非截断', async () => {
  const badHead = Uint8Array.of(0x1e, 0xff, 0xff, 0xff, 0xff)
  const frameB = await buildFrame(V(2))
  const res = await parseFrameStream(concatBytes([badHead, frameB]))

  assert.equal(res.events[0].status, 'length_deviation')
  assert.equal(res.events[0].declaredLength, 0xffffffff)
  assert.equal(res.events[0].recoveryOffset, 5)
  assert.equal(res.summary.recordCount, 1)
  assert.equal(res.summary.discardedBytes, 5)
})

test('摘要错误（篡改摘要末字节）：不进入记录，首错偏移/恢复位置/记录数核验', async () => {
  const frameA = await buildFrame(V(1))
  frameA[frameA.length - 1] ^= 0xff // 破坏摘要
  const frameB = await buildFrame(V(2))
  const stream = concatBytes([frameA, frameB])

  const res = await parseFrameStream(stream)
  const ev0 = res.events[0]
  assert.equal(ev0.status, 'digest_error')
  assert.equal(ev0.markerOffset, 0)
  assert.equal(ev0.bodyOffset, 5)
  assert.equal(ev0.jsonByteLength, frameA.length - 5 - DIGEST_BYTES)
  assert.equal(ev0.discarded, frameA.length)
  assert.equal(ev0.recoveryOffset, frameA.length)

  assert.equal(res.events[1].status, 'accepted')
  assert.equal(res.events[1].markerOffset, frameA.length)
  assert.equal(res.summary.firstErrorOffset, 0, '首错偏移 = 0')
  assert.equal(res.summary.firstRecoveryOffset, frameA.length, '恢复位置 = 第二帧 marker')
  assert.equal(res.summary.recordCount, 1, '仅第二帧进入记录')
  assert.equal(res.summary.digestFrameCount, 2, '两帧均到达摘要检查，坏帧计入摘要帧')
  assert.equal(res.summary.discardedBytes, frameA.length)
  assert.deepEqual(res.records, [V(2)])
})

test('摘要错误（篡改 JSON 字节）：摘要失配，坏帧丢弃后恢复', async () => {
  const frameA = await buildFrame(V(1))
  frameA[6] = frameA[6] === 0x41 ? 0x42 : 0x41 // 改 JSON 区一个字节
  const frameB = await buildFrame(V(2))
  const res = await parseFrameStream(concatBytes([frameA, frameB]))

  assert.equal(res.events[0].status, 'digest_error')
  assert.equal(res.summary.recordCount, 1)
  assert.equal(res.summary.discardedBytes, frameA.length)
  assert.equal(res.summary.firstRecoveryOffset, frameA.length)
})

test('首帧 marker 损坏后接有效帧：首错偏移 0、恢复位置正确、记录数 1', async () => {
  const stray = Uint8Array.of(0x7b, 0x22, 0x78, 0x22, 0x3a) // 不含 0x1E 的杂散字节
  const frameB = await buildFrame(V(2))
  const res = await parseFrameStream(concatBytes([stray, frameB]))

  const ev0 = res.events[0]
  assert.equal(ev0.status, 'marker_error')
  assert.equal(ev0.markerOffset, 0)
  assert.equal(ev0.discarded, stray.length)
  assert.equal(ev0.recoveryOffset, stray.length)
  assert.equal(res.summary.firstErrorOffset, 0)
  assert.equal(res.summary.firstRecoveryOffset, stray.length)
  assert.equal(res.summary.recordCount, 1)
  assert.deepEqual(res.records, [V(2)])
})

test('混合错误：杂散字节 + 摘要坏帧 + 两个好帧，丢弃字节累计正确', async () => {
  const stray = Uint8Array.of(0x7b, 0x22)
  const bad = await buildFrame(V(1))
  bad[bad.length - 1] ^= 0x01
  const goodB = await buildFrame(V(2))
  const goodC = await buildFrame(V(3))
  const res = await parseFrameStream(concatBytes([stray, bad, goodB, goodC]))

  assert.equal(res.summary.recordCount, 2)
  assert.equal(res.summary.digestFrameCount, 3, '坏帧与两个好帧都到达摘要阶段')
  assert.equal(res.summary.errorCount, 2)
  assert.equal(res.summary.discardedBytes, stray.length + bad.length)
  assert.equal(res.summary.firstErrorOffset, 0)
  assert.equal(res.summary.firstRecoveryOffset, stray.length)
  assert.deepEqual(res.records, [V(2), V(3)])
})

test('EOF 截断：未凑齐帧体按 truncated 报告并丢弃已到达字节', async () => {
  const full = await buildFrame(V(1))
  const partial = full.slice(0, full.length - 7)
  const res = await parseFrameStream(partial)

  assert.equal(res.summary.truncated, true)
  assert.equal(res.events[0].status, 'truncated')
  assert.equal(res.summary.recordCount, 0)
  assert.equal(res.summary.discardedBytes, partial.length)
})

test('分块不变性：1/2/3/5/8/13 字节切块与一次性输入结果一致', async () => {
  const stream = concatBytes([
    await buildFrame(V(1)),
    await buildFrame({ type: 'utf8', text: '温度🌡️\u001e' }),
    await buildFrame(V(3)),
    await buildFrame(V(4)),
  ])
  const oneShot = await parseFrameStream(stream)

  for (const size of [1, 2, 3, 5, 8, 13]) {
    const parser = new FrameStreamParser()
    for (let off = 0; off < stream.length; off += size) {
      await parser.feed(stream.slice(off, Math.min(stream.length, off + size)))
    }
    const chunked = await parser.finish()
    assert.deepEqual(chunked.records, oneShot.records, `records @ ${size}B`)
    assert.deepEqual(chunked.summary, oneShot.summary, `summary @ ${size}B`)
    assert.deepEqual(
      chunked.events.map((e) => [e.status, e.markerOffset, e.recoveryOffset]),
      oneShot.events.map((e) => [e.status, e.markerOffset, e.recoveryOffset]),
      `events @ ${size}B`,
    )
  }
})

test('检查顺序与错误范围常量完整导出', () => {
  assert.equal(CHECK_ORDER.length, 5)
  assert.deepEqual(Object.keys(ERROR_RANGES).sort(), ['digest', 'framing', 'json', 'length', 'marker'])
})

test('JSON 错误帧（摘要正确但 JSON 非法）：不入库，恢复后下一帧入库', async () => {
  // 手工构造：合法摘要覆盖非法 JSON 字节，证明摘要检查在 JSON 之前
  const junk = new TextEncoder().encode('{not-json')
  const digest = await sha256(junk)
  const length = junk.length + DIGEST_BYTES
  const bad = concatBytes([Uint8Array.of(FRAME_MARKER), encodeLength(length), junk, digest])
  const frameB = await buildFrame(V(2))
  const res = await parseFrameStream(concatBytes([bad, frameB]))

  assert.equal(res.events[0].status, 'json_error')
  assert.equal(res.summary.digestFrameCount, 2, '该帧通过了摘要检查才到 JSON 阶段')
  assert.equal(res.summary.recordCount, 1)
  assert.equal(res.summary.firstRecoveryOffset, bad.length)
  assert.equal(res.summary.discardedBytes, bad.length)
})

test('UTF-8 非法字节（摘要正确）：在 JSON 阶段按 json_error 拒绝', async () => {
  const broken = Uint8Array.of(0x7b, 0xff, 0xc0, 0x7d) // {..} 含非法 UTF-8 序列
  const digest = await sha256(broken)
  const frame = concatBytes([
    Uint8Array.of(FRAME_MARKER),
    encodeLength(broken.length + DIGEST_BYTES),
    broken,
    digest,
  ])
  const res = await parseFrameStream(frame)
  assert.equal(res.summary.recordCount, 0)
  assert.equal(res.events[0].status, 'json_error')
})

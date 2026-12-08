/**
 * 长度前缀帧 + SHA-256 摘要协议
 *
 * 线格式（单帧）：
 *   0x1E                       1 字节帧标记（ASCII RS）
 *   LENGTH                     4 字节，大端 uint32
 *   FRAME BODY                 LENGTH 字节
 *       = JSON_UTF8_BYTES  ‖  SHA256(JSON_UTF8_BYTES)   （末尾 32 字节为摘要）
 *
 * 长度字段包含 JSON 字节与 32 字节摘要，但不含长度字段自身，也不含 0x1E 标记。
 *
 * 恢复规则：校验失败的帧整体丢弃，不进入记录；扫描器从下一帧标记（单字节 0x1E）
 * 重新同步。JSON 文本中与标记同值的字节（U+001E）必须按 JSON 转义 `\u001e`
 * 表示（标准 JSON 对控制字符的转义），因此帧体内部不会出现裸 0x1E，恢复点唯一确定。
 */

export const FRAME_MARKER = 0x1e
export const LENGTH_PREFIX_BYTES = 4
export const DIGEST_BYTES = 32
/** 声明长度的合理性上限，仅用于拦截明显的长度字段损坏（64 MiB）。 */
export const MAX_DECLARED_LENGTH = 64 * 1024 * 1024

export type ParsedRecord = { type: string; [key: string]: unknown }

/** 检查阶段编号，顺序即“检查顺序”。 */
export const CHECK_ORDER = [
  '1. marker   首字节必须为 0x1E 帧标记',
  '2. length   读取 4 字节大端长度；LENGTH ≥ 32 且 ≤ 合理性上限',
  '3. framing  流中必须存在完整的 LENGTH 字节帧体（截断则等待后续数据/EOF 报错）',
  '4. digest   帧体末尾 32 字节必须等于 SHA-256(帧体其余 JSON 字节)',
  '5. json     摘要通过后解析 JSON，结果才允许进入记录',
] as const

/** 各阶段错误覆盖的字节范围（相对于帧起点 markerOffset）。 */
export const ERROR_RANGES = {
  marker: '错误字节本身（offset..offset+1）；随后扫描到下一个 0x1E 为止的杂散字节全部丢弃',
  length: `marker(1B) + 长度字段(4B)，即 [markerOffset, markerOffset+${LENGTH_PREFIX_BYTES + 1})；恢复前的杂散字节一并丢弃`,
  framing: `整帧声明范围 [markerOffset, markerOffset+1+4+LENGTH)；EOF 截断时覆盖到流末尾`,
  digest: `帧体全部 LENGTH 字节（JSON + 32B 摘要），即 [bodyOffset, bodyOffset+LENGTH)`,
  json: `帧体 JSON 部分（LENGTH-32 字节）；摘要本身已通过，仅 JSON 文本非法`,
} as const

export type FrameEventStatus =
  | 'accepted'
  | 'marker_error'
  | 'length_deviation'
  | 'truncated'
  | 'digest_error'
  | 'json_error'

export type FrameEvent = {
  status: FrameEventStatus
  /** 帧标记 0x1E 在输入流中的绝对偏移；marker_error 时为杂散字节偏移。 */
  markerOffset: number
  /** 帧体（长度字段之后）起始绝对偏移。 */
  bodyOffset: number
  /** 长度字段声明的值。 */
  declaredLength: number | null
  /** 流中实际可用 / 参与本次判定的帧体字节数。 */
  observedBytes: number
  /** 摘要通过后解析出的 JSON 字节长度（声明值 - 32）。 */
  jsonByteLength: number | null
  /** 被判定丢弃的字节数（计入汇总 discardedBytes）。 */
  discarded: number
  /** 重新同步位置：下一帧 0x1E 的绝对偏移；无则为 null。 */
  recoveryOffset: number | null
  message: string
}

export type ParseSummary = {
  /** 到达摘要检查阶段的帧数量（含摘要失败帧），即“摘要帧”数。 */
  digestFrameCount: number
  /** 全部校验通过、实际进入记录的数量。 */
  recordCount: number
  /** 被丢弃字节总数（杂散字节 + 坏帧标记/长度/帧体，截断帧按已到达字节计）。 */
  discardedBytes: number
  /** 首个错误的绝对偏移；无错误为 null。 */
  firstErrorOffset: number | null
  /** 首个错误之后重新同步到的 0x1E 偏移；无则为 null。 */
  firstRecoveryOffset: number | null
  errorCount: number
  /** EOF 时仍有未凑齐的帧体。 */
  truncated: boolean
}

export type FrameStreamResult = {
  records: ParsedRecord[]
  events: FrameEvent[]
  summary: ParseSummary
}

function getCrypto(): Crypto {
  const c = (globalThis as { crypto?: Crypto }).crypto
  if (!c?.subtle) throw new Error('Web Crypto (crypto.subtle) 不可用')
  return c
}

export function encodeLength(length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 0 || length > 0xffffffff) {
    throw new RangeError(`长度超出 uint32 范围: ${length}`)
  }
  const out = new Uint8Array(LENGTH_PREFIX_BYTES)
  out[0] = (length >>> 24) & 0xff
  out[1] = (length >>> 16) & 0xff
  out[2] = (length >>> 8) & 0xff
  out[3] = length & 0xff
  return out
}

export function decodeLength(bytes: Uint8Array): number {
  return ((bytes[0] << 24) >>> 0) + (bytes[1] << 16) + (bytes[2] << 8) + bytes[3]
}

/**
 * 按协议转义 JSON：标准 JSON.stringify 已将控制字符 U+001E 输出为 `\u001e`，
 * 这里再显式保证帧体内绝不出现裸 0x1E / 0x1F 同值字节。
 */
export function encodeJsonBytes(value: unknown): Uint8Array {
  const text = JSON.stringify(value)
  if (!text) throw new Error('JSON 序列化失败')
  const escaped = text
    .replaceAll(String.fromCharCode(FRAME_MARKER), '\\u001e')
    .replaceAll(String.fromCharCode(0x1f), '\\u001f')
  return new TextEncoder().encode(escaped)
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  // 复制到全新 ArrayBuffer，规避 SharedArrayBuffer 不满足 BufferSource 的类型问题
  const safe = new Uint8Array(data.length)
  safe.set(data)
  const digest = await getCrypto().subtle.digest('SHA-256', safe)
  return new Uint8Array(digest)
}

/** 构造单帧的完整线字节：0x1E + LENGTH + JSON + DIGEST。 */
export async function buildFrame(value: unknown): Promise<Uint8Array> {
  const jsonBytes = encodeJsonBytes(value)
  const digest = await sha256(jsonBytes)
  const length = jsonBytes.length + DIGEST_BYTES
  const frame = new Uint8Array(1 + LENGTH_PREFIX_BYTES + length)
  let p = 0
  frame[p++] = FRAME_MARKER
  frame.set(encodeLength(length), p)
  p += LENGTH_PREFIX_BYTES
  frame.set(jsonBytes, p)
  p += jsonBytes.length
  frame.set(digest, p)
  return frame
}

export function concatBytes(parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = parts.reduce((sum, part) => sum + part.length, 0)
  const out: Uint8Array<ArrayBuffer> = new Uint8Array(total)
  let p = 0
  for (const part of parts) {
    out.set(part, p)
    p += part.length
  }
  return out
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]
  return diff === 0
}

/**
 * 流式帧解析器。可多次 feed() 任意大小的字节块（模拟分块到达），finish() 收尾。
 * 坏帧不进入 records，仅产生事件并计入丢弃统计；从下一个 0x1E 重新同步。
 */
export class FrameStreamParser {
  private buffer: Uint8Array = new Uint8Array(0)
  private absoluteBase = 0
  private readonly records: ParsedRecord[] = []
  private readonly events: FrameEvent[] = []
  private discardedBytes = 0
  private digestFrameCount = 0
  private errorCount = 0
  private firstErrorOffset: number | null = null
  private firstRecoveryOffset: number | null = null
  private truncated = false

  async feed(chunk: Uint8Array): Promise<void> {
    this.buffer = concatBytes([this.buffer, chunk])
    await this.pump()
  }

  async finish(): Promise<FrameStreamResult> {
    if (this.buffer.length > 0) {
      const markerOffset = this.absoluteBase
      const available = this.buffer.length
      if (this.buffer[0] !== FRAME_MARKER) {
        // 检查 1 失败：杂散字节（EOF 前未遇到任何帧标记）
        const recovery = this.scanMarker(1)
        const discarded = (recovery ?? available) - 0
        this.fail({
          status: 'marker_error',
          markerOffset,
          bodyOffset: markerOffset + 1,
          declaredLength: null,
          observedBytes: available,
          jsonByteLength: null,
          discarded,
          recoveryOffset: recovery === null ? null : markerOffset + recovery,
          message: `偏移 ${markerOffset}: 期望帧标记 0x1E，实际 0x${this.buffer[0].toString(16).padStart(2, '0')}`,
        })
        this.drop(recovery ?? available)
      } else {
        // 检查 2/3 未完成：EOF 截断
        let declared: number | null = null
        if (available >= 1 + LENGTH_PREFIX_BYTES) {
          declared = decodeLength(this.buffer.slice(1, 1 + LENGTH_PREFIX_BYTES))
        }
        this.fail({
          status: 'truncated',
          markerOffset,
          bodyOffset: markerOffset + 1 + LENGTH_PREFIX_BYTES,
          declaredLength: declared,
          observedBytes: Math.max(0, available - 1 - LENGTH_PREFIX_BYTES),
          jsonByteLength: null,
          discarded: available,
          recoveryOffset: null,
          message: `偏移 ${markerOffset}: 帧在 EOF 截断，声明长度 ${declared ?? '?'}，实际仅到达 ${available} 字节`,
        })
        this.drop(available)
      }
      this.truncated = true
    }
    return this.result()
  }

  /** 一次性解析完整字节流。 */
  async parse(stream: Uint8Array): Promise<FrameStreamResult> {
    await this.feed(stream)
    return this.finish()
  }

  private async pump(): Promise<void> {
    while (this.buffer.length > 0) {
      // —— 检查 1：marker ——
      if (this.buffer[0] !== FRAME_MARKER) {
        const markerOffset = this.absoluteBase
        const recovery = this.scanMarker(1)
        const frameEnd = recovery ?? this.buffer.length
        this.fail({
          status: 'marker_error',
          markerOffset,
          bodyOffset: markerOffset + 1,
          declaredLength: null,
          observedBytes: this.buffer.length,
          jsonByteLength: null,
          discarded: frameEnd,
          recoveryOffset: recovery === null ? null : markerOffset + recovery,
          message: `偏移 ${markerOffset}: 期望帧标记 0x1E，实际 0x${this.buffer[0].toString(16).padStart(2, '0')}`,
        })
        this.drop(frameEnd)
        continue
      }

      const markerOffset = this.absoluteBase

      // —— 检查 2：长度字段（需 4 字节齐全）——
      if (this.buffer.length < 1 + LENGTH_PREFIX_BYTES) return // 等待更多数据
      const declaredLength = decodeLength(this.buffer.slice(1, 1 + LENGTH_PREFIX_BYTES))
      if (declaredLength < DIGEST_BYTES || declaredLength > MAX_DECLARED_LENGTH) {
        const recovery = this.scanMarker(1)
        const frameEnd = recovery ?? this.buffer.length
        this.fail({
          status: 'length_deviation',
          markerOffset,
          bodyOffset: markerOffset + 1 + LENGTH_PREFIX_BYTES,
          declaredLength,
          observedBytes: Math.max(0, this.buffer.length - 1 - LENGTH_PREFIX_BYTES),
          jsonByteLength: null,
          discarded: frameEnd,
          recoveryOffset: recovery === null ? null : markerOffset + recovery,
          message: `偏移 ${markerOffset}: 声明长度 ${declaredLength} 越界（合法区间 [${DIGEST_BYTES}, ${MAX_DECLARED_LENGTH}]）`,
        })
        this.drop(frameEnd)
        continue
      }

      // —— 检查 3：帧体是否完整到达 ——
      const frameSize = 1 + LENGTH_PREFIX_BYTES + declaredLength
      if (this.buffer.length < frameSize) return // 等待更多数据

      const bodyOffset = markerOffset + 1 + LENGTH_PREFIX_BYTES
      const body = this.buffer.slice(1 + LENGTH_PREFIX_BYTES, frameSize)
      const jsonBytes = body.slice(0, declaredLength - DIGEST_BYTES)
      const receivedDigest = body.slice(declaredLength - DIGEST_BYTES)
      this.digestFrameCount++

      // —— 检查 4：SHA-256 摘要 ——
      const expected = await sha256(jsonBytes)
      if (!timingSafeEqual(expected, receivedDigest)) {
        const recovery = this.scanMarker(frameSize)
        const frameEnd = recovery ?? frameSize
        this.fail({
          status: 'digest_error',
          markerOffset,
          bodyOffset,
          declaredLength,
          observedBytes: declaredLength,
          jsonByteLength: declaredLength - DIGEST_BYTES,
          discarded: frameEnd,
          recoveryOffset: recovery === null ? null : markerOffset + recovery,
          message: `偏移 ${markerOffset}: SHA-256 摘要不匹配（声明长度 ${declaredLength}，JSON 部分 ${declaredLength - DIGEST_BYTES}B）`,
        })
        this.drop(frameEnd)
        continue
      }

      // —— 检查 5：JSON 解析 ——
      let record: ParsedRecord
      try {
        record = JSON.parse(new TextDecoder().decode(jsonBytes)) as ParsedRecord
      } catch (caught) {
        const recovery = this.scanMarker(frameSize)
        const frameEnd = recovery ?? frameSize
        this.fail({
          status: 'json_error',
          markerOffset,
          bodyOffset,
          declaredLength,
          observedBytes: declaredLength,
          jsonByteLength: declaredLength - DIGEST_BYTES,
          discarded: frameEnd,
          recoveryOffset: recovery === null ? null : markerOffset + recovery,
          message: `偏移 ${markerOffset}: 摘要通过但 JSON 非法 — ${caught instanceof Error ? caught.message : 'parse failed'}`,
        })
        this.drop(frameEnd)
        continue
      }

      this.events.push({
        status: 'accepted',
        markerOffset,
        bodyOffset,
        declaredLength,
        observedBytes: declaredLength,
        jsonByteLength: declaredLength - DIGEST_BYTES,
        discarded: 0,
        recoveryOffset: null,
        message: `偏移 ${markerOffset}: 接受帧（JSON ${declaredLength - DIGEST_BYTES}B + 摘要 32B）`,
      })
      this.records.push(record)
      this.drop(frameSize)
    }
  }

  /** 返回缓冲区内从 from 起第一个 0x1E 的相对下标；不存在返回 null。 */
  private scanMarker(from: number): number | null {
    for (let i = from; i < this.buffer.length; i++) {
      if (this.buffer[i] === FRAME_MARKER) return i
    }
    return null
  }

  private drop(count: number): void {
    this.buffer = this.buffer.slice(count)
    this.absoluteBase += count
  }

  private fail(event: FrameEvent): void {
    this.events.push(event)
    this.errorCount++
    this.discardedBytes += event.discarded
    if (this.firstErrorOffset === null) {
      this.firstErrorOffset = event.markerOffset
      this.firstRecoveryOffset = event.recoveryOffset
    }
  }

  private result(): FrameStreamResult {
    return {
      records: this.records,
      events: this.events,
      summary: {
        digestFrameCount: this.digestFrameCount,
        recordCount: this.records.length,
        discardedBytes: this.discardedBytes,
        firstErrorOffset: this.firstErrorOffset,
        firstRecoveryOffset: this.firstRecoveryOffset,
        errorCount: this.errorCount,
        truncated: this.truncated,
      },
    }
  }
}

/** 便捷异步函数：一次性解析完整流。 */
export async function parseFrameStream(stream: Uint8Array): Promise<FrameStreamResult> {
  return new FrameStreamParser().parse(stream)
}

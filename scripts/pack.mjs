// 独立仓库打包脚本：校验清单不变量、编译 wasm、检查导入/导出与体积、生成确定性 zip 与 .sha256。
// 零第三方依赖，用法：
//   node scripts/pack.mjs             # 先 cargo build --release --target wasm32-unknown-unknown --locked 再打包
//   node scripts/pack.mjs --no-build  # 使用已存在的 target/wasm32-unknown-unknown/release 产物打包
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, extname, isAbsolute, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { zip } from './zip.mjs'

const EXPECTED = {
  id: 'agent2api-wasm-codely',
  provider: 'codely',
  version: '0.1.0',
  target: 'wasm32-unknown-unknown',
  entry: 'codely.wasm',
  crateBinary: 'agent2api_wasm_codely.wasm',
  origins: ['https://codely.tuanjie.cn', 'https://codely-litellm.tuanjie.cn'],
  memoryMib: 128,
  concurrency: 4,
  homepage: 'https://github.com/qoqxkaqoq/agent2api-wasm-codely',
}
const MAX_WASM_BYTES = 16 * 1024 * 1024

function assert(condition, message) {
  if (!condition) throw new Error(`校验失败：${message}`)
}

function relativePosix(from, to) {
  return relative(from, to).split('\\').join('/')
}

function collectTree(root, dir, extensions) {
  const base = join(root, dir)
  assert(existsSync(base) && lstatSync(base).isDirectory(), `缺少目录 ${dir}/`)
  const files = []
  const walk = current => {
    for (const item of readdirSync(current, { withFileTypes: true })) {
      const path = join(current, item.name)
      assert(!item.isSymbolicLink() && !/[\\:\0]/.test(item.name), `${dir} 下存在非法条目：${item.name}`)
      if (item.isDirectory()) walk(path)
      else if (item.isFile() && (!extensions || extensions.has(extname(item.name).toLowerCase()))) {
        const size = lstatSync(path).size
        assert(size > 0 && size <= 2 * 1024 * 1024, `文件为空或超过 2 MiB：${path}`)
        files.push([relativePosix(root, path), readFileSync(path)])
      }
    }
  }
  walk(base)
  return files.sort(([a], [b]) => a.localeCompare(b))
}

// 解析 wasm 导入/导出节，确认零 WASI 且仅导入 agent2api.call / agent2api.read。
function inspectWasm(buf) {
  assert(buf.subarray(0, 8).equals(Buffer.from([0, 97, 115, 109, 1, 0, 0, 0])), 'wasm 魔数或版本不正确')
  let off = 8
  const u8 = () => {
    assert(off < buf.length, 'wasm 节解析越界')
    return buf[off++]
  }
  const leb = () => {
    let result = 0
    let shift = 0
    for (;;) {
      const b = u8()
      result += (b & 0x7f) * (2 ** shift)
      if ((b & 0x80) === 0) break
      shift += 7
      assert(shift <= 35, 'wasm LEB128 超出范围')
    }
    return result >>> 0
  }
  const str = () => {
    const len = leb()
    const s = buf.toString('utf8', off, off + len)
    off += len
    return s
  }
  const KIND = ['func', 'table', 'memory', 'global', 'tag']
  const imports = []
  const exports = []
  while (off < buf.length) {
    const id = u8()
    const size = leb()
    const start = off
    if (id === 2) {
      const count = leb()
      for (let i = 0; i < count; i++) {
        const mod = str()
        const field = str()
        const kind = KIND[u8()]
        if (kind === 'func' || kind === 'tag') {
          if (kind === 'tag') u8()
          leb()
        } else if (kind === 'table' || kind === 'memory') {
          const flags = leb()
          leb()
          if (flags & 1) leb()
        } else if (kind === 'global') {
          u8()
          u8()
        }
        imports.push({ mod, field, kind })
      }
    } else if (id === 7) {
      const count = leb()
      for (let i = 0; i < count; i++) {
        const field = str()
        const kind = KIND[u8()]
        if (kind === 'tag') u8()
        leb()
        exports.push({ field, kind })
      }
    }
    off = start + size
  }
  return { imports, exports }
}

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const pack = JSON.parse(readFileSync(join(root, 'pack.json'), 'utf8'))
const wasmManifestRaw = readFileSync(join(root, 'wasm.json'))
const wasmManifest = JSON.parse(wasmManifestRaw.toString('utf8'))
const cargoToml = readFileSync(join(root, 'Cargo.toml'), 'utf8')
const cargoVersion = /^version\s*=\s*"([^"]+)"/m.exec(cargoToml)?.[1]

assert(!('ui' in pack) && !existsSync(join(root, 'ui')), '禁止声明 ui 字段或包含 ui/ 目录')
assert(pack.id === EXPECTED.id, `pack.json id 必须为 ${EXPECTED.id}`)
assert(pack.protocol === 1 && Number.isInteger(pack.protocol), 'pack.json protocol 必须为整数 1')
assert(pack.version === EXPECTED.version && cargoVersion === pack.version, 'pack.json 与 Cargo.toml version 不一致')
assert(pack.license === 'AGPL-3.0-only', 'license 必须为 AGPL-3.0-only')
assert(pack.homepage === EXPECTED.homepage, `homepage 必须为 ${EXPECTED.homepage}`)
assert(Array.isArray(pack.providers) && pack.providers.length === 1 && pack.providers[0].id === EXPECTED.provider, 'providers 必须仅包含 codely')
assert(pack.entry && pack.entry[EXPECTED.target] === EXPECTED.entry, `entry 必须指向 ${EXPECTED.entry}`)
assert(pack.icons === 'assets', 'icons 必须为 assets')

assert(wasmManifest.abi === 1, 'wasm.json abi 必须为 1')
assert(wasmManifest.verified === false, 'wasm.json verified 必须为 false（未完成全链路实机验收）')
assert(wasmManifest.memory_mib === EXPECTED.memoryMib, `memory_mib 必须为 ${EXPECTED.memoryMib}`)
assert(wasmManifest.concurrency === EXPECTED.concurrency, `concurrency 必须为 ${EXPECTED.concurrency}`)
assert(JSON.stringify(wasmManifest.origins) === JSON.stringify(EXPECTED.origins), 'origins 必须精确为两个 Codely 域名')
assert(!wasmManifest.helpers, '不允许声明 native helpers')
assert(!('ui' in wasmManifest), 'wasm.json 不允许声明 ui')

if (!process.argv.includes('--no-build')) {
  execFileSync('cargo', ['build', '--release', '--target', EXPECTED.target, '--locked'], { cwd: root, stdio: 'inherit' })
}

const wasmPath = join(root, 'target', EXPECTED.target, 'release', EXPECTED.crateBinary)
assert(existsSync(wasmPath), `未找到编译产物：${wasmPath}`)
const moduleBytes = readFileSync(wasmPath)
assert(moduleBytes.length < MAX_WASM_BYTES, `wasm 体积 ${moduleBytes.length} 超过 16 MiB 上限`)

const { imports, exports } = inspectWasm(moduleBytes)
const badImports = imports.filter(item => item.mod !== 'agent2api' || !['call', 'read'].includes(item.field))
assert(badImports.length === 0, `存在非 agent2api 宿主导入或 WASI 导入：${JSON.stringify(badImports)}`)
const exportNames = new Set(exports.map(item => item.field))
for (const name of ['a2a_abi_version', 'a2a_alloc', 'a2a_call']) {
  assert(exportNames.has(name), `缺少宿主入口导出：${name}`)
}

const icons = collectTree(root, 'assets', new Set(['.svg', '.png', '.webp', '.jpg', '.jpeg']))
assert(icons.length > 0, 'assets/ 下缺少图标文件')
const licenses = collectTree(root, 'licenses', new Set(['.txt', '.md', '.json']))
assert(licenses.length > 0, 'licenses/ 下缺少许可文件')

const cleanManifest = { ...pack }
delete cleanManifest.signature
const entries = [
  ['pack.json', Buffer.from(`${JSON.stringify(cleanManifest, null, 2)}\n`)],
  ['wasm.json', wasmManifestRaw],
  [EXPECTED.entry, moduleBytes],
  ...icons,
  ...licenses,
]
const bytes = zip(entries)
const sha256 = createHash('sha256').update(bytes).digest('hex')
const outDir = join(root, 'dist')
mkdirSync(outDir, { recursive: true })
const name = `${pack.id}-${pack.version}-${EXPECTED.target}.zip`
const outFile = join(outDir, name)
writeFileSync(outFile, bytes)
writeFileSync(`${outFile}.sha256`, `${sha256}  ${name}\n`)

console.log(`已打包：${outFile}（${bytes.length} 字节）`)
console.log(`wasm：${moduleBytes.length} 字节；导入 ${imports.map(i => `${i.mod}.${i.field}`).join(', ')}（无 WASI）`)
console.log(`SHA-256：${sha256}`)

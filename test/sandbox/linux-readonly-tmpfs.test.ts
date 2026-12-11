import { describe, it, expect, beforeEach, afterEach } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  cleanupBwrapMountPoints,
  wrapCommandWithSandboxLinux,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { quote } from '../../src/utils/shell-quote.js'
import { isLinux } from '../helpers/platform.js'

describe.if(isLinux)('Read-only denyRead tmpfs mounts', () => {
  const hasBwrap = spawnSync('bwrap', ['--version']).status === 0
  let base: string
  let denied: string
  let child: string
  let secret: string

  beforeEach(() => {
    base = realpathSync(mkdtempSync(join(tmpdir(), 'readonly-tmpfs-')))
    // Literal brackets exercise paths that retain their trailing slash during
    // normalization, which treats them as glob patterns.
    denied = join(base, 'denied[dir]')
    child = join(denied, 'child')
    secret = join(denied, 'secret.txt')
    mkdirSync(child, { recursive: true })
    writeFileSync(secret, 'hidden data')
  })

  afterEach(() => {
    cleanupBwrapMountPoints({ force: true })
    rmSync(base, { recursive: true, force: true })
  })

  async function wrap(
    denyRead: string[],
    allowWrite: string[],
    options: {
      command?: string
      denyWrite?: string[]
      maskedFileStoreDir?: string
    } = {},
  ) {
    return wrapCommandWithSandboxLinux({
      command: options.command ?? 'echo hello',
      needsNetworkRestriction: false,
      allowAllUnixSockets: true,
      readConfig: { denyOnly: denyRead },
      writeConfig: {
        allowOnly: allowWrite,
        denyWithinAllow: options.denyWrite ?? [],
      },
      maskedFileStoreDir: options.maskedFileStoreDir,
    })
  }

  async function run(
    command: string,
    denyRead: string[],
    allowWrite: string[],
    denyWrite: string[] = [],
  ) {
    const wrapped = await wrap(denyRead, allowWrite, { command, denyWrite })
    return spawnSync(wrapped, {
      shell: true,
      encoding: 'utf8',
      cwd: base,
      env: { ...process.env, LC_ALL: 'C' },
      timeout: 5000,
    })
  }

  function exactWriteRoots(): [string, string][] {
    const alias = join(base, 'alias[dir]')
    const aliasTarget = join(base, 'links', 'child')
    mkdirSync(aliasTarget, { recursive: true })
    symlinkSync('links/child', alias)
    symlinkSync('../denied[dir]', join(base, 'links', 'denied[dir]'))
    // The kernel follows the alias to links/denied[dir], a symlink to denied.
    // The lexical path also ends at denied, satisfying the write boundary.
    const link = `${alias}/../denied[dir]`
    return [
      [denied, denied],
      [denied, denied + '/'],
      [denied + '/', denied + '/'],
      [link, link],
    ]
  }

  it('remounts a denyRead tmpfs after the write re-bind and file store bind', async () => {
    const store = join(denied, 'store')
    mkdirSync(store)
    const result = await wrap([denied], [child], { maskedFileStoreDir: store })

    const tmpfsAt = result.indexOf(quote(['--tmpfs', denied]))
    const childAt = result.lastIndexOf(quote(['--bind', child, child]))
    const storeAt = result.indexOf(quote(['--ro-bind', store, store]))
    const remountAt = result.indexOf(quote(['--remount-ro', denied]))
    expect(tmpfsAt).toBeGreaterThan(-1)
    expect(childAt).toBeGreaterThan(tmpfsAt)
    expect(storeAt).toBeGreaterThan(childAt)
    expect(remountAt).toBeGreaterThan(storeAt)
  })

  it('remounts after late denyRead tmpfs and file mask re-applications', async () => {
    const result = await wrap([secret, child], [base], { denyWrite: [denied] })
    const tmpfs = quote(['--tmpfs', child])
    const firstTmpfsAt = result.indexOf(tmpfs)
    const denyAt = result.indexOf(quote(['--ro-bind', denied, denied]))
    const lateTmpfsAt = result.lastIndexOf(tmpfs)
    const lateMaskAt = result.lastIndexOf(
      quote(['--ro-bind', '/dev/null', secret]),
    )
    expect(firstTmpfsAt).toBeGreaterThan(-1)
    expect(denyAt).toBeGreaterThan(firstTmpfsAt)
    expect(lateTmpfsAt).toBeGreaterThan(denyAt)
    expect(lateMaskAt).toBeGreaterThan(lateTmpfsAt)
    expect(result.indexOf(quote(['--remount-ro', child]))).toBeGreaterThan(
      lateMaskAt,
    )
  })

  it('skips the remount when an exact allowWrite root replaces the tmpfs', async () => {
    for (const [denyRoot, writeRoot] of exactWriteRoots()) {
      const result = await wrap([denyRoot], [writeRoot])
      const expectedTmpfs = denyRoot === denied + '/' ? denyRoot : denied
      const tmpfsAt = result.indexOf(quote(['--tmpfs', expectedTmpfs]))
      const bindPath = denyRoot === expectedTmpfs ? writeRoot : expectedTmpfs
      const writeAt = result.lastIndexOf(quote(['--bind', bindPath, bindPath]))
      expect(result).toContain(quote(['--bind', writeRoot, writeRoot]))
      expect(tmpfsAt).toBeGreaterThan(-1)
      expect(writeAt).toBeGreaterThan(tmpfsAt)
      expect(result).not.toContain(quote(['--remount-ro', expectedTmpfs]))
    }
  })

  it('remounts a trailing-slash denyRead tmpfs when the write root is not rebound', async () => {
    const denyRoot = denied + '/'
    const result = await wrap([denyRoot], [denied])
    const writeAt = result.lastIndexOf(quote(['--bind', denied, denied]))
    const tmpfsAt = result.indexOf(quote(['--tmpfs', denyRoot]))
    expect(writeAt).toBeGreaterThan(-1)
    expect(tmpfsAt).toBeGreaterThan(writeAt)
    expect(result.indexOf(quote(['--remount-ro', denyRoot]))).toBeGreaterThan(
      tmpfsAt,
    )
  })

  it('remounts nested denyRead tmpfs mounts unless individually replaced', async () => {
    const result = await wrap([denied, child], [])
    expect(result).toContain(quote(['--remount-ro', denied]))
    expect(result).toContain(quote(['--remount-ro', child]))

    const withAllowedParent = await wrap([denied, child], [denied])
    expect(withAllowedParent).not.toContain(quote(['--remount-ro', denied]))
    expect(withAllowedParent).toContain(quote(['--remount-ro', child]))
  })

  it.if(hasBwrap)(
    'rejects file and directory creation and keeps files hidden',
    async () => {
      const file = join(denied, 'new.txt')
      const dir = join(denied, 'new-dir')
      for (const command of [
        `echo data > ${quote([file])}`,
        quote(['mkdir', dir]),
      ]) {
        const result = await run(command, [denied], [child])
        expect(result.status).not.toBe(0)
        expect(result.stderr).not.toContain('bwrap:')
        expect(result.stderr).toContain('Read-only file system')
      }

      const hidden = await run(quote(['cat', secret]), [denied], [child])
      expect(hidden.status).not.toBe(0)
      expect(hidden.stderr).toContain('No such file or directory')
      expect(hidden.stdout).toBe('')
      expect(readFileSync(secret, 'utf8')).toBe('hidden data')
      expect(existsSync(file)).toBe(false)
      expect(existsSync(dir)).toBe(false)
    },
  )

  it.if(hasBwrap)(
    'writes through an allowWrite child bind to the host',
    async () => {
      const file = join(child, 'new.txt')
      const result = await run(
        `echo saved > ${quote([file])}`,
        [denied],
        [child],
      )
      expect(result.status).toBe(0)
      expect(readFileSync(file, 'utf8')).toBe('saved\n')
    },
  )

  it.if(hasBwrap)(
    'writes through exact allowWrite root binds to the host',
    async () => {
      for (const [
        index,
        [denyRoot, writeRoot],
      ] of exactWriteRoots().entries()) {
        const name = `new-${index}.txt`
        const result = await run(
          `echo saved > ${quote([`${writeRoot}/${name}`])}`,
          [denyRoot],
          [writeRoot],
        )
        expect(result.status).toBe(0)
        expect(readFileSync(join(denied, name), 'utf8')).toBe('saved\n')
      }
    },
  )

  it.if(hasBwrap)(
    'rejects writes in a denyRead tmpfs re-applied over denyWrite',
    async () => {
      const file = join(child, 'new.txt')
      const result = await run(
        `echo data > ${quote([file])}`,
        [child],
        [base],
        [denied],
      )
      expect(result.status).not.toBe(0)
      expect(result.stderr).not.toContain('bwrap:')
      expect(result.stderr).toContain('Read-only file system')
      expect(existsSync(file)).toBe(false)
    },
  )
})

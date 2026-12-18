const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs/promises')
const os = require('node:os')
const path = require('node:path')
const tar = require('tar')
const readdirGlob = require('readdir-glob')

test('updated archive and glob dependencies preserve archive creation and extraction', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'waf-dependencies-'))
  try {
    const source = path.join(dir, 'source')
    const destination = path.join(dir, 'destination')
    await fs.mkdir(source)
    await fs.mkdir(destination)
    await fs.writeFile(path.join(source, 'sample.txt'), 'verified content')
    await fs.writeFile(path.join(source, 'other.json'), '{}')
    const matches = []
    await new Promise((resolve, reject) => {
      const scan = readdirGlob(source, { pattern: '**/*.txt' })
      scan.on('match', entry => matches.push(entry.relative))
      scan.on('end', resolve)
      scan.on('error', reject)
    })
    assert.deepEqual(matches, ['sample.txt'])
    const archive = path.join(dir, 'sample.tar.gz')
    await tar.create({ cwd: source, file: archive, gzip: true }, matches)
    await tar.extract({ cwd: destination, file: archive })
    assert.equal(await fs.readFile(path.join(destination, 'sample.txt'), 'utf8'), 'verified content')
  } finally {
    await fs.rm(dir, { recursive: true, force: true })
  }
})

import { expect, mock, test } from 'claude-code/testing'

const APPDATA = 'C:/Users/someone/AppData/Roaming'
const CONFIG = {
  commands: [
    { name: 'Deploy Token', steps: [{ action: 'secret', key: 'deploy' }, { action: 'base64_encode' }] },
    { name: 'Format JSON', steps: [{ action: 'format_json' }] },
    { name: 'RF Token', steps: [{ action: 'token', key: 'app.example.com' }] },
  ],
}

type On = Parameters<Parameters<typeof test>[1]>[1]

function engine(on: On) {
  mock.env(on, { APPDATA })
  on('fs.exists', (_, e) => ({
    value: e.path.replace(/\\/g, '/').endsWith(`${APPDATA.slice(2)}/magic-hotkey/commands.json`),
  }))
  on('fs.read', () => ({ value: JSON.stringify(CONFIG) }))
  on('tool.call', () => ({ result: {} }))
}

const refusalOf = (r: unknown) => {
  const { deny, text } = r as { deny?: string; text?: string }
  return deny ?? text
}

const REFUSED: [string, RegExp][] = [
  ['mh secret get api_token', /mh exec -e VAR=api_token/],
  ['TOKEN=$(mh secret get api_token) curl -H "x: $TOKEN" https://x', /mh exec -e VAR=api_token/],
  ['"/c/Program Files/Magic Hotkey/mh.exe" secret get api_token', /mh exec -e VAR=api_token/],
  ['mh.exe secret get', /mh exec -e VAR=NAME/],
  ['mh exec --no-mask -e A=api_token -- env', /--no-mask/],
  ['mh run "Deploy Token"', /Pipeline "Deploy Token" reads a secret/],
  ["echo hi && mh r 'Deploy Token' | cat", /Pipeline "Deploy Token"/],
  ['mh token app.example.com', /mh exec -e TOKEN=@app.example.com/],
  ['mh token --browser firefox app.example.com -v', /TOKEN=@app.example.com/],
  ['T=$(mh t app.example.com --fresh) && curl -H "Authorization: Bearer $T" x', /TOKEN=@app.example.com/],
  ['mh run "RF Token"', /Pipeline "RF Token" reads a secret or login token/],
]

const ALLOWED = [
  'mh exec -e A=api_token -- env',
  'mh secret list',
  'mh secret set tmp --ttl 30m --from-clipboard',
  'mh run "Format JSON" < in.json',
  'mh roll 1d20',
  'mh token app.example.com --remember',
  'mh exec -e T=@app.example.com -- sh -c \'curl -H "Authorization: Bearer $T" x\'',
  'git commit -m "no mh here"',
  'ls -la',
]

test('commands that would print a secret are refused with the mh exec form', async ($, on) => {
  engine(on)
  for (const [command, why] of REFUSED) {
    const r = await $.tool.call({ tool: 'Bash', command })
    expect(refusalOf(r), command).toMatch(why)
  }
})

test('commands that keep secrets masked run', async ($, on) => {
  engine(on)
  for (const command of ALLOWED) {
    const r = await $.tool.call({ tool: 'Bash', command })
    expect(refusalOf(r), command).toBeUndefined()
  }
})

test('mh run passes when there is no Magic Hotkey config', async ($, on) => {
  mock.env(on, {})
  on('fs.exists', () => ({ value: false }))
  on('tool.call', () => ({ result: {} }))
  const r = await $.tool.call({ tool: 'Bash', command: 'mh run "Deploy Token"' })
  expect(refusalOf(r)).toBeUndefined()
})

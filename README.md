# Magic Hotkey

A fast, keyboard-driven command palette that lives behind a global hotkey. Generate UUIDs, encode/decode Base64, retrieve secrets from your OS keychain, chain actions into pipelines, and more — all without leaving what you're doing.

Built with [Tauri v2](https://tauri.app/) (Rust + HTML/CSS/JS). Runs on Windows and macOS.

## What It Does

Press **Ctrl+Shift+H** (customizable) and a small floating palette appears:

![Magic Hotkey palette](readme-image.png)

- Type to filter, arrow keys to navigate, **Enter** to execute
- Result is copied to your clipboard instantly
- Palette auto-hides when you click away or press **Escape**
- **Smart suggestions** — detects what's on your clipboard (JSON, JWT, Base64, timestamps, etc.) and highlights relevant commands
- **Pin favorites** — star commands to keep them at the top

## Pipelines

Commands are **pipelines** — one or more actions chained together. Each step's output feeds into the next step's input.

```
secret:api_token  →  base64_encode  →  uppercase
     ↓                    ↓                ↓
  "sk-abc123"      "c2stYWJjMTIz"   "C2STYWJJMTIZ"
```

Single-step pipelines work like simple commands. Multi-step pipelines unlock powerful combinations:

| Example pipeline | What it does |
|---|---|
| `generate_guid` | Generates a UUID and copies it |
| `format_json` | Pretty-prints JSON from your clipboard |
| `secret:api_token` → `base64_encode` | Fetches a secret, then Base64-encodes it |
| `jwt_decode` → `format_json` | Decodes a JWT, then pretty-prints the result |
| `secret:config` → `base64_decode` → `format_json` | Decodes a Base64-encoded JSON config from keychain |
| `snippet` → `uppercase` | Fill a template, then uppercase the result |
| `count` | Shows character, word, line, byte counts with per-value copy buttons |

### Available Actions

**Generators** (produce output, used as first step):

| Action | Description |
|--------|-------------|
| `generate_guid` | Random UUID v4 |
| `timestamp_iso` | Current time as ISO 8601 (e.g. `2026-03-26T14:30:00+01:00`) |
| `timestamp_unix` | Current time as Unix epoch (e.g. `1774540200`) |
| `timestamp_utc` | Current time as UTC (e.g. `2026-03-26T13:30:00Z`) |
| `secret` | Retrieve a named secret from OS keychain |
| `snippet` | Text template with `{{variable}}` placeholders — prompts for each value |
| `lorem_ipsum` | Generate placeholder text (key: `"50 words"`, `"3 sentences"`, `"2 paragraphs"`) |
| `roll` | Roll dice — NdM±K notation (key: `1d20`, `3d6+2`, `4d6-1`). Leave key blank to prompt at runtime. |
| `token` | A site's current login token (JWT), read from your browser's cookies (key: host, e.g. `app.example.com`; add a browser name to pick one, e.g. `app.example.com firefox`). See [Login Tokens](#login-tokens) |
| `password` | Generate a secure password (key: `20`, `32 alphanum`, `16 hex`, `12 numeric`, `24 letters`; blank = 20 mixed) |

**Transformers** (transform input, can be chained):

| Action | Description |
|--------|-------------|
| `format_json` | Pretty-print JSON |
| `format_xml` | Pretty-print XML |
| `format_yaml` | Pretty-print YAML |
| `base64_encode` | Encode to Base64 |
| `base64_decode` | Decode from Base64 |
| `url_encode` | URL-encode text |
| `url_decode` | URL-decode text |
| `jwt_decode` | Decode JWT header + payload |
| `hex_encode` | String to hex bytes |
| `hex_decode` | Hex bytes to string |
| `html_decode` | Decode HTML entities |
| `md_to_html` | Markdown to HTML |
| `html_to_md` | HTML to Markdown (best-effort) |
| `hash_md5` | MD5 hash |
| `hash_sha1` | SHA1 hash |
| `hash_sha256` | SHA256 hash |
| `number_convert` | Decimal ↔ binary ↔ octal ↔ hex (auto-detects `0x`, `0b`, `0o` prefixes) |
| `color_convert` | HEX ↔ RGB ↔ HSL (auto-detects `#RRGGBB`, `rgb(...)`, `hsl(...)`) |
| `json_to_yaml` | JSON to YAML |
| `json_to_toml` | JSON to TOML |
| `yaml_to_json` | YAML to JSON |
| `toml_to_json` | TOML to JSON |
| `unix_to_date` | Unix timestamp to human-readable date |
| `date_to_unix` | Date string to Unix epoch |
| `uppercase` | Convert to UPPERCASE |
| `lowercase` | Convert to lowercase |
| `trim` | Trim whitespace |
| `regex_extract` | Extract regex matches from text (key: regex pattern, supports capture groups) |
| `count` | Character, word, line, byte count (shown in overlay with copy buttons) |
| `qr_code` | Encode input text as a QR code PNG, copied to clipboard as an image (terminal step — must be last) |

When a transformer is the first step, it reads from your clipboard.

### Security

- Secrets are stored in the **OS keychain**, never in config files
- Sensitive values are only passed through the clipboard, not logged or persisted
- `mh exec` gives secrets to a command without showing them, and masks them in its output (see [CLI](#cli-mh))
- No telemetry. The only network call is the `token` action asking AWS Cognito for a new login token (see [Login Tokens](#login-tokens))

## Install

### Download

Grab the latest release from the [Releases](../../releases) page:

- **Windows:** `Magic Hotkey_x.x.x_x64_en-US.msi`
- **macOS:** `Magic Hotkey_x.x.x_aarch64.dmg` or `.app`

### Build From Source

See [Contributing](#contributing) below.

## Usage

### Creating Pipelines

1. Open the palette (**Ctrl+Shift+H**)
2. Click the **gear icon** to open Settings
3. Under **Commands**, click **+ New Pipeline**
4. Name it, add steps, chain actions together
5. Click **Save**

The first step dropdown shows all actions. Subsequent steps only show transformers (since they receive piped input). Use `×` to remove a step.

Commands are stored in your config directory:
- **Windows:** `%APPDATA%\magic-hotkey\commands.json`
- **macOS:** `~/Library/Application Support/magic-hotkey/commands.json`

### Snippets (Templates)

Create reusable text templates with `{{variable}}` placeholders:

1. Create a new pipeline, pick **Snippet (template)** as the action
2. Type your template: `SELECT {{columns}} FROM {{table}} WHERE {{condition}}`
3. Save it

When you run the snippet from the palette:
- It prompts for each variable one at a time, with a live preview
- **Enter** / **Tab** advances to the next variable
- **Shift+Enter** goes back to the previous one
- **Escape** cancels
- After the last variable, the filled text is copied to your clipboard

Snippets are pipeline steps, so you can chain them: `snippet → uppercase` or `snippet → base64_encode`.

### Storing Secrets

1. Open Settings (gear icon)
2. Under **Secrets**, click **+ Add**
3. Enter a name (e.g. `api_token`) and the secret value
4. Click **Save to Keychain**

This stores the value in your OS keychain and automatically creates a single-step command for it. You can then edit that command to add more steps (e.g. `secret:api_token` → `base64_encode`).

### Auto-Paste

When enabled, Magic Hotkey automatically simulates **Ctrl+V** (or **Cmd+V** on macOS) after copying a result to clipboard — so the output gets pasted directly into whatever app you were using.

1. Open Settings
2. Toggle **Auto-paste after copy** on
3. Click **Save Settings**

The paste happens after a short delay to let the palette window hide and focus return to your previous app.

> **macOS note:** The app needs Accessibility permission in System Settings > Privacy & Security > Accessibility.

### Launch on Startup

1. Open Settings
2. Toggle **Launch on startup** on
3. Click **Save Settings**

This registers the app with your OS login system:
- **Windows:** Registry (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`)
- **macOS:** Launch Agent (`~/Library/LaunchAgents/`)

### Changing the Hotkey

1. Open Settings
2. Click **Record** next to the hotkey field
3. Press your desired key combination (e.g. `Ctrl+Alt+Space`)
4. Click **Save Settings**

Settings are stored at:
- **Windows:** `%APPDATA%\magic-hotkey\settings.json`
- **macOS:** `~/Library/Application Support/magic-hotkey/settings.json`

### Per-Command Keyboard Shortcuts

Assign a dedicated hotkey to any pipeline so it runs instantly without opening the palette:

1. Edit a pipeline in Settings
2. Under **Shortcut**, click **Record** and press your key combo (e.g. `Ctrl+Shift+G`)
3. Save the pipeline

Now pressing that hotkey anywhere runs the pipeline directly — the result is copied to clipboard and a brief toast confirms it. Snippets and display commands (like Count) show their full UI.

### Workflow Triggers

Auto-run a pipeline when your clipboard matches a pattern:

1. Edit a pipeline in Settings
2. Under **Auto-trigger**, enter a regex pattern
3. Save the pipeline

Now whenever you copy text that matches, the pipeline runs automatically in the background. An OS notification confirms it fired.

| Example pattern | What it matches |
|---|---|
| `^eyJ` | JWTs (base64-encoded JSON) |
| `^\d{10,13}$` | Unix timestamps |
| `^\{` | JSON objects |
| `^https?://` | URLs |

## CLI (`mh`)

All Magic Hotkey transformations are available as a command-line tool called `mh`. It reads from stdin and writes to stdout — fully pipeable.

```bash
# Generate
mh gen guid
mh gen timestamp-iso

# Encode / Decode
echo "hello" | mh encode base64
echo "aGVsbG8=" | mh decode base64
echo "token.payload.sig" | mh decode jwt

# Format
echo '{"a":1}' | mh fmt json
cat messy.xml | mh fmt xml

# Hash
echo -n "password" | mh hash sha256

# Convert
cat config.yaml | mh convert yaml json
echo '{"a":1}' | mh convert json toml

# Color & Number
mh color "#ff5500"
mh number 0xff

# Dice
mh roll 1d20
mh roll 3d6+2

# Password
mh password 20
mh password 32 alphanum
mh password 16 hex

# QR code (PNG bytes to stdout)
mh qr "https://example.com" > qr.png
echo "hello" | mh qr > qr.png

# Chain actions
echo "hello" | mh pipe base64_encode uppercase trim

# Run a saved pipeline
mh run "My Custom Pipeline" < input.txt

# Manage secrets
echo "sk-abc123" | mh secret set api_token
mh secret get api_token
mh secret list            # names only, never values

# Run a command with secrets, without revealing them
mh exec -e GH_TOKEN=github_pat -- gh api /user

# A site's login token, straight from your browser
mh token app.example.com | pbcopy
mh exec -e T=@app.example.com -- sh -c 'curl -H "Authorization: Bearer $T" https://app.example.com/api/me'

# List all pipelines
mh list
```

The installer ships `mh` with the app:

- **Windows:** the MSI adds `C:\Program Files\Magic Hotkey\` to the system PATH. Open a new terminal after installing.
- **macOS:** link it onto your PATH once:
  `sudo ln -sf "/Applications/Magic Hotkey.app/Contents/MacOS/mh" /usr/local/bin/mh`

To build it yourself, run `cargo build --bin mh` from the `src-tauri/` directory.

### Using Secrets Without Revealing Them

`mh exec` runs a command with secrets passed in as environment variables. It also masks their values in everything the command prints. Use it to give secrets to scripts, CI jobs or an AI coding agent: the command line and its output only ever show secret *names*.

```bash
mh exec -e GH_TOKEN=github_pat -- gh api /user
mh exec -e T=api_token -- sh -c 'curl -sS -H "Authorization: Bearer $T" https://api.example.com/me'
mh exec --env-file .mhenv -- npm start
```

- Single-quote the `sh -c` script so `$T` is expanded inside the command, not by your shell.
- Masking replaces the raw value with `<masked:NAME>`. It also catches the URL-encoded, hex and base64 forms, including a value inside a base64 Basic-auth header.
- A `.mhenv` file contains only `VAR=secret_name` lines, so it's safe to commit.
- `--no-mask` sends output straight to the terminal (useful for interactive programs).
- Masking prevents accidental leaks. It isn't a sandbox: a command that changes the value in some other way (reverses it, for example) can still reveal it.

### Login Tokens

Instead of opening DevTools and copying the `Authorization` header from the Network tab, ask `mh` for the token:

```bash
mh token app.example.com            # print it (pipe to pbcopy / clip)
mh token app.example.com -v         # also say where it came from, on stderr
mh token app.example.com --browser firefox
mh token app.example.com --fresh    # always get a new token, valid for its full lifetime
mh token app.example.com --access   # the Cognito access token instead of the ID token
mh token app.example.com --remember # save the refresh token in the keychain
mh exec -e T=@app.example.com -- <command>   # pass it to a command, masked
```

In the palette, add a pipeline with the **Login Token (browser)** action and the host as its key.

`mh` takes the first of these that works:

1. **A cookie that holds a valid JWT**, in any installed browser: Chrome, Arc, Brave, Edge, Vivaldi, Chromium, Opera, Firefox, Zen and LibreWolf. Safari is searched only when you name it (`--browser safari`, or `app.example.com safari` as the step key). For sites that use AWS Cognito through Amplify's cookie storage, it picks the ID token.
2. **A Cognito refresh**: when the token has expired, it sends the refresh token cookie to Cognito and gets a new one, so the browser only has to be signed in, not open.
3. **A refresh token saved with `--remember`**, kept in the keychain as `token:<host>`. Then it works without any browser until the refresh token expires (30 days by default in Cognito).

Notes:

- On macOS, the first read of a Chromium browser's cookies asks for keychain access to its "Safe Storage" key. Choose **Always Allow**.
- If macOS blocks reading a browser's cookies, the error says so. Give Magic Hotkey (or, for `mh`, your terminal app) Full Disk Access in **System Settings → Privacy & Security**, then restart it. Safari always needs this.
- On Windows, Chrome 130+ encrypts cookies with app-bound encryption, which only an administrator can decrypt. Firefox and the saved refresh token work without that.
- Sites that keep their token in `localStorage` instead of a cookie aren't supported.
- The Cognito refresh works for app clients without a client secret, which is how browser apps are set up.

### Temporary Secrets

```bash
mh secret set deploy_tmp --ttl 30m --from-clipboard   # copy the token first; the clipboard is cleared afterwards
echo "$VALUE" | mh secret set deploy_tmp --ttl 2h
mh secret purge                                       # delete all temporary secrets now
```

Temporary secrets are stored in the OS keychain under a separate service (`magic-hotkey-temp`). Once they expire they're deleted, either by the next `mh secret` or `mh exec` call or within a minute if the app is running. On Windows they're also tied to your logon session, so signing out removes them. A temporary secret can't have the same name as a permanent one.

To give an agent a token without it ever seeing the value: copy the token, then ask the agent to run `mh secret set NAME --ttl 30m --from-clipboard`. If Windows clipboard history (Win+V) is turned on, it keeps its own copy of whatever you copied.

### Claude Code Plugin

The `mh-secrets` plugin in [`claude-code/`](claude-code/) lets Claude Code use your secrets without seeing them. It has two parts:

- **A skill** that teaches Claude `mh secret list`, `mh exec`, and the clipboard flow for temporary secrets.
- **A guard** that refuses `mh secret get`, `mh exec --no-mask`, and `mh run` on a pipeline with a secret step, and points Claude to `mh exec` instead.

Install it at the prompt of a Claude Code terminal session:

```
/plugin install mh-secrets --marketplace Towmeykaw/magic-hotkey
```

Answer `y` to add the marketplace, then pick a scope. From a shell, run `claude plugin install mh-secrets --marketplace Towmeykaw/magic-hotkey`.

The guard prevents accidents. It isn't a sandbox: Claude runs as you, so it could still reach the keychain in other ways.

---

## Contributing

### Prerequisites

| Tool | Version | Notes |
|------|---------|-------|
| [Node.js](https://nodejs.org/) | 18+ | For the Tauri CLI and frontend tooling |
| [Rust](https://rustup.rs/) | 1.77+ | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |

#### Windows only

- **LLVM-MinGW** — install via `winget install MartinStorsjo.LLVM-MinGW.UCRT`
- **Rust toolchain:** `rustup default stable-x86_64-pc-windows-gnullvm`
- Make sure the LLVM-MinGW `bin/` directory is on your `PATH`

#### macOS only

- **Xcode Command Line Tools:** `xcode-select --install`

### Setup

```bash
git clone https://github.com/towmeykaw/magic-hotkey.git
cd magic-hotkey
npm install
```

### Development

```bash
npx tauri dev
```

This launches the app in dev mode with hot-reload for the frontend. Rust changes trigger a recompile automatically.

### Build

```bash
npx tauri build
```

Produces platform-specific installers in `src-tauri/target/release/bundle/`.

### Project Structure

```
magic-hotkey/
├── src/                          # Frontend (HTML/CSS/JS)
│   ├── index.html                # UI layout — palette, settings, pipeline editor
│   ├── main.js                   # Frontend logic, pipeline builder, Tauri IPC
│   └── styles.css                # Dark theme (Catppuccin Mocha)
├── src-tauri/                    # Rust backend
│   ├── src/
│   │   ├── lib.rs                # App setup, pipeline execution, hotkey, IPC
│   │   ├── commands.rs           # All action implementations
│   │   ├── secrets.rs            # Keychain access, listing, temporary secrets
│   │   ├── mask.rs               # Streaming secret masking for `mh exec`
│   │   ├── main.rs               # Entry point
│   │   └── bin/mh.rs             # CLI tool
│   ├── capabilities/
│   │   └── default.json          # Tauri permissions
│   ├── windows/mh-path.wxs       # MSI fragment that puts mh on PATH
│   ├── Cargo.toml                # Rust dependencies
│   └── tauri.conf.json           # Window config, app identity, bundling
├── claude-code/                  # Claude Code plugin (skill + guard), see .claude-plugin/marketplace.json
└── package.json
```

### Adding a New Action

1. **Rust:** Add your function to `src-tauri/src/commands.rs`
2. **Rust:** Add a match arm in `run_action()` in `src-tauri/src/lib.rs`
3. **Frontend:** Add an entry to the `ACTIONS` array in `src/main.js` (set `type` to `"generator"` or `"transformer"`)
4. That's it — the pipeline builder, palette, and persistence all pick it up automatically

### Tech Stack

- **[Tauri v2](https://tauri.app/)** — Lightweight native app framework (Rust backend, webview frontend)
- **[keyring](https://crates.io/crates/keyring)** — Cross-platform OS keychain access (Windows Credential Manager / macOS Keychain)
- **[uuid](https://crates.io/crates/uuid)** — UUID v4 generation
- **[base64](https://crates.io/crates/base64)** — Base64 encoding/decoding
- **[urlencoding](https://crates.io/crates/urlencoding)** — URL encoding/decoding
- **Vanilla HTML/CSS/JS** — No framework, no build step for the frontend

## License

MIT

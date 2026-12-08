# glassagent-push (Hermes plugin)

Sends an encrypted push notification to the GlassAgent iPhone app when a Hermes turn finishes
with a final reply. Implements the shared contract in `docs/push-envelope.md` and the relay side
of `docs/push-relay.md` (section 2).

## What it does

- Observer on `post_llm_call` (`register(ctx)` → `ctx.register_hook("post_llm_call", ...)`).
- Skips: subagent/child turns, interrupted or incomplete turns, empty or whitespace replies,
  `[SILENT]` / `NO_REPLY`, previews that sanitize to nothing, and muted threads/sessions.
- Builds `{v, session_id, profile, title, preview, ts}` (preview: first 160 chars of the final
  assistant text; markdown stripped; `MEDIA:` lines, filesystem paths and URL query strings removed;
  title: first user message, sanitized, max 60 chars, else `GlassAgent`).
- Encrypts with ChaCha20-Poly1305 (IETF, random 12-byte nonce, AAD `glassagent-push-v1|<thread>`).
- `thread` = `collapse` = lowercase hex of the first 16 bytes of `SHA-256(profile + "|" + session_id)`.
- `POST {relay_url}/v1/push` with `Authorization: Bearer <sender_id>.<sender_secret>` and body
  `{"thread", "collapse", "envelope"}`. Runs on a daemon thread with a 3 s timeout; the hook only
  enqueues. Queue holds 8 pushes (oldest dropped). One retry (jittered 0.5–1.5 s) on timeout,
  connection error, 429 or 5xx. No redirects are followed (the bearer token stays on the relay host).
- Never raises into the turn. Unconfigured or invalid config → inert: no network, no log noise.

## Privacy: what leaves the machine

Only this, per final reply:

- `thread` and `collapse`: a 128-bit truncated SHA-256 of profile and session id. Not reversible
  to the session id without knowing it.
- `envelope`: the encrypted JSON (session id, profile name, title, preview, timestamp). Only the
  paired iPhone holds the key. The relay sees ciphertext and the thread hash only.
- The sender bearer credential, to the relay host only.

Nothing else is sent. Plaintext previews, keys and secrets are never logged.

## Install (Hermes `plugins.manage` git install)

The plugin is published as a PUBLIC repo with the plugin at its root, so no subdir fragment is needed:

```
hermes plugins install https://github.com/andrewlove12/glassagent-hermes-plugin
```

(GlassAgent's "Set up push" sends exactly this string through `plugins.manage` `install`.) The installer reads
`plugin.yaml` (`name`, `kind: standalone`, `provides_hooks: [post_llm_call]`). The plugin declares no
`requires_env` and no Python dependencies: `cryptography` is used if present, otherwise a bundled pure-Python
ChaCha20-Poly1305 is used. No `pip install` is needed.

### Publishing updates

**Required before any publish:** run `hermes plugins validate plugin/glassagent-push` and make sure it reports
"security scan - safe, Validation passed". Keep wording about keys/secrets in `plugin.yaml` neutral (a description
like "key shared with the phone" tripped the `encoded_exfil` scan once), and use only schema types the loader allows
(`list`, not `json`).

`plugin/glassagent-push/` in the GlassAgent app repo stays the source of truth. The public repo is a subtree
split of it. To publish:

```
git subtree split --prefix=plugin/glassagent-push -b plugin-publish
git push github-gaplugin:andrewlove12/glassagent-hermes-plugin.git plugin-publish:main
```

(`github-gaplugin` is the SSH host alias holding the deploy key on the build Mac.) Test fixtures must stay
generic (`/Users/alex/...`): the public repo carries the full history of this folder.

## Configuration

Create `glassagent-push.json` in the plugin data directory of the profile:

```
<HERMES_HOME>/plugin-data/glassagent-push/glassagent-push.json
```

`HERMES_HOME` is set by Hermes per profile (`.../hermes/profiles/<name>`; the default profile is
`default`). `GLASSAGENT_PUSH_CONFIG` can override the path.

```json
{
  "relay_url": "https://push.example.com",
  "sender_id": "<sender id from pairing>",
  "sender_secret": "<sender secret from pairing>",
  "encryption_key": "<base64url of the 32-byte pairing key, no padding>",
  "glassagent.push.mutes": ["session:<session id>", "bot:<profile name>"]
}
```

- `relay_url`: `https://` required (`http://` only for `localhost` / loopback). No query or fragment.
- `sender_id` must not contain `.` or whitespace. `sender_secret` must not contain whitespace.
- `encryption_key` must decode to exactly 32 bytes; otherwise the plugin stays inert.
- `glassagent.push.mutes`: list of mute keys, read on every turn so app edits take effect without a
  restart. Non-string items and a non-list value are ignored (they never mute everything).
  See "Muted chats" below.

**Permissions:** on POSIX run `chmod 600` on the file; the plugin logs a warning when it is group- or
world-readable. On Windows, Python cannot set POSIX modes: restrict the file with NTFS ACLs (only
your user account), e.g. `icacls <file> /inheritance:r /grant:r %USERNAME%:F`. The plugin does not
check Windows ACLs.

## Muted chats (0.1.3)

A turn is skipped, with no relay call, when `glassagent.push.mutes` contains either key:

- `session:<id>`: the turn's Hermes `session_id`, e.g. `session:20261207_abc`.
- `bot:<profile>`: the running profile's name (the same name used in the envelope thread hash). The
  default profile is `default`. A `bot:work` key mutes only the `work` profile.

Matching is exact string equality after trimming and lowercasing both sides; there is no prefix or
wildcard matching. Legacy entries (a bare session id or a thread hash) still mute, for existing
installs. Anything else in the list is ignored: an empty list, a missing key, a string or other
non-list value, and non-string items. None of these mute anything.

A muted turn logs one debug line with the reason `muted`. It never logs message text or keys.
Mutes are enforced by the plugin on the sending side, before encryption and the POST. They cannot
suppress an alert that has already been delivered.

## Tests

```
cd plugin/glassagent-push
python3 -m unittest discover -s tests -v
```

Requires Python 3.9+. Uses only the standard library. The relay is a real HTTP server bound to
127.0.0.1; there is no network egress. To regenerate `test-vectors.json` (fixed TEST ONLY key and
nonces, used to check the Swift decryptor) run with `GLASSAGENT_REGEN_VECTORS=1`.

Crypto is verified against RFC 8439 vectors (sections 2.3.2, 2.5.2, 2.8.2), and against the
`cryptography` package when it is installed.

## Limits

- The pure-Python AEAD is not constant-time. It is only used when `cryptography` is missing, for
  ~300-byte envelopes on the user's own machine.
- The hook kwargs carry no profile or title field, so profile comes from the Hermes home path and
  the title from the first user message.
- Pushes are best-effort: on relay failure the notification is dropped after one retry, not queued
  to disk.

### Stock Hermes settings (what the app's setup writes)

The plugin also reads its settings from the Hermes plugin settings subtree, which the gateway's
`plugins.manage` `settings` action writes (`plugins.entries.glassagent-push.settings.<key>` in `config.yaml`):

- `relay_url`, `sender_id`, `glassagent.push.mutes`: non-secret, stored in `config.yaml`.
- `sender_secret` and `encryption_key`: `type: secret` in `plugin.yaml`, so they are stored in `.env` as
  `GLASSAGENT_PUSH_SENDER_SECRET` and `GLASSAGENT_PUSH_ENCRYPTION_KEY` (never in `config.yaml`).

Precedence: `glassagent-push.json` (if present) > Hermes settings > environment variables. A secret
that is missing from every source leaves the plugin inert.

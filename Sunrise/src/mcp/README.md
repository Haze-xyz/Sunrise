# The MCP layer

A console for the running game, a loopback endpoint that serves that console to another process,
and the console entries an agent needs to drive and inspect the game: `mem.*` (read, scan, write
and diff the game's memory), `character.*`, `input.*`, `log.*`, `movement.*`, `player.*`,
`activity.*`.

It exists for [sunrise-mcp](https://github.com/Haze-xyz/sunrise-mcp), an MCP server that lets an
agent launch the game, drive it and reverse-engineer it through this endpoint. Without that server
it is still a console you can type into.

**This is a fixed snapshot on Sunrise 0.5.1.** It is not kept up to date with upstream. Pull
requests that bring it forward are welcome, with no promise about when they are looked at.

## Using it

1. Build Sunrise from this branch as usual (see the top-level README). Pass
   `/p:PreferredToolArchitecture=x64` if MSBuild stops with `C1060 compiler is out of heap space`,
   as upstream's own CI does.
2. Put `steam_api64.dll` in `<game>\bin\x64\`, as for any Sunrise build.
3. Create `<game>\bin\x64\Sunrise\mcp.json`:

   ```json
   {"endpoint": {"enabled": true}}
   ```

   Without that file the endpoint stays off, and nothing listens. The file is read once at start.

| Key | Default | Meaning |
|---|---|---|
| `endpoint.enabled` | `false` | Bind the console endpoint on `127.0.0.1`. |
| `endpoint.port` | `30975` | Its port, 1 to 65535. |

A file the layer rejects (not JSON, a wrong type, a port out of range) or cannot open leaves every
default in place. It is logged at `warn` as `ev=mcp stage=settings result=invalid` or
`result=unreadable`; a missing file is logged at `info` as `result=absent`. Those lines reach
`sunrise.log` only when `core.logging.file_sink` is true in `settings.json`, and Sunrise 0.5.1
ships it false. The layer's settings
are not in `settings.json` because Sunrise deletes that file and writes its default whenever its
`version` is older than the build's.

In the game, the console is the **Console** page of the Insert menu. What the endpoint runs while
the menu is closed shows up there the next time it is opened.

## Adding it to your own Sunrise

The branch is two commits on top of the `0.5.1` tag:

1. `mcp: add the layer`: new files only, all under `src/mcp/`. It conflicts only if upstream ever
   creates that folder itself.
2. `mcp: hook the layer into upstream`: the calls upstream makes into the layer: 55 added lines
   and one changed line, in 9 files.

```bash
git remote add haze https://github.com/Haze-xyz/Sunrise.git
git fetch haze mcp
git cherry-pick 0.5.1..haze/mcp
```

On a Sunrise newer than 0.5.1, merge conflicts come from the second commit. A clean merge can still
fail to compile, because the layer calls upstream code that can change: 0.5.0, for one, changed
`state::set_selected_character`, which `character.select` calls. Each change in the second commit
is one of these:

| | Where | What |
|---|---|---|
| A | `core/runtime/core_runtime.cpp` | `mcp::initialize(module)` once Sunrise has started; `mcp::shutdown()` before Client stops. |
| B | `client/hooks/graphics/renderer/graphics_renderer_lifecycle.cpp`, `present()` | `mcp::on_frame()`: runs the console lines waiting in the queue, on the render thread. |
| B' | `server/runtime/server_runtime.cpp`, `service()` | `mcp::service(now)`: serves the endpoint's socket, on the server thread. |
| C | `client/hooks/polled_input/polled_input_replacements.cpp`, `is_forced()` | Also answers "held" for the keys `input.hold` holds. |
| E | `server/bap/bap_route.cpp`, `server/bap/runtime.h` | `publish_local_account_mutation()`: tells the client its account changed when `character.select` moved it. |
| F | `core/logging/log.cpp`, `log.h` | `set_level()`: lets `log.*` change a channel's level while the game runs. |
| G | `Sunrise.vcxproj` | One wildcard item for `src\mcp\**`, so the layer can gain files without touching the project. |

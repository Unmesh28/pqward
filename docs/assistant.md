# The `ask` helper

`quantumkit ask` is for people who do not know the commands. You type what you want; a small language model suggests which QuantumKit command that is; you are shown the exact command and asked before it runs.

```
$ quantumkit ask "is shop.example.com protected against quantum computers?"
Suggested command:

    quantumkit scan shop.example.com

What it does: Makes a few test connections to that server and reports whether it is protected. Changes nothing.
The suggestion came from the assistant program you chose. The result comes from the command.
Run it? [y/N]
```

It is optional. QuantumKit contains no language model, every command works without one, and `ask` does nothing until you have installed a model yourself and told QuantumKit where it is.

## What the model does, and what it never does

The model does one thing: it reads your sentence and picks one of five actions.

| You want to | Command suggested |
|---|---|
| know whether a website or SSH server is protected | `scan` |
| protect an application | `proxy` |
| check that the protection is working | `doctor` |
| make a private certificate authority | `pki init` |
| issue a certificate from it | `pki issue` |

It never decides whether anything is protected. That answer comes from the command, which makes real connections and reports what it saw, exactly as if you had typed the command yourself. With `ask`, the standard output is byte for byte what the typed command prints.

## The rules QuantumKit enforces

A language model can be wrong, and can be misled. So nothing depends on it being right:

- **Five actions, nothing else.** A suggestion that names any other action, or adds an option the action does not have, is refused.
- **Only what you typed.** Every server name, address, port and file in the suggestion must be a word in your sentence. If the model suggests `evil.example.net` when you wrote `shop.example.com`, nothing runs and you are told. Part of a word does not count: `example.com` is not `shop.example.com`.
- **Plain values only.** A value is letters, digits and `. - _ : / [ ]`. Spaces, quotes, `;`, `|`, `$` and a leading hyphen are refused. No shell is involved at any point.
- **You see the command and say yes.** The command shown is the command run. Anything other than `y` or `yes` runs nothing. `--yes` skips the question only for `scan` and `doctor`, which change nothing; a command that starts a proxy or writes files always asks.
- **The model's own words are not shown.** QuantumKit prints its own fixed description of each command. Text the model produces, including anything its program prints as an error, is discarded, so it cannot tell you something is safe.
- **Nothing a server says reaches the model.** The model sees your sentence and the list of five actions. It does not see scan results, files or anything else. This release does not use a model to explain results, because a scanned server could then plant text for the model to repeat.
- **Limits.** The assistant program gets 30 seconds (`--timeout`, 1 to 300) and 64 KiB of output. Over either, it is stopped and nothing runs.

Because of the second rule, write names exactly: "check shop.example.com", not "check my shop's website".

## Setting it up

`ask` runs a program you name, like this:

```
<program> --model <file> --tools <file with the five actions> --prompt "<your sentence>"
```

Name the program with `--assistant` and the model file with `--model`, or once in your shell profile:

```sh
export QUANTUMKIT_ASSISTANT=/path/to/model-runner
export QUANTUMKIT_ASSISTANT_MODEL=/path/to/model-file
```

### With Needle

[Needle 3](https://huggingface.co/Cactus-Compute/needle3) from Cactus Compute is a 35 MB model made for exactly this job, choosing among a handful of actions, and it runs on the machine with no network connection. Model and runner are both under the Apache-2.0 licence. Its runner takes the three options above, so it can be named directly. Following Cactus's documentation:

```sh
pip install -U cactus-compute
cactus download macos-arm64 --model needle3 --out ./runtime     # or linux-x86_64, linux-arm64, windows-x86_64
export QUANTUMKIT_ASSISTANT=$PWD/runtime/macos-arm64/cactus
export QUANTUMKIT_ASSISTANT_MODEL=$PWD/runtime/macos-arm64/needle3.cact
quantumkit ask "is shop.example.com protected?"
```

**This has not been tried.** The steps above and the runner's options and reply format are taken from Cactus's published documentation as of 2026-11-19 (runner 4.1.4). QuantumKit's tests use stand-in programs, not Needle, so how well Needle chooses among these five actions is not known. If the runner's reply turns out to have a form `ask` does not read, `ask` will say so and run nothing. Cactus publishes SHA-256 checksums for its runner in each release's `manifest.json`; check them.

### With another model

Any model works if a small wrapper program:

- accepts `--tools <file>` (a JSON list of functions in the common `{"type": "function", "function": {...}}` form), `--prompt <sentence>`, and `--model <file>` if you pass one;
- writes one JSON object to standard output, in one of these forms, and exits with status 0:

```json
{"function_calls": [{"name": "check_server", "arguments": {"address": "shop.example.com"}}]}
{"tool_calls": [{"function": {"name": "check_server", "arguments": "{\"address\": \"shop.example.com\"}"}}]}
{"name": "check_server", "arguments": {"address": "shop.example.com"}}
```

An empty list means "no command fits", which `ask` reports. If you point the wrapper at a model on another company's servers, your sentences, and the server names in them, go to that company. QuantumKit itself sends them nowhere.

## What is not there

- It does not explain results, hold a conversation, or run more than one command per request.
- It does not cover the inventory commands or the encrypt/sign commands.
- It does not install a model for you.
- It stops the assistant program at the time limit, but not other programs that program may have started.
- Names with spaces, or described rather than written out, cannot be used through `ask`. Use the command.

| Exit code | Meaning |
|---|---|
| the command's own | the suggested command ran |
| 0 | you declined; nothing ran |
| 64 | no usable suggestion, no assistant set up, or the assistant failed; nothing ran |

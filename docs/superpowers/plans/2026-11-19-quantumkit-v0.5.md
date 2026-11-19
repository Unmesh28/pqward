# QuantumKit v0.5 (`ask`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let someone who does not know the commands type a sentence, and have an optional, separately installed model suggest the QuantumKit command for it, which runs only after they confirm.

**Architecture:** A new pure crate, `qk-ask`, defines the five actions as a tool list, and turns a model's reply plus the person's sentence into either a checked command line or a refusal. The binary's `ask` command runs the assistant program the user named, with a time limit and an output limit, shows the suggestion, asks for confirmation, and then runs the command through the same parser and code as a typed one. No model code is linked in.

**Tech Stack:** as before. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-11-18-quantumkit-design.md`, section 6.1.

**Execution:** native, no check-ins.

## Global Constraints

- Everything in earlier plans' Global Constraints still holds.
- The five actions and the commands they become:
  - `check_server {address, kind: "website" | "ssh"}` → `scan <address>` or `scan ssh://<address>`
  - `protect_application {port, host?, certificate?, private_key?}` → `proxy --to http://<host or 127.0.0.1>:<port>` with `--cert` and `--key` when both are given, `--dev-cert` otherwise
  - `check_protection {port, host?, certificate?, private_key?}` → `doctor` with the same flags
  - `create_authority {directory}` → `pki init --dir <directory>`
  - `issue_certificate {directory, name, output, use: "server" | "client"}` → `pki issue --dir <directory> --name <name> --out <output>` plus `--client` for a client
- A reply is accepted in three shapes: `{"function_calls":[{"name","arguments"}]}` (Needle), `{"tool_calls":[{"function":{"name","arguments"}}]}` where `arguments` may be an object or a JSON string (OpenAI style), or a bare `{"name","arguments"}`. Exactly one call. None is "no command found"; two or more is refused.
- Grounding: every string argument other than the two enumerations must appear in the sentence, compared without regard to letter case; `port` must appear in the sentence as a whole number. Anything not grounded is refused, naming it.
- An unknown action, an unknown argument, a missing required argument, a value of the wrong type, a control character in a value, or a value that begins with `-` is refused.
- The assistant is run as `<program> [--model <file>] --tools <temporary file> --prompt <sentence>`, never through a shell, with standard input closed. Limits: 30 seconds by default (`--timeout`, 1 to 300), 64 KiB of output. Over either, it is stopped and the request refused. The temporary file is removed.
- A sentence that is empty, longer than 2,000 bytes, or begins with `-` is refused before the assistant is started.
- Nothing is run without a line `y` or `yes` on standard input, except that `--yes` runs `check_server` and `check_protection` without asking. `--yes` never applies to the other three.
- QuantumKit prints its own fixed description of the suggested command. It never prints text from the reply other than validated arguments.
- Without `--assistant` (or `QUANTUMKIT_ASSISTANT`), `ask` exits 64 after saying that the helper is optional, how to turn it on, and which commands exist.
- Exit codes: the suggested command's own when it runs; 0 when the person declines; 64 for everything else.

## Review Focus

1. A reply naming a server, port or file the person did not type: refused, nothing run. Test in Task 1 and Task 2.
2. A reply with shell text, flags or control characters in an argument: never reaches a command line. Test in Task 1.
3. An assistant that hangs, floods its output, crashes, or is not there: a clear refusal within the limit, no leftover process or temporary file. Test in Task 2.
4. `--yes` with an action that changes something: still asks. Test in Task 2.
5. No answer, or any answer other than yes: nothing is run. Test in Task 2.

---

### Task 1: `qk-ask`, the checked suggestion

**Files:** `crates/qk-ask/{Cargo.toml,src/lib.rs}`, `Cargo.toml`

**Produces:**

```rust
pub fn tools_json() -> String;                       // the five actions, OpenAI-style
pub fn check_sentence(sentence: &str) -> Result<(), Refusal>;
pub fn suggestion(reply: &[u8], sentence: &str) -> Result<Suggestion, Refusal>;
pub struct Suggestion { pub args: Vec<String>, pub what_it_does: &'static str, pub changes_something: bool }
pub enum Refusal { NothingFound, Several, NotUnderstood(String), NotInYourWords(String), Sentence(String) }
```

- [ ] Tests first: each action from each reply shape becomes the command line above; Review Focus 1 and 2; every refusal in Global Constraints; grounding is case-insensitive for names and whole-number for ports; `tools_json` is valid JSON with exactly five functions.
- [ ] Implement. Commit `feat: checked suggestions for the ask helper`.

### Task 2: the `ask` command

**Files:** `crates/quantumkit/src/{main.rs,ask_cmd.rs}`, `crates/quantumkit/tests/ask_cli.rs`

**Produces:** `quantumkit ask <WORDS>... [--assistant <PROGRAM>] [--model <FILE>] [--timeout <SECS>] [--yes]`; environment `QUANTUMKIT_ASSISTANT`, `QUANTUMKIT_ASSISTANT_MODEL`.

- [ ] Tests first, with small scripts standing in for a model: a suggested scan runs after `y` and gives the scan's own output and exit code; `n`, an empty line and end of input run nothing and exit 0; Review Focus 3, 4, 5; the assistant receives `--model`, `--tools` with a readable file of five actions, and `--prompt` with the sentence; no assistant configured exits 64 with the explanation; the suggested command line shown is the one run.
- [ ] Implement: `main` resolves `ask` to a command and then dispatches it like any other. Commit `feat: ask, an optional helper that suggests the command`.

### Task 3: fuzzing, docs, release housekeeping

- [ ] Fuzz target `ask_reply` (arbitrary reply and sentence: no panic; anything accepted is grounded); 60 s.
- [ ] `docs/assistant.md`: what the helper is and is not, the rules, how to point it at a model, the interface for other models, and that it has not been tried with the real Needle runner. README section. Version 0.5.0.
- [ ] fmt, clippy, tests, guard, deny, audit, static image. Commit `feat: v0.5 docs and fuzzing`.

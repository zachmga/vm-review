# VM Review

Turn unused, expiring Google AI Pro / Colab compute hours (e.g., 200 Compute Units / ~20 RTX PRO 6000 GPU hours per month) into constructive **open-source software (OSS) vulnerability searching and [responsible disclosure](SECURITY.md)** using open-weight models pulled directly from Hugging Face.

The default worker is **`local:inkling-2-mini`** (`ggml-org/Inkling-2-Mini-GGUF` served locally via `llama-server` on an NVIDIA RTX PRO 6000 96 GB Colab G4 runtime or local GPU), with presets for larger open-weight models (`gpt-oss-120b`, `qwen3.5-122b`, `deepseek-r1-70b/32b`, `glm-5.3-flash`, or any custom Hugging Face GGUF). A round makes at most two worker requests and one SSH connection, returning a compact JSON checkpoint with verified evidence, the worker's interpretation, and remaining checks — and persisting bounded findings in SQLite so smaller models can run long-context cyber tasks efficiently.

The Go controller runs on Windows, Linux, or macOS and uses the OpenSSH client. The guest needs only sshd, staged reports, and the static Linux reader. The controller stores checkpoints and long-context memory in SQLite using a cgo-free driver. Open-weight local inference is the default; hosted APIs (Claude, OpenAI/Codex, Gemini, OpenRouter, OpenCode) are supported as optional supervisors or remote workers.

## Build

Install Go 1.26 or later. From the repository root, build the controller for your machine and run the offline demo.

```sh
go build -trimpath -o bin/vmreview ./cmd/vmreview
./bin/vmreview demo
```

For Windows use `go build -trimpath -o bin/vmreview.exe ./cmd/vmreview` and `.\bin\vmreview.exe demo`. In the examples below, `vmreview` assumes the controller is on your `PATH`. From the checkout use `./bin/vmreview` on POSIX or `.\bin\vmreview.exe` on Windows.

Build the guest reader for the Linux VM's architecture. This example targets x86-64.

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/vmreview-guest ./cmd/vmreview-guest
```

Use `GOARCH=arm64` for an Arm guest. In PowerShell set `$env:GOOS="linux"`, `$env:GOARCH="amd64"`, and `$env:CGO_ENABLED="0"` in a guest-build terminal before running the `go build` command there.

The offline demo uses synthetic reports and scripted model responses. The first round finds one fixable advisory and one skipped dependency. The supervisor asks about inventory coverage. The second round finds that one of two listed components has a recorded version. Look at `facts` for measured values, `worker_note` for interpretation, and `remaining` for possible follow-up checks.

## Use Colab GPU compute

Two separate Colab notebooks are provided under `notebooks/`:

- **[Inference workbook](notebooks/colab-inference.ipynb)** (pure `%%bash`, zero Python): Runs native `llama-server` (CUDA) and the compiled Go `vmreview` controller on Colab **G4 (96 GB RTX PRO 6000 Blackwell)**, **A100 (40/80 GB)**, or **L4 (24 GB)** GPUs. Defaults to pulling `ggml-org/Inkling-2-Mini-GGUF:Q8_0` from Hugging Face, and includes open-weight presets for `inkling-2-mini-bf16`, `inkling-2-mini-iq4`, `gpt-oss-120b`, `qwen3.5-122b`, `deepseek-r1-70b`, `deepseek-r1-32b`, `glm-5.3-flash` (with automatic `--n-cpu-moe` offload), plus `MODEL_PRESET=custom` (`CUSTOM_HF_SPEC`) for **any** Hugging Face GGUF repo (and optional `--lora` adapters). Also clones [`sybil-solutions/inference-optimisation-skill`](https://github.com/sybil-solutions/inference-optimisation-skill), supports optional frontier API supervisors (`anthropic:`, `openai:`, `gemini:`, `openrouter:`, `opencode:`), persists SQLite memory (`vmreview memory`), stages the **Pi harness** (`@earendil-works/pi-coding-agent`) over MCP, and exports a [responsible disclosure](SECURITY.md) triage draft.
- **[Training workbook](notebooks/colab-train-inkling.ipynb)** (minimal Python GPU core): Resumable 4-bit QLoRA fine-tuning for `unsloth/Inkling-2-Mini` based on Unsloth's official Inkling 2 Mini guide. Dataset formatting, validation, and deduplication run in compiled Go (`vmreview export-sft`); dependencies install via native Rust `uv`; only the GPU training step runs in Python; tiny LoRA checkpoints (~100–300 MB) sync to Google Cloud Storage or Drive for weekly/monthly resume; and the finished adapter exports as a compact `--lora` GGUF validated live with `llama-server` + `vmreview check-model`.

Open either notebook in Google Colab using **File → Upload notebook** and select a GPU under **Runtime → Change runtime type**. To use your local commit before publishing, archive it from the repository root and upload `vm-review-source.tgz` to the runtime's **Files** pane (after publication, enter your public GitHub URL in the setup cell instead):

```sh
git archive --format=tar.gz --prefix=vm-review/ -o vm-review-source.tgz HEAD
```

Colab allocates the accelerator from your account. GPU availability varies, and a paid runtime can stop when your compute-unit balance runs out. Check the allocated GPU before the model download, sync or download any checkpoints/adapters you want to keep, and use the final cleanup cell + **Runtime → Disconnect and delete runtime** when finished. [Google Colab runtime and compute-unit FAQ](https://research.google.com/colaboratory/faq.html)

### Making expiring Colab Compute Units count (~200 CU / ~20 G4 hrs/mo)

On a single Colab **G4 (NVIDIA RTX PRO 6000 Blackwell, 96 GB)**, pretraining from scratch is out of reach, but **post-training + live OSS vulnerability triage** fits comfortably inside a monthly 200 Compute Unit allowance:

| Monthly workflow | Practical scope | Est. G4 hours | Est. Compute Units |
| --- | --- | --- | --- |
| **Live OSS vulnerability triage** ([inference workbook](notebooks/colab-inference.ipynb)) | Pull `Inkling-2-Mini` (`Q8_0` / `BF16`) or `gpt-oss-120b` from HF, triage staged SARIF / `pip-audit` / CycloneDX reports, persist bounded memory in SQLite, export a [responsible disclosure](SECURITY.md) draft | **10–15 hrs** | **100–150 CU** |
| **Targeted cyber SFT** ([training workbook](notebooks/colab-train-inkling.ipynb)) | 10k–50k curated defensive examples (CVE root-cause analyses, patch diffs, SARIF/SBOM triage) — 2–3 epochs of Frozen-Expert LoRA or QLoRA with resumable GCS checkpoints | **1–6 hrs** | **10–60 CU** |
| **Live regression & eval** | `vmreview check-model` + fixture/held-out triage checks against `--lora` GGUF | **< 1 hr** | **< 10 CU** |

See [SECURITY.md](SECURITY.md) for the coordinated responsible disclosure checklist when reporting verified findings upstream.

## Run with your VM

**1. Create a dedicated key on the controller.** For example, run `ssh-keygen -t ed25519 -f ~/.ssh/vmreview_ed25519`. If you set a passphrase, load the key in the controller's SSH agent before running unattended reviews.

**2. Install the guest reader.** From a guest administrator account, copy the `vmreview-guest` binary you built, the three fixture files, and the controller's **public** key to a staging folder on the guest. From that folder on a Debian or Ubuntu guest, run the following once. It assumes the public key is named `vmreview_ed25519.pub`, the reports are in `fixtures/`, and sshd is already running.

```sh
sudo useradd --create-home vmreview
sudo chown root:root ~vmreview
sudo chmod 0755 ~vmreview
sudo install -d -m 0755 ~vmreview/vmreview/reports ~vmreview/.ssh
sudo install -m 0755 vmreview-guest ~vmreview/vmreview/vmreview-guest
sudo install -m 0644 fixtures/static.sarif fixtures/pip-audit.json fixtures/bom.json ~vmreview/vmreview/reports/
{ printf '%s ' 'restrict,command="vmreview/vmreview-guest"'; cat vmreview_ed25519.pub; } |
  sudo tee ~vmreview/.ssh/authorized_keys
sudo chmod 0644 ~vmreview/.ssh/authorized_keys
```

The restricted key invokes one reader owned by the administrator. It accepts only `vmreview-v1` with a small JSON list of check names on stdin, and it reads each report without following symlinks or blocking on special files. The model can select checks and interpret results. It has no shell tool, file path parameter, write operation, or network target parameter. Stage new reports through the guest administrator account. Replace complete files atomically when publishing fresh scanner output.

**3. Pin the guest host key.** On the guest console, obtain the Ed25519 host public key from your sshd installation. In the controller's `~/.ssh/known_hosts`, add a line containing `review-vm` followed by the key type and base64 key from that file. Add the following to `~/.ssh/config` and replace the example address with your guest's private address.

```sshconfig
Host review-vm
    HostName 192.0.2.10
    HostKeyAlias review-vm
    User vmreview
    IdentityFile ~/.ssh/vmreview_ed25519
    IdentitiesOnly yes
```

Run `vmreview check-ssh --host review-vm` on the controller. With the fixtures installed, all three statuses should be `ok`. This check works before you configure any provider key. If SSH fails, run `ssh -v -T review-vm vmreview-v1` to inspect authentication, then send EOF. Both `check-ssh` and `run` accept `--ssh-config PATH` for a dedicated controller-side config.

**4. Choose the worker and supervisor.** The worker defaults to **`local:inkling-2-mini`**, targeting a loopback OpenAI-compatible server (such as `llama-server` pulling `ggml-org/Inkling-2-Mini-GGUF` directly from Hugging Face on an RTX PRO 6000 or local GPU). Set `VMREVIEW_LOCAL_URL=http://127.0.0.1:8080/v1/chat/completions` on the controller. Pass `--worker PROVIDER:MODEL` to switch open-weight aliases or use a hosted provider. The optional API supervisor (`--advisor PROVIDER:MODEL`) uses the same syntax. Hosted API keys are removed from the environment of the `ssh` process.

| Provider prefix | Environment variable | Supported route |
| --- | --- | --- |
| `openrouter` | `OPENROUTER_API_KEY` | OpenRouter Chat Completions |
| `opencode` | `OPENCODE_API_KEY` | OpenCode Console models listed under OpenAI Chat Completions, such as `kimi-k3` |
| `anthropic` | `ANTHROPIC_API_KEY` | Anthropic Messages using a Claude model ID enabled for your key |
| `openai` | `OPENAI_API_KEY` | OpenAI models supporting Chat Completions and `max_completion_tokens` |
| `gemini` | `GEMINI_API_KEY` | Google Gemini OpenAI-compatible Chat Completions endpoint |
| `local` | `VMREVIEW_LOCAL_URL` | Loopback OpenAI-compatible Chat Completions endpoint. Supply its full URL, including the path. |

Check the selected model's API family and access in your provider account. OpenCode uses different routes for different model families. For a Claude model on Anthropic, use the `anthropic` prefix. [Inkling on OpenRouter](https://openrouter.ai/thinkingmachines/inkling-2-mini) · [OpenCode Console inference](https://opencode.ai/docs/console/api/inference/) · [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create) · [OpenAI Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)

### Verify the live model

Start `llama-server` on loopback (e.g. pulling `ggml-org/Inkling-2-Mini-GGUF:Q8_0` from Hugging Face on your RTX PRO 6000 with `--alias inkling-2-mini --host 127.0.0.1 --port 8080`), set `VMREVIEW_LOCAL_URL`, and run `vmreview check-model`:

```sh
export VMREVIEW_LOCAL_URL=http://127.0.0.1:8080/v1/chat/completions
vmreview check-model
vmreview run --host review-vm --objective "Which dependency findings have recorded fixes?"
```

This sends up to two real requests using the production worker prompts and synthetic evidence. A pass requires the worker to choose the dependency check, return valid structured findings, identify the fixture package and fixed version, and report the requested model alias (`inkling-2-mini`) on both replies. Failure produces a nonzero exit code.

You can also test against OpenRouter with `OPENROUTER_API_KEY` set via `vmreview check-model --worker openrouter:thinkingmachines/inkling-2-mini`. To run that hosted check in GitHub Actions, add the repository secret `OPENROUTER_API_KEY` and manually dispatch the **Live Inkling check** workflow. The offline demo and standard CI suite use scripted replies and need no credentials. [OpenRouter Inkling endpoint registry](https://openrouter.ai/api/v1/models/thinkingmachines/inkling-2-mini/endpoints)

### Codex as supervisor

`vmreview serve` is a local MCP server over stdio. It records Codex's objective in SQLite, runs one worker round against the configured SSH alias, and returns the committed checkpoint as the tool result. Codex can then persist a follow-up question tied to that checkpoint. Reading a checkpoint makes zero inference and zero SSH requests.

For a trusted checkout opened at this root, add this entry to its local `.codex/config.toml`. Make the controller available as `vmreview` on the `PATH` of the process that starts Codex. Select the SSH alias and environment variable for your worker. [Codex MCP configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

```toml
[mcp_servers.vmreview]
command = "vmreview"
args = ["serve", "--host", "review-vm"]
env_vars = ["VMREVIEW_LOCAL_URL"]
startup_timeout_sec = 10
tool_timeout_sec = 150
```

For a key-free trial, replace `"--host", "review-vm"` with `"--demo"` and omit `env_vars`. The demo server uses synthetic evidence and a separate default database. In a fresh Codex session, ask “Use VM Review to check package fixes, then check inventory coverage.” The tool sequence is `start_review` followed by `continue_review`. Each takes a caller-chosen request ID, such as `audit-1` and `audit-2`. Use `read_checkpoint` to recover the saved result after a restart.

| Tool | Returns | Model calls |
| --- | --- | --- |
| `start_review` | Objective, this round's facts with export hashes, remaining checks, worker note | 0–2 |
| `continue_review` | This round's facts only, `carried_checks` naming the inherited ones, remaining checks, worker note | 0–2 |
| `read_checkpoint` | Every cumulative fact and the latest note | 0 |
| `remember` | Stores a bounded defensive memory note in SQLite (optionally grounded to a `checkpoint_id`) | 0 |
| `recall` | Retrieves recent bounded memory notes for this host by optional topic/query filter | 0 |

Retry a timed-out tool call with the same request ID and arguments. A committed result is replayed. If a server exits during inference, the pending request can be reclaimed after three minutes; a request the client cancels is released at once. Retrying an interrupted provider call can incur another charge. The result and its request link commit together. Live servers and the CLI share the host-scoped checkpoint database. The server runs over local stdio with the VM selected at startup.

#### CLI handoff

Open this repository in Codex with the worker key available to its terminal. A starting prompt is “Use VM Review on review-vm to assess dependency audit coverage. Follow up on missing evidence and give me the checkpoint ID.” The repository's [Codex instructions](AGENTS.md) describe the handoff. You can also drive the same loop directly.

```sh
vmreview run --host review-vm --objective "Which dependency findings have a recorded fix?"
vmreview run --host review-vm --after CHECKPOINT_ID --focus "Check whether the inventory includes versions."
vmreview show --host review-vm CHECKPOINT_ID
```

Use the actual `checkpoint.id` for `CHECKPOINT_ID`. A continuation inherits the objective and observed facts. Each export is checked at most once per checkpoint chain, including missing exports. Start a fresh objective after replacing reports. Use distinct SSH aliases for different VMs.

### API supervisor

This PowerShell example pairs the default local Inkling worker (pulled from Hugging Face on your GPU) with Anthropic for high-level guidance. Set `VMREVIEW_LOCAL_URL` and `ANTHROPIC_API_KEY` through your normal environment/secret workflow, and set `ANTHROPIC_MODEL` to an enabled Claude model ID.

```powershell
.\bin\vmreview.exe run --host review-vm --objective "Prioritize dependency fixes and identify coverage gaps." --advisor "anthropic:$env:ANTHROPIC_MODEL" --rounds 3
```

With only an Anthropic key, pass both `--worker "anthropic:$env:WORKER_MODEL"` and `--advisor "anthropic:$env:ADVISOR_MODEL"` after setting those model IDs. On POSIX shells, use `$ANTHROPIC_MODEL` in place of PowerShell's `$env:ANTHROPIC_MODEL` syntax.

## What crosses SSH and the provider APIs

| Check | Staged guest export | Evidence |
| --- | --- | --- |
| `packages` | `pip-audit.json` | Audited plus skipped dependency count, skipped count, advisory occurrences, occurrences with fixes, and up to three package/advisory/fixed-version examples in report order |
| `static` | `static.sarif` | SARIF 2.1.0 result counts by explicitly reported level. Omitted levels count as `unspecified` |
| `inventory` | `bom.json` | Top-level CycloneDX component count and counts with version or package URL |

Each successful observation carries the SHA-256 of the original export. A digest identifies the bytes read. It does not authenticate a scanner or establish that its report is current. The guest caps each input at 4 MiB and reports missing, invalid, unreadable, and oversized files separately. A fix example gives the first fix version listed by the scanner. Check the original report on the VM when deciding which upgrade to apply.

The worker receives the question, bounded evidence without digests, and available check names. The API supervisor receives one compact checkpoint between rounds. Source files, report messages, stack traces, SSH credentials, and transcripts stay out of those requests. Package names and advisory IDs in fix examples **are sent** to the selected providers.

## Context, cost, and recovery

A **checkpoint** is the saved result of one worker round, identified by a unique ID. The round can read one to three staged exports in a single SSH request. For example, a dependency checkpoint records the advisory counts and the package report's hash. If Codex follows up about inventory, the next checkpoint links to the dependency checkpoint and carries forward its evidence alongside the new inventory counts. The database also records the time and reported model usage. Raw exports stay on the VM.

A round normally makes two worker calls: one to choose checks and one to interpret them. The harness skips calls it can decide itself:

- When only one export remains, it is collected without a selection call.
- When the supervisor names `checks` (`--checks packages,inventory` on the CLI), they are collected in one SSH request without a selection call.
- With `skip_note` (`--skip-note`), the round returns measured counts only. Together with `checks`, that is a zero-inference round for questions the counters answer directly, such as “how many dependencies were skipped?”
- Digests, timestamps, and usage stay out of worker and supervisor prompts, and the objective is sent only when it differs from the focus.

The default is one round with no separate supervisor API call. A three-round API run makes at most six worker calls and two supervisor calls. The output caps are 192 tokens for check selection, 384 for interpretation, and 256 for guidance, which caps requested output at **2,240 tokens** across a full run. Providers also bill for inputs according to their own pricing. The CLI reports provider-supplied input/output usage and the number of metered calls. Codex chat usage is separate.

The controller keeps checkpoints in `.vmreview/checkpoints.sqlite3` by default. Use `--db PATH` on `run`, `show`, and `serve` to select another database. Each checkpoint stores its parent ID, UTC checkpoint time, cumulative facts, and the latest worker note. Only bounded facts and the current question carry forward to the worker. The relay adds a SQLite table for supervisor instructions and result IDs. Databases created by the earlier Python controller open unchanged.

A failed interpretation still yields a saved checkpoint with `worker_note_error`. If a later step fails after a save, stderr includes `last_saved_checkpoint`. Inspect it with `show` and continue with `--after`. A fresh run is appropriate when a previous observation needs rechecking. API requests are sent once per call. A reply wrapped in a Markdown code fence is accepted rather than retried.

## Static regex scanner and Go fuzzer

`vmreview` includes two zero-dependency defensive tools that output **SARIF 2.1.0** compatible with the `static` check (`static.sarif`):

- **Linear-time regex bug scanner (`vmreview scan`):** Walks a source directory safely (skipping symlinks, binaries, `.git`, `node_modules`, `.venv`, and files > 1 MiB) using Go's RE2 regex engine (immune to ReDoS) to flag common, easy-to-spot security bugs across C/C++ (`gets`, `strcpy`/`sprintf`, `mktemp`, `system`), Go (`InsecureSkipVerify: true`, shell `exec.Command`, formatted SQL, weak hashes), Python (`subprocess(..., shell=True)`, `pickle.loads`, unsafe `yaml.load`, `eval`/`exec`), JS/TS (`innerHTML`, `dangerouslySetInnerHTML`, `eval`, `child_process.exec`), shell (`curl | sh`), and leaked keys/tokens (without echoing raw secret values).
  ```sh
  vmreview scan --dir /path/to/oss-repo --sarif reports/static.sarif
  ```
- **Native Go fuzzer (`vmreview fuzz` and `go test -fuzz`):** Runs coverage-guided Go `Fuzz*` targets in any Go repository with a strict per-target time cap (1s–5m) and scrubbed subprocess environment, with optional SARIF summary export:
  ```sh
  vmreview fuzz --dir . --target FuzzParseReader --fuzztime 10s --sarif reports/fuzz.sarif
  go test -run=^$ -fuzz=^FuzzParseReader$ -fuzztime=10s ./internal/evidence
  ```
  `vm-review` ships with built-in fuzz tests hardening its own untrusted-input boundaries (`FuzzParseReader`, `FuzzStrictJSON`, `FuzzServe`, `FuzzScanBytes`, and `FuzzUnfenceAndShort`).

## Tests and GitHub

Run `go test ./...`. On Linux with OpenSSH server installed, run `VMREVIEW_SSH_SMOKE=1 go test -run LoopbackSSH ./cmd/vmreview` for a real two-round loopback test using temporary keys, the built guest binary as the forced command, and fixture models. It also checks that other commands are refused and that an unpinned host key fails. GitHub Actions runs the suite on Windows and Linux and runs the SSH integration on Linux. All tests operate without provider credentials.

Use this directory as the GitHub repository root so Actions discovers `.github/workflows/test.yml`. Runtime databases, built binaries, local environment files, and private-key patterns are ignored. The included reports are synthetic.

### Moving a guest from the Python reader

Install `vmreview-guest` as in step 2, change the key's forced command in `~vmreview/.ssh/authorized_keys` to `command="vmreview/vmreview-guest"`, and remove `~vmreview/vmreview/guest.py`. The wire protocol is unchanged, so existing checkpoint databases keep working.

## Credits & acknowledgments

- **HeapSmasher** — inspiration and design pattern for the SQLite-backed long-context memory harness (`vmreview memory` and MCP `remember`/`recall`), enabling smaller local models to track findings across multi-step security investigations without overflowing context.
- **[Sybil Solutions — `inference-optimisation-skill`](https://github.com/sybil-solutions/inference-optimisation-skill)** — systematic roofline-ceiling and Control → Candidate → Control methodology and `llama.cpp` serving levers used in the Colab inference workbook.
- **[Unsloth](https://github.com/unslothai/unsloth)** — the `Inkling-2-Mini` 4-bit QLoRA fine-tuning guide and notebook ([`Inkling_2_Mini_(26B)-Conversational.ipynb`](https://colab.research.google.com/github/unslothai/notebooks/blob/main/nb/Inkling_2_Mini_(26B)-Conversational.ipynb)) and dynamic Hugging Face GGUF quantizations.
- **[Thinking Machines Lab](https://huggingface.co/thinkingmachines/Inkling-2-Mini)** — open-weights `Inkling-2-Mini` looped MoE model.
- **[ggml-org / `llama.cpp`](https://github.com/ggml-org/llama.cpp)** — native CUDA `llama-server`, GGUF runtime, and LoRA-to-GGUF conversion tooling.
- **[Pi coding agent (`@earendil-works/pi-coding-agent`)](https://pi.dev)** — minimal, local-model-friendly agent harness integrated with `vmreview serve` over MCP.
- **[`ncruces/go-sqlite3`](https://github.com/ncruces/go-sqlite3)** — cgo-free Go SQLite driver powering the single-binary controller.

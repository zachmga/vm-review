# VM Review

Use Codex to direct a small model through a defensive review of a VM's scanner reports. The default worker is Inkling 2 Mini on OpenRouter. A round takes two worker requests and one SSH connection. Codex receives a compact JSON checkpoint with evidence, the worker's interpretation, and the checks still available.

The controller runs on Windows, Linux, or macOS with Python 3.10+ and the OpenSSH client. The guest needs Linux, Python 3.10+, and an OpenSSH server. A CPU-only guest is sufficient. Inference runs at the selected provider. The CLI and guest use the Python standard library. The optional supervisor relay uses the official MCP Python SDK.

## Try a two-round review

From the root of this repository, run

```sh
python -m vmreview demo
```

The offline demo uses synthetic reports and scripted model responses. The first round finds one fixable advisory and one skipped dependency. The supervisor asks about inventory coverage. The second round finds that one of two listed components has a recorded version. Look at `facts` for measured values, `worker_note` for interpretation, and `remaining` for possible follow-up checks.

## Run with your VM

**1. Create a dedicated key on the controller.** For example, run `ssh-keygen -t ed25519 -f ~/.ssh/vmreview_ed25519`. If you set a passphrase, load the key in the controller's SSH agent before running unattended reviews.

**2. Install the guest reader.** From a guest administrator account, copy this repository's `guest.py`, the three fixture files, and the controller's **public** key to a staging folder on the guest. From that folder on a Debian or Ubuntu guest, run the following once. It assumes the public key is named `vmreview_ed25519.pub`, the reports are in `fixtures/`, and sshd is already running.

```sh
sudo useradd --create-home vmreview
sudo chown root:root ~vmreview
sudo chmod 0755 ~vmreview
sudo install -d -m 0755 ~vmreview/vmreview/reports ~vmreview/.ssh
sudo install -m 0644 guest.py ~vmreview/vmreview/guest.py
sudo install -m 0644 fixtures/static.sarif fixtures/pip-audit.json fixtures/bom.json ~vmreview/vmreview/reports/
{ printf '%s ' 'restrict,command="python3 -I vmreview/guest.py"'; cat vmreview_ed25519.pub; } |
  sudo tee ~vmreview/.ssh/authorized_keys
sudo chmod 0644 ~vmreview/.ssh/authorized_keys
```

The restricted key invokes one reader owned by the administrator. It accepts only `vmreview-v1` with a small JSON list of check names on stdin. The model can select checks and interpret results. It has no shell tool, file path parameter, write operation, or network target parameter. Stage new reports through the guest administrator account. Replace complete files atomically when publishing fresh scanner output.

**3. Pin the guest host key.** On the guest console, obtain the Ed25519 host public key from your sshd installation. In the controller's `~/.ssh/known_hosts`, add a line containing `review-vm` followed by the key type and base64 key from that file. Add the following to `~/.ssh/config` and replace the example address with your guest's private address.

```sshconfig
Host review-vm
    HostName 192.0.2.10
    HostKeyAlias review-vm
    User vmreview
    IdentityFile ~/.ssh/vmreview_ed25519
    IdentitiesOnly yes
```

Run `python -m vmreview check-ssh --host review-vm` on the controller. With the fixtures installed, all three statuses should be `ok`. This check works before you configure any provider key. If SSH fails, run `ssh -v -T review-vm vmreview-v1` to inspect authentication, then send EOF. Both `check-ssh` and `run` accept `--ssh-config PATH` for a dedicated controller-side config.

**4. Choose the worker and supervisor.** Supply keys as environment variables on the controller. The worker defaults to `openrouter:thinkingmachines/inkling-2-mini`. Set `--worker PROVIDER:MODEL` to change it. The optional API supervisor uses the same model syntax and can use a different provider.

| Provider prefix | Environment variable | Supported route |
| --- | --- | --- |
| `openrouter` | `OPENROUTER_API_KEY` | OpenRouter Chat Completions |
| `opencode` | `OPENCODE_API_KEY` | OpenCode Console models listed under OpenAI Chat Completions, such as `kimi-k3` |
| `anthropic` | `ANTHROPIC_API_KEY` | Anthropic Messages using a Claude model ID enabled for your key |
| `openai` | `OPENAI_API_KEY` | OpenAI models supporting Chat Completions and `max_completion_tokens` |

Check the selected model's API family and access in your provider account. OpenCode uses different routes for different model families. For a Claude model on Anthropic, use the `anthropic` prefix. [Inkling on OpenRouter](https://openrouter.ai/thinkingmachines/inkling-2-mini) · [OpenCode Console inference](https://opencode.ai/docs/console/api/inference/) · [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create) · [OpenAI Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create)

### Verify the live model

Run `python -m vmreview check-model` with `OPENROUTER_API_KEY` available. This sends up to two real requests using the production worker prompts and synthetic evidence. A pass requires the worker to choose the dependency check, return valid structured findings, and identify the fixture package and fixed version. The default Inkling test also checks the provider-reported model ID on both replies. The result includes the IDs, finding, elapsed time, and reported token usage. Failure produces a nonzero exit code.

This test works before VM setup. The offline demo and standard CI suite use scripted replies. To run the live check in GitHub Actions, add the repository secret `OPENROUTER_API_KEY` and manually dispatch the **Live Inkling check** workflow. This workflow uses the selected account's provider quota. [OpenRouter Inkling endpoint registry](https://openrouter.ai/api/v1/models/thinkingmachines/inkling-2-mini/endpoints)

### Codex as supervisor

The local MCP server records Codex's objective in SQLite, runs one worker round against the configured SSH alias, and returns the committed checkpoint as the tool result. Codex can then persist a follow-up question tied to that checkpoint. The result contains evidence from at most three reports, the latest worker note, and the remaining checks. Reading a checkpoint makes zero inference requests.

From the repository root, install the optional dependency with `python -m pip install -r requirements-relay.txt` in the Python environment Codex will launch. For a trusted checkout opened at this root, add this entry to its local `.codex/config.toml`. Select the SSH alias and environment variable for the provider you plan to use. [Codex MCP configuration](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)

```toml
[mcp_servers.vmreview]
command = "python"
args = ["-m", "vmreview", "serve", "--host", "review-vm"]
env_vars = ["OPENROUTER_API_KEY"]
startup_timeout_sec = 30
tool_timeout_sec = 150
```

For a key-free trial, replace `"--host", "review-vm"` with `"--demo"` and omit `env_vars`. The demo server uses synthetic evidence and a separate default database. In a fresh Codex session, ask “Use VM Review to check package fixes, then check inventory coverage.” The tool sequence is `start_review` followed by `continue_review`. Each takes a caller-chosen request ID, such as `audit-1` and `audit-2`. Use `read_checkpoint` to recover the saved result after a restart.

Retry a timed-out tool call with the same request ID and arguments. A committed result is replayed. If a server exits during inference, the pending request can be reclaimed after three minutes. Retrying an interrupted provider call can incur another charge. The result and its request link commit together. Live servers and the CLI share the host-scoped checkpoint database. The server runs over local stdio with the VM selected at startup.

#### CLI handoff

Open this repository in Codex with the worker key available to its terminal. A starting prompt is “Use VM Review on review-vm to assess dependency audit coverage. Follow up on missing evidence and give me the checkpoint ID.” The repository's [Codex instructions](AGENTS.md) describe the handoff. You can also drive the same loop directly.

```sh
python -m vmreview run --host review-vm --objective "Which dependency findings have a recorded fix?"
python -m vmreview run --host review-vm --after CHECKPOINT_ID --focus "Check whether the inventory includes versions."
python -m vmreview show --host review-vm CHECKPOINT_ID
```

Use the actual `checkpoint.id` for `CHECKPOINT_ID`. A continuation inherits the objective and observed facts. Each export is checked at most once per checkpoint chain, including missing exports. Start a fresh objective after replacing reports. Use distinct SSH aliases for different VMs.

### API supervisor

This PowerShell example uses the default Inkling worker and Anthropic for high-level guidance. Set `OPENROUTER_API_KEY` and `ANTHROPIC_API_KEY` through your normal secret-management workflow, and set `ANTHROPIC_MODEL` to an enabled Claude model ID.

```powershell
python -m vmreview run --host review-vm --objective "Prioritize dependency fixes and identify coverage gaps." --advisor "anthropic:$env:ANTHROPIC_MODEL" --rounds 3
```

With only an Anthropic key, pass both `--worker "anthropic:$env:WORKER_MODEL"` and `--advisor "anthropic:$env:ADVISOR_MODEL"` after setting those model IDs. On POSIX shells, use `$ANTHROPIC_MODEL` in place of PowerShell's `$env:ANTHROPIC_MODEL` syntax.

## What crosses SSH and the provider APIs

| Check | Staged guest export | Evidence |
| --- | --- | --- |
| `packages` | `pip-audit.json` | Audited plus skipped dependency count, skipped count, advisory occurrences, occurrences with fixes, and up to three package/advisory/fixed-version examples in report order |
| `static` | `static.sarif` | SARIF 2.1.0 result counts by explicitly reported level. Omitted levels count as `unspecified` |
| `inventory` | `bom.json` | Top-level CycloneDX component count and counts with version or package URL |

Each successful observation carries the SHA-256 of the original export. A digest identifies the bytes read. It does not authenticate a scanner or establish that its report is current. The guest caps each input at 4 MiB and reports missing, invalid, unreadable, and oversized files separately. A fix example gives the first fix version listed by the scanner. Check the original report on the VM when deciding which upgrade to apply.

The worker receives the question, bounded evidence, and available check names. The API supervisor receives one checkpoint between rounds. Source files, report messages, stack traces, SSH credentials, and transcripts stay out of those requests. Package names and advisory IDs in fix examples **are sent** to the selected providers.

## Context, cost, and recovery

A **checkpoint** is the saved result of one worker round, identified by a unique ID. The round can read one or two staged exports. For example, a dependency checkpoint records the advisory counts and the package report's hash. If Codex follows up about inventory, the next checkpoint links to the dependency checkpoint and carries forward its evidence alongside the new inventory counts. The database also records the time and reported model usage. The relay sends Codex the evidence and latest interpretation in a single compact result. Raw exports stay on the VM.

The default is one round with no separate supervisor API call. A three-round API run makes at most six worker calls and two supervisor calls. The output caps are 192 tokens for check selection, 384 for interpretation, and 256 for guidance. This caps requested output at **2,240 tokens** across a full run. Providers also bill for inputs according to their own pricing. The CLI reports provider-supplied input/output usage and the number of metered calls. Codex chat usage is separate.

The controller keeps checkpoints in `.vmreview/checkpoints.sqlite3` by default. Use `--db PATH` on `run`, `show`, and `serve` to select another database. Each checkpoint stores its parent ID, UTC checkpoint time, cumulative facts, and the latest worker note. Only bounded facts and the current question carry forward to the worker. The relay adds a SQLite table for supervisor instructions and result IDs. Existing checkpoints remain readable by the relay.

A failed interpretation still yields a saved checkpoint with `worker_note_error`. If a later step fails after a save, stderr includes `last_saved_checkpoint`. Inspect it with `show` and continue with `--after`. A fresh run is appropriate when a previous observation needs rechecking. API requests are sent once per call.

## Tests and GitHub

Run `python -m unittest discover -s tests -v`. On Linux with OpenSSH server installed, run `python -m tests.ssh_smoke` for a real two-round loopback test using temporary keys and fixture models. GitHub Actions runs the suite on Windows and Linux and runs the SSH integration on Linux. All tests operate without provider credentials.

Use this directory as the GitHub repository root so Actions discovers `.github/workflows/test.yml`. Runtime databases, local environment files, and private-key patterns are ignored. The included reports are synthetic.

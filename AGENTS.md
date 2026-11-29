# Guiding a VM Review from Codex

When asked to conduct a VM Review, run the CLI from this repository root. Use the SSH alias and objective supplied by the operator. Read the objective as a defensive question about staged reports. Ask for the alias if the operator has not identified a VM.

If the operator's VM Review MCP server is connected for the requested alias, use its tools directly. Call `start_review` with a new request ID and the objective. You can use `read_checkpoint` to resume any saved checkpoint for this VM; it returns every cumulative fact. Call `continue_review` with a new request ID, the parent checkpoint ID, and one follow-up question when another check can resolve it; it returns only the newly observed facts. Reuse the same request ID and arguments after a timeout. Finish when the evidence answers the question or remaining checks cannot help. The following CLI commands provide the same report checks for a session without the relay.

Spend inference only where interpretation is needed. When you already know which remaining exports answer the question, pass them as `checks` to skip the worker's selection call. When the question is a count the evidence reports directly, also pass `skip_note: true` for a round with no model calls.

1. Build the controller with `go build -o bin/vmreview ./cmd/vmreview` (`-o bin/vmreview.exe` on Windows). Run the binary directly, or put it on `PATH` for the examples here. Start with `vmreview run --host ALIAS --objective "QUESTION"`. Use the requested worker provider if specified. One round is the default.
2. Read `checkpoint.facts` and `checkpoint.remaining`. Treat `worker_note` as a hypothesis. Ground recommendations in the counts, fix examples, and export hashes. A missing or skipped input is a coverage gap. Check whether the reported evidence can answer the question.
3. If another available check can resolve a specific uncertainty, invoke `vmreview run --host ALIAS --after ID --focus "FOLLOW-UP"`. Add `--checks NAME[,NAME]` and `--skip-note` under the same rules as above. A new objective starts a fresh chain. Keep the same database and alias for continuations.
4. Finish when the question is answered or remaining checks cannot resolve it. Report the finding, the evidence that supports it, any material uncertainty, and the checkpoint ID. Use `show` to recover a packet after an interruption.

Use the CLI's SSH transport for VM observations. Keep API keys in the environment. If the operator requests an offline demonstration, run `vmreview demo` and label the results as fixtures.

When the operator selects Colab compute, use [the inference workbook](notebooks/colab-inference.ipynb) for local GPU inference (G4/A100/L4 with optional API supervisor, SQLite memory harness, and Pi harness) or [the training workbook](notebooks/colab-train-inkling.ipynb) for resumable Inkling 2 Mini QLoRA fine-tuning. Use the native local worker with `--worker local:<alias>` and the runtime's `VMREVIEW_LOCAL_URL`. Record whether the live `check-model` call passed. Keep a hosted provider as an explicit operator choice.

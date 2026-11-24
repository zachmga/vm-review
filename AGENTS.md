# Guiding a VM Review from Codex

When asked to conduct a VM Review, run the CLI from this repository root. Use the SSH alias and objective supplied by the operator. Read the objective as a defensive question about staged reports. Ask for the alias if the operator has not identified a VM.

1. Start with `python -m vmreview run --host ALIAS --objective "QUESTION"`. Use the requested worker provider if specified. One round is the default.
2. Read `checkpoint.facts` and `checkpoint.remaining`. Treat `worker_note` as a hypothesis. Ground recommendations in the counts, fix examples, and export hashes. A missing or skipped input is a coverage gap. Check whether the reported evidence can answer the question.
3. If another available check can resolve a specific uncertainty, invoke `python -m vmreview run --host ALIAS --after ID --focus "FOLLOW-UP"`. A new objective starts a fresh chain. Keep the same database and alias for continuations.
4. Finish when the question is answered or remaining checks cannot resolve it. Report the finding, the evidence that supports it, any material uncertainty, and the checkpoint ID. Use `show` to recover a packet after an interruption.

Use the CLI's SSH transport for VM observations. Keep API keys in the environment. If the operator requests an offline demonstration, run `python -m vmreview demo` and label the results as fixtures.

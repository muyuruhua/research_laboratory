# Feature Spec — Two-Stage LoopFuzz Results

Target: make forked-daapd LoopFuzz data available as soon as the fuzzer exits,
without treating an un-replayed snapshot as a formal result.

Inputs: the existing Docker run, LoopFuzz output directory, result manifest,
coverage replay, and v4/v5 terminal validation.

Outputs: `<archive-stem>.raw.tar` beside the formal archive and a sample
status transition `running -> awaiting_replay -> completed|failed`. The raw
snapshot contains the corpus, fuzzer statistics/logs, retry backups, and LLM
reservation ledger. The existing formal archive remains `<archive-name>` and
is accepted only after replay evidence passes the current contract.

Success checks: focused shell/Python tests cover raw archive validation,
collection while a container is running, status preservation, final promotion,
and the timed-audit preflight. No fuzz campaign is run for verification.

Base commit: `3bb8bb132bed201f1d53c349326435245deac714`.

Scope cuts: no changes to existing experiment outputs; no changes to other
targets or fuzzers; no change to coverage replay policy or acceptance criteria.

# Validation

This directory is the record of every number mitig8it publishes about itself. Each document is a
dated run: what was measured, on which code, with which command, and what the result does and
does not mean. It is for anyone checking a claim about detection precision, recall or repair
reach. The numbers and dates are kept as measured; later changes get a new document rather than an
edit. Nothing in this directory is an estimate.

| Document | What it measures |
| --- | --- |
| [vulnerable-corpus-2026-09.md](vulnerable-corpus-2026-09.md) | Precision and recall on 171 labelled vulnerabilities in 23 repositories, per rule, per class and per language, plus how far the repair families reach on real vulnerable code. |
| [real-repo-replay-2026-09.md](real-repo-replay-2026-09.md) | What the pipeline says on 165 merged pull requests from 11 public repositories that have no known vulnerability in them. |
| [tier2-coverage-2026-09.md](tier2-coverage-2026-09.md) | The widening of the AST rule set, what it found on that same clean corpus, and which rules are allowed to post as a result. |
| [secrets-in-the-diff-2026-09.md](secrets-in-the-diff-2026-09.md) | The secrets detector that replaced the single credential regex: key formats with structural checks and an entropy signal, on three corpora, with every finding of both signals read by hand. |
| [workflow-tampering-2026-09.md](workflow-tampering-2026-09.md) | The nine GitHub Actions workflow rules over 240 workflow files from 27 repositories, per rule, with the two that are quarantined and what was read to quarantine them. |
| [workflow-supply-chain-2026-10.md](workflow-supply-chain-2026-10.md) | Four more workflow rules over the same corpus refetched (242 files), the six findings read, the one quarantined, the two repairs and their static assertion, and three quarantined lockfile signals that are not measured yet. |
| [action-trial-2026-09.md](action-trial-2026-09.md) | The GitHub Action installed on private copies of ten real repositories and read as their maintainer would read it. |
| [pairs-2026-09.md](pairs-2026-09.md) | Why a repair pair that exists does not verify: each complete pair's proof run against the original tree and the patched tree, what the two outcomes said, and what installing the repository's own dependencies changed. |
| [static-assertion-2026-09.md](static-assertion-2026-09.md) | What the static assertion reaches on that same corpus: how many findings with a patch and no proof the level carries, how many it refuses and on which clause, and what an assertion is and is not worth. |
| [concatenation-arity-2026-09.md](concatenation-arity-2026-09.md) | A detection gate on how many pieces a concatenated sink was built from, per language pack before and after, what removing it cost on every gate that measures precision, and the adjudicated pull request that found it. |
| [guarded-values-2026-09.md](guarded-values-2026-09.md) | Three rules that reported correct code on that same pull request: what each one was actually matching, what withdrew it, and what the change cost on every gate. |
| [authz-handlers-2026-10.md](authz-handlers-2026-10.md) | Whether a model reading a whole route handler can see a missing ownership or role check, on 30 hand-labelled handlers from four corpus repositories. The fixture and runner are in place; no model has been run, so no number is reported yet. |
| [families-password-hashing-cookie-flags-2026-10.md](families-password-hashing-cookie-flags-2026-10.md) | The `password_hashing` and `cookie_flags` repair families: what each repairs and refuses by name, the sixteen fixtures whose generated proofs fail on the original and pass on the repair, and what was not measured, starting with reach on real code. |
| [llm-output-sinks-2026-10.md](llm-output-sinks-2026-10.md) | Seven taint rules for a language model's answer reaching eval, a shell, SQL or HTML, measured on 12 open-source LLM applications (zero findings over 38,098 files), and the remediation gate that refuses to split a command the model wrote. |

Two more documents belong to the same record without being measurements:
[../legal/third-party-rules.md](../legal/third-party-rules.md) is why every rule in the tree is
written in this repository, and
[../../benchmarks/remediation/README.md](../../benchmarks/remediation/README.md) is what the
evaluation corpus contains and what a pass rate from it does and does not mean. The index of every
benchmark directory is [../../benchmarks/README.md](../../benchmarks/README.md).

## Reproducing the benchmarks

```sh
make deps
make bench
```

`make bench` runs the rule quality gate, the tier 1 precision gate, the tier 2 precision gate, and
the remediation corpus under the reference and engine-local adapters, then prints one table. Prerequisites are in
[CONTRIBUTING.md](../../CONTRIBUTING.md).

The larger measurements in the documents above are not part of `make bench`, because they download
and analyse 23 third-party repositories and replay 165 pull requests against the GitHub API. Each
document names the command that reproduces it:
`benchmarks/vulnerable-corpus/README.md` for the corpus and `scripts/replay/README.md` for the
replay.

## Reference output

This is `make bench` on the integration branch, run on 27 September 2026, macOS on Apple silicon,
Python 3.11.6, Node 24.1.0. A run on your machine should print the same counts and rates; the
per-suite banner lines are omitted here.

```text
make bench, 2026-09-27

Benchmark                         Cases  Pass  Fail  Pass rate  Precision  Coverage  Abstention  Note
--------------------------------  -----  ----  ----  ---------  ---------  --------  ----------  ---------------------------------------------------
tier 1 precision gate             91     91    0     1.00       -          -         -           from 39 adjudicated findings
tier 2 precision gate             140    140   0     1.00       -          -         -           from 138 adjudicated findings
remediation corpus, reference     63     63    0     1.00       1.00       1.00      1.00        51 verified, 12 abstained
remediation corpus, engine-local  63     63    0     1.00       1.00       1.00      1.00        51 verified (46 executed, 5 asserted), 12 abstained

Precision, coverage and abstention are the remediation corpus's own definitions:
  precision   independently correct repairs / repairs the engine verified
  coverage    independently correct repairs / supported fixtures
  abstention  negative and adversarial fixtures correctly refused / all of them
The reference adapter replays the checked-in repairs, so it measures fixture integrity
rather than the agent. The engine-local adapter runs the real pipeline against a
scripted provider, so it measures pipeline integrity rather than repair quality.
Neither is a measurement of a model. See benchmarks/remediation/README.md.
```

### How to read that table

A 1.00 here is not a quality claim, and the four rows do not mean the same thing.

The two precision gates are regression gates, not measurements. Their cases are lines that were
already read by hand and judged, in the corpus and replay runs above: every false positive the
replay found, and one true positive per rule family. They pass when the rules still suppress what
was judged wrong and still find what was judged right. A rule change that breaks either direction
fails here. The measured precision of the rules themselves is the 0.67 to 0.97 range in the corpus
document, not this column.

The remediation corpus rows are 63 authored fixtures against a release manifest that asks for 120
externally reviewed cases. The reference adapter replays the checked-in repair, so its 1.00 says
the fixtures and the grader agree with each other. The engine-local adapter runs the real pipeline
against a scripted provider replaying that fixture's reviewed repair, so its 1.00 says the pipeline
carries a finding from intake to a verified candidate. Neither measures a model, and 63 authored
cases cannot establish a rate. The note splits the 51 verified repairs by how they were verified,
because 46 of them ran a regression test in the local subprocess sandbox and are therefore
`development_unverified`, and 5 executed nothing at all and are `static_assertion`. Adding the two
into one number would hide the difference the second column exists to show.

The two numbers that do measure the product on code it had not seen are in the corpus and action
trial documents: precision 0.67 to 0.97 depending on which rules post, recall 0.40 to 0.58, and
63 of 65 posted comments judged true positives on ten real repositories.

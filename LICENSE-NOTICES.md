# Source and component notices — BurpAgent V5.4.3

## New V5.4 implementation

The authorization engine, behavior planner, model adapter, benchmark cases, tests,
Windows launcher/installer, GUI and documentation were written for this project.
V5.4.1 adds a per-observation model transport, reference diagnostics and a
verified upgrade path from the original V5.4.0 package. The authorization
classification rules and embedded V5.3 source remain unchanged.
V5.4.2 adds deterministic model-consistency checks, explicit evidence roles,
retained proposal history and an upgrade path from the released V5.4.1 package.
V5.4.3 adds explicit two-level permission guidance, schema-validated prior-proposal
context for stateless retries, strict JSON parse diagnostics, per-attempt token
diagnostics and an upgrade path from the released V5.4.2 package.
The recorded model-response fixture comes from the user-provided synthetic-demo
transcript; it is replay data, not a new model inference or a ground-truth benchmark.
They do not redistribute a third-party pentesting framework or model weights.
This notice identifies provenance; it does not assign a third party's license to
the new project code or claim endorsement by the organizations below.

## Preserved V5.3 component

`legacy53/` contains the user-supplied BurpAgentAdaptive53 package files, preserved
without code changes. Its own notice is retained at
`legacy53/LICENSE-NOTICES.md`. The release includes this component so the V5.4
launcher can open the existing report-review workflow. The embedded notice's
description of the contents of the earlier archive refers to V5.3's original
archive, not to the complete V5.4 release.

V4.x, V5.0, V5.1 and V5.2 installations are not required by V5.4 and are not
redistributed as part of this release. Existing installations and data remain at
their previous paths.

## Reference material and architecture inspiration

The earlier V5.3 implementation notes architecture inspiration from
[H-mmer/pentest-agents](https://github.com/H-mmer/pentest-agents), including
session-memory and evidence-review concepts. This release does not bundle or run
that repository's source code, prompts, payloads, agents or dependencies. It is
not an upstream integration or an official distribution of that repository.

Authorization guidance is original short paraphrased project guidance, with
links to primary reference material:

- [OWASP API1:2023 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/)
- [OWASP API5:2023 Broken Function Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/)
- [OWASP Authorization Testing Automation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Testing_Automation_Cheat_Sheet.html)
- [MITRE CWE-639](https://cwe.mitre.org/data/definitions/639.html)
- [LM Studio native chat API documentation](https://lmstudio.ai/docs/developer/rest/chat)
- [LM Studio structured-output documentation](https://lmstudio.ai/docs/developer/openai-compat/structured-output)

Full documentation pages, upstream prompt packs and upstream code examples are
not redistributed. Names and references identify their respective projects;
they do not imply certification, affiliation or endorsement.

## External runtimes

Python, SQLite, Tcl/Tk, LM Studio and the selected Qwen model retain their
respective terms and notices. This ZIP supplies application source, examples,
tests and documentation; it does not include those runtimes or model weights.
The current Python application uses the standard library and does not require
third-party Python packages for its core workflow.

## Synthetic data

Included examples and benchmark fixtures are synthetic project-authored data.
Their hashes establish consistency of packaged records, not authenticity of
observations from a real target. Benchmark labels are expected outcomes for the
declared fixture scenarios and do not claim independently verified real-world
vulnerabilities.

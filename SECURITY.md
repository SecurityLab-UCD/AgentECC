# Security and privacy

AgentECC is a research implementation for checking selected tool arguments. Run the examples on synthetic data. Do not connect the demo or benchmark oracle to production services.

## Default behavior

- The offline demo has no executor. It checks in-memory calls and prints fixed explanations. The results verifier reads only the two local CSV files.
- Guard notices identify affected fields. The default refusal excludes the original user request. Decision records retain action metadata. The optional `record_values=True` setting keeps detailed evidence in memory, and `reanchor=True` repeats request text. Use these options only with synthetic inputs.
- A repaired call still carries the restored value to its intended executor. AgentDojo messages, optional return-side labels, tool responses and downstream logging can contain sensitive data. Control those channels separately.
- A frozen contract is trusted configuration. Review it before loading. Optional model-based synthesis can send tool schemas to a provider. Remove secrets and private examples from schemas before invoking it.

## Integration responsibilities

Use an authenticated request and independently protected, current records. Validate tool schemas and permissions. Keep each guard instance, message history and confirmation context local to one episode. Clear confirmations at the end of the request. Verify that a confirmation applies to the exact operation, field and object. The research oracle simulates this step and provides no authentication.

A stale payee, a compromised witness, an unguarded field or an alternative tool choice can defeat the intended protection. A valid recipient alone says nothing about whether the body of an email is safe to disclose. Minimize observations before sending them to a model and apply a separate policy to outbound content.

## Reporting

Use a private reporting channel with the maintainers. Include a minimal synthetic reproducer, the contract and the expected decision. Keep credentials, personal identifiers and raw conversations out of public issues and pull requests.

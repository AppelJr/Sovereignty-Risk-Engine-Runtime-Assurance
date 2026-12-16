# Sovereignty-Risk-Engine-Runtime-Assurance
Sovereignty-Risk-Engine-Runtime-Assurance
@claude @codex @copilot @grok @DuckAI
This is the main dedicated branch. All changes by Claude Grok/Ara GPT/Codex Copilot must be made in their dedicated branch. Do not push directly to main. Create a Pull Request for review.
README Guide

	•	Purpose and guarantees
	•	Repository guide
	•	Architecture and protocol documentation
	•	Development workflow
	•	Policy and contribution requirements
	
This repository is offline-first and provider-neutral in implementation. Dashboard configuration, documentation, and test fixtures must not hard-code vendor model lists or promotional provider catalogs.

# Governance Contract v1.1.1

This package provides canonical SCAR hashing, payload-bound idempotency, safe SQLite migration, and append-only SQLite SCAR storage.

## Idempotency API

```python
begin(request_id, idempotency_key, payload_digest)
complete(request_id, idempotency_key, execution_id, payload_digest)
get(request_id, idempotency_key, payload_digest)
clear(request_id, idempotency_key)
```

Same key and digest replays the stored result. A different digest raises `IdempotencyConflictError`. Legacy records remain unbound until explicitly bound.

## Validation

```bash
python -m pip install -r requirements.txt
pytest -q
```

# Council Evaluation Layer

The council crate produces attributed evaluation evidence only. It cannot authorize operations, mutate policy, write the ledger, or grant capabilities.

Council status is evidence metadata:

- Agreement
- QualifiedAgreement
- Disagreement
- InsufficientEvidence
- EscalationRequired

Policy remains the only authorization boundary. Confidence is clamped metadata, not permission. Conflicts and evidence references are preserved for independent verification.

All implementation is local/offline and provider-neutral.

#  Principal Authority Boundary

This workspace establishes the first mechanically enforced authority boundary for the Sovereignty AI Gate.

## Planes

- `principal`: identity, capabilities, and network boundary only.
- `policy-engine`: the only crate that evaluates authorization.
- `orchestrator`: routes an existing policy decision and cannot authorize.

The implementation is local/offline and has no cloud, telemetry, remote model, or hosted-service dependency.

## Invariants

- Principals cannot grant capabilities.
- The principal crate contains no authorization API.
- The policy engine fails closed when auditing is disabled.
- Output generation requires human approval in this baseline.
- The orchestrator maps decisions to routes; it does not create decisions.

Run the local checks with:

```text
cargo test --workspace
```




## Device SCAR Evidence Update — 2026-12-15

A December 2026 iSH recovery session recorded a device-side Ed25519 evidence chain. The captured terminal evidence includes successful OpenSSH verification of the `scar-event.json` signature for signer `Derek` under namespace `scar`, plus a tamper test that rejected a modified event. The event and attribution receipt signatures were reported verified in the recovery session. The owner reports that final-seal signature verification was also executed earlier in shell history; the supplied final-seal excerpt captures the SHA3-512 digests and final status output, but not the verifier's `Good "scar" signature` line itself.

Final-seal manifest SHA3-512:

```text
2bea057829a468bd92f502bcd94bc44896c4d211ffea8caa86d27a67672c749cb0306353c278da80a501715ad5b6f4ec7e6d88a352db081ebfe1b4bcf0ce8471
```

Final-seal signature-file SHA3-512:

```text
cb85d1540363e30d1fb693a839d0b0995a054ae3abdf5166d79c962107d54633fef1e7b6c79c43f44d221f2ba002461fbda925209412fd8cee02797b0406c902
```

The recovery dump reports `operations.jsonl` as 21 valid JSON records, including the owner-requested shell-recovery event. These device-side signatures and digests establish evidence for the named artifacts only. They do **not** by themselves prove that this repository's runtime emits signed SCAR records, that a remote/Merkle anchor exists, or that the separate recovery delivery archive was completed. Preserve those distinctions in repository-specific implementation and release claims. The device recovery record also reports `commands.history` absent at its configured path and `scarlog.sh` not persisted; those remain open recovery-tooling items.

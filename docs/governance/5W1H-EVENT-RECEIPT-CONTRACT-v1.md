# 5W1H Event Receipt Contract v1

The Risk Engine produces risk and assurance evidence. It does not issue owner authority or replace GateOne authorization.

Each event uses the shared schema at `schemas/5w1h-event-receipt-v1.schema.json`.

| Field | Meaning |
|---|---|
| who | Actor or accountable process |
| what | Exact assessment or operation |
| when_utc | UTC RFC 3339 timestamp |
| where | Repository, service, resource, or path |
| why | Purpose or triggering condition |
| how | Assessment mechanism and execution path |

Every receipt also records the task-bound authorization decision and scope, memory/network observability, changed files, result, and evidence references. Unknown observations remain explicit; they are never converted into a successful result.

A PASS requires evidence for the assessment itself. Risk output is evidence, not execution authorization.

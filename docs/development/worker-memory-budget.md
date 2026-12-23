# Worker memory budget

**Status.** Measurement and proposal for a later change.

The scheduler reserves 512 MiB for the coordinator and 512 MiB per source or
query worker. With the existing 4 GiB per-operation budget, the memory ceiling
is seven workers. By default the CPU ceiling leaves one logical CPU free.
A worker preference can lower the effective limit. [Scheduler](../../crates/infra/src/parquet_store/workers.rs).

## Proposed setting

Keep 4 GiB as the default. If workloads on dedicated machines benefit from a
higher cap, add a signed per-installation preference in `/settings`, bounded
to at most 8 GiB. Apply the lower of the validated memory ceiling, the CPU
ceiling and the worker preference. Keep the existing coordinator and worker
reservations and the independent per-source, queue and writer bounds.

An explicit setting is portable across OS and container configurations.
Automatic detection would need to account for container or job limits,
headroom and concurrent operations. Available-memory telemetry alone cannot
reserve memory for the operation. A future shared reservation pool would
also need to cover simultaneous ingestion and scans before raising the cap.

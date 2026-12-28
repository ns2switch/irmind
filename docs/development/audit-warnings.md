# Cargo audit warnings

The permitted `cargo audit` exceptions are valid through 2027-01-24 UTC. Review them sooner if the Linux keyring backend changes.

`cargo audit` scans optional packages present in `Cargo.lock`. These advisories enter through `secret-service 4.0.0 → zbus 4.4.0`, an optional asynchronous `keyring` backend. IRMind builds the persistent synchronous `dbus-secret-service` backend instead. The three maintenance advisories and the zbus availability advisory apply to packages in the inactive backend.

| Crate | Advisory | Why it does not affect the active path | Review by |
| --- | --- | --- | --- |
| `zvariant 4.2.0` | [RUSTSEC-2026-0370](https://rustsec.org/advisories/RUSTSEC-2026-0370.html) | Optional inactive `secret-service` backend only. | 2027-01-24 |
| `zbus_names 3.0.0` | [RUSTSEC-2026-0371](https://rustsec.org/advisories/RUSTSEC-2026-0371.html) | Same inactive backend. | 2027-01-24 |
| `zvariant_derive 4.2.0` | [RUSTSEC-2026-0372](https://rustsec.org/advisories/RUSTSEC-2026-0372.html) | Reached through `zvariant` in that backend. | 2027-01-24 |
| `zbus 4.4.0` | [RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724.html) | D-Bus availability issue in the same inactive backend. | 2027-01-24 |

The scheduled audit and release preflight share the same exceptions. They fail before applying any exception after the expiry date or if an affected crate appears in the resolved graph. The check covers all features and target platforms, including normal, build and development dependencies, in the main, helper and fuzz workspaces. Update or replace the backend before distribution if the check fails.

# 0008. Sovereign operation

Status: accepted, 2026-12-25

## Decision

datactl works in a network without internet access. It has no telemetry, licence check, update check, remote font, remote script or default model provider. Every outbound connection belongs to a destination that an operator configured, and passes through one network package that enforces the allowlist and records the attempt.

A site that may not share detail runs its own datactl instance and publishes a signed summary to a central instance. A worker can also be configured to replace object names with opaque references before it reports.

## Why

The first buyer cannot hand a vendor its database, prompts, metadata or signing keys. The product must be useful without asking for any of them.

## Consequences

- Features that need an external provider state that before they are enabled and keep the rest of the product working when the provider is missing.
- Network behaviour is tested from outside the process, including failed attempts.

# Channel Spec

## Pulse Fast
Non-persistent Core publish. Online presence, ephemeral events. May drop under policy.

## Pulse Reliable
JetStream persist + ack lifecycle (`accepted` → `persisted` → `delivered` → `acknowledged` → `processed`). Offline queue eligible.

## Pulse Group
Subject `vf.v1.<domain>.group.<group_id>`. Ciphertext + MLS protocol frames only. Broker never decrypts.

## Pulse Command
Structured task metadata in `encryption_metadata` / message_type (`task.*`, `approval.*`). **Transport and state only** — never auto-executes system commands or paid APIs.

## Pulse Stream
Continuous streams with retention / backpressure policy (`stream.py`).

## Pulse Event
Event subscriptions under `vf.v1.<domain>.event.<type>`. Events never auto-trigger unauthorized sensitive ops.

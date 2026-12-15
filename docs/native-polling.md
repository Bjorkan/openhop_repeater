# Native polling development

This branch is the first implementation slice, not an enabled poller yet.
No automatic transmissions or HTTP requests are made. The goal is the shared
observer-firmware polling protocol (POLLING_PROTOCOL.md sections 3, 6 and 7)
with local targets reserved before optional analyzer-requested targets.

- `Capacity` implements local-first allocation; the offered count is zero unless
  explicitly enabled. Requested targets are removed when owners is older than
  1800 seconds, coordination stops, or local targets take their places.
- A broker entry with `polling: true` permits the new selective MQTT publishing
  method on the existing authenticated connection. No second client is created.
  Only polling, telemetry and pollkey leaves are accepted; QoS 1, retain only
  pollkey. The caller must handle PUBACK, reconnect generations and binding order.

- `messages.py` builds signed v2 claims and readings, plus the doubly signed
  v1 polling-key binding. It does not publish or manage keys. Readings must
  already have had GPS and any other sensitive data removed before signing.

Next integration steps: persist the local device polling identity separately;
implement authenticated direct guest exchanges using the Core fork's codecs;
schedule against the existing dispatcher and neighbor discovery; implement
HTTPS owners/policy with the opt-in and password envelope; wire the signed
message builders into the service and verify against firmware vectors; add config validation, lifecycle
and UI. Default off, never upload the device private key or flood requests.
Use the firmware verifier and mixed-node radio tests before enabling.

The Repeater branch does not yet depend on the fork of Core at runtime.

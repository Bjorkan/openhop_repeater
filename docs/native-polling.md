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

- A private, atomically-created device identity, bounded HTTPS owners/policy
  client and conservative scheduler now exist. Coordinated polling requires
  a fresh owners snapshot and telemetry v2. Standby and encrypted password
  envelopes are held, not executed.
- DirectExchange implements a single authenticated zero-hop guest exchange
  through an injected radio interface, with cancellation cleanup and an
  immediate stop on an admin answer. It is not wired into the live daemon.

Next integration steps: hook the exchange into the dispatcher response path
and share an airtime/discovery gate; persist admin stops and request tag state;
implement the admin-removal drill, standby and password envelopes; wire the
scheduler, control-plane refresh, binding order and outbox into a daemon
service; add config validation, lifecycle, UI and interoperability tests.

The Repeater branch's existing package dependency still points to upstream
Core dev. For development, install the Core fork feature/native-polling into
the test environment explicitly before importing the exchange module. Do
not enable automatic transmissions until the safety and compatibility tests
have passed. No private device polling key is sent to any analyzer.

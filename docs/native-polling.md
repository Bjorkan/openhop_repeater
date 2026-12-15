# Native polling (experimental)

This branch integrates a single-radio native poller into the daemon and the
existing MQTT client. It is not production-ready or tested on live radios.
Both the master switch and experimental TX must explicitly be enabled; with
defaults, no polling task, key generation, HTTPS or radio TX occurs.

## Configuration (restart required)

```yaml
mqtt_brokers:
  polling:
    enabled: false
    experimental_tx: false
    max_targets: 8
    interval_minutes: 60
    targets: [] # full public keys; local seats are never displaced
    community: false
    offer_unused_slots: false
    analyzer_url: ""
    broker: ""
    include_gps: false
```

For coordinated polling, specify the name of an existing enabled MC2MQTT
broker with `polling: true`, an HTTPS analyzer URL, and `community: true`.
Opt into `offer_unused_slots` separately. Requested seats are in RAM only.
With both broker and URL unset, polling is standalone. The status/last result
is available from the daemon service and the existing GET /api/mqtt_status
response (polling field). The web UI is not yet updated.

The service uses the existing packet injector, router and airtime manager,
avoids simultaneous periodic neighbor sweeps, and does not send flooded
requests. The device key, timestamps, recent request tags, attempts and
admin stops are persisted under the storage directory. A received admin
login persists a stop before any further operation; only self-revocation
of the dedicated key is attempted, with blank-login verification. A stop
is never cleared automatically.

In coordinated mode only telemetry v2 is supported. The service waits for
a polling-key binding PUBACK on the selected existing MQTT connection
before sending claims or readings. Claims are signed and rate limited.
An in-memory latest-reading outbox is pruned when a target is lost.
Settings changes require restart and hold the old service.

## Remaining work

- Run tests against the pinned Core fork and reference verifier.
- Hardware testing, clock synchronization, replay and admin-drill parity.
- Standby takeover, full firmware retry/backoff semantics and password
  envelope support; currently standby and password-envelope targets are held.
- Full policy/gate parity, multi-radio routing, and live reconfiguration.
- Web API and UI for selecting local targets and displaying assignments.

The feature branch pins the Core fork to its matching implementation commit.
Revisit the pin before upstream integration. No private device polling key is
sent to an analyzer.

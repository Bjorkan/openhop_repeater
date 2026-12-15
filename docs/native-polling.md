# Native polling (experimental RF)

The repeater daemon owns a native poller using its existing packet router,
airtime managers and MQTT connections. No separate MQTT client is created.
Configured local targets reserve capacity first. An analyzer may fill the
remaining seats only when community coordination and the explicit offer switch
are enabled. Up to eight targets are held at once.

## Configuration (restart required)

Use **Settings → MQTT → Repeater polling**, or edit the configuration:

```yaml
mqtt_brokers:
  polling:
    enabled: false
    experimental_tx: false
    max_targets: 8
    interval_minutes: 60
    status_interval_hours: 6
    targets: [] # full 64-hex-character public keys
    community: false
    offer_unused_slots: false
    analyzer_url: ""
    broker: ""
    include_gps: false
```

With both broker and URL unset, polling is standalone. Leaving the URL and
broker configured but disabling community uses the analyzer policy only, with
no assignments or claims. Clear both fields to remove coordinator access. For Beacon coordination,
select an existing enabled MC2MQTT connection (letsmesh, waev or meshcoretomqtt,
default topic prefix), enter the HTTPS analyzer URL, and enable community.
The UI opts the selected connection into polling. Separately enable
offer_unused_slots to accept assignments. Four local targets with max_targets=8
reserve four seats and leave at most four for the analyzer; accepted assignments
reduce the remaining free seats. The analyzer cannot replace a local target.
Settings changes require restart; the old service stops if the saved settings
or selected broker configuration change.

Both enabled and experimental_tx must explicitly be true before RF activity,
key generation or coordinator traffic begins. Keep the second switch off on
production systems until a controlled hardware test has passed.

## Runtime

- A separate device polling identity and safety state are stored in the
  repeater storage directory (polling/device.key and polling/state.json,
  private permissions). Neither private key nor password is published.
- Only fresh zero-hop repeater neighbors (less than 24 hours old) are eligible.
  Multi-radio nodes additionally require a verified direct observation on an
  individual radio. The poll uses that radio and its airtime budget, not fanout.
  Multi-radio observations are rebuilt after restart.
- Polls are serialized with a minimum 60-second gap and use existing
  radio/duty-cycle and discovery gates. Linux clock synchronization is required.
  Status cadence is configurable (1, 3, 6, 12 or 24 hours).
- Guest login uses blank/hello fallback, cached successful sessions and a
  daily role recheck. Beacon password envelopes are authenticated, decrypted
  only in memory and version-latched on repeated failure.
- An admin login persists a stop before self-revocation of the polling key.
  The service attempts verification and will not automatically clear the stop.
  A Web owner can explicitly acknowledge it in the UI after checking the peer.
- Policy windows, exclusions, standby rank, retry and daily backoff are enforced.
  During coordinator loss, requested/standby polling holds; eligible local
  owners may continue under the last valid open policy. Unknown or invalid
  policy closes the gate. Requested assignments expire.
- MQTT claims and telemetry use the signed v2 observer protocol; retained
  pollkey v1 binds the two identities. A fresh PUBACK is required for every
  MQTT session before publishing claims or readings. The outbox retains only
  the most recent reading per held target for up to one hour. GPS is opt-in.

## API and implementation boundaries

GET /api/polling_config lists saved options, candidate direct neighbors and
brokers. GET /api/mqtt_status exposes the polling runtime. POST
/api/update_mqtt_config accepts a polling object. POST
/api/polling_clear_admin_stop requires an owner bearer session and explicit
confirmation. API keys cannot clear stops.

The implementation targets direct polling and signed telemetry v2; it does not
upload device keys, offer legacy shared-key modes, or perform multi-hop
polling. Local targets use guest login, not operator-supplied custom passwords.
Configuration is restart-scoped. The native UI is built from a pinned upstream
UI checkout plus the fork's committed overlay, with provenance checked.
The Core dependency is pinned to this fork's matching protocol commit.
No upstream repository needs to be changed to test this branch.

Automated tests cover packets, encrypted exchanges, message signatures, the
independent reference verifier, scheduling, persistence, route selection and
the bundled UI. Live interoperability with Beacon and physical LoRa radios
must still be verified before enabling production RF.

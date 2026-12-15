# Native polling UI source overlay

The normal Repeater bundle is generated from a separate RepeaterUI repository.
This source overlay is intentionally stored in the user's Repeater fork, rather
than modifying the upstream UI repository or editing minified assets. It adds
a polling section to the MQTT settings view, using its existing API client and
configuration styling.

The preview workflow checks out the same immutable UI revision as the bundled
frontend, applies the overlay, type-checks, runs UI unit tests and builds a
preview artifact. That artifact has modified source provenance and is NOT the
verified production bundle. To distribute it normally, commit the source
changes in an authorized UI fork, build the complete clean source tree and
follow docs/frontend-packaging.md. No pull request is necessary for testing.

Run locally in an isolated UI checkout:
```sh
python scripts/apply_native_polling_ui.py /path/to/clean/UI
cd /path/to/clean/UI
npm ci
npm run type-check
npm run test:unit -- --run
npm run build-only
```

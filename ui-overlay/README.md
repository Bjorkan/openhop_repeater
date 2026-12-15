# Native polling UI source overlay

The normal Repeater bundle is generated from a separate RepeaterUI repository.
The source overlay is intentionally stored in the user's Repeater fork, rather
than modifying the upstream UI repository or editing minified assets. It adds
a polling section to the MQTT settings view, using its existing API client and
configuration styling.

The UI workflow checks out the same immutable UI revision as the bundled
frontend, applies the committed overlay, type-checks, runs UI unit tests and
builds the whole bundle. A version 2 provenance manifest records the original
source commit, lockfile digest, exact Repeater fork commit and overlay file
digests. The generated inventory is verified before packaging.

The separate staging job can commit only generated assets to
`Bjorkan/openhop_repeater:feature/native-polling` after verification, never
force-pushes, and never opens a pull request. If the branch moved or Actions
cannot write, it fails safely and the built artifact remains available.

Run locally in an isolated UI checkout:
```sh
python scripts/apply_native_polling_ui.py /path/to/clean/UI
cd /path/to/clean/UI
npm ci
npm run type-check
npm run test:unit -- --run
npm run build-only
```

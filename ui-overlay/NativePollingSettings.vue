<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue';
import ApiService from '@/utils/api';

type Settings = {
  enabled: boolean;
  experimental_tx: boolean;
  max_targets: number;
  interval_minutes: number;
  status_interval_hours: number;
  targets: string[];
  community: boolean;
  offer_unused_slots: boolean;
  analyzer_url: string;
  broker: string;
  include_gps: boolean;
};
type Neighbor = { public_key: string; name: string; age_seconds: number };
type Broker = { name: string; enabled: boolean; format: string; polling: boolean };
type Reading = { state: string; misses?: number; battery_mv?: number; temperature_c?: number };
type Runtime = {
  phase: string; local_targets: string[]; assigned_targets: string[];
  max_slots: number; request_slots: number; poll_key: string | null;
  admin_stops?: string[]; admin_removed?: string[];
  results: Record<string, Reading>;
};
type Config = { settings: Partial<Settings>; neighbors: Neighbor[]; brokers: Broker[] };

const props = defineProps<{ disabled?: boolean }>();
const initial = (): Settings => ({
  enabled: false, experimental_tx: false, max_targets: 8, interval_minutes: 60, status_interval_hours: 6,
  targets: [], community: false, offer_unused_slots: false, analyzer_url: '',
  broker: '', include_gps: false,
});
const draft = ref<Settings>(initial());
const saved = ref('');
const neighbors = ref<Neighbor[]>([]);
const brokers = ref<Broker[]>([]);
const runtime = ref<Runtime | null>(null);
const loading = ref(true);
const saving = ref(false);
const error = ref('');
const notice = ref('');
const manualKey = ref('');
const dirty = computed(() => JSON.stringify(draft.value) !== saved.value);
const free = computed(() => Math.max(0, draft.value.max_targets - draft.value.targets.length));
const offered = computed(() => draft.value.enabled && draft.value.community &&
  draft.value.offer_unused_slots ? free.value : 0);
const compatible = computed(() => brokers.value.filter(b => b.enabled &&
  ['letsmesh', 'waev', 'meshcoretomqtt'].includes(b.format)));
const names = computed(() => Object.fromEntries(neighbors.value.map(n => [n.public_key, n.name])));
const label = (key: string) => names.value[key] || key.slice(0, 12);
const unknownTargets = computed(() => draft.value.targets.filter(k => !names.value[k]));

async function clearStop(key: string) {
  if (!window.confirm('Clear the persistent admin stop for ' + label(key) + '? Only proceed after checking its permissions.')) return;
  error.value = '';
  try {
    const response = await ApiService.post('/polling_clear_admin_stop', { public_key: key, confirm: true });
    if (!response.success) throw new Error(response.error || 'Could not clear admin stop');
    await refreshRuntime();
  } catch (e) { error.value = e instanceof Error ? e.message : 'Could not clear admin stop'; }
}

function toggle(key: string) {
  key = key.trim().toLowerCase();
  if (draft.value.targets.includes(key)) {
    draft.value.targets = draft.value.targets.filter(k => k !== key);
  } else if (/^[0-9a-f]{64}$/.test(key) && draft.value.targets.length < 8) {
    draft.value.targets = [...draft.value.targets, key];
  }
}

function addManual() {
  const key = manualKey.value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(key)) {
    error.value = 'Enter a full 64-character hexadecimal public key.';
    return;
  }
  if (!draft.value.targets.includes(key)) toggle(key);
  manualKey.value = '';
  error.value = '';
}

async function refreshRuntime() {
  try {
    const response = await ApiService.get('/mqtt_status');
    if (response.success) {
      runtime.value = ((response.data as { polling?: Runtime | null })?.polling ?? null);
    }
  } catch { /* leave the previous known status visible */ }
}

async function load() {
  loading.value = true;
  error.value = '';
  try {
    const response = await ApiService.get('/polling_config');
    if (!response.success) throw new Error(response.error || 'Polling API unavailable');
    const data = response.data as Config;
    draft.value = { ...initial(), ...data.settings };
    saved.value = JSON.stringify(draft.value);
    neighbors.value = data.neighbors;
    brokers.value = data.brokers;
    await refreshRuntime();
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Could not load polling settings';
  } finally { loading.value = false; }
}

async function save() {
  if (props.disabled || saving.value) return;
  error.value = '';
  notice.value = '';
  if (draft.value.enabled && draft.value.community &&
      (!draft.value.broker || !draft.value.analyzer_url.startsWith('https://'))) {
    error.value = 'Select an existing broker and enter an HTTPS analyzer URL.';
    return;
  }
  saving.value = true;
  try {
    const payload = { ...draft.value };
    if (!payload.community) payload.offer_unused_slots = false;
    const response = await ApiService.post('/update_mqtt_config', { polling: payload });
    if (!response.success) throw new Error(response.error || 'Could not save polling settings');
    await load();
    notice.value = 'Saved. Restart the repeater for changes to take effect.';
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Could not save polling settings';
  } finally { saving.value = false; }
}

let timer: ReturnType<typeof setInterval> | undefined;
onMounted(async () => { await load(); timer = setInterval(refreshRuntime, 15000); });
onUnmounted(() => { if (timer !== undefined) clearInterval(timer); });
</script>

<template>
  <section class="cfg-card p-6 space-y-4">
    <div class="flex flex-wrap justify-between gap-3">
      <div>
        <h3 class="cfg-block-title">Repeater polling</h3>
        <p class="text-sm text-content-secondary">Reserve local targets first; optionally offer remaining seats to an analyzer.</p>
      </div>
      <span class="text-xs font-mono" v-if="runtime">{{ runtime.phase }}</span>
    </div>
    <p v-if="loading">Loading polling settings…</p>
    <p v-if="error" role="alert" class="text-accent-red text-sm">{{ error }}</p>
    <p v-if="notice" role="status" class="text-accent-green text-sm">{{ notice }}</p>
    <fieldset :disabled="loading || saving || disabled" class="space-y-4">
      <label class="flex items-center gap-2"><input v-model="draft.enabled" type="checkbox" /> Enable polling</label>
      <template v-if="draft.enabled">
        <label class="flex items-center gap-2"><input v-model="draft.experimental_tx" type="checkbox" /> Enable experimental RF transmissions</label>
        <p class="text-xs text-content-secondary">Only enable RF transmission on a test repeater until interoperability has been verified.</p>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <label>Maximum targets<input v-model.number="draft.max_targets" type="number" min="1" max="8" class="cfg-input" /></label>
          <label>Interval (minutes)<input v-model.number="draft.interval_minutes" type="number" min="30" max="1440" class="cfg-input" /></label>
          <label>Status interval (hours)<select v-model.number="draft.status_interval_hours" class="cfg-input"><option v-for="hours in [1, 3, 6, 12, 24]" :key="hours" :value="hours">{{ hours }}</option></select></label>
        </div>
        <div class="grid grid-cols-3 gap-3 text-center">
          <div><div class="text-2xl font-medium">{{ draft.targets.length }}</div><div class="text-xs">Local seats</div></div>
          <div><div class="text-2xl font-medium">{{ offered }}</div><div class="text-xs">Offered seats</div></div>
          <div><div class="text-2xl font-medium">{{ draft.max_targets }}</div><div class="text-xs">Capacity</div></div>
        </div>
        <h4 class="font-medium">Local targets</h4>
        <div class="max-h-64 overflow-auto space-y-2">
          <label v-for="node in neighbors" :key="node.public_key" class="flex items-center gap-2 text-sm">
            <input type="checkbox" :checked="draft.targets.includes(node.public_key)"
              :disabled="!draft.targets.includes(node.public_key) && draft.targets.length >= 8"
              @change="toggle(node.public_key)" />
            <span class="min-w-0 flex-1 truncate" :title="node.public_key">{{ node.name }} · {{ node.public_key.slice(0, 8) }}</span>
            <span class="text-xs text-content-secondary">{{ Math.floor(node.age_seconds / 60) }} min ago</span>
          </label>
          <label v-for="key in unknownTargets" :key="key" class="flex items-center gap-2 text-sm">
            <input type="checkbox" checked @change="toggle(key)" /><span :title="key">{{ key.slice(0, 16) }} · not recently heard</span>
          </label>
          <p v-if="!neighbors.length && !unknownTargets.length" class="text-sm text-content-secondary">No fresh direct repeaters.</p>
        </div>
        <div class="flex gap-2">
          <input v-model="manualKey" class="cfg-input min-w-0 flex-1 font-mono" placeholder="Full public key" />
          <button type="button" class="btn-primary" :disabled="draft.targets.length >= 8" @click="addManual">Add</button>
        </div>
        <p v-if="draft.targets.length > draft.max_targets" class="text-xs text-accent-amber">Local targets retain their seats; no spare capacity is offered.</p>
        <label class="flex items-center gap-2"><input v-model="draft.community" type="checkbox" /> Coordinate with an analyzer</label>
        <div v-if="draft.community" class="space-y-3">
          <label class="block">Existing MQTT connection
            <select v-model="draft.broker" class="cfg-input"><option value="">Select connection</option><option v-for="b in compatible" :key="b.name" :value="b.name">{{ b.name }}</option></select>
          </label>
          <label class="block">Analyzer URL<input v-model="draft.analyzer_url" type="url" class="cfg-input" placeholder="https://beacon.example.org" /></label>
          <label class="flex items-center gap-2"><input v-model="draft.offer_unused_slots" type="checkbox" /> Offer spare seats to the analyzer</label>
        </div>
        <label class="flex items-center gap-2"><input v-model="draft.include_gps" type="checkbox" /> Include GPS telemetry (opt-in)</label>
      </template>
      <div class="flex gap-2">
        <button type="button" class="btn-primary" :disabled="!dirty || saving" @click="save">{{ saving ? 'Saving…' : 'Save polling settings' }}</button>
        <button type="button" :disabled="!dirty" @click="load">Discard changes</button>
      </div>
    </fieldset>
    <div v-if="runtime" class="border-t border-stroke-subtle pt-4 space-y-2">
      <h4 class="font-medium">Running polling status</h4>
      <p class="text-xs text-content-secondary">{{ runtime.local_targets.length }} local · {{ runtime.assigned_targets.length }} assigned · {{ runtime.request_slots }} free offered</p>
      <p v-if="runtime.poll_key" class="text-xs font-mono break-all">Polling key: {{ runtime.poll_key }}</p>
      <div v-for="key in runtime.admin_stops ?? []" :key="'stop-' + key" class="flex flex-wrap gap-2 items-center text-sm text-accent-amber">
        <span>{{ label(key) }} · Admin stopped · {{ runtime.admin_removed?.includes(key) ? 'Self-removal verified' : 'Removal not verified' }}</span>
        <button type="button" class="btn-primary" :disabled="disabled || saving" @click="clearStop(key)">Clear stop</button>
      </div>
      <div v-for="key in [...runtime.local_targets, ...runtime.assigned_targets]" :key="key" class="flex justify-between gap-2 text-sm">
        <span>{{ label(key) }} · {{ runtime.assigned_targets.includes(key) ? 'Analyzer' : 'Local' }}</span>
        <span>{{ runtime.results[key]?.state ?? 'pending' }}<template v-if="runtime.results[key]?.battery_mv != null"> · {{ ((runtime.results[key]?.battery_mv ?? 0) / 1000).toFixed(2) }} V</template></span>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import type { AccountRestPlanCap, AccountRestPolicy } from '@/api'
import { ZCard, ZFormItem, ZInput, ZSwitch } from '@codex-proxy/ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import AccountGroupCheckboxGrid from '@/components/AccountGroupCheckboxGrid.vue'
import { useAccountGroupCatalog } from '@/composables/useAccountGroupCatalog'

withDefaults(
  defineProps<{
    disabled?: boolean
  }>(),
  {
    disabled: false,
  },
)

const { t } = useI18n({ useScope: 'global' })
const { groups, loading: loadingGroups } = useAccountGroupCatalog()

const model = defineModel<AccountRestPolicy>({ required: true })

const builtInPlans: Array<{ key: string, labelKey: string }> = [
  { key: 'plus', labelKey: 'settings.accountRestPolicy.plans.plus' },
  { key: 'team', labelKey: 'settings.accountRestPolicy.plans.team' },
  { key: 'self_serve_business_prolite', labelKey: 'settings.accountRestPolicy.plans.prolite' },
  { key: 'pro', labelKey: 'settings.accountRestPolicy.plans.pro' },
  { key: 'pro500', labelKey: 'settings.accountRestPolicy.plans.pro500' },
]

const planKeys = computed(() => {
  const keys = builtInPlans.map(item => item.key)
  for (const key of Object.keys(model.value.planCaps24h ?? {})) {
    if (!keys.includes(key))
      keys.push(key)
  }
  return keys
})

function planLabel(key: string) {
  const found = builtInPlans.find(item => item.key === key)
  return found
    ? t(found.labelKey)
    : key
}

function getCapField(planKey: string, field: keyof AccountRestPlanCap): string {
  const value = model.value.planCaps24h?.[planKey]?.[field]
  return value === undefined || value === null
    ? '0'
    : String(value)
}

function setCapField(planKey: string, field: keyof AccountRestPlanCap, raw: string) {
  const parsed = Number(raw)
  const nextVal = Number.isFinite(parsed) && parsed >= 0
    ? Math.floor(parsed)
    : 0
  const current = model.value.planCaps24h[planKey] ?? { effectiveSessions: 0, requests: 0, usd: 0 }
  model.value.planCaps24h[planKey] = {
    ...current,
    [field]: nextVal,
  }
}

function parseIntOr(raw: string, fallback: number, min: number, max: number): number {
  const parsed = Number(raw)
  if (!Number.isFinite(parsed))
    return fallback
  return Math.min(max, Math.max(min, Math.floor(parsed)))
}

const capRestMinValue = computed({
  get: () => String(model.value.capRestMinMinutes),
  set: (v: string) => {
    model.value.capRestMinMinutes = parseIntOr(v, 90, 15, 1440)
  },
})

const capRestMaxValue = computed({
  get: () => String(model.value.capRestMaxMinutes),
  set: (v: string) => {
    model.value.capRestMaxMinutes = parseIntOr(v, 150, 15, 1440)
  },
})

const minActiveAccountsValue = computed({
  get: () => String(model.value.rotationalRest.minActiveAccounts),
  set: (v: string) => {
    model.value.rotationalRest.minActiveAccounts = parseIntOr(v, 2, 1, 100)
  },
})

const maxRestingRatioValue = computed({
  get: () => String(model.value.rotationalRest.maxRestingRatioPercent),
  set: (v: string) => {
    model.value.rotationalRest.maxRestingRatioPercent = parseIntOr(v, 25, 1, 50)
  },
})

const minWorkMinutesValue = computed({
  get: () => String(model.value.rotationalRest.minWorkMinutes),
  set: (v: string) => {
    model.value.rotationalRest.minWorkMinutes = parseIntOr(v, 180, 30, 1440)
  },
})

const rotRestMinValue = computed({
  get: () => String(model.value.rotationalRest.restMinMinutes),
  set: (v: string) => {
    model.value.rotationalRest.restMinMinutes = parseIntOr(v, 60, 15, 720)
  },
})

const rotRestMaxValue = computed({
  get: () => String(model.value.rotationalRest.restMaxMinutes),
  set: (v: string) => {
    model.value.rotationalRest.restMaxMinutes = parseIntOr(v, 120, 15, 720)
  },
})

const checkIntervalSecondsValue = computed({
  get: () => String(model.value.rotationalRest.checkIntervalSeconds),
  set: (v: string) => {
    model.value.rotationalRest.checkIntervalSeconds = parseIntOr(v, 300, 60, 3600)
  },
})
</script>

<template>
  <ZCard
    id="account-rest-policy"
    :header="t('settings.accountRestPolicy.title')"
    :description="t('settings.accountRestPolicy.description')"
    class="@container"
  >
    <template #actions>
      <ZSwitch
        v-model="model.enabled"
        :disabled="disabled"
        class="min-h-z-control-sm"
        :aria-label="t('settings.accountRestPolicy.enableLabel')"
        :active-text="t('common.values.on')"
        :inactive-text="t('common.values.off')"
        inline-prompt
        :width="56"
      />
    </template>

    <div class="grid min-w-0 gap-5">
      <div class="grid min-w-0 gap-3">
        <div class="flex flex-wrap items-baseline justify-between gap-2">
          <h4 class="m-0 text-z-sm font-heavy text-z-text">
            {{ t('settings.accountRestPolicy.planCapsTitle') }}
          </h4>
          <span class="text-z-xs text-z-text-tertiary">
            {{ t('settings.accountRestPolicy.planCapsHelp') }}
          </span>
        </div>

        <div class="overflow-x-auto rounded-z border border-z-border-secondary">
          <table class="w-full border-collapse text-left text-z-sm">
            <thead>
              <tr class="border-b border-z-border-secondary bg-z-fill-quaternary text-z-xs text-z-text-secondary">
                <th class="px-3 py-2 font-heavy">
                  {{ t('settings.accountRestPolicy.planCol') }}
                </th>
                <th class="px-3 py-2 font-heavy">
                  {{ t('settings.accountRestPolicy.sessionsCol') }}
                </th>
                <th class="px-3 py-2 font-heavy">
                  {{ t('settings.accountRestPolicy.requestsCol') }}
                </th>
                <th class="px-3 py-2 font-heavy">
                  {{ t('settings.accountRestPolicy.usdCol') }}
                </th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="planKey in planKeys"
                :key="planKey"
                class="border-b border-z-border-secondary last:border-b-0"
              >
                <td class="px-3 py-2 font-emphasis text-z-text whitespace-nowrap">
                  {{ planLabel(planKey) }}
                </td>
                <td class="px-3 py-1.5">
                  <ZInput
                    :model-value="getCapField(planKey, 'effectiveSessions')"
                    type="number"
                    min="0"
                    step="1"
                    :disabled="disabled || !model.enabled"
                    @update:model-value="v => setCapField(planKey, 'effectiveSessions', String(v))"
                  />
                </td>
                <td class="px-3 py-1.5">
                  <ZInput
                    :model-value="getCapField(planKey, 'requests')"
                    type="number"
                    min="0"
                    step="50"
                    :disabled="disabled || !model.enabled"
                    @update:model-value="v => setCapField(planKey, 'requests', String(v))"
                  />
                </td>
                <td class="px-3 py-1.5">
                  <ZInput
                    :model-value="getCapField(planKey, 'usd')"
                    type="number"
                    min="0"
                    step="10"
                    :disabled="disabled || !model.enabled"
                    @update:model-value="v => setCapField(planKey, 'usd', String(v))"
                  />
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="grid min-w-0 gap-4.5 @md:grid-cols-2">
          <ZFormItem
            :label="t('settings.accountRestPolicy.capRestMinLabel')"
            :description="t('settings.accountRestPolicy.capRestHelp')"
          >
            <ZInput v-model="capRestMinValue" type="number" min="15" max="1440" step="5" :disabled="disabled || !model.enabled">
              <template #suffix>
                {{ t('settings.units.minutes') }}
              </template>
            </ZInput>
          </ZFormItem>
          <ZFormItem
            :label="t('settings.accountRestPolicy.capRestMaxLabel')"
            :description="t('settings.accountRestPolicy.capRestHelp')"
          >
            <ZInput v-model="capRestMaxValue" type="number" min="15" max="1440" step="5" :disabled="disabled || !model.enabled">
              <template #suffix>
                {{ t('settings.units.minutes') }}
              </template>
            </ZInput>
          </ZFormItem>
        </div>
      </div>

      <div class="grid min-w-0 gap-4 border-t border-z-border-secondary pt-4">
        <div class="flex items-center justify-between gap-3">
          <div>
            <h4 class="m-0 text-z-sm font-heavy text-z-text">
              {{ t('settings.accountRestPolicy.rotationalTitle') }}
            </h4>
            <p class="mt-1 mb-0 text-z-xs text-z-text-tertiary">
              {{ t('settings.accountRestPolicy.rotationalHelp') }}
            </p>
          </div>
          <ZSwitch
            v-model="model.rotationalRest.enabled"
            :disabled="disabled || !model.enabled"
            :active-text="t('common.values.on')"
            :inactive-text="t('common.values.off')"
            inline-prompt
            :width="56"
          />
        </div>

        <div class="grid min-w-0 gap-4.5 @md:grid-cols-3">
          <ZFormItem
            :label="t('settings.accountRestPolicy.minActiveLabel')"
            :description="t('settings.accountRestPolicy.minActiveHelp')"
          >
            <ZInput
              v-model="minActiveAccountsValue"
              type="number"
              min="1"
              max="100"
              step="1"
              :disabled="disabled || !model.enabled || !model.rotationalRest.enabled"
            />
          </ZFormItem>
          <ZFormItem
            :label="t('settings.accountRestPolicy.maxRatioLabel')"
            :description="t('settings.accountRestPolicy.maxRatioHelp')"
          >
            <ZInput
              v-model="maxRestingRatioValue"
              type="number"
              min="1"
              max="50"
              step="1"
              :disabled="disabled || !model.enabled || !model.rotationalRest.enabled"
            >
              <template #suffix>
                %
              </template>
            </ZInput>
          </ZFormItem>
          <ZFormItem
            :label="t('settings.accountRestPolicy.minWorkLabel')"
            :description="t('settings.accountRestPolicy.minWorkHelp')"
          >
            <ZInput
              v-model="minWorkMinutesValue"
              type="number"
              min="30"
              max="1440"
              step="10"
              :disabled="disabled || !model.enabled || !model.rotationalRest.enabled"
            >
              <template #suffix>
                {{ t('settings.units.minutes') }}
              </template>
            </ZInput>
          </ZFormItem>
          <ZFormItem :label="t('settings.accountRestPolicy.rotRestMinLabel')">
            <ZInput
              v-model="rotRestMinValue"
              type="number"
              min="15"
              max="720"
              step="5"
              :disabled="disabled || !model.enabled || !model.rotationalRest.enabled"
            >
              <template #suffix>
                {{ t('settings.units.minutes') }}
              </template>
            </ZInput>
          </ZFormItem>
          <ZFormItem :label="t('settings.accountRestPolicy.rotRestMaxLabel')">
            <ZInput
              v-model="rotRestMaxValue"
              type="number"
              min="15"
              max="720"
              step="5"
              :disabled="disabled || !model.enabled || !model.rotationalRest.enabled"
            >
              <template #suffix>
                {{ t('settings.units.minutes') }}
              </template>
            </ZInput>
          </ZFormItem>
          <ZFormItem :label="t('settings.accountRestPolicy.checkIntervalLabel')">
            <ZInput
              v-model="checkIntervalSecondsValue"
              type="number"
              min="60"
              max="3600"
              step="30"
              :disabled="disabled || !model.enabled || !model.rotationalRest.enabled"
            >
              <template #suffix>
                {{ t('settings.units.seconds') }}
              </template>
            </ZInput>
          </ZFormItem>
        </div>

        <ZFormItem
          :label="t('settings.accountRestPolicy.groupsLabel')"
          :description="t('settings.accountRestPolicy.groupsHelp')"
        >
          <AccountGroupCheckboxGrid
            v-model="model.rotationalRest.groupIds"
            :groups="groups"
            :loading="loadingGroups"
            :disabled="disabled || !model.enabled || !model.rotationalRest.enabled"
          />
        </ZFormItem>
      </div>
    </div>
  </ZCard>
</template>

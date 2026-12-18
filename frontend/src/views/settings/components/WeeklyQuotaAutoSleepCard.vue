<script setup lang="ts">
import { ZCard, ZFormItem, ZInput, ZSwitch } from '@codex-proxy/ui'
import { useI18n } from 'vue-i18n'
import AccountGroupCheckboxGrid from '@/components/AccountGroupCheckboxGrid.vue'
import { useAccountGroupCatalog } from '@/composables/useAccountGroupCatalog'
import { settingsLimits } from '../constants'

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

const enabled = defineModel<boolean>('enabled', { required: true })
const leadMinutes = defineModel<string>('leadMinutes', { required: true })
const groupIds = defineModel<string[]>('groupIds', { required: true })
</script>

<template>
  <ZCard
    id="weekly-quota-auto-sleep"
    :header="t('settings.weeklyQuotaAutoSleep.title')"
    :description="t('settings.weeklyQuotaAutoSleep.description')"
    class="@container"
  >
    <template #actions>
      <ZSwitch
        v-model="enabled"
        :disabled="disabled"
        class="min-h-z-control-sm"
        :aria-label="t('settings.weeklyQuotaAutoSleep.enableLabel')"
        :active-text="t('common.values.on')"
        :inactive-text="t('common.values.off')"
        inline-prompt
        :width="56"
      />
    </template>
    <div class="grid min-w-0 gap-4.5">
      <div class="grid min-w-0 gap-4.5 @md:grid-cols-2 @md:items-end">
        <ZFormItem
          :show-message="Boolean(leadMinutes.trim())"
          prop="weeklyQuotaAutoSleep.leadMinutes"
          :label="t('settings.weeklyQuotaAutoSleep.leadMinutesLabel')"
          :description="t('settings.weeklyQuotaAutoSleep.leadMinutesHelp')"
        >
          <ZInput
            v-model="leadMinutes"
            type="number"
            :disabled="disabled || !enabled"
            v-bind="settingsLimits.weeklyQuotaAutoSleepLeadMinutes"
            step="1"
            :aria-label="t('settings.units.withUnit', { label: t('settings.weeklyQuotaAutoSleep.leadMinutesLabel'), unit: t('settings.units.minutes') })"
          >
            <template #suffix>
              {{ t('settings.units.minutes') }}
            </template>
          </ZInput>
        </ZFormItem>
      </div>
      <ZFormItem
        prop="weeklyQuotaAutoSleep.groupIds"
        :label="t('settings.weeklyQuotaAutoSleep.groupsLabel')"
        :description="t('settings.weeklyQuotaAutoSleep.groupsHelp')"
      >
        <AccountGroupCheckboxGrid
          v-model="groupIds"
          :groups="groups"
          :loading="loadingGroups"
          :disabled="disabled || !enabled"
        />
      </ZFormItem>
    </div>
  </ZCard>
</template>

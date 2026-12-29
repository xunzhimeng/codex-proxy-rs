<script setup lang="ts">
import type { AccountGroupRef } from '@/api'

import { ZButton, ZIconButton, ZInput, ZMenuItem, ZPopover, ZSelect } from '@codex-proxy/ui'
import { Download, ListTodo, MoreHorizontal, Pencil, Search, Trash2, Upload } from '@lucide/vue'

import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import ProviderFilter from '@/components/ProviderFilter.vue'
import { accountAuthenticationKindFilterOptions, accountStatusFilterOptions } from '../constants'

const props = defineProps<{
  hasImportTasks: boolean
  activeImportCount: number
  selectedCount: number
  batchDeleting: boolean
  exportingAccounts: boolean
  exportDisabledReason: string
  groups: AccountGroupRef[]
  groupsLoading: boolean
  persistedGroupLabel?: string
}>()

const emit = defineEmits<{
  deleteSelected: []
  exportSelected: []
  importTasks: []
  create: []
  editSelected: []
}>()

const { t } = useI18n({ useScope: 'global' })

const search = defineModel<string>('search', { required: true })
const status = defineModel<string>('status', { required: true })
const authenticationKind = defineModel<string>('authenticationKind', { required: true })
const provider = defineModel<string>('provider', { required: true })
const group = defineModel<string>('group', { required: true })
const groupOptions = computed(() => {
  const items = props.groups.map(item => ({
    label: item.enabled
      ? item.name
      : t('accounts.filters.disabled', { name: item.name }),
    value: item.id,
  }))

  // 首屏分组目录尚未就绪或瞬时加载失败时补入缓存展示名，避免下拉框闪现原始分组 ID
  if (
    group.value
    && group.value !== 'ungrouped'
    && !props.groups.some(item => item.id === group.value)
  ) {
    items.push({
      label: props.persistedGroupLabel || t('accounts.filters.groupLabel'),
      value: group.value,
    })
  }

  return [
    {
      label: t('accounts.filters.allGroups'),
      value: '',
    },
    {
      label: t('accounts.filters.ungroupedAccounts'),
      value: 'ungrouped',
    },
    ...items,
  ]
})
</script>

<template>
  <div
    class="flex w-full flex-col gap-3 wide-page:flex-row wide-page:flex-wrap wide-page:items-center"
    role="group"
    :aria-label="t('accounts.filters.label')"
  >
    <div
      class="grid w-full min-w-0 grid-cols-2 items-center gap-2 @xl/page:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_minmax(0,1fr)_10.25rem] wide-page:flex wide-page:max-w-248 wide-page:flex-[1_1_50rem] wide-page:gap-3"
    >
      <ZInput
        v-model="search"
        :aria-label="t('accounts.filters.searchLabel')"
        :placeholder="t('accounts.filters.searchLabel')"
        class="col-span-2 min-w-0 @xl/page:col-span-4 wide-page:flex-1"
      >
        <template #prefix>
          <Search class="size-4.5 text-z-text-tertiary" />
        </template>
      </ZInput>

      <ZSelect
        v-model="status"
        :options="accountStatusFilterOptions"
        :aria-label="t('accounts.filters.statusLabel')"
        class="w-full min-w-0 wide-page:w-36 wide-page:shrink-0"
      />

      <ZSelect
        v-model="authenticationKind"
        :options="accountAuthenticationKindFilterOptions"
        :aria-label="t('accounts.filters.authKindLabel')"
        class="w-full min-w-0 wide-page:w-36 wide-page:shrink-0"
      />

      <ZSelect
        v-model="group"
        :options="groupOptions"
        :disabled="groupsLoading"
        :aria-label="t('accounts.filters.groupLabel')"
        class="w-full min-w-0 wide-page:w-40 wide-page:shrink-0"
      />

      <ProviderFilter
        v-model="provider"
        class="w-full @xl/page:col-span-1 wide-page:w-auto wide-page:shrink-0"
      />
    </div>

    <div
      class="flex w-full min-w-0 flex-wrap items-center justify-end gap-2 wide-page:ml-auto wide-page:w-auto wide-page:shrink-0 wide-page:self-end"
    >
      <ZPopover v-if="selectedCount > 0" placement="bottom-end">
        <template #reference="{ open }">
          <ZIconButton
            variant="plain"
            :aria-label="t('accounts.actions.moreActions')"
            :pressed="open"
            :aria-expanded="open"
          >
            <MoreHorizontal class="size-4.5" aria-hidden="true" />
          </ZIconButton>
        </template>

        <template #default="{ close }">
          <div class="w-32 p-1.5">
            <ZMenuItem @click="(close(), emit('editSelected'))">
              <template #icon>
                <Pencil class="size-3.5 text-z-text-quaternary" />
              </template>
              {{ t('accounts.filters.editSelected', { count: selectedCount }) }}
            </ZMenuItem>
            <ZMenuItem
              :loading="exportingAccounts"
              :disabled="Boolean(exportDisabledReason)"
              :aria-description="exportDisabledReason || undefined"
              @click="(close(), emit('exportSelected'))"
            >
              <template #icon>
                <Download class="size-3.5 text-z-text-quaternary" />
              </template>
              {{ t('accounts.filters.exportSelected', { count: selectedCount }) }}
            </ZMenuItem>
            <ZMenuItem
              type="danger"
              :loading="batchDeleting"
              @click="(close(), emit('deleteSelected'))"
            >
              <template #icon>
                <Trash2 class="size-3.5" />
              </template>
              {{ t('accounts.filters.deleteSelected', { count: selectedCount }) }}
            </ZMenuItem>
          </div>
        </template>
      </ZPopover>
      <ZButton v-if="hasImportTasks" class="whitespace-nowrap" @click="emit('importTasks')">
        <ListTodo class="size-4" />
        {{ t('accounts.filters.importTasks') }} <span v-if="activeImportCount" class="font-mono text-z-link">{{ activeImportCount }}</span>
      </ZButton>
      <slot name="actions" />
      <ZButton type="primary" class="whitespace-nowrap" @click="emit('create')">
        <Upload class="size-4" />
        {{ t('accounts.filters.importAccount') }}
      </ZButton>
    </div>
  </div>
</template>

import type { TableColumn } from '@codex-proxy/ui'
import type { UsageListRecord } from '@/api'
import { defineTableColumns } from '@codex-proxy/ui'
import { computed } from 'vue'
import { t } from '@/i18n'
import { formatProviderLabel } from '@/providers/catalog'
import { actionColumn } from '@/utils/table'

const usageTimeColumn = computed<TableColumn>(() => ({
  key: 'createdAtDisplay',
  label: t('usage.fields.time'),
  kind: 'datetime',
  width: 104,
}))

const usageMetricColumns = computed(() => ([
  {
    key: 'model',
    label: t('usage.fields.model'),
    kind: 'custom',
    width: 152,
  },
  {
    key: 'reasoningEffort',
    label: t('usage.fields.reasoningEffort'),
    kind: 'status',
    align: 'left',
    width: 96,
  },
  {
    key: 'route',
    label: t('usage.fields.endpoint'),
    kind: 'mono',
    width: 144,
  },
  {
    key: 'transport',
    label: t('usage.fields.transport'),
    kind: 'status',
    width: 108,
  },
  {
    key: 'tokenDetails',
    label: 'TOKEN',
    kind: 'numeric',
    minWidth: 160,
  },
  {
    key: 'billing',
    label: t('usage.fields.cost'),
    kind: 'numeric',
    minWidth: 140,
  },
  {
    key: 'latency',
    label: t('usage.fields.latency'),
    kind: 'numeric',
    minWidth: 144,
  },
  {
    key: 'performance',
    label: t('usage.outputThroughput'),
    kind: 'numeric',
    minWidth: 120,
  },
  {
    key: 'clientIp',
    label: 'IP',
    kind: 'custom',
    minWidth: 220,
  },
  {
    key: 'userAgent',
    label: 'User-Agent',
    kind: 'custom',
    size: '3xl',
  },
] satisfies TableColumn[]))

export const usageDataColumns = computed(() => ([
  usageTimeColumn.value,
  ...usageMetricColumns.value,
] satisfies TableColumn[]))

export const usageRecordColumns = computed(() => (defineTableColumns<UsageListRecord>([
  usageTimeColumn.value,
  {
    key: 'clientApiKeyName',
    label: t('usage.fields.keyName'),
    kind: 'identity',
    width: 140,
  },
  {
    key: 'accountEmail',
    hideable: false,
    label: t('accounts.account'),
    kind: 'identity',
    minWidth: 188,
  },
  {
    key: 'accountPlanType',
    label: t('usage.fields.subscription'),
    kind: 'status',
    width: 88,
  },
  {
    key: 'provider',
    label: t('usage.fields.platformType'),
    kind: 'status',
    width: 84,
    formatter: (value: unknown) => formatProviderLabel(typeof value === 'string'
      ? value
      : null),
  },
  ...usageMetricColumns.value,
  {
    ...actionColumn(1),
    hideable: false,
  },
])))

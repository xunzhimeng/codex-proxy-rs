import type { TableColumn } from '@codex-proxy/ui'
import type { Ref } from 'vue'
import type { UsageListRecord, UsageRecordStatus } from '@/api'
import { useTableColumns } from '@codex-proxy/ui'
import { clamp } from 'es-toolkit'
import { computed } from 'vue'
import { usageRecordColumns } from '@/components/usage-records-table/columns'
import { t } from '@/i18n'
import { actionColumnWidth, migrateLegacyTableColumns } from '@/utils/table'

type ColumnLayout = Record<string, Pick<TableColumn, 'width' | 'fixedWidth' | 'hideable'>>

const requestLayout: ColumnLayout = {
  accountEmail: { hideable: true },
}

const errorActionWidth = actionColumnWidth(1)
const maxErrorWidth = 370

function columnsWithLayout(layout: ColumnLayout) {
  return usageRecordColumns.value.map(column => ({
    ...column,
    ...layout[column.key],
  }))
}

export function useUsageRecordColumns(status: Ref<UsageRecordStatus>, tableWidth: Readonly<Ref<number>>) {
  migrateLegacyTableColumns('usage-records', 'usage-records-v2', {
    ensureVisibleKeys: ['createdAtDisplay'],
  })

  const usage = useTableColumns(() => columnsWithLayout(requestLayout), 'usage-records-v2')
  const errors = useTableColumns(() => ([
    {
      key: 'errorMessage',
      label: t('usage.filters.error'),
      kind: 'custom',
      fixed: 'left',
      minWidth: tableWidth.value
        ? clamp((tableWidth.value - errorActionWidth) / 2, 96, maxErrorWidth)
        : maxErrorWidth,
      hideable: false,
    },
    ...columnsWithLayout(requestLayout),
  ] satisfies TableColumn<UsageListRecord>[]), 'usage-error-records')
  return computed(() => status.value === 'error'
    ? errors
    : usage)
}

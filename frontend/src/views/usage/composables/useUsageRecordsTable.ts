import type { Ref } from 'vue'
import type { UsageTimeRangeParams } from './useUsageTimeRange'
import type { UsageErrorOrigin, UsageRecordStatus } from '@/api'

import { computed, onMounted, shallowRef, watch } from 'vue'
import { getUsageRecords } from '@/api'
import { useStablePagedQuery } from '@/composables/useStablePagedQuery'
import { withMinimumDuration } from '@/utils/operation'
import { useUsageInsights } from './useUsageInsights'

interface UseUsageRecordsTableOptions {
  timeRangeParams: Readonly<Ref<UsageTimeRangeParams>>
  refreshTimeRangeEnd: () => void
  latestTimeRangeParams: () => UsageTimeRangeParams
  status: Readonly<Ref<UsageRecordStatus>>
  errorOrigin: Readonly<Ref<UsageErrorOrigin | 'all'>>
}

export type UsageRecordFilterField = 'key' | 'account' | 'model'

export function useUsageRecordsTable(options: UseUsageRecordsTableOptions) {
  const filterField = shallowRef<UsageRecordFilterField>('key')
  const filterValue = shallowRef('')
  const filterParams = computed(() => {
    const value = filterValue.value.trim() || undefined
    return {
      clientApiKeyName: filterField.value === 'key'
        ? value
        : undefined,
      accountSearch: filterField.value === 'account'
        ? value
        : undefined,
      model: filterField.value === 'model'
        ? value
        : undefined,
    }
  })
  const providerQuery = shallowRef('')
  let tableParams = snapshot()
  const table = useStablePagedQuery({
    initialPageSize: 10,
    load: (pagination, requestOptions) => getUsageRecords({
      ...pagination,
      ...tableParams,
    }, requestOptions),
  })
  const { currentPage, pageSize, loading, items: records, total: totalRecords } = table
  const refreshingList = shallowRef(false)
  const scopedParams = () => ({
    ...options.timeRangeParams.value,
    ...(providerQuery.value
      ? { provider: providerQuery.value }
      : {}),
  })
  const { loadUsageAnalytics, ...insights } = useUsageInsights(scopedParams)
  const usagePagination = computed(() => ({
    currentPage: currentPage.value,
    pageSize: pageSize.value,
    total: totalRecords.value,
  }))

  function snapshot(range: UsageTimeRangeParams = options.latestTimeRangeParams()) {
    return {
      ...range,
      provider: providerQuery.value || undefined,
      ...filterParams.value,
      status: options.status.value,
      errorOrigin: options.status.value === 'error' && options.errorOrigin.value !== 'all'
        ? options.errorOrigin.value
        : undefined,
    }
  }

  function filterChanged() {
    const filter = filterParams.value
    return tableParams.clientApiKeyName !== filter.clientApiKeyName
      || tableParams.accountSearch !== filter.accountSearch
      || tableParams.model !== filter.model
  }

  function reloadLatestTable(range?: UsageTimeRangeParams) {
    tableParams = snapshot(range)
    return table.reloadFromStart()
  }

  async function loadUsageRecords(loadOptions?: { background?: boolean }) {
    const range = options.timeRangeParams.value
    await Promise.all([
      reloadLatestTable(range),
      loadUsageAnalytics(scopedParams(), { keepPreviousData: loadOptions?.background }),
    ])
  }

  async function refreshUsageRecords() {
    if (refreshingList.value || loading.value)
      return
    refreshingList.value = true
    try {
      // 同步推进统计截止时间并刷新顶部卡片与图表，保持整页口径一致
      options.refreshTimeRangeEnd()
      await withMinimumDuration(() => loadUsageRecords({ background: true }))
    }
    finally {
      refreshingList.value = false
    }
  }

  function handlePageChange(nextPage: number) {
    if (filterChanged()) {
      void reloadLatestTable()
      return
    }
    void table.execute(nextPage)
  }

  function handlePageSizeChange(nextPageSize: number) {
    pageSize.value = nextPageSize
    if (filterChanged()) {
      void reloadLatestTable()
      return
    }
    void table.reloadFromStart()
  }

  onMounted(() => {
    loadUsageRecords()
  })

  watch(providerQuery, () => {
    options.refreshTimeRangeEnd()
    void loadUsageRecords()
  })

  watch([options.status, options.errorOrigin], () => {
    void reloadLatestTable()
  })

  watch(filterField, () => {
    filterValue.value = ''
  }, { flush: 'sync' })

  watch(filterParams, (_value, _previous, onCleanup) => {
    const timer = setTimeout(() => {
      if (filterChanged())
        void reloadLatestTable()
    }, 250)
    onCleanup(() => clearTimeout(timer))
  })

  return {
    filterField,
    filterValue,
    providerQuery,
    usagePagination,
    loading,
    records,
    ...insights,
    refreshingList,
    loadUsageRecords,
    refreshUsageRecords,
    handlePageChange,
    handlePageSizeChange,
  }
}

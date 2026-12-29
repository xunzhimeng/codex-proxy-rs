import type { TableSort } from '@codex-proxy/ui'
import type { Ref } from 'vue'
import type { Account, AccountGroupRef } from '@/api'

import { useDocumentVisibility, useIntervalFn, useStorage } from '@vueuse/core'
import { computed, nextTick, onMounted, onScopeDispose, shallowRef, watch } from 'vue'
import { getAccounts } from '@/api'
import { usePagedQuery } from '@/composables/usePagedQuery'
import { useTableSort } from '@/composables/useTableSort'
import { accountColumns } from '../constants'

const GROUP_FILTER_STORAGE_KEY = 'codex-proxy:accounts:group-filter'
const MAX_GROUP_ID_LENGTH = 128

interface PersistedGroupFilter {
  id: string
  label?: string
}

interface UseAccountsQueryOptions {
  groups: Readonly<Ref<AccountGroupRef[]>>
  groupsError: Readonly<Ref<string>>
  loadGroups: () => Promise<AccountGroupRef[]>
}

function isValidConcreteGroupId(value: string) {
  if (!value || value === 'ungrouped' || value.length > MAX_GROUP_ID_LENGTH || /\s/.test(value))
    return false
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index)
    if (code <= 0x20 || code === 0x7F)
      return false
  }
  return true
}

function readPersistedGroupFilter(raw: string): PersistedGroupFilter | undefined {
  try {
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !('id' in parsed))
      return undefined

    const { id } = parsed
    if (typeof id !== 'string' || id === '')
      return undefined
    if (id === 'ungrouped')
      return { id: 'ungrouped' }
    if (!isValidConcreteGroupId(id))
      return undefined

    const rawLabel = 'label' in parsed && typeof parsed.label === 'string'
      ? parsed.label.trim()
      : ''
    return rawLabel
      ? { id, label: rawLabel }
      : { id }
  }
  catch {
    // 损坏的本地分组偏好静默回退到全部分组，不影响列表查询
    return undefined
  }
}

export function useAccountsQuery(options: UseAccountsQueryOptions) {
  const searchQuery = shallowRef('')
  const providerQuery = shallowRef('')
  const authenticationKindQuery = shallowRef('')
  const statusQuery = shallowRef('')
  const groupStorage = useStorage<PersistedGroupFilter | undefined>(
    GROUP_FILTER_STORAGE_KEY,
    undefined,
    undefined,
    {
      shallow: true,
      writeDefaults: false,
      // 其他标签页的分组偏好在下次进入时读取，避免打断当前页浏览
      listenToStorageChanges: false,
      serializer: { read: readPersistedGroupFilter, write: JSON.stringify },
    },
  )
  const groupQuery = computed({
    get: () => groupStorage.value?.id ?? '',
    set: (nextId: string) => {
      if (!nextId) {
        groupStorage.value = undefined
        return
      }
      if (nextId === 'ungrouped') {
        groupStorage.value = { id: 'ungrouped' }
        return
      }
      if (!isValidConcreteGroupId(nextId)) {
        groupStorage.value = undefined
        return
      }
      const matched = options.groups.value.find(group => group.id === nextId)
      const label = matched?.name || (groupStorage.value?.id === nextId
        ? groupStorage.value.label
        : undefined)
      groupStorage.value = label
        ? { id: nextId, label }
        : { id: nextId }
    },
  })
  const persistedGroupLabel = computed(() =>
    groupStorage.value && isValidConcreteGroupId(groupStorage.value.id)
      ? groupStorage.value.label ?? ''
      : '',
  )
  const sort = useTableSort(accountColumns, 'accounts')
  const accountSummary = shallowRef({
    total: 0,
    normal: 0,
    quotaPaused: 0,
    quotaExhausted: 0,
    rateLimited: 0,
    disabled: 0,
    error: 0,
  })
  let initialized = false
  let disposed = false

  const query = usePagedQuery({
    initialPageSize: 20,
    load: ({ page, pageSize }, requestOptions) =>
      getAccounts({
        page,
        pageSize,
        search: searchQuery.value,
        provider: providerQuery.value || undefined,
        authenticationKind: authenticationKindQuery.value || undefined,
        status: statusQuery.value || undefined,
        groupId: groupQuery.value || undefined,
        sortBy: sort.value?.key,
        sortDirection: sort.value?.direction,
      }, requestOptions),
    onSuccess: (result) => {
      accountSummary.value = result.summary
    },
  })

  const accountPagination = computed(() => ({
    currentPage: query.page.value,
    pageSize: query.pageSize.value,
    total: query.total.value,
  }))

  watch(() => Math.min(...query.items.value.flatMap(account =>
    (account.quota.modelRateLimits ?? []).map(limit => Date.parse(limit.until)),
  )), (until, _previous, onCleanup) => {
    const delay = until - Date.now() + 100
    if (!Number.isFinite(delay) || delay > 2_147_483_647)
      return
    // 到期回读同时校准状态、筛选和统计；不在前端推测账号是否已恢复
    const timer = setTimeout(() => void query.execute({ background: true, silent: true }), Math.max(0, delay))
    onCleanup(() => clearTimeout(timer))
  })

  const visibility = useDocumentVisibility()
  let lastVisibleCheck = Date.now()
  function refreshTimedAccounts() {
    if (visibility.value !== 'visible' || query.loading.value)
      return

    // 给后台复查和一次重试留出时间，切回页面时也覆盖隐藏期间到期的窗口
    const since = lastVisibleCheck - 10 * 60_000
    const now = Date.now()
    lastVisibleCheck = now
    // 到达探测时间仍需等待后台确认，沿用可见页面的低频回读
    const shouldRefresh = query.items.value.some(account => account.scheduleDuty
      || account.quota.modelRateLimits?.some(limit => limit.recoveryProbeRequired && Date.parse(limit.until) <= now)
      || account.quota.windows.some((window) => {
        if (!window.resetAt || (!window.limitReached && (window.usedPercent ?? 0) <= 0))
          return false
        const reset = Date.parse(window.resetAt)
        return reset > since && reset <= now
      }))
    if (shouldRefresh)
      void query.execute({ background: true, silent: true })
  }
  useIntervalFn(refreshTimedAccounts, 60_000)
  watch(visibility, refreshTimedAccounts)

  function reconcilePersistedGroup(items: AccountGroupRef[]) {
    const currentId = groupQuery.value
    if (!isValidConcreteGroupId(currentId))
      return

    const matched = items.find(group => group.id === currentId)
    if (!matched) {
      groupStorage.value = undefined
      return
    }
    if (matched.name !== groupStorage.value?.label)
      groupStorage.value = { id: matched.id, label: matched.name }
  }

  function handlePageChange(page: number) {
    void query.execute({ page })
  }

  function handlePageSizeChange(pageSize: number) {
    void query.execute({ page: 1, pageSize })
  }

  function handleSortChange(nextSort: TableSort | undefined) {
    sort.value = nextSort
    void query.reloadFromStart()
  }

  async function replaceAccount(updated: Account) {
    // 先取消旧查询并应用接口返回的账号，避免旧响应覆盖最新行数据。
    query.invalidate()
    query.items.value = query.items.value.map(account => account.id === updated.id
      ? updated
      : account)

    // 筛选、排序、概览和末页回退仍由回读校准，但不触发整表加载。
    if (!await query.execute({ background: true }))
      return true // 回读失败或被新查询取代时，不依据旧页面取消选择。
    return query.items.value.some(account => account.id === updated.id)
  }

  watch(options.groups, (items) => {
    if (!initialized || options.groupsError.value)
      return
    reconcilePersistedGroup(items)
  })

  watch(searchQuery, (_value, _previous, onCleanup) => {
    const timer = setTimeout(() => {
      if (!initialized)
        return
      void query.reloadFromStart()
    }, 250)
    onCleanup(() => clearTimeout(timer))
  })

  watch([
    providerQuery,
    authenticationKindQuery,
    statusQuery,
    groupQuery,
  ], () => {
    if (!initialized)
      return
    void query.reloadFromStart()
  })

  onScopeDispose(() => {
    disposed = true
  })

  onMounted(async () => {
    if (!isValidConcreteGroupId(groupQuery.value)) {
      initialized = true
      void options.loadGroups()
      void query.execute()
      return
    }

    // 持久化了具体分组 ID 时先核验分组是否仍存在，避免首屏触发已删分组的 404 报错
    const previousGroups = options.groups.value
    const items = await options.loadGroups()
    if (disposed)
      return
    if (!options.groupsError.value && options.groups.value !== previousGroups) {
      reconcilePersistedGroup(items)
      // 让回退清空触发的 pre-flush watch 在 initialized 置真前跳过，避免首屏重复请求
      await nextTick()
      if (disposed)
        return
    }
    initialized = true
    void query.execute()
  })

  return {
    loading: query.loading,
    accounts: query.items,
    loadAccounts: query.execute,
    refreshAccountsSilently: () => query.execute({ silent: true }),
    searchQuery,
    providerQuery,
    authenticationKindQuery,
    statusQuery,
    groupQuery,
    persistedGroupLabel,
    sort,
    accountSummary,
    accountPagination,
    replaceAccount,
    handlePageChange,
    handlePageSizeChange,
    handleSortChange,
  }
}

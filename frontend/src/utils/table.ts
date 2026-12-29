import { t } from '@/i18n'

const TABLE_COLUMNS_STORAGE_PREFIX = 'codex-proxy:table-columns:'
const TABLE_COLUMN_ORDER_STORAGE_PREFIX = 'codex-proxy:table-column-order:'

// 单按钮列给英文表头保留 72px。每增加一个小号图标按钮，列宽增加一个按钮和一道间距。
export function actionColumnWidth(count: 1 | 2 | 3) {
  return 72 + (count - 1) * 36
}

export function actionColumn(count: 1 | 2 | 3) {
  return {
    key: 'actions',
    label: t('common.fields.actions'),
    kind: 'actions',
    align: 'left',
    width: actionColumnWidth(count),
  } as const
}

/** 将旧版表格列偏好一次性迁移至新表标识：保留显隐选择，重置旧列顺序并清理旧键。 */
export function migrateLegacyTableColumns(
  legacyTableId: string,
  nextTableId: string,
  options: { ensureVisibleKeys?: readonly string[] } = {},
) {
  if (typeof globalThis.localStorage === 'undefined')
    return

  const legacyVisibilityKey = `${TABLE_COLUMNS_STORAGE_PREFIX}${legacyTableId}`
  const legacyOrderKey = `${TABLE_COLUMN_ORDER_STORAGE_PREFIX}${legacyTableId}`
  const nextVisibilityKey = `${TABLE_COLUMNS_STORAGE_PREFIX}${nextTableId}`

  try {
    const legacyVisibility = globalThis.localStorage.getItem(legacyVisibilityKey)
    if (legacyVisibility !== null && globalThis.localStorage.getItem(nextVisibilityKey) === null) {
      try {
        const parsed: unknown = JSON.parse(legacyVisibility)
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          const ensureVisible = new Set(options.ensureVisibleKeys ?? [])
          const migrated: Record<string, boolean> = {}
          for (const [key, visible] of Object.entries(parsed)) {
            if (typeof visible !== 'boolean')
              continue
            if (ensureVisible.has(key) && visible === false)
              continue
            migrated[key] = visible
          }
          if (Object.keys(migrated).length > 0)
            globalThis.localStorage.setItem(nextVisibilityKey, JSON.stringify(migrated))
        }
      }
      catch {
        // 损坏的旧列显隐偏好忽略，直接清理旧键回退默认配置
      }
    }

    globalThis.localStorage.removeItem(legacyVisibilityKey)
    globalThis.localStorage.removeItem(legacyOrderKey)
  }
  catch {
    // 浏览器禁用或隔离存储时跳过迁移，不影响表格渲染
  }
}

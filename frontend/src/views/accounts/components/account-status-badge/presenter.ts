import type { Component } from 'vue'
import type { AccountErrorReason, AccountProtectionRule, AccountQuota, AccountRestState, AccountStatus } from '@/api'
import { AlertTriangle, CircleCheck, Gauge, Moon, Power, Timer } from '@lucide/vue'
import { computed } from 'vue'
import { quotaWindowLabel } from '@/components/account-usage-window/presenter'
import { t } from '@/i18n'

import { errorReasonLabels, statusLabels, statusTones } from '../../constants'

type AccountStatusTone = (typeof statusTones)[AccountStatus]

interface AccountStatusDetail {
  title?: string
  description: string
  recoveryHint: string
  icon: Component
}

interface AccountStatusStyle {
  text: string
  dot: string
  badge: string
  icon: string
}

interface AccountStatusPresentation {
  statusStyle: AccountStatusStyle
  label: string
  title: string
  description: string
  recoveryHint: string
  icon: Component
  hasDetail: boolean
  errorText: string | null
  times: { key: string, label: string, value: string }[]
  protectionRules: AccountProtectionRule[]
  modelRateLimits: { model: string, reason: string, timing: string, untilDisplay: string }[]
  triggerLabel: string
}

interface AccountStatusPresentationInput {
  quota?: AccountQuota
  status: AccountStatus
  autoDisabledReason?: string | null
  autoResumeAtDisplay?: string | null
  restState?: AccountRestState | null
  errorReason: AccountErrorReason | null
  errorMessage: string | null
  rateLimitRecoveryDisplay: string | null
  rateLimitReason: 'upstream_rate_limit' | 'error_protection' | null
  protectionRules: AccountProtectionRule[]
  recoveryProbeRequired: boolean
  nextRefreshAt: string | null
  nextRefreshAtDisplay: string | null
  now: number
}

const statusStyles: Record<AccountStatusTone, AccountStatusStyle> = {
  success: {
    text: 'text-z-success-text',
    dot: 'bg-z-success',
    badge: 'bg-z-success-container text-z-success-on-container',
    icon: 'bg-z-success-container text-z-success-on-container',
  },
  danger: {
    text: 'text-z-error-text',
    dot: 'bg-z-error',
    badge: 'bg-z-error-container text-z-error-on-container',
    icon: 'bg-z-error-container text-z-error-on-container',
  },
  warning: {
    text: 'text-z-warning-text',
    dot: 'bg-z-warning',
    badge: 'bg-z-warning-container text-z-warning-on-container',
    icon: 'bg-z-warning-container text-z-warning-on-container',
  },
  info: {
    text: 'text-z-info-text',
    dot: 'bg-z-info',
    badge: 'bg-z-info-container text-z-info-on-container',
    icon: 'bg-z-info-container text-z-info-on-container',
  },
  normal: {
    text: 'text-z-text-secondary',
    dot: 'bg-z-text-quaternary',
    badge: 'bg-z-fill-quaternary text-z-text-secondary',
    icon: 'bg-z-fill-quaternary text-z-text-secondary',
  },
}

const details = computed<Record<AccountStatus | 'refresh_backoff', AccountStatusDetail>>(() => ({
  quota_paused: {
    description: t('accounts.quotaSettings.reached', {
      windows: t('accounts.quota.general'),
    }),
    recoveryHint: t('accounts.quotaSettings.recovery'),
    icon: Gauge,
  },
  refresh_backoff: {
    title: t('accounts.status.oauthRefreshBackoff'),
    description: t('accounts.status.refreshFailedHelp'),
    recoveryHint: t('accounts.status.retryScheduledHelp'),
    icon: Timer,
  },
  normal: {
    description: t('accounts.status.attentionHelp'),
    recoveryHint: t('accounts.status.retestHelp'),
    icon: CircleCheck,
  },
  quota_exhausted: {
    description: t('accounts.status.attentionHelp'),
    recoveryHint: t('accounts.status.retestHelp'),
    icon: Gauge,
  },
  rate_limited: {
    description: t('accounts.status.rateLimitedHelp'),
    recoveryHint: t('accounts.status.cooldownHelp'),
    icon: Timer,
  },
  disabled: {
    description: t('accounts.status.attentionHelp'),
    recoveryHint: t('accounts.status.retestHelp'),
    icon: Power,
  },
  error: {
    description: t('accounts.status.credentialsHelp'),
    recoveryHint: t('accounts.status.retestHelp'),
    icon: AlertTriangle,
  },
}))

const errorRecoveryHints = computed<Record<AccountErrorReason, string>>(() => ({
  account_unverified: t('accounts.status.reauthorizeHelp'),
  access_token_expired: t('accounts.status.reauthorizeHelp'),
  credential_expired: t('accounts.status.reauthorizeHelp'),
  credential_invalid: t('accounts.status.replaceCredentialsHelp'),
  account_banned: t('accounts.status.upstreamRestrictionHelp'),
}))

export function resolveAccountStatusPresentation(
  input: AccountStatusPresentationInput,
): AccountStatusPresentation {
  const { status, quota } = input
  const isWeeklyAutoSleep = status === 'disabled' && input.autoDisabledReason === 'weekly_quota_exhausted'
  const isSoftResting = status === 'normal' && Boolean(input.restState?.active)
  const isCapSoftRest = isSoftResting && input.restState?.reason !== 'rotational_rest'
  // 标签与筛选共用账号状态，错误保护、自动休眠、软轮休和刷新退避只补充详情。
  const label = isWeeklyAutoSleep
    ? t('accounts.status.autoSleep')
    : isSoftResting
      ? (isCapSoftRest
          ? t('accounts.status.capSoftRest')
          : t('accounts.status.softRest'))
      : statusLabels.value[status]
  const isBackoff = status !== 'disabled'
    && input.nextRefreshAt !== null
    && Date.parse(input.nextRefreshAt) > input.now
  const modelRateLimits = (quota?.modelRateLimits ?? []).map((limit) => {
    const seconds = Math.max(0, Math.ceil((Date.parse(limit.until) - input.now) / 1000))
    return {
      model: limit.model,
      reason: limit.recoveryProbeRequired
        ? t('accounts.status.modelQuotaReached')
        : t('accounts.status.modelRateLimited'),
      timing: limit.recoveryProbeRequired
        ? seconds > 0
          ? t('accounts.status.nextModelProbe')
          : t('accounts.status.modelProbePending')
        : seconds > 0
          ? t('accounts.status.modelCooldownRemaining', { seconds })
          : t('accounts.status.modelCooldownEnded'),
      untilDisplay: seconds > 0
        ? limit.untilDisplay
        : '',
    }
  })
  const pausedWindows = status === 'quota_paused' && quota
    ? quota.pausedWindows.map((key) => {
        const window = quota.windows.find(w => w.key === key)
        return {
          key,
          label: window
            ? quotaWindowLabel(window)
            : key,
          reset: window?.resetAtDisplay,
        }
      })
    : []
  const isProtected = status === 'rate_limited' && input.rateLimitReason === 'error_protection'
  const waitsForProbe = isProtected && input.recoveryProbeRequired
  const detail = status === 'normal' && isBackoff
    ? details.value.refresh_backoff
    : details.value[status]
  let { title = label, description, recoveryHint } = detail
  let icon = detail.icon
  let statusStyle = statusStyles[statusTones[status]]
  if (isWeeklyAutoSleep) {
    title = t('accounts.status.weeklyQuotaAutoSleep')
    description = t('accounts.status.weeklyQuotaAutoSleepHelp')
    recoveryHint = t('accounts.status.weeklyQuotaAutoSleepRecovery')
    icon = Moon
    statusStyle = statusStyles.info
  }
  else if (isSoftResting) {
    title = isCapSoftRest
      ? t('accounts.status.capSoftRestTitle')
      : t('accounts.status.softRestTitle')
    description = t('accounts.status.softRestHelp', {
      sessions: input.restState?.sessions24h ?? 0,
      requests: input.restState?.requests24h ?? 0,
      usd: (input.restState?.usd24h ?? 0).toFixed(2),
    })
    recoveryHint = t('accounts.status.softRestRecovery')
    icon = Moon
    statusStyle = statusStyles.info
  }
  else if (isProtected) {
    title = t('accounts.status.errorProtection')
    description = t('accounts.status.protectionFailuresHelp')
    recoveryHint = waitsForProbe
      ? t('accounts.status.recoveryProbeHelp')
      : t('accounts.status.recoveryHelp')
  }
  else if (status === 'rate_limited' && modelRateLimits.length && !quota?.rateLimitedUntil) {
    description = t('accounts.status.modelLimitScope')
    if (quota?.modelRateLimits.some(limit => limit.recoveryProbeRequired))
      recoveryHint = t('accounts.status.modelProbeHelp')
  }
  else if (status === 'error' && input.errorReason) {
    title = errorReasonLabels.value[input.errorReason]
    recoveryHint = isBackoff && input.errorReason === 'access_token_expired'
      ? t('accounts.status.retryScheduledHelp')
      : errorRecoveryHints.value[input.errorReason]
  }
  else if (pausedWindows.length) {
    description = t('accounts.quotaSettings.reached', {
      windows: pausedWindows.map(w => w.label).join(' / '),
    })
  }
  const nextRefreshDisplay = isBackoff ? input.nextRefreshAtDisplay : null
  const times: AccountStatusPresentation['times'] = []
  if (status === 'rate_limited' && input.rateLimitRecoveryDisplay) {
    times.push({
      key: 'cooldown',
      label: waitsForProbe
        ? t('accounts.status.resumeDetection')
        : t('accounts.status.expectedToRecover'),
      value: input.rateLimitRecoveryDisplay,
    })
  }
  for (const window of pausedWindows) {
    if (window.reset && window.reset !== '—') {
      times.push({
        key: window.key,
        label: pausedWindows.length === 1
          ? t('accounts.quotaSettings.expectedReset')
          : t('accounts.quotaSettings.windowReset', { window: window.label }),
        value: window.reset,
      })
    }
  }
  if (isWeeklyAutoSleep && input.autoResumeAtDisplay) {
    times.push({
      key: 'auto_resume',
      label: t('accounts.status.expectedAutoResume'),
      value: input.autoResumeAtDisplay,
    })
  }
  if (isSoftResting && input.restState?.restUntilDisplay) {
    times.push({
      key: 'soft_rest_until',
      label: t('accounts.status.expectedRestResume'),
      value: input.restState.restUntilDisplay,
    })
  }
  if (nextRefreshDisplay) {
    times.push({
      key: 'refresh',
      label: t('accounts.status.refreshRetry'),
      value: nextRefreshDisplay,
    })
  }
  const hasDetail = status === 'error'
    || status === 'rate_limited'
    || status === 'quota_paused'
    || isWeeklyAutoSleep
    || isSoftResting
    || isBackoff
    || modelRateLimits.length > 0
  const retry = nextRefreshDisplay
    ? t('accounts.status.nextAttempt', { nextRefreshDisplay })
    : ''
  const triggerLabel = t('accounts.status.clickOrFocusToViewDetails', {
    title: title === label
      ? label
      : `${label} · ${title}`,
    description: [
      description,
      ...modelRateLimits.map(limit => limit.model),
    ].filter(Boolean).join(' · '),
    retry,
  })

  return {
    statusStyle,
    label,
    title,
    description,
    recoveryHint,
    icon,
    hasDetail,
    errorText: input.errorMessage || null,
    times,
    modelRateLimits,
    protectionRules: isProtected
      ? input.protectionRules
      : [],
    triggerLabel,
  }
}

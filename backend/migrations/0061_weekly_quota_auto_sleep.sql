-- 7 天周额度耗尽自动休眠与重置前自动恢复配置及账号休眠标记
alter table runtime_settings
    add column weekly_quota_auto_sleep_json jsonb not null
        default '{"enabled":false,"leadMinutes":30,"groupIds":[]}'::jsonb;

alter table provider_accounts
    add column auto_disabled_reason text null,
    add column auto_resume_at timestamptz null,
    add constraint provider_accounts_auto_sleep_ck check (
        (auto_disabled_reason is null and auto_resume_at is null)
        or (
            not enabled
            and auto_disabled_reason = 'weekly_quota_exhausted'
            and auto_resume_at is not null
        )
    );

create index idx_provider_accounts_auto_resume_due
    on provider_accounts (auto_resume_at)
    where not enabled
      and auto_disabled_reason is not null
      and auto_resume_at is not null;

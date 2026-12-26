-- 恢复 OpenAI SIWC 账号凭据载荷约束，沿用 OAuth/SIWC 版本字段与权限数组的 JSONB 开销余量
-- 保留 0059 归档表 retired_openai_siwc_accounts 不动
alter table provider_accounts
  drop constraint provider_accounts_credentials_ck,
  add constraint provider_accounts_credentials_ck check (
    jsonb_typeof(provider_credentials_json) = 'object'
    and octet_length(provider_credentials_json::text) <= 262144
      + case when (provider_kind, authentication_kind) in (('openai', 'siwc'), ('antigravity', 'oauth'))
             then octet_length('"schema_version": 2, ') else 0 end
      + case when provider_kind = 'openai' and authentication_kind in ('oauth', 'siwc')
                  and jsonb_typeof(provider_credentials_json -> 'scopes') = 'array'
             then 3 * least(131072, jsonb_array_length(provider_credentials_json -> 'scopes')) else 0 end
  );

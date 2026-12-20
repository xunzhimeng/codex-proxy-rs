-- 账号级可选客户端画像，用于固定单个账号的客户端身份，避免全局或跨 Key 画像变化导致同号指纹翻跳
ALTER TABLE provider_accounts
    ADD COLUMN client_profile_json jsonb
        CHECK (
            client_profile_json IS NULL
            OR (
                jsonb_typeof(client_profile_json) = 'object'
                AND octet_length(client_profile_json::text) <= 65536
            )
        );

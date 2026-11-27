Env vars (Vercel): SUPABASE_URL, SUPABASE_SERVICE_KEY, GITHUB_TOKEN (fine-grained, Contents:write on the releases repo only), GITHUB_REPO (owner/ahmadi-releases, public), ADMIN_PASSWORD, SESSION_SECRET.
Run schema.sql in Supabase. App endpoint: GET /api/version -> {versionCode, versionName, notes, apkUrl, sha256, sizeBytes, forced}

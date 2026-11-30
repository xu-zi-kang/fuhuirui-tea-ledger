import { createClient } from 'npm:@supabase/supabase-js@2';

// Only an existing administrator may create an account. The service key stays on Supabase.
const headers = { 'Access-Control-Allow-Origin': 'https://xu-zi-kang.github.io', 'Access-Control-Allow-Headers': 'authorization, apikey, content-type, x-client-info', 'Access-Control-Allow-Methods': 'POST, OPTIONS', 'Content-Type': 'application/json' };
const respond = (status: number, body: object) => new Response(JSON.stringify(body), { status, headers });
Deno.serve(async (request) => {
  if (request.method === 'OPTIONS') return new Response('ok', { headers });
  if (request.method !== 'POST') return respond(405, { error: 'Method not allowed' });
  const token = request.headers.get('Authorization');
  if (!token?.startsWith('Bearer ')) return respond(401, { error: '请先登录' });
  const url = Deno.env.get('SUPABASE_URL')!;
  const anon = Deno.env.get('SUPABASE_ANON_KEY')!;
  const secret = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;
  const userClient = createClient(url, anon, { global: { headers: { Authorization: token } }, auth: { persistSession: false } });
  const { data: { user }, error: authError } = await userClient.auth.getUser();
  if (authError || !user) return respond(401, { error: '登录已失效' });
  const { data: role, error: roleError } = await userClient.rpc('tea_my_role');
  if (roleError || role !== 'admin') return respond(403, { error: '只有管理员可以新增账号' });
  let body;
  try { body = await request.json(); } catch { return respond(400, { error: '请求格式无效' }); }
  const username = String(body.username || '').trim().toLowerCase();
  const password = String(body.password || '');
  if (!/^[a-z0-9][a-z0-9_-]{2,31}$/.test(username) || password.length < 8 || password.length > 128) return respond(400, { error: '账号须为 3–32 位英文字母、数字、下划线或短横线；密码至少 8 位。' });
  const admin = createClient(url, secret, { auth: { persistSession: false, autoRefreshToken: false } });
  const created = await admin.auth.admin.createUser({ email: `${username}@accounts.fuhuirui.example`, password, email_confirm: true });
  if (created.error || !created.data.user) return respond(400, { error: '无法创建账号，请检查账号是否已存在。' });
  const added = await admin.rpc('tea_add_member', { target_user: created.data.user.id, new_role: 'staff' });
  if (added.error) {
    await admin.auth.admin.deleteUser(created.data.user.id);
    return respond(500, { error: '账号授权失败，请重试。' });
  }
  return respond(200, { ok: true, username });
});

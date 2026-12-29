import crypto from 'node:crypto';

export const config = { path: ['/api/login', '/api/callback', '/api/me', '/api/logout'] };

const env = (k) => process.env[k];
const sign = (s) => crypto.createHmac('sha256', env('SESSION_SECRET')).update(s).digest('base64url');
const readCookie = (req, name) =>
  (req.headers.get('cookie') || '').split('; ').find((c) => c.startsWith(name + '='))?.slice(name.length + 1);
const cookie = (name, value, age) => `${name}=${value}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Lax`;
const go = (to, ...cookies) => {
  const headers = new Headers({ Location: to });
  cookies.forEach((c) => headers.append('Set-Cookie', c));
  return new Response(null, { status: 302, headers });
};

export default async (req) => {
  const url = new URL(req.url);
  const redirect = url.origin + '/api/callback';

  if (url.pathname === '/api/login') {
    const state = crypto.randomUUID();
    const q = new URLSearchParams({
      client_id: env('DISCORD_CLIENT_ID'), redirect_uri: redirect,
      response_type: 'code', scope: 'identify guilds.join', state,
    });
    return go('https://discord.com/oauth2/authorize?' + q, cookie('state', state, 600));
  }

  if (url.pathname === '/api/callback') {
    const code = url.searchParams.get('code');
    const state = url.searchParams.get('state');
    if (!code || !state || state !== readCookie(req, 'state')) return go('/?login=failed#dashboard');

    const tokenRes = await fetch('https://discord.com/api/v10/oauth2/token', {
      method: 'POST',
      body: new URLSearchParams({
        client_id: env('DISCORD_CLIENT_ID'), client_secret: env('DISCORD_CLIENT_SECRET'),
        grant_type: 'authorization_code', code, redirect_uri: redirect,
      }),
    });
    if (!tokenRes.ok) return go('/?login=failed#dashboard');
    const { access_token } = await tokenRes.json();

    const userRes = await fetch('https://discord.com/api/v10/users/@me', {
      headers: { Authorization: 'Bearer ' + access_token },
    });
    if (!userRes.ok) return go('/?login=failed#dashboard');
    const u = await userRes.json();

    // Add them to your server: 201 = joined, 204 = already a member
    const join = await fetch(`https://discord.com/api/v10/guilds/${env('DISCORD_GUILD_ID')}/members/${u.id}`, {
      method: 'PUT',
      headers: { Authorization: 'Bot ' + env('DISCORD_BOT_TOKEN'), 'Content-Type': 'application/json' },
      body: JSON.stringify({ access_token }),
    });
    if (!join.ok) return go('/?login=failed#dashboard');

    const data = Buffer.from(JSON.stringify({
      id: u.id, name: u.global_name || u.username, avatar: u.avatar,
      exp: Date.now() + 86400000,
    })).toString('base64url');
    return go('/#dashboard', cookie('session', data + '.' + sign(data), 86400), cookie('state', '', 0));
  }

  if (url.pathname === '/api/logout') return go('/', cookie('session', '', 0));

  const [data, mac] = (readCookie(req, 'session') || '').split('.');
  if (data && mac && mac === sign(data)) {
    const user = JSON.parse(Buffer.from(data, 'base64url').toString());
    if (user.exp > Date.now()) return Response.json(user, { headers: { 'Cache-Control': 'no-store' } });
  }
  return new Response('Not logged in', { status: 401 });
};

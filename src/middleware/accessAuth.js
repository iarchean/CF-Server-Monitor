// Cloudflare Access 单点登录：/admin 放在 Access 应用后面时，用 Access 签发的 JWT 代替后台密码。
//
// 启用条件：环境变量 ACCESS_TEAM_DOMAIN（如 archean.cloudflareaccess.com）和 ACCESS_AUD
// （Access 应用的 Application Audience tag）都设置了；任一为空则整个功能关闭，行为与上游一致。
//
// 只信任签名、aud、iss、exp 都校验通过的 Cf-Access-Jwt-Assertion，不看可伪造的
// Cf-Access-Authenticated-User-Email 之类明文头。公钥取自 https://<team>/cdn-cgi/access/certs，
// 按 kid 缓存在 isolate 内存里，遇到未知 kid 时最多每分钟刷新一次。

const CERTS_TTL_MS = 60 * 60 * 1000;
const CERTS_MIN_REFRESH_MS = 60 * 1000;

let certsCache = { team: '', keys: new Map(), fetchedAt: 0 };

function accessConfig(env) {
  const team = String(env?.ACCESS_TEAM_DOMAIN || '').trim().replace(/^https?:\/\//, '').replace(/\/+$/, '');
  const aud = String(env?.ACCESS_AUD || '').trim();
  return team && aud ? { team, aud } : null;
}

export function isAccessAuthEnabled(env) {
  return accessConfig(env) !== null;
}

function base64UrlToBytes(input) {
  const b64 = input.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(input.length / 4) * 4, '=');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function decodeJson(part) {
  return JSON.parse(new TextDecoder().decode(base64UrlToBytes(part)));
}

async function loadCerts(team, force = false) {
  const now = Date.now();
  const fresh = certsCache.team === team && now - certsCache.fetchedAt < CERTS_TTL_MS;
  const throttled = certsCache.team === team && now - certsCache.fetchedAt < CERTS_MIN_REFRESH_MS;
  if (fresh && !force) return certsCache.keys;
  if (force && throttled) return certsCache.keys;

  const res = await fetch(`https://${team}/cdn-cgi/access/certs`, { cf: { cacheTtl: 300 } });
  if (!res.ok) throw new Error(`access certs HTTP ${res.status}`);
  const { keys = [] } = await res.json();
  const map = new Map();
  for (const jwk of keys) {
    if (!jwk.kid) continue;
    const key = await crypto.subtle.importKey(
      'jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
    );
    map.set(jwk.kid, key);
  }
  certsCache = { team, keys: map, fetchedAt: now };
  return map;
}

/**
 * 校验请求里的 Access JWT。通过返回 payload（含 email），否则返回 null。
 */
export async function verifyAccessJwt(request, env) {
  const cfg = accessConfig(env);
  if (!cfg) return null;
  const token = request?.headers?.get('Cf-Access-Jwt-Assertion') || '';
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  try {
    const header = decodeJson(parts[0]);
    const payload = decodeJson(parts[1]);
    if (header.alg !== 'RS256' || !header.kid) return null;

    let keys = await loadCerts(cfg.team);
    if (!keys.has(header.kid)) keys = await loadCerts(cfg.team, true);
    const key = keys.get(header.kid);
    if (!key) return null;

    const ok = await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5', key, base64UrlToBytes(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`)
    );
    if (!ok) return null;

    const now = Math.floor(Date.now() / 1000);
    const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!auds.includes(cfg.aud)) return null;
    if (payload.iss !== `https://${cfg.team}`) return null;
    if (typeof payload.exp !== 'number' || payload.exp < now) return null;
    if (typeof payload.nbf === 'number' && payload.nbf > now + 60) return null;
    return payload;
  } catch (e) {
    console.error('Access JWT verification error:', e);
    return null;
  }
}

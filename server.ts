import crypto from 'node:crypto';
import path from 'node:path';
import express, { type Request, type Response, type NextFunction } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { z } from 'zod';

const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX = Math.max(10, Number(process.env.RATE_LIMIT_MAX) || 120);
const TOKEN_TTL_SECONDS = Math.max(60, Math.min(86_400, Number(process.env.TOKEN_TTL_SECONDS) || 900));
const UPSTREAM_TIMEOUT_MS = 15_000;

const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const STRIPPED_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'authorization',
  'x-client-key',
  'cookie',
  'content-length',
]);
const STRIPPED_RESPONSE_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'content-encoding',
  'content-length',
  'set-cookie',
]);

interface TokenPayload {
  sub: string;
  iat: number;
  exp: number;
  jti: string;
}

interface AuthenticatedRequest extends Request {
  client?: TokenPayload;
}

function getAllowedOrigins(): string[] {
  const raw = process.env.ALLOWED_ORIGINS?.trim() ?? '';
  if (!raw) return [];
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean);
}

function getAllowedProxyPrefixes(): string[] {
  const raw = process.env.ALLOWED_PROXY_PREFIXES?.trim() ?? '';
  if (!raw) return [];
  return raw
    .split(',')
    .map((item) => item.trim().replace(/^\/+/, '').replace(/\/+$/, ''))
    .filter(Boolean);
}

function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecode(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

function signToken(payload: TokenPayload, secret: string): string {
  const headerSegment = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payloadSegment = base64UrlEncode(JSON.stringify(payload));
  const data = `${headerSegment}.${payloadSegment}`;
  const signature = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  return `${data}.${signature}`;
}

function verifyToken(token: string, secret: string): TokenPayload | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [headerSegment, payloadSegment, signatureSegment] = parts;
  if (!headerSegment || !payloadSegment || !signatureSegment) return null;

  try {
    const header = JSON.parse(base64UrlDecode(headerSegment)) as { alg?: string; typ?: string };
    if (header.alg !== 'HS256' || header.typ !== 'JWT') return null;

    const data = `${headerSegment}.${payloadSegment}`;
    const expectedSig = crypto.createHmac('sha256', secret).update(data).digest('base64url');
    if (!safeEqualString(signatureSegment, expectedSig)) return null;

    const payload = JSON.parse(base64UrlDecode(payloadSegment)) as Partial<TokenPayload>;
    const now = Math.floor(Date.now() / 1000);
    if (
      typeof payload.sub !== 'string' ||
      !payload.sub ||
      typeof payload.iat !== 'number' ||
      typeof payload.exp !== 'number' ||
      typeof payload.jti !== 'string' ||
      payload.exp <= now
    ) {
      return null;
    }

    return payload as TokenPayload;
  } catch {
    return null;
  }
}

function getMissingAuthEnv(): string[] {
  const missing: string[] = [];
  if (!process.env.GATEWAY_API_SECRET?.trim()) missing.push('GATEWAY_API_SECRET');
  if (!process.env.ANDROID_CLIENT_KEY?.trim()) missing.push('ANDROID_CLIENT_KEY');
  return missing;
}

function getMissingBaasEnv(): string[] {
  const missing: string[] = [];
  if (!process.env.BAAS_BASE_URL?.trim()) missing.push('BAAS_BASE_URL');
  if (!process.env.BAAS_API_KEY?.trim()) missing.push('BAAS_API_KEY');
  return missing;
}

// In-memory sliding-window rate limiter per client IP
const rateBuckets = new Map<string, number[]>();

function rateLimiter(req: Request, res: Response, next: NextFunction): void {
  const key = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const windowStart = now - RATE_LIMIT_WINDOW_MS;
  const timestamps = (rateBuckets.get(key) ?? []).filter((ts) => ts > windowStart);

  if (timestamps.length >= RATE_LIMIT_MAX) {
    res.setHeader('Retry-After', String(Math.ceil(RATE_LIMIT_WINDOW_MS / 1000)));
    res.status(429).json({
      error: 'Too many requests',
      message: `Rate limit of ${RATE_LIMIT_MAX} requests per minute exceeded.`,
    });
    return;
  }

  timestamps.push(now);
  rateBuckets.set(key, timestamps);

  // Opportunistic cleanup so the map stays bounded in memory
  if (rateBuckets.size > 5_000) {
    for (const [ip, list] of rateBuckets) {
      if (list.every((ts) => ts <= windowStart)) {
        rateBuckets.delete(ip);
      }
    }
  }

  next();
}

const tokenRequestSchema = z.object({
  deviceId: z
    .string()
    .trim()
    .min(8, 'deviceId must be at least 8 characters')
    .max(128, 'deviceId must be at most 128 characters')
    .regex(/^[a-zA-Z0-9._:-]+$/, 'deviceId contains unsupported characters'),
});

function requireBearerAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const secret = process.env.GATEWAY_API_SECRET?.trim();
  if (!secret) {
    res.status(503).json({
      error: 'Gateway authentication not configured',
      missingEnv: ['GATEWAY_API_SECRET'],
    });
    return;
  }

  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({
      error: 'Unauthorized',
      message: 'A valid Bearer token is required in the Authorization header.',
    });
    return;
  }

  const token = authHeader.slice('Bearer '.length).trim();
  const payload = verifyToken(token, secret);
  if (!payload) {
    res.status(401).json({
      error: 'Unauthorized',
      message: 'Token is invalid or expired.',
    });
    return;
  }

  req.client = payload;
  next();
}

function resolveUpstreamUrl(rawSubpath: string, rawQueryString: string): { url?: URL; error?: string } {
  const baseRaw = process.env.BAAS_BASE_URL?.trim();
  if (!baseRaw) {
    return { error: 'BAAS_BASE_URL is not configured.' };
  }

  let baseUrl: URL;
  try {
    baseUrl = new URL(baseRaw);
  } catch {
    return { error: 'BAAS_BASE_URL is not a valid URL.' };
  }

  if (baseUrl.protocol !== 'https:' && baseUrl.protocol !== 'http:') {
    return { error: 'BAAS_BASE_URL must use http or https.' };
  }

  // Ensure base path ends with a trailing slash for safe relative resolution
  if (!baseUrl.pathname.endsWith('/')) {
    baseUrl.pathname += '/';
  }

  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(rawSubpath);
  } catch {
    return { error: 'Invalid URL encoding in request path.' };
  }

  if (
    !decodedPath ||
    decodedPath.includes('\0') ||
    decodedPath.includes('\\') ||
    decodedPath.startsWith('//') ||
    /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(decodedPath)
  ) {
    return { error: 'Invalid proxy target path.' };
  }

  const normalizedRelative = decodedPath.replace(/^\/+/, '');
  const segments = normalizedRelative.split('/');
  if (!normalizedRelative || segments.some((seg) => seg === '..' || seg === '.')) {
    return { error: 'Path traversal or empty target path is not permitted.' };
  }

  const allowedPrefixes = getAllowedProxyPrefixes();
  if (allowedPrefixes.length > 0) {
    const allowed = allowedPrefixes.some(
      (prefix) => normalizedRelative === prefix || normalizedRelative.startsWith(`${prefix}/`),
    );
    if (!allowed) {
      return { error: 'Requested path is outside ALLOWED_PROXY_PREFIXES.' };
    }
  }

  const targetUrl = new URL(normalizedRelative, baseUrl);
  if (targetUrl.origin !== baseUrl.origin || !targetUrl.pathname.startsWith(baseUrl.pathname)) {
    return { error: 'Resolved upstream URL violates base origin boundary.' };
  }

  if (rawQueryString) {
    targetUrl.search = rawQueryString;
  }

  return { url: targetUrl };
}

const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');

app.use(
  helmet({
    crossOriginResourcePolicy: { policy: 'same-origin' },
  }),
);

const allowedOrigins = getAllowedOrigins();
app.use(
  cors({
    origin(origin, callback) {
      // Allow non-browser clients (Android native, curl) without an Origin header
      if (!origin) {
        callback(null, true);
        return;
      }
      if (allowedOrigins.includes(origin)) {
        callback(null, true);
        return;
      }
      callback(null, false);
    },
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'],
    allowedHeaders: ['Authorization', 'Content-Type', 'Accept', 'X-Client-Key'],
    maxAge: 600,
  }),
);

app.use(express.json({ limit: '1mb' }));
app.use(rateLimiter);

// Health endpoint
app.get('/health', (_req: Request, res: Response) => {
  res.json({
    service: 'silver-streamr-gateway',
    ok: true,
    version: '1.0.0',
  });
});

// Public gateway contract descriptor (never exposes secret values)
app.get('/api/v1/info', (_req: Request, res: Response) => {
  res.json({
    service: 'Silver-StreamR Gateway',
    version: '1.0.0',
    runtime: 'node-express',
    authentication: {
      tokenEndpoint: 'POST /api/v1/auth/token',
      clientKeyHeader: 'X-Client-Key',
      bearerHeader: 'Authorization: Bearer <token>',
      tokenTtlSeconds: TOKEN_TTL_SECONDS,
    },
    configured: {
      gatewayAuth: getMissingAuthEnv().length === 0,
      primaryBaas: getMissingBaasEnv().length === 0,
      proxyPrefixAllowlist: getAllowedProxyPrefixes().length > 0,
      corsAllowlist: allowedOrigins.length > 0,
    },
    endpoints: [
      { method: 'GET', path: '/health', auth: 'none', description: 'Service readiness probe.' },
      { method: 'GET', path: '/api/v1/info', auth: 'none', description: 'Gateway contract and readiness flags.' },
      {
        method: 'POST',
        path: '/api/v1/auth/token',
        auth: 'X-Client-Key',
        description: 'Issues a short-lived HS256 Bearer token for an authenticated Android device.',
      },
      {
        method: 'ALL',
        path: '/api/v1/proxy/{*path}',
        auth: 'Bearer token',
        description: 'Validates and forwards requests to the Primary BaaS with server-side credentials.',
      },
    ],
  });
});

// Issue short-lived signed Bearer token for Android Native client
app.post('/api/v1/auth/token', (req: Request, res: Response) => {
  const missingEnv = getMissingAuthEnv();
  if (missingEnv.length > 0) {
    res.status(503).json({
      error: 'Gateway authentication not configured',
      missingEnv,
    });
    return;
  }

  const providedKey = req.header('X-Client-Key')?.trim() ?? '';
  const expectedKey = process.env.ANDROID_CLIENT_KEY!.trim();
  if (!providedKey || !safeEqualString(providedKey, expectedKey)) {
    res.status(401).json({
      error: 'Unauthorized',
      message: 'Valid X-Client-Key header is required.',
    });
    return;
  }

  const parsed = tokenRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: 'Invalid request body',
      issues: parsed.error.issues.map((issue) => ({
        path: issue.path.join('.'),
        message: issue.message,
      })),
    });
    return;
  }

  const now = Math.floor(Date.now() / 1000);
  const payload: TokenPayload = {
    sub: parsed.data.deviceId,
    iat: now,
    exp: now + TOKEN_TTL_SECONDS,
    jti: crypto.randomUUID(),
  };

  const token = signToken(payload, process.env.GATEWAY_API_SECRET!.trim());
  res.json({
    token,
    tokenType: 'Bearer',
    expiresIn: TOKEN_TTL_SECONDS,
  });
});

// Authenticated, validated proxy to Primary BaaS
app.use('/api/v1/proxy', requireBearerAuth, async (req: AuthenticatedRequest, res: Response) => {
  const missingBaas = getMissingBaasEnv();
  if (missingBaas.length > 0) {
    res.status(503).json({
      error: 'Primary BaaS upstream not configured',
      missingEnv: missingBaas,
    });
    return;
  }

  if (!ALLOWED_METHODS.has(req.method.toUpperCase())) {
    res.status(405).json({ error: 'HTTP method not allowed' });
    return;
  }

  const queryIndex = req.originalUrl.indexOf('?');
  const rawQueryString = queryIndex >= 0 ? req.originalUrl.slice(queryIndex) : '';
  const { url: targetUrl, error } = resolveUpstreamUrl(req.path, rawQueryString);
  if (!targetUrl || error) {
    res.status(400).json({
      error: 'Invalid proxy request',
      message: error ?? 'Target path rejected.',
    });
    return;
  }

  const upstreamHeaders = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    const lowerKey = key.toLowerCase();
    if (STRIPPED_REQUEST_HEADERS.has(lowerKey) || value === undefined) continue;
    upstreamHeaders.set(lowerKey, Array.isArray(value) ? value.join(', ') : value);
  }

  const authHeaderName = process.env.BAAS_AUTH_HEADER?.trim() || 'Authorization';
  const authScheme = process.env.BAAS_AUTH_SCHEME?.trim() ?? 'Bearer';
  const apiKey = process.env.BAAS_API_KEY!.trim();
  upstreamHeaders.set(authHeaderName, authScheme ? `${authScheme} ${apiKey}` : apiKey);

  if (req.client?.sub) {
    upstreamHeaders.set('X-Gateway-Device-Id', req.client.sub);
  }

  const method = req.method.toUpperCase();
  const canHaveBody = method !== 'GET' && method !== 'HEAD';
  let body: string | undefined;
  if (canHaveBody && req.body !== undefined) {
    body = typeof req.body === 'string' ? req.body : JSON.stringify(req.body);
    if (!upstreamHeaders.has('content-type')) {
      upstreamHeaders.set('content-type', 'application/json');
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);

  try {
    const upstreamResponse = await fetch(targetUrl, {
      method,
      headers: upstreamHeaders,
      body,
      redirect: 'manual',
      signal: controller.signal,
    });

    res.status(upstreamResponse.status);
    upstreamResponse.headers.forEach((value, key) => {
      if (!STRIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) {
        res.setHeader(key, value);
      }
    });

    const buffer = Buffer.from(await upstreamResponse.arrayBuffer());
    res.send(buffer);
  } catch (err) {
    if (err instanceof Error && err.name === 'AbortError') {
      res.status(504).json({
        error: 'Gateway timeout',
        message: 'Primary BaaS did not respond within the timeout window.',
      });
      return;
    }

    res.status(502).json({
      error: 'Bad gateway',
      message: 'Failed to reach Primary BaaS upstream.',
    });
  } finally {
    clearTimeout(timer);
  }
});

// Static documentation portal
app.use(express.static(path.resolve(process.cwd(), 'public')));

// Clean 404 handler for unknown API routes
app.use('/api', (_req: Request, res: Response) => {
  res.status(404).json({ error: 'Not found' });
});

// Central error handler (prevents leaking stack traces or secrets)
app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  if ('type' in err && (err as { type?: string }).type === 'entity.parse.failed') {
    res.status(400).json({ error: 'Malformed JSON body' });
    return;
  }
  res.status(500).json({ error: 'Internal gateway error' });
});

app.listen(PORT, HOST, () => {
  console.log(`Silver-StreamR Gateway listening on http://${HOST}:${PORT}`);
});

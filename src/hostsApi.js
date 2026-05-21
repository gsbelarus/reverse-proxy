const crypto = require('crypto');

const { normalizeHost } = require('./config');
const {
  addHostEntry,
  readHostsFileRaw,
  removeHostEntry
} = require('./hostsConfig');

const API_PREFIX = '/api/hosts';
const MAX_REQUEST_BODY_BYTES = 256 * 1024;

const sendJson = (res, statusCode, payload) => {
  const body = JSON.stringify(payload);

  res.writeHead(statusCode, {
    'Cache-Control': 'no-store',
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
};

const readRequestBody = (req, limitBytes) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;

    req.on('data', (chunk) => {
      totalBytes += chunk.length;

      if (totalBytes > limitBytes) {
        reject(new Error('REQUEST_BODY_TOO_LARGE'));
        req.destroy();
        return;
      }

      chunks.push(chunk);
    });

    req.on('end', () => {
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', reject);
  });

const timingSafeEqualStrings = (left, right) => {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);

  if (leftBuffer.length !== rightBuffer.length) {
    return false;
  }

  return crypto.timingSafeEqual(leftBuffer, rightBuffer);
};

const extractBearerToken = (authorizationHeader) => {
  const value = String(authorizationHeader ?? '').trim();

  if (!value.toLowerCase().startsWith('bearer ')) {
    return '';
  }

  return value.slice(7).trim();
};

const extractApiKeyFromRequest = (req) => {
  const bearerToken = extractBearerToken(req.headers?.authorization);

  if (bearerToken) {
    return bearerToken;
  }

  return String(req.headers?.['x-api-key'] ?? '').trim();
};

const parseApiPath = (rawUrl = '/') => {
  try {
    const url = new URL(String(rawUrl ?? '/'), 'http://reverse-proxy.local');
    const pathname = url.pathname.endsWith('/') && url.pathname.length > 1
      ? url.pathname.slice(0, -1)
      : url.pathname;

    if (pathname === API_PREFIX) {
      return { kind: 'collection' };
    }

    if (pathname.startsWith(`${API_PREFIX}/`)) {
      const hostname = decodeURIComponent(pathname.slice(API_PREFIX.length + 1));

      if (!hostname || hostname.includes('/')) {
        return { kind: 'invalid' };
      }

      return { kind: 'entry', hostname };
    }

    return { kind: 'none' };
  } catch {
    return { kind: 'none' };
  }
};

const createHostsApiHandler = ({
  adminHost,
  apiKey,
  getFilePath,
  fsModule,
  logStore,
  onHostsChanged
}) => {
  const normalizedAdminHost = normalizeHost(adminHost);

  const appendLog = (event, details = {}) => {
    logStore?.append({
      timestamp: new Date().toISOString(),
      type: 'config',
      event,
      ...details
    });
  };

  const isAuthorized = (req) => {
    const token = extractApiKeyFromRequest(req);

    if (!token) {
      return false;
    }

    return timingSafeEqualStrings(token, apiKey);
  };

  const handleUnauthorized = (req, res) => {
    appendLog('hosts_api_denied', {
      host: req.headers?.host ?? '',
      method: req.method ?? '',
      path: req.url ?? '/',
      reason: 'unauthorized'
    });
    sendJson(res, 401, { error: 'Unauthorized' });
    return true;
  };

  return async (req, res) => {
    const requestHost = normalizeHost(req.headers?.host);

    if (!normalizedAdminHost || requestHost !== normalizedAdminHost) {
      return false;
    }

    const route = parseApiPath(req.url);

    if (route.kind === 'none' || route.kind === 'invalid') {
      return false;
    }

    if (!isAuthorized(req)) {
      return handleUnauthorized(req, res);
    }

    const filePath = typeof getFilePath === 'function' ? getFilePath() : '';

    if (!filePath) {
      sendJson(res, 500, { error: 'Hosts config path is not configured' });
      return true;
    }

    try {
      if (route.kind === 'collection' && req.method === 'GET') {
        const hosts = readHostsFileRaw({ filePath, fsModule });
        appendLog('hosts_api_read', { hostCount: Object.keys(hosts).length });
        sendJson(res, 200, hosts);
        return true;
      }

      if (route.kind === 'entry' && req.method === 'POST') {
        let rawBody;

        try {
          rawBody = await readRequestBody(req, MAX_REQUEST_BODY_BYTES);
        } catch (error) {
          if (error.message === 'REQUEST_BODY_TOO_LARGE') {
            sendJson(res, 413, { error: 'Request body is too large' });
            return true;
          }

          throw error;
        }

        let target;

        try {
          target = rawBody ? JSON.parse(rawBody) : null;
        } catch {
          sendJson(res, 400, { error: 'Request body must be valid JSON' });
          return true;
        }

        try {
          const result = addHostEntry({
            filePath,
            hostname: route.hostname,
            target,
            fsModule
          });

          appendLog('hosts_api_add', { hostname: result.hostname });
          if (typeof onHostsChanged === 'function') {
            onHostsChanged();
          }
          sendJson(res, 201, {
            hostname: result.hostname,
            target: result.target
          });
        } catch (error) {
          if (error.code === 'HOST_ENTRY_EXISTS') {
            sendJson(res, 409, { error: error.message });
            return true;
          }

          if (error.code === 'HOST_NAME_RESERVED') {
            sendJson(res, 400, { error: error.message });
            return true;
          }

          sendJson(res, 400, { error: error.message });
        }

        return true;
      }

      if (route.kind === 'entry' && req.method === 'DELETE') {
        try {
          const result = removeHostEntry({
            filePath,
            hostname: route.hostname,
            fsModule
          });

          appendLog('hosts_api_delete', { hostname: result.hostname });
          if (typeof onHostsChanged === 'function') {
            onHostsChanged();
          }
          sendJson(res, 200, { hostname: result.hostname, deleted: true });
        } catch (error) {
          if (error.code === 'HOST_ENTRY_NOT_FOUND') {
            sendJson(res, 404, { error: error.message });
            return true;
          }

          sendJson(res, 400, { error: error.message });
        }

        return true;
      }

      sendJson(res, 405, { error: 'Method Not Allowed' });
      return true;
    } catch (error) {
      appendLog('hosts_api_error', {
        method: req.method ?? '',
        path: req.url ?? '/',
        message: error.message
      });
      sendJson(res, 500, { error: error.message });
      return true;
    }
  };
};

module.exports = {
  API_PREFIX,
  createHostsApiHandler,
  extractApiKeyFromRequest,
  extractBearerToken,
  parseApiPath,
  timingSafeEqualStrings
};

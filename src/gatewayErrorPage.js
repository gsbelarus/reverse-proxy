'use strict';

const { readFileSync } = require('node:fs');
const { join } = require('node:path');

const template = readFileSync(join(__dirname, 'gatewayError.html'), 'utf8');
const copy = {
  ru: {
    502: ['Сайт временно недоступен', 'Не удалось получить ответ от сервера сайта. Попробуйте открыть страницу чуть позже.'],
    503: ['Сайт сейчас занят', 'Сейчас слишком много запросов. Подождите немного и попробуйте ещё раз.'],
    504: ['Сайт долго не отвечает', 'Сервер сайта не успел ответить. Подождите немного и попробуйте открыть страницу снова.'],
    retry: 'Попробовать снова', id: 'Номер запроса'
  },
  en: {
    502: ['Site temporarily unavailable', 'We couldn’t get a response from the site’s server. Please try again in a moment.'],
    503: ['The site is busy', 'The site is handling too many requests right now. Give it a moment and try again.'],
    504: ['The site took too long to respond', 'The site’s server didn’t respond in time. Wait a moment, then try opening this page again.'],
    retry: 'Try again', id: 'Request ID'
  }
};

function preferences(header = '') {
  return header.toLowerCase().split(',').map((item) => {
    const [value, ...params] = item.trim().split(/\s*;\s*/);
    const weight = params.find((p) => p.startsWith('q='));
    return { value, quality: weight === undefined ? 1 : Number(weight.slice(2)) };
  }).filter(({ quality }) => Number.isFinite(quality) && quality >= 0 && quality <= 1)
    .sort((a, b) => b.quality - a.quality);
}

function wantsDocument(req) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return false;
  const destination = req.headers['sec-fetch-dest'];
  if (destination && !['document', 'iframe', 'frame'].includes(destination)) return false;
  if (/^\/api(?:[/?]|$)/i.test(req.url)) return false;

  const media = preferences(req.headers.accept);
  const html = media.find(({ value }) => value === 'text/html')?.quality ?? 0;
  const json = ['application/json', 'application/*', '*/*']
    .map((type) => media.find(({ value }) => value === type)?.quality)
    .find((weight) => weight !== undefined) ?? 0;
  return html > 0 && html >= json;
}

function writeGatewayErrorPage(req, res, status, requestId) {
  if (status !== 502 && status !== 503 && status !== 504) return false;
  res.setHeader('Vary', 'Accept, Accept-Language, Sec-Fetch-Dest');
  if (!wantsDocument(req)) return false;

  const language = preferences(req.headers['accept-language'])
    .filter(({ quality }) => quality > 0)
    .map(({ value }) => value.split('-')[0])
    .find((lang) => lang === 'ru' || lang === 'en') ?? 'en';
  const strings = copy[language];
  const [title, description] = strings[status];
  // Every substitution is local copy, a known HTTP status, or the edge-generated UUID.
  const values = { language, status, title, description, retry: strings.retry, id: strings.id, requestId };
  const html = template.replace(/{{(\w+)}}/g, (_, key) => values[key]);
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Language': language,
    'Content-Length': Buffer.byteLength(html),
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Robots-Tag': 'noindex',
    'x-request-id': requestId
  });
  res.end(req.method === 'HEAD' ? undefined : html);
  return true;
}

module.exports = { writeGatewayErrorPage };

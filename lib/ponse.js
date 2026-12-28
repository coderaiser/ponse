import zlib from 'node:zlib';
import path from 'node:path';
import assert from 'node:assert';
import {promisify} from 'node:util';
import {unescape} from 'node:querystring';
import {lstat} from 'node:fs/promises';
import type from 'itype';
import {fileTypeFromFile} from 'file-type';
import {tryToCatch} from 'try-to-catch';
import files from 'files-io';
import debug from 'debug';
import ext from '../json/ext.json' with {
    type: 'json',
};

const replaceCharCodeToHexUpperCase = (char) => '%' + char
    .charCodeAt(0)
    .toString(16)
    .toUpperCase();

const isUndefined = (a) => typeof a === 'undefined';
const logError = debug('ponse:error');
const logData = debug('ponse:data');
const gzip = promisify(zlib.gzip);

const OK = 200;
const RANGE = 206;
const MOVED_PERMANENTLY = 301;
const FILE_NOT_FOUND = 404;

const KILOBYTE = 1024;

const {assign} = Object;

export const createStatic = (options) => getStatic.bind(null, options);

/* Функция высылает ответ серверу
 * @param data
 * @param params
 * @param notLog
 */
export async function send(data, params) {
    const p = params;
    const {
        name = '',
        cache,
        query,
        mime,
        response,
    } = params;
    
    checkParams(params);
    
    if (response.writableFinished)
        return;
    
    const isGzip = p.gzip && isGZIP(p.request) && data.length > KILOBYTE;
    
    const head = generateHeaders({
        name,
        cache,
        query,
        mime,
        gzip: isGzip,
    });
    
    fillHeader(head, response);
    
    logData(data);
    
    response.statusCode = p.status || OK;
    
    /* если браузер поддерживает gzip-сжатие - сжимаем данные*/
    if (!isGzip)
        return response.end(data);
    
    const [error, zipped] = await tryToCatch(gzip, data);
    
    if (!error)
        return response.send(zipped);
    
    response.statusCode = FILE_NOT_FOUND;
    response.end(error.message);
}

/**
 * Функция создаёт заголовки файлов
 * в зависимости от расширения файла
 * перед отправкой их клиенту
 * @param pParams
 *  name - имя файла
 * gzip - данные сжаты gzip'ом
 * query
 * https://developers.google.com/speed/docs/best-practices/caching?hl=ru#LeverageProxyCaching
 */
function generateHeaders(params) {
    let maxAge = 31_337 * 21;
    
    const p = params;
    const extension = path.extname(p.name);
    const type = p.mime || ext[extension] || 'text/plain';
    let encoding = '';
    
    if (!/img|image|audio|video/.test(type))
        encoding = '; charset=UTF-8';
    
    const header = {
        'Access-Control-Allow-Origin': '*',
        'Content-Type': type + encoding,
        'Vary': 'Accept-Encoding',
        'Accept-Ranges': 'bytes',
    };
    
    if (/download/.test(p.query))
        header['Content-Disposition'] = getContentDisposition(p.name);
    
    if (p.time)
        assign(header, {
            'Last-Modified': p.time,
        });
    
    if (p.range)
        assign(header, {
            'Content-Range':
                'bytes ' + p.range.start +
                '-' +
                p.range.end +
                '/' +
                p.range.sizeTotal,
            
            'Content-Length': p.range.size,
        });
    else if (p.length)
        assign(header, {
            'Content-Length': p.length,
        });
    
    const cmp = extension === '.appcache';
    
    if (!p.cache || cmp)
        maxAge = 0;
    
    header['Cache-Control'] = `max-age=${maxAge}`;
    
    if (p.gzip)
        header['Content-Encoding'] = 'gzip';
    
    return header;
}

const encodeRFC5987 = (a) => encodeURIComponent(a).replace(/['()*]/g, replaceCharCodeToHexUpperCase);

function getContentDisposition(name = '') {
    const filename = path.basename(String(name));
    
    if (!filename)
        return 'attachment';
    
    const fallback = filename.replace(/[^\x20-\x7e]|["\\]/g, '_');
    const encoded = encodeRFC5987(filename);
    
    return `attachment; filename="${fallback}"; filename*=UTF-8''${encoded}`;
}

export function setHeader(params) {
    const p = params;
    
    checkParams(params);
    
    const gzip = isGZIP(p.request) && p.gzip;
    const header = generateHeaders({
        name: p.name,
        time: p.time,
        range: p.range,
        length: p.length,
        cache: p.cache,
        mime: p.mime,
        gzip,
        query: getQuery(p.request),
    });
    
    fillHeader(header, p.response);
    p.response.statusCode = p.status || OK;
}

function fillHeader(header, response) {
    const isObject = type.object(header);
    const isSent = response.headersSent;
    
    if (!isSent && isObject)
        for (const name of Object.keys(header)) {
            response.setHeader(name, header[name]);
        }
}

/**
 * send file to client thru pipe
 * and gzip it if client support
 *
 */
export async function sendFile(params) {
    checkParams(params);
    
    const p = params;
    const [error, stat] = await tryToCatch(lstat, p.name);
    
    if (error)
        return await sendError(error, params);
    
    const isGzip = isGZIP(p.request) && p.gzip;
    const time = stat.mtime.toUTCString();
    const length = stat.size;
    const range = getRange(p.request, length);
    
    if (range)
        assign(p, {
            range,
            status: RANGE,
        });
    
    assign(p, {
        time,
    });
    
    if (!isGzip)
        p.length = length;
    
    const [ftError, ftype] = await tryToCatch(fileTypeFromFile, p.name);
    
    if (!ftError && ftype)
        p.mime = ftype.mime;
    
    setHeader(params);
    
    const options = {
        gzip: isGzip,
        range,
    };
    
    const [pipeError] = await tryToCatch(files.pipe, p.name, p.response, options);
    
    if (pipeError)
        await sendError(pipeError, params);
}

/**
 * send error response
 */
export async function sendError(error, params) {
    checkParams(params);
    
    params.status = FILE_NOT_FOUND;
    
    const data = error.message || String(error);
    
    logError(error.stack);
    
    fillHeader({
        'X-Content-Type-Options': 'nosniff',
    }, params.response);
    
    await send(data, {
        ...params,
        mime: 'text/plain',
    });
}

function checkParams(params) {
    const ERROR = 'could not be empty!';
    const p = params;
    
    assert(params, `params ${ERROR}`);
    assert(p.request, `p.request ${ERROR}`);
    assert(p.response, `p.response ${ERROR}`);
}

export function getQuery(req) {
    assert(req, 'req could not be empty!');
    
    const {url = req} = req;
    const index = url.lastIndexOf('?');
    
    if (index === -1)
        return '';
    
    return url.slice(index + 1);
}

const cutQuery = (url) => url.replace(/\?.*/, '');

export function getPathName(req) {
    assert(req, 'req could not be empty!');
    const url = req.url.replace('&nbsp;', '\xa0');
    
    const pathname = cutQuery(url);
    
    // supporting of Russian language in directory names
    return unescape(pathname);
}

function getRange(req, sizeTotal) {
    let range;
    let start;
    let end;
    let size;
    let parts;
    const rangeStr = req.headers.range;
    
    if (rangeStr) {
        parts = rangeStr
            .replace('bytes=', '')
            .split('-');
        [start] = parts;
        end = parts[1] || sizeTotal - 1;
        size = end - start + 1;
        
        range = {
            start: start - 0,
            end: end - 0,
            size,
            sizeTotal,
        };
    }
    
    return range;
}

export function isGZIP(req) {
    const enc = req.headers['accept-encoding'] || '';
    
    return /\bgzip\b/.test(enc);
}

/**
 * redirect to another URL
 */
export function redirect(url, response) {
    const header = {
        Location: url,
    };
    
    assert(url, 'url could not be empty!');
    assert(response, 'response could not be empty!');
    
    fillHeader(header, response);
    response.statusCode = MOVED_PERMANENTLY;
    response.end();
}

export async function getStatic(options, request, response) {
    const o = options;
    const {root} = options;
    const dir = path.normalize(root);
    const pathName = getPathName(request);
    const name = path.join(dir, pathName);
    const sep = dir.endsWith(path.sep) ? '' : path.sep;
    
    if (name !== dir && !name.startsWith(dir + sep))
        return await sendError(Error(`Path ${name} beyond root ${dir}!`), {
            request,
            response,
            name,
        });
    
    let cache;
    
    if (type.function(o.cache))
        cache = o.cache();
    else if (!isUndefined(o.cache))
        ({cache} = o);
    else
        cache = true;
    
    const gzip = true;
    
    await sendFile({
        name,
        cache,
        gzip,
        request,
        response,
    });
}

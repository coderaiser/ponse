import {test, stub} from 'supertape';
import {serveOnce} from 'serve-once';
import * as ponse from '../lib/ponse.js';

const isHeaderMatch = (name) => ([header]) => header === name;
const isContentDispositionMatch = ([header]) => header === 'Content-Disposition';
const __dirname = import.meta.dirname;
const {request} = serveOnce(ponse.createStatic);

const {
    getPathName,
    getQuery,
    send,
    setHeader,
} = ponse;

test('ponse: path traversal: sibling directory sharing root prefix', async (t) => {
    const options = {
        root: `${__dirname}/fixtures/root`,
    };
    
    const request = {
        url: '/../root-sibling/secret.txt',
        headers: {},
    };
    
    const response = {
        send: stub(),
        setHeader: stub(),
        end: stub(),
    };
    
    await ponse.getStatic(options, request, response);
    const expect = `Path ${__dirname}/fixtures/root-sibling/secret.txt beyond root ${__dirname}/fixtures/root!`;
    
    t.calledWith(response.end, [expect]);
    t.end();
});

test('ponse: path traversal: status', async (t) => {
    const {status} = await request.get('/../../../../../../etc/passwd', {
        options: {
            root: __dirname,
        },
    });
    
    t.equal(status, 404);
    t.end();
});

test('ponse: path traversal: message', async (t) => {
    const options = {
        root: __dirname,
    };
    
    const request = {
        url: '/../../../../../../../../etc/passwd',
    };
    
    const response = {
        send: stub(),
        setHeader: stub(),
        end: stub(),
    };
    
    await ponse.getStatic(options, request, response);
    const expect = `Path /etc/passwd beyond root ${__dirname}!`;
    
    t.calledWith(response.end, [expect]);
    t.end();
});

test('ponse: path traversal: status: ok', async (t) => {
    const {status} = await request.get('/ponse.js', {
        options: {
            root: __dirname,
        },
    });
    
    t.equal(status, 200);
    t.end();
});

test('ponse: path traversal: status: ok: changed root', async (t) => {
    const {status} = await request.get('/ponse.js', {
        options: {
            root: `${__dirname}/../lib`,
        },
    });
    
    t.equal(status, 200);
    t.end();
});

test('ponse: getPathName: res', (t) => {
    const url = '/hello?world=1';
    const name = getPathName({
        url,
    });
    
    t.equal(name, '/hello');
    t.end();
});

test('ponse: getPathName: nbsp', (t) => {
    const url = '/hello&nbsp;world?world=1';
    const name = getPathName({
        url,
    });
    
    t.equal(name, '/hello\xa0world');
    t.end();
});

test('ponse: getPathName: string', (t) => {
    const url = '/hello?world=1';
    const name = getPathName({
        url,
    });
    
    t.equal(name, '/hello');
    t.end();
});

test('ponse: getQuery', (t) => {
    const req = {
        url: 'hi?world',
    };
    
    const query = getQuery(req);
    
    t.equal(query, 'world');
    t.end();
});

test('ponse: getQuery: string', (t) => {
    const url = 'hi?world';
    const query = getQuery(url);
    
    t.equal(query, 'world');
    t.end();
});

test('ponse: getQuery: no query', (t) => {
    const req = {
        url: '/fs/download.txt',
    };
    
    const result = getQuery(req);
    
    t.equal(result, '');
    t.end();
});

test('ponse: getQuery: string: no query', (t) => {
    const result = getQuery('/fs/download.txt');
    
    t.equal(result, '');
    t.end();
});

test('ponse: send', (t) => {
    const request = {};
    const response = {
        writableFinished: true,
        end: stub(),
        setHeader: stub(),
    };
    
    send('hello', {
        response,
        request,
    });
    
    t.notCalled(response.end, 'should not call response.end');
    t.end();
});

const getContentType = async (file) => {
    const {headers} = await request.get(`/${file}`, {
        options: {
            root: `${__dirname}/../test/fixtures/mimetype/`,
        },
    });
    
    return headers.get('content-type');
};

test('ponse: get: content-type: jpeg without extension', async (t) => {
    const result = await getContentType('320px-Floppy_disk_2009_G1');
    const expected = 'image/jpeg';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: get: content-type: jpeg', async (t) => {
    const result = await getContentType('320px-Floppy_disk_2009_G1.jpg');
    const expected = 'image/jpeg';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: get: content-type: png', async (t) => {
    const result = await getContentType('294px-Railroad1860.png');
    const expected = 'image/png';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: get: content-type: png without extension', async (t) => {
    const result = await getContentType('294px-Railroad1860');
    const expected = 'image/png';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: get: content-type: text', async (t) => {
    const result = await getContentType('hello.txt');
    const expected = 'text/plain; charset=UTF-8';
    
    t.equal(result, expected);
    t.end();
});

const getContentDisposition = ({name, url}) => {
    const response = {
        setHeader: stub(),
    };
    
    const request = {
        url,
        headers: {},
    };
    
    setHeader({
        name,
        request,
        response,
    });
    
    const [args] = response.setHeader.args.filter(isContentDispositionMatch);
    
    return args?.[1];
};

test('ponse: setHeader: download: filename', (t) => {
    const result = getContentDisposition({
        name: '/config.ini',
        url: '/fs/config.ini?download',
    });
    
    const expected = `attachment; filename="config.ini"; filename*=UTF-8''config.ini`;
    
    t.equal(result, expected);
    t.end();
});

test('ponse: setHeader: download: filename: nested path', (t) => {
    const result = getContentDisposition({
        name: '/home/coderaiser/config.ini',
        url: '/fs/home/coderaiser/config.ini?download',
    });
    
    const expected = `attachment; filename="config.ini"; filename*=UTF-8''config.ini`;
    
    t.equal(result, expected);
    t.end();
});

test('ponse: setHeader: download: filename: non-ascii', (t) => {
    const result = getContentDisposition({
        name: '/файл.ini',
        url: '/fs/%D1%84%D0%B0%D0%B9%D0%BB.ini?download',
    });
    
    const expected = `attachment; filename="____.ini"; filename*=UTF-8''%D1%84%D0%B0%D0%B9%D0%BB.ini`;
    
    t.equal(result, expected);
    t.end();
});

test('ponse: setHeader: download: filename: quotes, space, hash, percent', (t) => {
    const result = getContentDisposition({
        name: '/my "file" #1 100%.ini',
        url: '/fs/my%20%22file%22%20%231%20100%25.ini?download',
    });
    
    const expected = `attachment; filename="my _file_ #1 100%.ini"; filename*=UTF-8''my%20%22file%22%20%231%20100%25.ini`;
    
    t.equal(result, expected);
    t.end();
});

test('ponse: setHeader: download: filename: rfc5987 special chars', (t) => {
    const result = getContentDisposition({
        name: `/it's (a).ini`,
        url: '/fs/it%27s%20(a).ini?download',
    });
    
    const expected = `attachment; filename="it's (a).ini"; filename*=UTF-8''it%27s%20%28a%29.ini`;
    
    t.equal(result, expected);
    t.end();
});

test('ponse: setHeader: download: no name: plain attachment', (t) => {
    const result = getContentDisposition({
        name: '',
        url: '/fs/?download',
    });
    
    t.equal(result, 'attachment');
    t.end();
});

test('ponse: setHeader: no download query: no content-disposition', (t) => {
    const result = getContentDisposition({
        name: '/config.ini',
        url: '/fs/config.ini?hash',
    });
    
    t.notOk(result);
    t.end();
});

test('ponse: setHeader: no query: file name contains "download": no content-disposition', (t) => {
    const result = getContentDisposition({
        name: '/download.txt',
        url: '/fs/download.txt',
    });
    
    t.notOk(result);
    t.end();
});

const createResponse = (overrides = {}) => ({
    setHeader: stub(),
    end: stub(),
    send: stub(),
    ...overrides,
});

const getHeader = (response, name) => {
    const [args] = response.setHeader.args.filter(isHeaderMatch(name));
    
    return args?.[1];
};

test('ponse: send: no gzip: end', async (t) => {
    const response = createResponse();
    
    await send('hello', {
        response,
        request: {
            headers: {},
        },
    });
    
    t.calledWith(response.end, ['hello']);
    t.end();
});

test('ponse: send: gzip', async (t) => {
    const response = createResponse();
    
    await send('a'.repeat(2000), {
        gzip: true,
        response,
        request: {
            headers: {
                'accept-encoding': 'gzip',
            },
        },
    });
    const result = getHeader(response, 'Content-Encoding');
    const expected = 'gzip';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: send: gzip: error', async (t) => {
    const response = createResponse();
    const data = {
        length: 2000,
    };
    
    await send(data, {
        gzip: true,
        response,
        request: {
            headers: {
                'accept-encoding': 'gzip',
            },
        },
    });
    
    t.equal(response.statusCode, 404);
    t.end();
});

test('ponse: send: status, no headers accept-encoding', async (t) => {
    const response = createResponse();
    
    await send('hello', {
        status: 201,
        response,
        request: {
            headers: {},
        },
    });
    
    t.equal(response.statusCode, 201);
    t.end();
});

test('ponse: send: headers already sent', async (t) => {
    const response = createResponse({
        headersSent: true,
    });
    
    await send('hello', {
        response,
        request: {
            headers: {},
        },
    });
    
    t.notCalled(response.setHeader);
    t.end();
});

test('ponse: setHeader: time, range, cache, mime', (t) => {
    const response = createResponse();
    
    setHeader({
        name: '/a.txt',
        time: 'Mon',
        cache: true,
        mime: 'image/png',
        range: {
            start: 1,
            end: 5,
            size: 5,
            sizeTotal: 10,
        },
        request: {
            url: '/a.txt',
            headers: {},
        },
        response,
    });
    const result = getHeader(response, 'Content-Range');
    const expected = 'bytes 1-5/10';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: setHeader: length', (t) => {
    const response = createResponse();
    
    setHeader({
        name: '/a.txt',
        length: 7,
        request: {
            url: '/a.txt',
            headers: {},
        },
        response,
    });
    const result = getHeader(response, 'Content-Length');
    const expected = 7;
    
    t.equal(result, expected);
    t.end();
});

test('ponse: setHeader: appcache: no cache', (t) => {
    const response = createResponse();
    
    setHeader({
        name: '/a.appcache',
        cache: true,
        request: {
            url: '/a.appcache',
            headers: {},
        },
        response,
    });
    const result = getHeader(response, 'Cache-Control');
    const expected = 'max-age=0';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: setHeader: gzip', (t) => {
    const response = createResponse();
    
    setHeader({
        name: '/a.txt',
        gzip: true,
        request: {
            url: '/a.txt',
            headers: {
                'accept-encoding': 'gzip',
            },
        },
        response,
    });
    const result = getHeader(response, 'Content-Encoding');
    const expected = 'gzip';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: isGZIP', (t) => {
    const result = ponse.isGZIP({
        headers: {
            'accept-encoding': 'deflate, gzip',
        },
    });
    
    t.ok(result);
    t.end();
});

test('ponse: isGZIP: no header', (t) => {
    const result = ponse.isGZIP({
        headers: {},
    });
    
    t.notOk(result);
    t.end();
});

test('ponse: redirect', (t) => {
    const response = createResponse();
    
    ponse.redirect('/hello', response);
    const result = getHeader(response, 'Location');
    const expected = '/hello';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: sendFile: not found', async (t) => {
    const {status} = await request.get('/not-found.txt', {
        options: {
            root: `${__dirname}/fixtures/mimetype`,
        },
    });
    
    t.equal(status, 404);
    t.end();
});

test('ponse: sendFile: range', async (t) => {
    const {status} = await request.get('/hello.txt', {
        options: {
            root: `${__dirname}/fixtures/mimetype`,
        },
        headers: {
            range: 'bytes=0-1',
        },
    });
    
    t.equal(status, 206);
    t.end();
});

test('ponse: sendFile: range: open end', async (t) => {
    const {status} = await request.get('/hello.txt', {
        options: {
            root: `${__dirname}/fixtures/mimetype`,
        },
        headers: {
            range: 'bytes=1-',
        },
    });
    
    t.equal(status, 206);
    t.end();
});

test('ponse: sendFile: gzip', async (t) => {
    const {headers} = await request.get('/hello.txt', {
        options: {
            root: `${__dirname}/fixtures/mimetype`,
        },
        headers: {
            'accept-encoding': 'gzip',
        },
    });
    
    const result = headers.get('content-encoding');
    const expected = 'gzip';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: sendFile: pipe error', async (t) => {
    const response = createResponse();
    
    await ponse.sendFile({
        name: `${__dirname}/fixtures/mimetype/hello.txt`,
        request: {
            url: '/hello.txt',
            headers: {},
        },
        response,
    });
    
    t.equal(response.statusCode, 404);
    t.end();
});

test('ponse: getStatic: cache: function', async (t) => {
    const cache = stub().returns(false);
    
    await request.get('/hello.txt', {
        options: {
            root: `${__dirname}/fixtures/mimetype`,
            cache,
        },
    });
    
    t.calledWithNoArgs(cache);
    t.end();
});

test('ponse: getStatic: cache: value', async (t) => {
    const {headers} = await request.get('/hello.txt', {
        options: {
            root: `${__dirname}/fixtures/mimetype`,
            cache: false,
        },
    });
    
    const result = headers.get('cache-control');
    const expected = 'max-age=0';
    
    t.equal(result, expected);
    t.end();
});

test('ponse: sendError: error without message', async (t) => {
    const response = createResponse();
    
    await ponse.sendError('boom', {
        response,
        request: {
            headers: {},
        },
    });
    
    t.calledWith(response.end, ['boom']);
    t.end();
});

test('ponse: sendError: does not render requested name as html', async (t) => {
    const {headers} = await request.get('/%3Csvg%20onload=alert(1)%3E.html', {
        options: {
            root: __dirname,
        },
    });
    
    const result = [
        headers.get('content-type'),
        headers.get('x-content-type-options'),
    ];
    
    const expected = [
        'text/plain; charset=UTF-8',
        'nosniff',
    ];
    
    t.deepEqual(result, expected);
    t.end();
});

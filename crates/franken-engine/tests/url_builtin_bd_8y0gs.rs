//! bd-8y0gs: authenticated WHATWG URL and URLSearchParams pure-compute globals.
//!
//! These probes pin the exact `franken_node` compatibility-corpus floor slice
//! against Node 20.19.4 / Bun 1.3.14 while also preserving fail-closed lowering:
//! only unshadowed direct construction is intercepted, and engine-owned side
//! tables—not guest-writable tag properties—carry the URL brands and state.

use frankenengine_engine::HybridRouter;

fn eval_console(src: &str) -> String {
    let mut engine = HybridRouter::default();
    let outcome = engine
        .eval(src)
        .unwrap_or_else(|error| panic!("eval failed for {src:?}: {error}"));
    outcome
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn eval_err(src: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(src) {
        Ok(outcome) => panic!("expected eval error for {src:?}, got {outcome:?}"),
        Err(error) => error.to_string(),
    }
}

#[test]
fn absolute_url_getters_normalize_like_node() {
    let src = r#"
        const u = new URL('http://example.com:8080/path/to/page');
        console.log(u.protocol, u.hostname, u.port, u.pathname);
        console.log(new URL('HTTP://EXAMPLE.COM').href);
        console.log(new URL('http://Example.Com/Mixed/Case').href);
        const a = new URL('http://example.com:80/x');
        const b = new URL('https://example.com:443/x');
        console.log(JSON.stringify(a.port), a.host);
        console.log(JSON.stringify(b.port), b.host);
        const c = new URL('https://example.com:8443/x');
        console.log(c.port, c.host, c.hostname);
        const idna = new URL('http://münchen.de/straße');
        console.log(idna.hostname, idna.pathname);
    "#;
    assert_eq!(
        eval_console(src),
        "http: example.com 8080 /path/to/page\nhttp://example.com/\nhttp://example.com/Mixed/Case\n\"\" example.com\n\"\" example.com\n8443 example.com:8443 example.com\nxn--mnchen-3ya.de /stra%C3%9Fe"
    );
}

#[test]
fn url_credentials_origin_search_hash_and_path_encoding_match_node() {
    let src = r#"
        console.log(new URL('https://user:pw@sub.example.com:8443/p?q=1#h').origin);
        console.log(new URL('http://example.com/a/b').origin);
        const u = new URL('https://alice:s3cret@example.com/');
        console.log(u.username, u.password);
        console.log(u.href);
        const q = new URL('http://example.com/p?a=1&b=2#sec-2');
        console.log(q.search, q.hash);
        const empty = new URL('http://example.com/p');
        console.log(JSON.stringify(empty.search), JSON.stringify(empty.hash));
        console.log(new URL('http://example.com/a b/c d').pathname);
        console.log(new URL('http://example.com/café').pathname);
    "#;
    assert_eq!(
        eval_console(src),
        "https://sub.example.com:8443\nhttp://example.com\nalice s3cret\nhttps://alice:s3cret@example.com/\n?a=1&b=2 #sec-2\n\"\" \"\"\n/a%20b/c%20d\n/caf%C3%A9"
    );
}

#[test]
fn url_base_resolution_clamps_roots_and_setters_refresh_href() {
    let src = r#"
        console.log(new URL('/one/two', 'http://example.com/a/b?q#f').href);
        console.log(new URL('three', 'http://example.com/a/b').href);
        console.log(new URL('?x=1', 'http://example.com/a/b').href);
        console.log(new URL('../x', 'http://example.com/a/b/c').pathname);
        console.log(new URL('../../y', 'http://example.com/a/b/c').pathname);
        console.log(new URL('../../../../z', 'http://example.com/a/b/c').pathname);
        const u = new URL('http://example.com/a');
        u.pathname = '/b c';
        u.hash = 'frag';
        console.log(u.href);
        u.hash = '';
        console.log(u.href);
    "#;
    assert_eq!(
        eval_console(src),
        "http://example.com/one/two\nhttp://example.com/a/three\nhttp://example.com/a/b?x=1\n/a/x\n/y\n/z\nhttp://example.com/b%20c#frag\nhttp://example.com/b%20c"
    );
}

#[test]
fn empty_delimiters_and_single_prefix_setter_rules_match_node() {
    let src = r#"
        const query = new URL('http://example.com/?');
        const hash = new URL('http://example.com/#');
        console.log(JSON.stringify(query.search), query.href);
        console.log(JSON.stringify(hash.hash), hash.href);
        const u = new URL('http://example.com/');
        u.hash = '##x';
        console.log(u.hash, u.href);
    "#;
    assert_eq!(
        eval_console(src),
        "\"\" http://example.com/?\n\"\" http://example.com/#\n##x http://example.com/##x"
    );
}

#[test]
fn linked_search_params_reads_and_mutations_preserve_order() {
    let src = r#"
        const u = new URL('http://example.com/?a=1&b=two&a=3');
        console.log(u.searchParams.get('a'), u.searchParams.get('b'));
        console.log(u.searchParams.has('a'), u.searchParams.has('zz'), u.searchParams.get('zz') === null);
        const p = new URL('http://example.com/?t=1&t=2&t=3').searchParams;
        console.log(p.getAll('t').join(','), p.getAll('none').length);
        u.searchParams.append('a', '4');
        u.searchParams.set('b', 'changed');
        console.log(u.search, u.href);
    "#;
    assert_eq!(
        eval_console(src),
        "1 two\ntrue false true\n1,2,3 0\n?a=1&b=changed&a=3&a=4 http://example.com/?a=1&b=changed&a=3&a=4"
    );
}

#[test]
fn standalone_search_params_mutations_match_node() {
    let src = r#"
        const a = new URLSearchParams('a=1');
        a.append('a', '2');
        a.append('b', '3');
        console.log(a.toString());
        const s = new URLSearchParams('c=3&a=1&b=2&a=0');
        s.sort();
        console.log(s.toString());
        const d = new URLSearchParams('a=1&b=2&a=3');
        d.delete('a');
        console.log(d.toString(), d.has('a'), d.has('b'));
        const p = new URLSearchParams('a=1&b=3&a=2');
        p.set('a', '9');
        console.log(p.toString());
        p.set('c', 'new');
        console.log(p.toString());
    "#;
    assert_eq!(
        eval_console(src),
        "a=1&a=2&b=3\na=1&a=0&b=2&c=3\nb=2 false true\na=9&b=3\na=9&b=3&c=new"
    );
}

#[test]
fn search_params_form_encoding_matches_node() {
    let src = r#"
        const p = new URLSearchParams('a=b+c&d=%2B&e=x%20y');
        console.log(p.get('a'), p.get('d'), p.get('e'));
        const q = new URLSearchParams();
        q.append('q', 'a b&c=d');
        q.append('u', '中');
        console.log(q.toString());
    "#;
    assert_eq!(eval_console(src), "b c + x y\nq=a+b%26c%3Dd&u=%E4%B8%AD");
}

#[test]
fn search_params_strip_one_leading_question_mark() {
    let src = r#"
        const p = new URLSearchParams('?a=1');
        console.log(p.get('a'), p.get('?a') === null, p.toString());
    "#;
    assert_eq!(eval_console(src), "1 true a=1");
}

/// A record's own enumerable string keys name the pairs, and an iterable
/// (array, Map, generator, iterator) yields `[name, value]` iterables of
/// exactly two items; names and values go through ToString. Only strings and
/// URLSearchParams were accepted, so `new URLSearchParams({ q: 'x' })` threw.
/// Expected values are Node v22.2.0's.
#[test]
fn search_params_accept_records_and_iterables_of_pairs() {
    let src = r#"
        const out = [];
        out.push(String(new URLSearchParams({ x: '1 2', y: 3, z: null, u: undefined, b: true })));
        out.push(String(new URLSearchParams([['a', '1'], ['b', 2], ['a', 'x y']])));
        out.push(String(new URLSearchParams(new Map([['m', 'n'], ['k', 7]]))));
        out.push(String(new URLSearchParams(Object.entries({ p: 'q', r: 's' }))));
        function* gen() { yield ['g', 1]; yield new Set(['h', 2]); }
        out.push(String(new URLSearchParams(gen())));
        const proto = { inherited: 1 };
        const rec = Object.create(proto);
        rec.own = 'yes';
        Object.defineProperty(rec, 'hidden', { value: 1, enumerable: false });
        out.push(String(new URLSearchParams(rec)));
        out.push(String(new URLSearchParams({ get g() { return 'getter'; }, o: { toString() { return 'obj'; } } })));
        out.push(String(new URLSearchParams(new URLSearchParams('c=d&c=e'))));
        const sp = new URLSearchParams({ a: '1' });
        sp.append('b', '2');
        out.push(sp.get('a') + sp.toString());
        console.log(out.join(' | '));
    "#;
    assert_eq!(
        eval_console(src),
        "x=1+2&y=3&z=null&u=undefined&b=true | a=1&b=2&a=x+y | m=n&k=7 | p=q&r=s | g=1&h=2 | own=yes | g=getter&o=obj | c=d&c=e | 1a=1&b=2"
    );
}

/// A pair that is not an iterable of exactly two items is a TypeError, and
/// the initializer's iterator is closed first.
#[test]
fn search_params_reject_malformed_pairs_and_close_the_iterator() {
    let src = r#"
        const out = [];
        for (const bad of [[['a']], [['a', 'b', 'c']], ['ab'], [1]]) {
            try { new URLSearchParams(bad); out.push('no throw'); } catch (e) { out.push(e.constructor.name); }
        }
        let closed = 0;
        const it = { [Symbol.iterator]() { let i = 0; return {
            next() { i++; return i > 3 ? { done: true } : { value: i === 2 ? 5 : ['k' + i, i], done: false }; },
            return() { closed++; return {}; } }; } };
        try { new URLSearchParams(it); } catch (e) { out.push(e.constructor.name + ' closed=' + closed); }
        console.log(out.join(' | '));
    "#;
    assert_eq!(
        eval_console(src),
        "TypeError | TypeError | TypeError | TypeError | TypeError closed=1"
    );
}

#[test]
fn special_url_backslashes_and_invalid_url_errors_match_node() {
    let src = r#"
        const u = new URL('http://example.com\\foo\\bar');
        console.log(u.pathname);
        console.log(u.href);
        try {
          new URL('not a url');
          console.log('no-throw');
        } catch (e) {
          console.log(e instanceof TypeError, e.code);
        }
        try {
          new URL('/path/only');
          console.log('no-throw');
        } catch (e) {
          console.log(e instanceof TypeError);
        }
    "#;
    assert_eq!(
        eval_console(src),
        "/foo/bar\nhttp://example.com/foo/bar\ntrue ERR_INVALID_URL\ntrue"
    );
}

#[test]
fn constructor_lowering_is_shadow_aware_and_aliases_construct() {
    let src = r#"
        class URL { constructor(value) { this.value = value; } }
        class URLSearchParams { constructor(value) { this.value = value; } }
        console.log(new URL('local').value, new URLSearchParams('params').value);
    "#;
    assert_eq!(eval_console(src), "local params");

    // URL is a global constructor value (bd-9vouw.157): an alias constructs
    // through the same branded constructor as Node does. (It failed closed
    // while URL existed only as lowering's rewrite of `new URL(...)`.)
    assert_eq!(
        eval_console(
            "const Constructor = URL; const u = new Constructor('http://example.com'); console.log(u.href, u instanceof URL, Object.prototype.toString.call(u))"
        ),
        "http://example.com/ true [object URL]"
    );

    assert_eq!(
        eval_console(
            "const fake = { __type: 'URLSearchParams' }; console.log(typeof fake.get, typeof fake.append)"
        ),
        "undefined undefined"
    );
}

#[test]
fn legacy_url_helpers_match_node_corpus_fixtures_bd_4awsz() {
    let src = r#"
        const { fileURLToPath } = require('url');
        const url = require('node:url');
        console.log(fileURLToPath('file:///a/b.txt'));
        console.log(fileURLToPath('file:///dir/with%20space/f.txt'));

        console.log(url.format({ protocol: 'https', hostname: 'example.com', pathname: '/pth', search: 'x=1' }));
        console.log(url.format({ protocol: 'http:', hostname: 'h.test', pathname: '/a' }));
        console.log(url.format('https://example.com'));

        const parsed = url.parse('http://example.com:8080/p/a?x=1&y=2#frag');
        console.log(parsed.protocol, parsed.host, parsed.hostname, parsed.port);
        console.log(parsed.pathname, parsed.search, parsed.hash);
    "#;
    assert_eq!(
        eval_console(src),
        "/a/b.txt\n/dir/with space/f.txt\nhttps://example.com/pth?x=1\nhttp://h.test/a\nhttps://example.com/\nhttp: example.com:8080 example.com 8080\n/p/a ?x=1&y=2 #frag"
    );
}

#[test]
fn legacy_file_url_conversion_preserves_node_error_boundaries_bd_4awsz() {
    let src = r#"
        const { fileURLToPath } = require('node:url');
        const url = require('url');
        console.log(fileURLToPath(new URL('file:///tmp/ok%20name')));
        console.log(url.format(new URL('https://example.com/a?b=1#c')));
        try { fileURLToPath('https://example.com/a'); } catch (e) { console.log(e.code); }
        try { fileURLToPath('file://example.com/a'); } catch (e) { console.log(e.code); }
        try { fileURLToPath('file:///a%2Fb'); } catch (e) { console.log(e.code); }
    "#;
    assert_eq!(
        eval_console(src),
        "/tmp/ok name\nhttps://example.com/a?b=1#c\nERR_INVALID_URL_SCHEME\nERR_INVALID_FILE_URL_HOST\nERR_INVALID_FILE_URL_PATH"
    );
}

#[test]
fn legacy_url_helper_aliases_remain_usage_gated_bd_4awsz() {
    for src in [
        "const url = require('url'); console.log('unused')",
        "const url = require('url'); console.log(url.notThere('a', 'b'))",
        "const url = require('url'); console.log(url['parse']('http://example.com'))",
        "const url = require('url'); url.parse = () => ({}); console.log(url.parse('x'))",
    ] {
        let error = eval_err(src);
        assert!(
            error.contains("module_load")
                || error.contains("module import")
                || error.contains("module resolution")
                || error.contains("ambient authority violation"),
            "unsupported URL facade possession must retain ambient module denial: {error}"
        );
    }
}

/// The old url functions follow Node (bd-9vouw.538): the expected lines are
/// Node v26.15.1's. `url.parse(req.url, true)` is how a Node server reads a
/// request; it used to throw because the text went to the WHATWG parser.
#[test]
fn old_url_functions_follow_node_bd_9vouw_538() {
    let src = r#"
        const url = require('url');
        const request = url.parse('/items/7?tag=a&tag=b&q=x%20y', true);
        console.log(request.pathname, request.query.q, request.query.tag.length, request.query.tag[1], request.search, request.host, request.slashes);
        console.log(JSON.stringify(url.parse('http://u:p%40@Example.com:8080/a b?x=1#h')));
        console.log(url.parse('//h.com/p').pathname, url.parse('//h.com/p', false, true).host, url.parse('').pathname);
        console.log(url.resolve('/one/two/three', 'four'), url.resolve('http://e.com/a/b', '../c?d'), url.resolve('http://e.com/one', '//h.com/two'));
        console.log(url.resolveObject('http://e.com/a', 'b').href, url.resolveObject('', 'b'));
        console.log(url.format({ protocol: 'http', hostname: '::1', port: 80, pathname: 'a?b', query: { x: [1, 2], y: 'z' } }), url.format({ search: 'a#b', hash: 'h' }));
        const whatwg = new URL('https://u:p@xn--maana-pta.com/x?y#z');
        console.log(url.format(whatwg), url.format(whatwg, { auth: false, fragment: false, search: false, unicode: true }));
        const code = (f) => { try { return f(); } catch (e) { return e.name + ' ' + e.code; } };
        console.log(code(() => url.parse(1)), code(() => url.parse('http://a:b/')), code(() => url.parse('http://%zz@h/')), code(() => url.format(5)), code(() => url.resolve(null, 'a')));
    "#;
    let expected = [
        "/items/7 x y 2 b ?tag=a&tag=b&q=x%20y null null",
        r##"{"protocol":"http:","slashes":true,"auth":"u:p@","host":"example.com:8080","port":"8080","hostname":"example.com","hash":"#h","search":"?x=1","query":"x=1","pathname":"/a%20b","path":"/a%20b?x=1","href":"http://u:p%40@example.com:8080/a%20b?x=1#h"}"##,
        "//h.com/p h.com null",
        "/one/two/four http://e.com/c?d http://h.com/two",
        "http://e.com/b b",
        "http://[::1]:80/a%3Fb?x=1&x=2&y=z ?a%23b#h",
        "https://u:p@xn--maana-pta.com/x?y#z https://mañana.com/x",
        "TypeError ERR_INVALID_ARG_TYPE TypeError ERR_INVALID_ARG_VALUE URIError undefined TypeError ERR_INVALID_ARG_TYPE TypeError ERR_INVALID_ARG_TYPE",
    ];
    assert_eq!(eval_console(src), expected.join("\n"));
}

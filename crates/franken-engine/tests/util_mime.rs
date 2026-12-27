//! MIME records through the real parser/lowerer/interpreter, not a host preload.
//! Host differential results do not establish that these native tests pass.
#![forbid(unsafe_code)]
use frankenengine_engine::HybridRouter;

fn run(source: &str) -> Vec<String> {
    HybridRouter::default()
        .eval(source)
        .expect("native MIME execution")
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect()
}

#[test]
fn mime_constructor_and_live_parameter_iterators_keep_complete_content_type() {
    let lines = run(r#"
const {MIMEType,MIMEParams}=require('node:util');
const mime=new MIMEType('Application/Vnd.test+JSON; Charset=UTF-8; charset=ignored');
console.log(mime.essence,mime.params.get('charset'),mime.params instanceof MIMEParams);
const cursor=mime.params.entries();console.log(JSON.stringify(cursor.next().value));
mime.params.set('profile','urn:example;a="b"');
console.log(JSON.stringify(cursor.next().value));
console.log(mime.toString());
console.log('MIME_COMPLETE',cursor.next().done);
"#);
    assert_eq!(
        lines,
        [
            "application/vnd.test+json UTF-8 true",
            r#"["charset","UTF-8"]"#,
            r#"["profile","urn:example;a=\"b\""]"#,
            r#"application/vnd.test+json;charset=UTF-8;profile="urn:example;a=\"b\"""#,
            "MIME_COMPLETE true",
        ]
    );
}

#[test]
fn large_header_uses_metered_native_records_without_public_hook_dispatch() {
    let lines = run(r#"
function __franken_mime_parse(){throw Error('guest parse');}
function __franken_mime_parameter_error(){throw Error('guest validation');}
function __franken_mime_parameters_string(){throw Error('guest format');}
const {MIMEType,MIMEParams}=require('node:util');
const value='x'.repeat(8192)+'; beta';
const mime=new MIMEType('Text/Plain; q="'+value+'";Q=ignored;n=next');
const p=mime.params;
const keys=p.keys();
console.log(p instanceof MIMEParams,keys.next().value,p.get('q')===value);
p.delete('n');
p.set('z','a"b\\c');
console.log(keys.next().value,keys.next().done);
const text=String(mime);
console.log(text==='text/plain;q="'+value+'";z="a\\"b\\\\c"');
console.log(new MIMEType(text).params.get('z')==='a"b\\c');
"#);
    assert_eq!(lines, ["true q true", "z true", "true", "true"]);
}

#[test]
fn exact_code_unit_recovery_preserves_parameters_after_invalid_text() {
    let lines = run(r#"
const {MIMEType}=require('util');
const m=new MIMEType('text/plain;bad="\ud800";good=café');
const p=m.params;
try { p.set('good','\udfff'); } catch(e) { console.log(e.code); }
console.log(String(m));
console.log(String(new MIMEType('x/y;one="v"😀lost=bad;two=ok')));
"#);
    assert_eq!(
        lines,
        [
            "ERR_INVALID_MIME_SYNTAX",
            "text/plain;good=\"café\"",
            "x/y;one=v;two=ok",
        ]
    );
}

#[test]
fn invalid_parameter_mutations_do_not_publish_header_injection_or_replace_state() {
    let lines = run(r#"
const {MIMEType}=require('util');const mime=new MIMEType('text/plain;charset=utf-8');
for(const value of ['bad\r\nInjected: yes','\0','\u0100']){
  try{mime.params.set('charset',value);console.log('UNEXPECTED');}
  catch(error){console.log(error.code,mime.toString());}
}
const retained=mime.params;mime.type='APPLICATION';mime.subtype='JSON';
console.log(retained===mime.params,JSON.stringify(mime));
console.log('MIME_VALIDATION_COMPLETE');
"#);
    assert_eq!(
        lines,
        [
            "ERR_INVALID_MIME_SYNTAX text/plain;charset=utf-8",
            "ERR_INVALID_MIME_SYNTAX text/plain;charset=utf-8",
            "ERR_INVALID_MIME_SYNTAX text/plain;charset=utf-8",
            r#"true "application/json;charset=utf-8""#,
            "MIME_VALIDATION_COMPLETE",
        ]
    );
}

#[test]
fn mime_aliases_and_shadowed_realm_globals_use_the_shared_private_installer() {
    let lines = run(r#"
const one=require('util');const two=require('node:util');
const WeakMap='guest',Map='guest',Array='guest',String='guest';
const mime=new one.MIMEType('x/y;__proto__=first;constructor=second');
console.log(one===two,one.MIMEType===two.MIMEType);
console.log(mime.params.get('__proto__'),mime.params.get('constructor'));
mime.params.toString=()=>{throw new Error('public replacement');};
console.log(mime.toString());console.log('MIME_IDENTITY_COMPLETE');
"#);
    assert_eq!(
        lines,
        [
            "true true",
            "first second",
            "x/y;__proto__=first;constructor=second",
            "MIME_IDENTITY_COMPLETE",
        ]
    );
}

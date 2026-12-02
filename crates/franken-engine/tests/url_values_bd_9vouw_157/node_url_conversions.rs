//! Native-only resource and provenance checks for node:url conversions.

use super::*;

#[test]
fn node_url_native_text_work_refusals_remain_fatal() {
    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.instruction_budget = 512;
        for (method, prefix) in [
            ("domainToASCII", ""),
            ("domainToUnicode", ""),
            ("pathToFileURL", "/"),
            ("fileURLToPath", "file:///"),
        ] {
            let source = |payload: &str| {
                format!(
                    "const u=require('url'); try {{u.{method}('{prefix}{payload}');}} \
                     catch(error) {{'caught';}}"
                )
            };
            native_result(&source("short"), config.clone(), None)
                .unwrap_or_else(|error| panic!("{method} short control: {error}"));
            let error = native_result(&source(&"a".repeat(65_536)), config.clone(), None)
                .expect_err("native work admission must terminate, not enter the guest catch");
            assert!(error.contains("BudgetExhausted"), "{method}: {error}");
        }

        config.instruction_budget = 1_000_000;
        config.max_string_size = 1024;
        let escaped_path = format!(
            "const u=require('url'); try {{u.pathToFileURL('/{}');}} \
             catch(error) {{'caught';}}",
            "\u{fffd}".repeat(200),
        );
        let http_path = format!(
            "const u=require('url'); try {{u.urlToHttpOptions({{\
             pathname:'{}',search:'{}',port:''}});}} catch(error) {{'caught';}}",
            "a".repeat(600),
            "b".repeat(600),
        );
        for source in [escaped_path, http_path] {
            let error = native_result(&source, config.clone(), None)
                .expect_err("encoded and concatenated output obey the native string bound");
            assert!(error.contains("StringLimitExceeded"), "{error}");
        }
    }
}

#[test]
fn node_url_retains_argument_getter_and_abrupt_completion_provenance() {
    let cases = [
        (
            "const u=require('url'); const secret='label-marker'; \
             const value=u.pathToFileURL(secret); value.href;",
            "/classified path",
            Value::str("file:///classified%20path"),
        ),
        (
            "const u=require('url'); const secret='label-marker'; u.domainToASCII(secret);",
            "invalid domain",
            Value::str(""),
        ),
        (
            "const u=require('url'); const secret='label-marker'; u.domainToUnicode(secret);",
            "xn--bcher-kva.example",
            Value::str("bücher.example"),
        ),
        (
            "const u=require('url'); const secret='label-marker'; u.fileURLToPath(secret);",
            "file:///classified%20path",
            Value::str("/classified path"),
        ),
        (
            "const u=require('url'); const secret='label-marker'; \
             u.urlToHttpOptions({hostname:'example.com',pathname:secret,search:'?q',port:''}).path;",
            "/classified",
            Value::str("/classified?q"),
        ),
        (
            "const u=require('url'); const secret='label-marker'; let result=''; \
             try {u.urlToHttpOptions({username:secret,password:''});} \
             catch(error) {result=error.name;} result;",
            "%FF",
            Value::str("URIError"),
        ),
        (
            "const u=require('url'); const secret='label-marker'; let result=''; \
             try {u.fileURLToPath('https://example.com/',{get windows(){return secret;}});} \
             catch(error) {result=error.code;} result;",
            "true",
            Value::str("ERR_INVALID_URL_SCHEME"),
        ),
        (
            "const u=require('url'); const secret='label-marker'; let result=''; \
             try {u.urlToHttpOptions({get hostname(){return secret;}, \
             get pathname(){throw 'public';}});} \
             catch(error) {result=error;} result;",
            "classified.example",
            Value::str("public"),
        ),
    ];
    for config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        let config = configure_native(config);
        for (source, input, expected) in &cases {
            let input_register = config.max_registers - 1;
            let mut module = lower_source(source);
            let pool_index = module
                .constant_pool
                .iter()
                .position(|text| text == "label-marker")
                .expect("one labelled input") as u32;
            let mut replacements = 0;
            for instruction in &mut module.instructions {
                if let Ir3Instruction::LoadStr {
                    dst,
                    pool_index: index,
                } = instruction
                    && *index == pool_index
                {
                    *instruction = Ir3Instruction::Move {
                        dst: *dst,
                        src: input_register,
                    };
                    replacements += 1;
                }
            }
            assert_eq!(replacements, 1);
            for label in [Label::Public, Label::Secret] {
                for stress in [None, Some(1), Some(7)] {
                    let mut core = InterpreterCore::new(config.clone(), "node-url-provenance");
                    core.seed_register(input_register, Value::str(*input))
                        .unwrap();
                    core.set_register_label(input_register, label.clone())
                        .unwrap();
                    core.set_gc_stress_interval(stress);
                    let execution = core.execute(&module).expect("node:url labelled conversion");
                    assert_eq!(&execution.value, expected, "{source}");
                    assert_eq!(execution.completion_label, label, "{source}");
                    assert_eq!(
                        core.estimated_memory_bytes(),
                        core.recompute_estimated_memory_bytes(),
                        "{source}: GC={stress:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn node_url_http_snapshots_and_output_survive_reentrant_allocation() {
    let source = r#"
const u=require('url');
function churn() { for(let i=0;i<100;i++) { ({value:i}); } }
const input={
    get hostname() { return {0:'[',toString(){churn();return '[::1]';}}; },
    get pathname() { churn(); return {toString(){churn();return '/resource';}}; },
    get port() { churn(); return {valueOf(){churn();return 80;}}; },
    get username() { churn(); return {toString(){churn();return 'us%65r';}}; },
    get password() { churn(); return {toString(){churn();return 'pass';}}; },
    get search() { churn(); return {toString(){churn();return '?q';}}; },
    get extra() { churn(); return {tag:'retained'}; },
    get protocol() { churn(); return 'http:'; },
    get hash() { churn(); return ''; },
    get href() { churn(); return 'http://[::1]/resource?q'; }
};
const out=u.urlToHttpOptions(input);
[out.hostname,out.path,out.auth,out.extra.tag,Object.getPrototypeOf(out)===null].join('|');
"#;
    assert_native_output(source, "::1|/resource?q|user:pass|retained|true");
}

//! bd-4a4yz regression: a class in EXPRESSION position must evaluate to a
//! constructor function, not fault with "expected function, got string".
//!
//! Root cause: the parser had no expression-position class arm, so it never
//! produced `Expression::ClassExpression`. `class {...}` fell through to a
//! string-yielding fallback, so `new (class{})()`, `let X = class{}; new X()`,
//! and even `typeof (class{})` all faulted at runtime. Fixed by adding
//! `parse_class_expression` (shares `parse_class_parts` with the declaration
//! form) and a dispatch arm in the primary-expression parser.

use frankenengine_engine::HybridRouter;

fn eval_ok(src: &str) -> String {
    let mut router = HybridRouter::default();
    match router.eval(src) {
        Ok(out) => out.value,
        Err(e) => panic!("expected Ok for {src:?}, got Err: {e:?}"),
    }
}

#[test]
fn class_definition_captures_a_private_name_before_publishing_the_declaration() {
    for (setup, expression, expected) in [
        (
            "class C { constructor(x=C){this.id=x} static f(){return new C()} }
             const read=()=>C, D=C; C=7;",
            "D.f().id===D && read()===7",
            "true",
        ),
        (
            "let f; class B{} class C extends (f=(()=>()=>C)(), B) {
               static here=C; static later=()=>C;
             } const D=C; C=null;",
            "f()===D && D.here===D && D.later()===D",
            "true",
        ),
        (
            "let C=1, f; const D=class C {[(f=()=>C,'test')](){return C}};",
            "f()===D && new D().test()===D && C===1",
            "true",
        ),
        (
            "const rows=[]; for (let i=0;i<3;i++) {
               class C { static f(){ return C; } }
               rows.push(C); C=null;
             }",
            "rows[0]!==rows[1] && rows[0].f()===rows[0] && rows[1].f()===rows[1]",
            "true",
        ),
        (
            "const rows=[]; for (let i=0;i<3;i++) {
               rows.push(class C { static f(){ return C; } });
             }",
            "rows[0]!==rows[1] && rows[0].f()===rows[0] && rows[1].f()===rows[1]",
            "true",
        ),
        (
            "let C=3; const D=class C {static f(){ let C=5; return ()=>++C; }};
             const f=D.f();",
            "f()*100+f()*10+C",
            "673",
        ),
    ] {
        let script = format!("{setup} {expression};");
        assert_eq!(eval_ok(&script), expected, "{script}");
        let local = format!("function local(){{{setup} return {expression};}} local();");
        assert_eq!(eval_ok(&local), expected, "{local}");
    }
}

#[test]
fn class_definition_keeps_tdz_and_immutable_assignment_failures_distinct() {
    for (script, expected) in [
        ("class C extends C {}", "ReferenceError"),
        ("class C extends (C=Object) {}", "ReferenceError"),
        ("class C {[C](){}}", "ReferenceError"),
        ("let X=1; const D=class X {[X](){}};", "ReferenceError"),
        (
            "function read(){return C} class C {static x=read()}",
            "ReferenceError",
        ),
        (
            "function read(){return C} class C {[read()](){}}",
            "ReferenceError",
        ),
        ("class C {static {C=1}}", "TypeError"),
        ("class C {m(){C=1}} new C().m();", "TypeError"),
        ("const D=class C {m(){C++}}; new D().m();", "TypeError"),
        (
            "class C {static f(){return ()=>()=>{C=1}}} C.f()()();",
            "TypeError",
        ),
    ] {
        let check =
            format!("let result='completed'; try {{{script}}} catch(e) {{result=e.name}} result;");
        assert_eq!(eval_ok(&check), expected, "{script}");
        let local = format!(
            "function local(){{try {{{script}}}catch(e){{return e.name}} return 'completed'}}local();"
        );
        assert_eq!(eval_ok(&local), expected, "{local}");
    }
    assert_eq!(
        eval_ok(
            "let f, result; try {f=()=>C; class C {static {throw 42}}}
                 catch(e){result=e} try {f()} catch(e){result+=' '+e.name} result;"
        ),
        "42 ReferenceError",
    );
}

#[test]
fn typeof_class_expression_is_function() {
    // The whole point: evaluating a class expression must yield a function.
    assert_eq!(eval_ok("typeof (class { constructor(){} })"), "function");
}

#[test]
fn anonymous_class_expression_bound_then_constructed() {
    assert_eq!(
        eval_ok("let X = class { constructor(){ this.x = 3; } }; let c = new X(); c.x;"),
        "3"
    );
}

#[test]
fn named_class_expression_bound_then_constructed() {
    assert_eq!(
        eval_ok("let X = class C { constructor(){ this.x = 7; } }; let c = new X(); c.x;"),
        "7"
    );
}

#[test]
fn named_class_expression_constructor_sees_private_self_binding_bd_01sk2() {
    assert_eq!(
        eval_ok(
            "let C = class Inner { constructor(){ this.self = Inner; } }; \
             let D = C; C = 0; new D().self === D;"
        ),
        "true"
    );
}

#[test]
fn named_class_expression_method_sees_same_private_self_binding_bd_01sk2() {
    assert_eq!(
        eval_ok(
            "let C = class Inner { self(){ return Inner; } }; \
             let D = C; C = 0; new D().self() === D;"
        ),
        "true"
    );
}

#[test]
fn nested_method_closure_preserves_private_class_self_binding_bd_01sk2() {
    assert_eq!(
        eval_ok(
            "let C = class Inner { self(){ return () => Inner; } }; \
             let D = C; C = 0; new D().self()() === D;"
        ),
        "true"
    );
}

#[test]
fn class_self_binding_shadows_same_named_outer_without_replacing_it_bd_01sk2() {
    assert_eq!(
        eval_ok(
            "let Inner = 7; \
             let C = class Inner { \
                 constructor(){ this.ctor = Inner; } \
                 method(){ return Inner; } \
             }; \
             let value = new C(); \
             value.ctor === C && value.method() === C && Inner === 7;"
        ),
        "true"
    );
}

#[test]
fn duplicate_named_class_expressions_keep_distinct_self_cells_bd_01sk2() {
    assert_eq!(
        eval_ok(
            "let A = class Inner { \
                 constructor(){ this.self = Inner; } \
                 method(){ return Inner; } \
             }; \
             let B = class Inner { \
                 constructor(){ this.self = Inner; } \
                 method(){ return Inner; } \
             }; \
             let a = new A(); let b = new B(); \
             a.self === A && a.method() === A && \
             b.self === B && b.method() === B;"
        ),
        "true"
    );
}

#[test]
fn method_parameters_and_locals_shadow_private_class_self_binding_bd_01sk2() {
    assert_eq!(
        eval_ok(
            "let C = class Inner { \
                 parameter(Inner){ return Inner; } \
                 local(){ let Inner = 9; return Inner; } \
                 self(){ return Inner; } \
             }; \
             let value = new C(); \
             value.parameter(8) === 8 && value.local() === 9 && value.self() === C;"
        ),
        "true"
    );
}

#[test]
fn nested_class_expression_shares_self_between_constructor_and_method_bd_01sk2() {
    assert_eq!(
        eval_ok(
            "function make(){ \
                 return class Inner { \
                     constructor(){ this.ctor = Inner; } \
                     method(){ return Inner; } \
                 }; \
             } \
             let C = make(); let value = new C(); \
             value.ctor === C && value.method() === C;"
        ),
        "true"
    );
}

#[test]
fn named_class_expression_self_name_does_not_leak_bd_01sk2() {
    assert_eq!(
        eval_ok("let C = class Inner {}; typeof Inner;"),
        "undefined"
    );
}

#[test]
fn anonymous_class_has_no_synthetic_anonymous_self_binding_bd_01sk2() {
    assert_eq!(
        eval_ok(
            "let C = class { constructor(){ \
                 try { anonymous; } catch (e) { this.kind = e.name; } \
             } }; new C().kind;"
        ),
        "ReferenceError"
    );
}

#[test]
fn inline_new_class_expression() {
    // The original bd-4a4yz repro shape.
    assert_eq!(
        eval_ok("let c = new (class { constructor(){ this.x = 5; } })(); c.x;"),
        "5"
    );
}

/// bd-4a4yz fixes class-EXPRESSION *value* production (the parser now emits
/// `Expression::ClassExpression`). Calling a prototype METHOD on an instance is
/// a separate concern tracked by bd-62un6 ("class method dispatch faults"). This
/// non-asserting probe scopes whether that gap is expression-specific or also
/// affects class declarations, so bd-62un6 can be triaged accurately. It does
/// not gate the bd-4a4yz fix.
#[test]
fn method_dispatch_scope_probe_bd62un6() {
    for (label, src) in [
        (
            "decl-method",
            "class C { m(){ return 1; } } let c = new C(); c.m();",
        ),
        (
            "expr-method",
            "let X = class { m(){ return 1; } }; let c = new X(); c.m();",
        ),
        (
            "decl-field-then-method",
            "class C { constructor(){ this.v = 4; } get2(){ return this.v + this.v; } } \
             let c = new C(); c.get2();",
        ),
        (
            "expr-field-then-method",
            "let X = class { constructor(){ this.v = 4; } get2(){ return this.v + this.v; } }; \
             let c = new X(); c.get2();",
        ),
    ] {
        let mut router = HybridRouter::default();
        match router.eval(src) {
            Ok(o) => eprintln!("[{label}] OK value={}", o.value),
            Err(e) => eprintln!("[{label}] ERR {e}"),
        }
    }
}

#[test]
fn class_declaration_still_works() {
    // Guard against the shared-helper refactor regressing the statement form.
    assert_eq!(
        eval_ok("class C { constructor(){ this.x = 9; } } let c = new C(); c.x;"),
        "9"
    );
    assert_eq!(eval_ok("class C { constructor(){} } typeof C;"), "function");
}

//! FormData through the canonical parser, lowering and interpreter lanes.
//! Host JavaScript semantic checks are separate from these native tests.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt, OrchestratorConfig,
};

fn run(source: &str, goal: ParseGoal, lane: LaneChoice) -> Vec<String> {
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
        force_lane: Some(lane),
        parse_goal: goal,
        ..OrchestratorConfig::default()
    });
    let package = ExtensionPackage {
        extension_id: "form-data".into(),
        source: source.into(),
        source_file: None,
        module_root: None,
        capabilities: [
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "module_load",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        version: "1.0.0".into(),
        metadata: BTreeMap::new(),
    };
    orchestrator
        .execute(&package)
        .expect("FormData completes without filesystem or network authority")
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect()
}

#[test]
fn fields_preserve_order_duplicates_and_usv_strings() {
    let source = r#"
const form=new FormData();
form.append('first',1);form.append('repeat','a');form.append('middle',null);
form.append('repeat','b');form.append('\ud800','\udfff');
console.log(JSON.stringify([...form]));
console.log(form.get('absent'),form.has('absent'),JSON.stringify(form.getAll('repeat')));
form.set('repeat','replacement');form.set('last',false);form.delete('middle');
console.log(JSON.stringify([...form]));
console.log(form.get('\ufffd'),form instanceof FormData,Object.prototype.toString.call(form));
console.log(FormData.length,FormData.prototype.append.length,
  FormData.prototype[Symbol.iterator]===FormData.prototype.entries);
console.log(Object.getOwnPropertyDescriptor(FormData.prototype,'append').enumerable);
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            [
                "[[\"first\",\"1\"],[\"repeat\",\"a\"],[\"middle\",\"null\"],[\"repeat\",\"b\"],[\"�\",\"�\"]]",
                "null false [\"a\",\"b\"]",
                "[[\"first\",\"1\"],[\"repeat\",\"replacement\"],[\"�\",\"�\"],[\"last\",\"false\"]]",
                "� true [object FormData]",
                "0 2 true",
                "true",
            ]
        );
    }
}

#[test]
fn file_values_keep_canonical_identity_metadata_and_immutable_bytes() {
    let source = r#"
const binary=require('node:buffer');
const file=new File(['data'],'original.txt',{type:'TEXT/PLAIN',lastModified:7});
const form=new FormData();
form.append('same',file);form.append('sameUndefined',file,undefined);
form.append('renamed',file,'renamed.txt');form.append('blob',new Blob(['x']));
Object.defineProperty(file,'name',{get(){throw Error('public name');}});
Object.defineProperty(file,'type',{get(){throw Error('public type');}});
form.append('protected',file);form.append('protectedRename',file,'safe.txt');
console.log(File===binary.File,form.get('same')===file,form.get('sameUndefined')===file,
  form.get('protected')===file);
const renamed=form.get('renamed');
console.log(renamed!==file,renamed instanceof File,renamed.name,renamed.type,renamed.lastModified);
const blob=form.get('blob');console.log(blob instanceof File,blob.name,blob.size);
console.log(form.get('protectedRename').name,form.get('protectedRename').type);
const superclass=Object.getPrototypeOf(File);
Object.setPrototypeOf(File,function(){throw Error('public superclass');});
try{form.append('isolated',new Blob(['safe']),'isolated.txt');}
finally{Object.setPrototypeOf(File,superclass);}
console.log(form.get('isolated').name,form.get('isolated').size);
(async function(){console.log(await renamed.text(),await blob.text());})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            [
                "true true true true",
                "true true renamed.txt text/plain 7",
                "true blob 1",
                "safe.txt text/plain",
                "isolated.txt 4",
                "data x",
            ]
        );
    }
}

#[test]
fn iterators_and_for_each_observe_live_mutations_and_keep_their_brands() {
    let source = r#"
const form=new FormData();form.append('a','1');form.append('b','2');
const entries=form.entries();console.log(JSON.stringify(entries.next().value));
form.delete('a');form.append('c','3');
console.log(JSON.stringify(entries.next().value),entries.next().done);
form.append('d','4');console.log(entries.next().done);
console.log(entries[Symbol.iterator]()===entries,Object.prototype.toString.call(entries));
let seen='';const receiver={ok:true};
form.forEach(function(value,name,parent){
  seen+=name+value+':'+(parent===form && this===receiver)+';';
  if(name==='b'){form.set('c','changed');form.append('e','5');}
},receiver);
console.log(seen);console.log(JSON.stringify([...form.keys()]),JSON.stringify([...form.values()]));
try{entries.next.call({});}catch(error){console.log(error.name);}
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            [
                "[\"a\",\"1\"]",
                "[\"c\",\"3\"] true",
                "false",
                "true [object FormData Iterator]",
                "b2:true;cchanged:true;d4:true;e5:true;",
                "[\"b\",\"c\",\"d\",\"e\"] [\"2\",\"changed\",\"4\",\"5\"]",
                "TypeError",
            ]
        );
    }
}

#[test]
fn argument_conversion_reentrancy_and_failures_do_not_publish_partial_entries() {
    let source = r#"
const form=new FormData();let trace='';
const name={toString(){trace+='name,';form.append('side','effect');return 'field';}};
const value={toString(){trace+='value,';return 'converted';}};
form.append(name,value);console.log(trace,JSON.stringify([...form]));
let failures='';
for(const call of [
  ()=>FormData(),()=>new FormData(null),()=>form.append('x'),()=>form.get(),
  ()=>form.append('x','text',undefined),()=>form.set('x','text','file.txt'),
  ()=>form.append(Symbol('name'),'x'),()=>form.append('x',Symbol('value')),
  ()=>FormData.prototype.get.call({},'x'),()=>form.forEach(null),
  ()=>FormData.prototype.append.call(Object.create(FormData.prototype),'x','y')
]){try{call();failures+='miss,';}catch(error){failures+=error.name+',';}}
console.log(failures);console.log(form.has('x'),form.getAll('side').length);
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            [
                "name,value, [[\"side\",\"effect\"],[\"field\",\"converted\"]]",
                "TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,",
                "false 1",
            ]
        );
    }
}

#[test]
fn internal_lists_and_weak_storage_ignore_later_public_prototype_replacements() {
    let source = r#"
const form=new FormData();form.append('a','one');
const blob=new Blob(['payload']);
const get=WeakMap.prototype.get,set=WeakMap.prototype.set;
const push=Array.prototype.push,splice=Array.prototype.splice;
const index=Object.getOwnPropertyDescriptor(Array.prototype,'0');
const iterator=Array.prototype[Symbol.iterator];
let result='';
try{
  WeakMap.prototype.get=WeakMap.prototype.set=function(){throw Error('public WeakMap');};
  Array.prototype.push=Array.prototype.splice=function(){throw Error('public Array');};
  Array.prototype[Symbol.iterator]=function(){throw Error('public iterator');};
  Object.defineProperty(Array.prototype,'0',{configurable:true,set(){throw Error('public index');}});
  form.append('a','two');form.append('file',blob,'upload.txt');form.set('a','three');
  const values=form.getAll('a');const cursor=form.entries();
  result=values.length+':'+values[0]+':'+cursor.next().value[0]+':'+form.get('file').name;
  form.delete('a');result+=':'+form.has('a');
}finally{
  WeakMap.prototype.get=get;WeakMap.prototype.set=set;
  Array.prototype.push=push;Array.prototype.splice=splice;Array.prototype[Symbol.iterator]=iterator;
  if(index===undefined)delete Array.prototype[0];else Object.defineProperty(Array.prototype,'0',index);
}
console.log(result);
const names=Object.getOwnPropertyNames(require('node:buffer'));
console.log(names.indexOf('__franken_form_data_intrinsics')===-1,
  names.indexOf('__franken_file_from_blob')===-1);
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            ["1:three:a:upload.txt:false", "true true"]
        );
    }
}

#[test]
fn lazy_initialization_uses_native_operations_before_public_primordials_are_restored() {
    let source = r#"
const saved={
  WeakMap, String, get:WeakMap.prototype.get, set:WeakMap.prototype.set,
  create:Object.create, define:Object.defineProperty, descriptor:Object.getOwnPropertyDescriptor,
  getPrototype:Object.getPrototypeOf, setPrototype:Object.setPrototypeOf,
  own:Object.prototype.hasOwnProperty, apply:Reflect.apply,
  wellFormed:String.prototype.toWellFormed, now:Date.now,
  iterator:Array.prototype[Symbol.iterator], slice:Blob.prototype.slice,
  type:Object.getOwnPropertyDescriptor(Blob.prototype,'type'),
  stream:Object.getOwnPropertyDescriptor(Blob.prototype,'stream'),
  atob:Object.getOwnPropertyDescriptor(globalThis,'atob'),
  btoa:Object.getOwnPropertyDescriptor(globalThis,'btoa')
};
const blob=new Blob(['early'],{type:'text/plain'});
function poisoned(){throw Error('public primitive was called');}
let result='';
try{
  WeakMap.prototype.get=WeakMap.prototype.set=poisoned;
  Object.prototype.hasOwnProperty=poisoned;Reflect.apply=poisoned;
  Object.create=Object.defineProperty=Object.getOwnPropertyDescriptor=poisoned;
  Object.getPrototypeOf=Object.setPrototypeOf=poisoned;
  String.prototype.toWellFormed=poisoned;Date.now=poisoned;
  Array.prototype[Symbol.iterator]=poisoned;Blob.prototype.slice=poisoned;
  saved.define(Blob.prototype,'type',{configurable:true,get:poisoned});
  saved.define(Blob.prototype,'stream',{configurable:true,get:poisoned});
  saved.define(globalThis,'atob',{configurable:true,get:poisoned});
  saved.define(globalThis,'btoa',{configurable:true,get:poisoned});
  globalThis.WeakMap=globalThis.String=poisoned;
  const form=new FormData();form.append('text',42);form.append('file',blob,'early.txt');
  result=form.get('text')+':'+form.get('file').name+':'+form.get('file').size;
}finally{
  globalThis.WeakMap=saved.WeakMap;globalThis.String=saved.String;
  WeakMap.prototype.get=saved.get;WeakMap.prototype.set=saved.set;
  Object.prototype.hasOwnProperty=saved.own;Reflect.apply=saved.apply;
  Object.create=saved.create;Object.defineProperty=saved.define;
  Object.getOwnPropertyDescriptor=saved.descriptor;
  Object.getPrototypeOf=saved.getPrototype;Object.setPrototypeOf=saved.setPrototype;
  String.prototype.toWellFormed=saved.wellFormed;Date.now=saved.now;
  Array.prototype[Symbol.iterator]=saved.iterator;Blob.prototype.slice=saved.slice;
  saved.define(Blob.prototype,'type',saved.type);
  if(saved.stream===undefined)delete Blob.prototype.stream;
  else saved.define(Blob.prototype,'stream',saved.stream);
  saved.define(globalThis,'atob',saved.atob);saved.define(globalThis,'btoa',saved.btoa);
}
console.log(result,File===require('node:buffer').File);
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            ["42:early.txt:5 true"]
        );
    }
}

//! Explicit resource management. The Node 22 extensions are registered
//! symbols. Later targets share two unregistered identities across every
//! consumer of the same symbol state.

use super::*;

const SYMBOLS: &str = "\0franken-engine/disposal-symbols";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Hint {
    Sync,
    Async,
}

impl InterpreterCore {
    /// Keep the thirteen serialized ES2020 identities and every historical
    /// dynamic ID intact. The ordinary private-symbol records and their
    /// traced holder travel together in execution seeds. No user-registry
    /// string can select a disposal identity on a modern target.
    pub(super) fn disposal_symbol(&mut self, hint: Hint) -> Result<SymbolId, InterpreterError> {
        if !self.config.node_builtins.has_explicit_resource_management() {
            return self.intern_global_symbol(JsString::from(match hint {
                Hint::Sync => "nodejs.dispose",
                Hint::Async => "nodejs.asyncDispose",
            }));
        }
        let holder = match self.builtin_prototypes.get(SYMBOLS) {
            Some(id) => *id,
            None => self.create_disposal_symbols()?,
        };
        let key = match hint {
            Hint::Sync => "dispose",
            Hint::Async => "asyncDispose",
        };
        match self
            .heap
            .get(holder.0 as usize)
            .and_then(|object| object.properties.get_value(key))
        {
            Some(Value::Symbol(id)) => Ok(id),
            _ => Err(InterpreterError::InternalError {
                details: "missing intrinsic disposal symbol".into(),
            }),
        }
    }

    fn create_disposal_symbols(&mut self) -> Result<ObjectId, InterpreterError> {
        let start = self.symbol_state.next_symbol_id;
        let old_len = self.heap.len();
        let old_bytes = self.estimated_memory_bytes;
        // All operations are private and non-reentrant. Publish the holder
        // only after both charged identities and both properties exist.
        let result = (|| {
            let sync = self.allocate_private_symbol(Some("Symbol.dispose".into()))?;
            let asynchronous = self.allocate_private_symbol(Some("Symbol.asyncDispose".into()))?;
            self.alloc_object_with_properties(&[
                ("dispose", Value::Symbol(sync)),
                ("asyncDispose", Value::Symbol(asynchronous)),
            ])
        })();
        match result {
            Ok(id) => {
                self.mutate_builtin_prototypes(|roots| {
                    roots.insert(SYMBOLS.to_string(), id);
                });
                Ok(id)
            }
            Err(error) => {
                self.rollback_heap_to_len(old_len);
                if self.symbol_state.next_symbol_id != start {
                    self.mutate_symbol_state(|state| {
                        for raw in start..state.next_symbol_id {
                            state.symbols.remove(&SymbolId(raw));
                        }
                        state.next_symbol_id = start;
                    });
                }
                self.estimated_memory_bytes = old_bytes;
                Err(error)
            }
        }
    }
}

//! What the engine's own readable streams take from the `stream` module.
//!
//! The answer to `http.get` and the request that a loopback server delivers are
//! native objects. Reading one with `for await`, or piping it into a stream that
//! is not native, runs the functions of `lowering_pipeline/stream_module.js`.
//! These use only the public methods of a stream, so both kinds of stream share
//! one implementation.

use super::*;

impl InterpreterCore {
    /// The request object of a loopback server. It only emits its chunks, and
    /// has neither `read` nor `pause`.
    fn is_loopback_message(&self, id: ObjectId) -> bool {
        self.heap.get(id.0 as usize).and_then(HeapObject::brand) == Some("HttpIncomingMessage")
    }

    /// Whether `Symbol.asyncIterator` of the object is the inherited one.
    pub(super) fn is_native_readable(&self, id: ObjectId) -> bool {
        self.readable_from_streams.contains_key(&id)
            || self.readable_terminal_states.contains_key(&id)
            || self.is_loopback_message(id)
    }

    /// Whether `pipe` needs the implementation that works with any two streams.
    /// The native one links two native streams, and reports receivers and
    /// destinations that are no streams at all.
    pub(super) fn pipes_with_stream_module(
        &self,
        source: &Value,
        args: RegRange,
    ) -> Result<bool, InterpreterError> {
        let (Value::Object(source), Some(Value::Object(destination))) =
            (source, self.builtin_arg(args, 0)?)
        else {
            return Ok(false);
        };
        Ok(self.is_loopback_message(*source)
            || (self.readable_from_streams.contains_key(source)
                && !self.writable_streams.contains_key(&destination)
                && !self.writable_terminal_states.contains_key(&destination)))
    }

    /// Call `require('stream')[class].prototype[key]` on `receiver`. Loading the
    /// module runs no program code and needs no grant.
    pub(super) fn call_stream_method(
        &mut self,
        module: &Ir3Module,
        class: &str,
        key: RuntimePropertyKey,
        receiver: Value,
        arguments: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        let observation = self.begin_property_observation([])?;
        let method = (|| {
            let mut value =
                self.source_builtin_module(module, NativeBuiltinModule::Stream, None)?;
            for key in [class.into(), "prototype".into(), key] {
                value = self.get_v(module, &value, &key)?;
            }
            Ok(value)
        })();
        let method = self.finish_property_read_observation(observation, method)?;
        self.invoke_inline_method_call(Some(module), method, receiver, arguments)
    }
}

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

    /// Whether the stream has closed. Its `close` listeners find it so already.
    pub(super) fn is_closed_readable(&self, stream: &Value) -> bool {
        let Value::Object(id) = stream else {
            return false;
        };
        self.readable_terminal_states.contains_key(id)
            || self
                .readable_from_streams
                .get(id)
                .is_some_and(|state| state.phase == ReadableFromPumpPhase::SettleToArray)
    }

    /// What a method of a closed stream does. Nothing comes out of such a stream
    /// or goes into it any more, but no call fails: a program that slows an
    /// answer down with `pause` calls `resume` from a timer, often too late
    /// (bd-dp5k9). Node still refuses `setEncoding` with an unknown name.
    /// `None` leaves the call to the method itself.
    #[inline]
    pub(super) fn closed_readable_answer(
        &mut self,
        method: BuiltinFunctionKind,
        receiver: Option<&Value>,
    ) -> Option<Value> {
        use BuiltinFunctionKind as Kind;
        if !matches!(
            method,
            Kind::StreamReadablePause
                | Kind::StreamReadableResume
                | Kind::StreamReadableIsPaused
                | Kind::StreamReadableRead
                | Kind::StreamReadablePush
                | Kind::StreamReadableUnshift
                | Kind::StreamReadableUnpipe
                | Kind::StreamReadableSetEncoding
                | Kind::StreamReadableDestroy
        ) {
            return None;
        }
        let stream = receiver.filter(|stream| self.is_closed_readable(stream))?;
        let &Value::Object(id) = stream else {
            return None;
        };
        let keeps_flow = self.config.node_builtins.major() >= 26;
        let paused = match self.readable_terminal_states.get_mut(&id) {
            Some(state) => &mut state.paused,
            None => &mut self.readable_from_streams.get_mut(&id)?.paused,
        };
        Some(match method {
            Kind::StreamReadablePause | Kind::StreamReadableResume => {
                // Node 26 leaves a destroyed stream as it is.
                if !keeps_flow {
                    *paused = method == Kind::StreamReadablePause;
                    let flowing = !*paused;
                    self.mirror_readable_bool(id, "readableFlowing", flowing);
                }
                stream.clone()
            }
            Kind::StreamReadableIsPaused => Value::Bool(*paused),
            Kind::StreamReadableRead => Value::Null,
            Kind::StreamReadablePush | Kind::StreamReadableUnshift => Value::Bool(false),
            _ => stream.clone(),
        })
    }

    /// Whether `pipe` needs the implementation that works with any two streams.
    /// The native one links two native streams, and reports receivers and
    /// destinations that are no streams at all.
    pub(super) fn pipes_with_stream_module(
        &self,
        source: &Value,
        args: RegRange,
    ) -> Result<bool, InterpreterError> {
        let closed = self.is_closed_readable(source);
        let (Value::Object(source), Some(Value::Object(destination))) =
            (source, self.builtin_arg(args, 0)?)
        else {
            return Ok(false);
        };
        Ok(closed
            || self.is_loopback_message(*source)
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

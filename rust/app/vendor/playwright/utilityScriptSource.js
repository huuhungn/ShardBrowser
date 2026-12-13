
var __commonJS = obj => {
  let required = false;
  let result;
  return function __require() {
    if (!required) {
      required = true;
      let fn;
      for (const name in obj) { fn = obj[name]; break; }
      const module = { exports: {} };
      fn(module.exports, module);
      result = module.exports;
    }
    return result;
  }
};
var __export = (target, all) => {for (var name in all) target[name] = all[name];};
var __toESM = mod => ({ ...mod, 'default': mod });
var __toCommonJS = mod => ({ ...mod, __esModule: true });


// packages/injected/src/utilityScript.ts
var utilityScript_exports = {};
__export(utilityScript_exports, {
  UtilityScript: () => UtilityScript
});
module.exports = __toCommonJS(utilityScript_exports);

// packages/isomorphic/utilityScriptSerializers.ts
function isRegExp(obj) {
  try {
    return obj instanceof RegExp || Object.prototype.toString.call(obj) === "[object RegExp]";
  } catch (error) {
    return false;
  }
}
function isDate(obj) {
  try {
    return obj instanceof Date || Object.prototype.toString.call(obj) === "[object Date]";
  } catch (error) {
    return false;
  }
}
function isURL(obj) {
  try {
    return obj instanceof URL || Object.prototype.toString.call(obj) === "[object URL]";
  } catch (error) {
    return false;
  }
}
function isError(obj) {
  var _a;
  try {
    return obj instanceof Error || obj && ((_a = Object.getPrototypeOf(obj)) == null ? void 0 : _a.name) === "Error";
  } catch (error) {
    return false;
  }
}
function isTypedArray(obj, constructor) {
  try {
    return obj instanceof constructor || Object.prototype.toString.call(obj) === `[object ${constructor.name}]`;
  } catch (error) {
    return false;
  }
}
function isArrayBuffer(obj) {
  try {
    return obj instanceof ArrayBuffer || Object.prototype.toString.call(obj) === "[object ArrayBuffer]";
  } catch (error) {
    return false;
  }
}
function isMap(obj) {
  try {
    return obj instanceof Map || Object.prototype.toString.call(obj) === "[object Map]";
  } catch (error) {
    return false;
  }
}
function isSet(obj) {
  try {
    return obj instanceof Set || Object.prototype.toString.call(obj) === "[object Set]";
  } catch (error) {
    return false;
  }
}
var typedArrayConstructors = {
  i8: Int8Array,
  ui8: Uint8Array,
  ui8c: Uint8ClampedArray,
  i16: Int16Array,
  ui16: Uint16Array,
  i32: Int32Array,
  ui32: Uint32Array,
  // TODO: add Float16Array once it's in baseline
  f32: Float32Array,
  f64: Float64Array,
  bi64: BigInt64Array,
  bui64: BigUint64Array
};
function typedArrayToBase64(array) {
  if ("toBase64" in array) return array.toBase64();
  const binary = Array.from(new Uint8Array(array.buffer, array.byteOffset, array.byteLength)).map((b) => String.fromCharCode(b)).join("");
  return btoa(binary);
}
function base64ToTypedArray(base64, TypedArrayConstructor) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new TypedArrayConstructor(bytes.buffer);
}
function parseEvaluationResultValue(value, handles = [], refs = [], functionRegistry) {
  if (Object.is(value, void 0)) return void 0;
  if (Array.isArray(value)) {
    const tag = value[0];
    if (tag === "a") {
      const result = [];
      refs[refs.length] = result;
      for (let i = 1; i < value.length; i++)
        result[i - 1] = parseEvaluationResultValue(value[i], handles, refs, functionRegistry);
      return result;
    }
    if (tag === "o") {
      const result = {};
      refs[refs.length] = result;
      for (let i = 1; i < value.length; i += 2) {
        const k = value[i];
        const v = parseEvaluationResultValue(value[i + 1], handles, refs, functionRegistry);
        if (k !== "__proto__") result[k] = v;
      }
      return result;
    }
    if (tag === "m") {
      const result = /* @__PURE__ */ new Map();
      refs[refs.length] = result;
      for (let i = 1; i < value.length; i += 2) {
        const k = parseEvaluationResultValue(value[i], handles, refs, functionRegistry);
        result.set(k, parseEvaluationResultValue(value[i + 1], handles, refs, functionRegistry));
      }
      return result;
    }
    if (tag === "s") {
      const result = /* @__PURE__ */ new Set();
      refs[refs.length] = result;
      for (let i = 1; i < value.length; i++)
        result.add(parseEvaluationResultValue(value[i], handles, refs, functionRegistry));
      return result;
    }
    return void 0;
  }
  if (typeof value === "object" && value) {
    if ("ref" in value) return refs[value.ref - 1];
    if ("v" in value) {
      if (value.v === "undefined") return void 0;
      if (value.v === "null") return null;
      if (value.v === "NaN") return NaN;
      if (value.v === "Infinity") return Infinity;
      if (value.v === "-Infinity") return -Infinity;
      if (value.v === "-0") return -0;
      return void 0;
    }
    if ("d" in value) {
      return new Date(value.d);
    }
    if ("u" in value) return new URL(value.u);
    if ("bi" in value) return BigInt(value.bi);
    if ("e" in value) {
      const error = new Error(value.e.m);
      error.name = value.e.n;
      error.stack = value.e.s;
      return error;
    }
    if ("r" in value) return new RegExp(value.r.p, value.r.f);
    if ("h" in value) return handles[value.h];
    if ("fn" in value) {
      if (!/^f[0-9a-f]{32}$/.test(value.fn)) return void 0;
      const calls = [];
      const callbacks = /* @__PURE__ */ new Map();
      let callResolver;
      let keepAlive;
      let claimed = false;
      let disposed = false;
      let lastSeq = 0;
      const dispatch = (command) => {
        if (command.type === "claim") {
          if (claimed) return false;
          claimed = true;
          if (keepAlive) {
            keepAlive.signal.removeEventListener("abort", keepAlive.listener);
            keepAlive = void 0;
          }
          return true;
        }
        if (command.type === "dispose") {
          disposed = true;
          const error = new Error("Function is no longer exposed");
          for (const callback of callbacks.values()) callback.reject(error);
          callbacks.clear();
          calls.length = 0;
          callResolver == null ? void 0 : callResolver(void 0);
          callResolver = void 0;
          return;
        }
        if (command.type === "resolve" || command.type === "reject") {
          const callback = callbacks.get(command.seq);
          if (!callback) return;
          callbacks.delete(command.seq);
          if (command.type === "reject") callback.reject(command.error);
          else callback.resolve(command.result);
          return;
        }
        if (command.type === "call") {
          if (callResolver) {
            const resolve = callResolver;
            callResolver = void 0;
            resolve(command.call);
          } else {
            calls.push(command.call);
          }
          return;
        }
        if (calls.length) return calls.shift();
        return new Promise((resolve) => callResolver = resolve);
      };
      const bridge = function callbackBridge(command) {
        return dispatch(command);
      };
      bridge[value.fn] = true;
      functionRegistry == null ? void 0 : functionRegistry(value.fn, bridge);
      if (value.init) {
        const signal = AbortSignal.timeout(5e3);
        const listener = () => bridge;
        signal.addEventListener("abort", listener, { once: true });
        keepAlive = { signal, listener };
      }
      return function(...args) {
        if (disposed) return Promise.reject(new Error("Function is no longer exposed"));
        const seq = ++lastSeq;
        const promise = new Promise((resolve, reject) => callbacks.set(seq, { resolve, reject }));
        const call = {
          seq,
          serializedArgs: args.map((arg) => serializeAsCallArgument(arg, (value2) => ({ fallThrough: value2 })))
        };
        bridge({ type: "call", call });
        return promise;
      };
    }
    if ("ta" in value) return base64ToTypedArray(value.ta.b, typedArrayConstructors[value.ta.k]);
    if ("ab" in value) return base64ToTypedArray(value.ab.b, Uint8Array).buffer;
  }
  return value;
}
function serializeAsCallArgument(value, handleSerializer, options = {}) {
  return serialize(value, handleSerializer, {
    visited: /* @__PURE__ */ new Map(),
    lastId: 0,
    extendedSerialization: options.extendedSerialization
  });
}
function serialize(value, handleSerializer, visitorInfo) {
  if (value && typeof value === "object") {
    if (typeof globalThis.Window === "function" && value instanceof globalThis.Window) return "ref: <Window>";
    if (typeof globalThis.Document === "function" && value instanceof globalThis.Document) return "ref: <Document>";
    if (typeof globalThis.Node === "function" && value instanceof globalThis.Node) return "ref: <Node>";
  }
  return innerSerialize(value, handleSerializer, visitorInfo);
}
function innerSerialize(value, handleSerializer, visitorInfo) {
  var _a;
  const result = handleSerializer(value);
  if ("fallThrough" in result) value = result.fallThrough;
  else return result;
  if (typeof value === "symbol") return { v: "undefined" };
  if (Object.is(value, void 0)) return { v: "undefined" };
  if (Object.is(value, null)) return { v: "null" };
  if (Object.is(value, NaN)) return { v: "NaN" };
  if (Object.is(value, Infinity)) return { v: "Infinity" };
  if (Object.is(value, -Infinity)) return { v: "-Infinity" };
  if (Object.is(value, -0)) return { v: "-0" };
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value;
  if (typeof value === "string") return value;
  if (typeof value === "bigint") return { bi: value.toString() };
  if (isError(value)) {
    let stack;
    if ((_a = value.stack) == null ? void 0 : _a.startsWith(value.name + ": " + value.message)) {
      stack = value.stack;
    } else {
      stack = `${value.name}: ${value.message}
${value.stack}`;
    }
    return { e: { n: value.name, m: value.message, s: stack } };
  }
  if (isDate(value)) return { d: value.toJSON() };
  if (isURL(value)) return { u: value.toJSON() };
  if (isRegExp(value)) return { r: { p: value.source, f: value.flags } };
  for (const [k, ctor] of Object.entries(typedArrayConstructors)) {
    if (isTypedArray(value, ctor)) return { ta: { b: typedArrayToBase64(value), k } };
  }
  if (isArrayBuffer(value)) return { ab: { b: typedArrayToBase64(new Uint8Array(value)) } };
  const id = visitorInfo.visited.get(value);
  if (id) return { ref: id };
  if (visitorInfo.extendedSerialization) {
    if (isMap(value)) {
      const m = ["m"];
      visitorInfo.visited.set(value, ++visitorInfo.lastId);
      const iterator = value.entries();
      const next = (/* @__PURE__ */ new Map()).entries().next;
      while (true) {
        const entry = next.call(iterator);
        if (entry.done) break;
        m.push(
          serialize(entry.value[0], handleSerializer, visitorInfo),
          serialize(entry.value[1], handleSerializer, visitorInfo)
        );
      }
      return m;
    }
    if (isSet(value)) {
      const s = ["s"];
      visitorInfo.visited.set(value, ++visitorInfo.lastId);
      const iterator = value.values();
      const next = (/* @__PURE__ */ new Set()).values().next;
      while (true) {
        const entry = next.call(iterator);
        if (entry.done) break;
        s.push(serialize(entry.value, handleSerializer, visitorInfo));
      }
      return s;
    }
  }
  if (Array.isArray(value)) {
    const a = ["a"];
    visitorInfo.visited.set(value, ++visitorInfo.lastId);
    for (let i = 0; i < value.length; ++i) a.push(serialize(value[i], handleSerializer, visitorInfo));
    return a;
  }
  if (typeof value === "object") {
    const o = ["o"];
    visitorInfo.visited.set(value, ++visitorInfo.lastId);
    for (const name of Object.keys(value)) {
      let item;
      try {
        item = value[name];
      } catch (e) {
        continue;
      }
      if (name === "toJSON" && typeof item === "function") {
        ++visitorInfo.lastId;
        o.push(name, ["o"]);
      } else {
        o.push(name, serialize(item, handleSerializer, visitorInfo));
      }
    }
    let jsonWrapper;
    try {
      if (o.length === 1 && value.toJSON && typeof value.toJSON === "function") jsonWrapper = { value: value.toJSON() };
    } catch (e) {
    }
    if (jsonWrapper) {
      visitorInfo.visited.delete(value);
      --visitorInfo.lastId;
      return innerSerialize(jsonWrapper.value, handleSerializer, visitorInfo);
    }
    return o;
  }
  if (typeof value === "function" && /^f[0-9a-f]{32}$/.test(value.name)) return { fn: value.name };
  return { v: "undefined" };
}

// packages/injected/src/utilityScript.ts
var UtilityScript = class {
  constructor(global, isUnderTest) {
    this._functionCallbacks = /* @__PURE__ */ new Map();
    var _a, _b, _c, _d, _e, _f, _g, _h;
    this.global = global;
    this.isUnderTest = isUnderTest;
    if (global.__pwClock) {
      this.builtins = global.__pwClock.builtins;
    } else {
      this.builtins = {
        setTimeout: (_a = global.setTimeout) == null ? void 0 : _a.bind(global),
        clearTimeout: (_b = global.clearTimeout) == null ? void 0 : _b.bind(global),
        setInterval: (_c = global.setInterval) == null ? void 0 : _c.bind(global),
        clearInterval: (_d = global.clearInterval) == null ? void 0 : _d.bind(global),
        requestAnimationFrame: (_e = global.requestAnimationFrame) == null ? void 0 : _e.bind(global),
        cancelAnimationFrame: (_f = global.cancelAnimationFrame) == null ? void 0 : _f.bind(global),
        requestIdleCallback: (_g = global.requestIdleCallback) == null ? void 0 : _g.bind(global),
        cancelIdleCallback: (_h = global.cancelIdleCallback) == null ? void 0 : _h.bind(global),
        performance: global.performance,
        Intl: global.Intl,
        Date: global.Date,
        AbortSignal: global.AbortSignal,
        Temporal: global.Temporal
      };
    }
    if (this.isUnderTest) global.builtins = this.builtins;
  }
  evaluate(isFunction, returnByValue, expression, args, handles) {
    const parameters = [];
    for (let i = 0; i < args.length; i++)
      parameters[i] = parseEvaluationResultValue(
        args[i],
        handles,
        [],
        (name, callback) => this._functionCallbacks.set(name, callback)
      );
    let result = this.global.eval(expression);
    if (isFunction === true) {
      result = result(...parameters);
    } else if (isFunction === false) {
      result = result;
    } else {
      if (typeof result === "function") result = result(...parameters);
    }
    if (isThenable(result)) {
      return (async () => {
        const value = await result;
        return returnByValue ? this._jsonValueNoThrow(value) : value;
      })();
    }
    return returnByValue ? this._jsonValueNoThrow(result) : result;
  }
  jsonValue(value) {
    if (value === void 0) return void 0;
    return serializeAsCallArgument(value, (value2) => ({ fallThrough: value2 }));
  }
  _jsonValueNoThrow(value) {
    try {
      return this.jsonValue(value);
    } catch (e) {
      return void 0;
    }
  }
  takeFunctionCallback(name) {
    const callback = this._functionCallbacks.get(name);
    this._functionCallbacks.delete(name);
    return callback;
  }
};
function isThenable(value) {
  return value && typeof value === "object" && typeof value.then === "function";
}

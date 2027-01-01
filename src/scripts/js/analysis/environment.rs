//! A port of `refinery.lib.scripts.js.analysis.environment`: the host a script is assumed to run
//! in ([`HostEnvironment`]), what each host guarantees about global names, the engine it runs
//! ([`JsEngine`]), the kind of file ([`FileKind`]) and the window of clock readings
//! ([`ClockWindow`]).
//!
//! The host data `refinery/data/js-globals.json` is embedded (`src/scripts/js/data/`). The
//! `frozenset` constants are `LazyLock<HashSet<..>>` statics of the same name; private sets keep
//! their names without the underscore.

use std::collections::HashSet;
use std::sync::LazyLock;

use indexmap::IndexMap;

use crate::json::{loads, Json};
use crate::scripts::js::builtins::{ITERATOR_METHODS, OBJECT_PROTOTYPE_MEMBERS};

type Names = HashSet<String>;

fn names(items: &[&str]) -> Names {
    items.iter().map(|s| s.to_string()).collect()
}

fn union(a: &Names, b: &Names) -> Names {
    a.union(b).cloned().collect()
}

/// `SAME_REALM_GLOBAL_OBJECT_ALIASES`.
pub static SAME_REALM_GLOBAL_OBJECT_ALIASES: LazyLock<Names> = LazyLock::new(|| names(&["globalThis", "global", "window", "self"]));

/// `GLOBAL_OBJECT_ALIASES`.
pub static GLOBAL_OBJECT_ALIASES: LazyLock<Names> =
    LazyLock::new(|| union(&SAME_REALM_GLOBAL_OBJECT_ALIASES, &names(&["top", "parent", "frames"])));

/// `TIMER_NAMES`.
pub static TIMER_NAMES: LazyLock<Names> = LazyLock::new(|| names(&["setTimeout", "setInterval", "setImmediate"]));

/// `SYNC_EVAL_NAMES`.
pub static SYNC_EVAL_NAMES: LazyLock<Names> = LazyLock::new(|| names(&["execScript"]));

/// `STRING_EVAL_NAMES`.
pub static STRING_EVAL_NAMES: LazyLock<Names> = LazyLock::new(|| union(&TIMER_NAMES, &SYNC_EVAL_NAMES));

/// `Presence`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Presence {
    Present,
    Absent,
    Unknown,
}

impl Presence {
    pub fn value(self) -> &'static str {
        match self {
            Presence::Present => "present",
            Presence::Absent => "absent",
            Presence::Unknown => "unknown",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Presence::Present => "PRESENT",
            Presence::Absent => "ABSENT",
            Presence::Unknown => "UNKNOWN",
        }
    }
}

/// `GUARANTEED_GLOBAL_TYPEOF`, in order.
pub static GUARANTEED_GLOBAL_TYPEOF: &[(&str, &str)] = &[
    ("globalThis", "object"),
    ("NaN", "number"),
    ("Infinity", "number"),
    ("undefined", "undefined"),
    ("eval", "function"),
    ("isFinite", "function"),
    ("isNaN", "function"),
    ("parseFloat", "function"),
    ("parseInt", "function"),
    ("decodeURI", "function"),
    ("decodeURIComponent", "function"),
    ("encodeURI", "function"),
    ("encodeURIComponent", "function"),
    ("Object", "function"),
    ("Function", "function"),
    ("Boolean", "function"),
    ("Symbol", "function"),
    ("BigInt", "function"),
    ("Error", "function"),
    ("AggregateError", "function"),
    ("EvalError", "function"),
    ("RangeError", "function"),
    ("ReferenceError", "function"),
    ("SyntaxError", "function"),
    ("TypeError", "function"),
    ("URIError", "function"),
    ("Number", "function"),
    ("Math", "object"),
    ("Date", "function"),
    ("String", "function"),
    ("RegExp", "function"),
    ("Array", "function"),
    ("Int8Array", "function"),
    ("Uint8Array", "function"),
    ("Uint8ClampedArray", "function"),
    ("Int16Array", "function"),
    ("Uint16Array", "function"),
    ("Int32Array", "function"),
    ("Uint32Array", "function"),
    ("Float32Array", "function"),
    ("Float64Array", "function"),
    ("BigInt64Array", "function"),
    ("BigUint64Array", "function"),
    ("Map", "function"),
    ("Set", "function"),
    ("WeakMap", "function"),
    ("WeakSet", "function"),
    ("WeakRef", "function"),
    ("FinalizationRegistry", "function"),
    ("ArrayBuffer", "function"),
    ("DataView", "function"),
    ("JSON", "object"),
    ("Promise", "function"),
    ("Reflect", "object"),
    ("Proxy", "function"),
];

/// `GUARANTEED_GLOBALS`.
pub static GUARANTEED_GLOBALS: LazyLock<Names> =
    LazyLock::new(|| GUARANTEED_GLOBAL_TYPEOF.iter().map(|(name, _)| name.to_string()).collect());

/// `UNIVERSAL_TYPEOF.get(name)`.
pub fn universal_typeof(name: &str) -> Option<&'static str> {
    match name {
        "escape" | "unescape" => Some("function"),
        _ => GUARANTEED_GLOBAL_TYPEOF.iter().find(|(n, _)| *n == name).map(|(_, t)| *t),
    }
}

/// `_HOST_CONDITIONAL_TYPEOF`.
static HOST_CONDITIONAL_TYPEOF: &[(&str, &str)] = &[
    ("global", "object"),
    ("process", "object"),
    ("console", "object"),
    ("window", "object"),
    ("self", "object"),
    ("top", "object"),
    ("parent", "object"),
    ("frames", "object"),
    ("document", "object"),
    ("location", "object"),
    ("navigator", "object"),
    ("history", "object"),
    ("screen", "object"),
    ("localStorage", "object"),
    ("sessionStorage", "object"),
    ("performance", "object"),
    ("crypto", "object"),
    ("Atomics", "object"),
    ("WebAssembly", "object"),
    ("Intl", "object"),
    ("Buffer", "function"),
    ("importScripts", "function"),
    ("setTimeout", "function"),
    ("setInterval", "function"),
    ("setImmediate", "function"),
    ("clearTimeout", "function"),
    ("clearInterval", "function"),
    ("clearImmediate", "function"),
    ("queueMicrotask", "function"),
    ("requestAnimationFrame", "function"),
    ("cancelAnimationFrame", "function"),
    ("btoa", "function"),
    ("atob", "function"),
    ("fetch", "function"),
    ("structuredClone", "function"),
    ("SharedArrayBuffer", "function"),
    ("TextEncoder", "function"),
    ("TextDecoder", "function"),
    ("URL", "function"),
    ("URLSearchParams", "function"),
    ("XMLHttpRequest", "function"),
    ("WebSocket", "function"),
    ("Blob", "function"),
    ("File", "function"),
    ("FileReader", "function"),
    ("FormData", "function"),
    ("Headers", "function"),
    ("Request", "function"),
    ("Response", "function"),
    ("Event", "function"),
    ("CustomEvent", "function"),
    ("MessageChannel", "function"),
    ("AbortController", "function"),
    ("Worker", "function"),
    ("Image", "function"),
    ("alert", "function"),
    ("confirm", "function"),
    ("prompt", "function"),
];

static NODE_GLOBALS: &[&str] = &[
    "global",
    "Buffer",
    "process",
    "navigator",
    "console",
    "setTimeout",
    "setInterval",
    "setImmediate",
    "clearTimeout",
    "clearInterval",
    "clearImmediate",
    "queueMicrotask",
    "TextEncoder",
    "TextDecoder",
    "atob",
    "btoa",
    "URL",
    "URLSearchParams",
    "fetch",
    "structuredClone",
    "performance",
    "crypto",
    "SharedArrayBuffer",
    "Atomics",
    "WebAssembly",
    "Intl",
];

static BROWSER_GLOBALS: &[&str] = &[
    "window",
    "self",
    "top",
    "parent",
    "frames",
    "document",
    "location",
    "navigator",
    "history",
    "screen",
    "localStorage",
    "sessionStorage",
    "console",
    "alert",
    "confirm",
    "prompt",
    "setTimeout",
    "setInterval",
    "clearTimeout",
    "clearInterval",
    "requestAnimationFrame",
    "cancelAnimationFrame",
    "queueMicrotask",
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "URL",
    "URLSearchParams",
    "btoa",
    "atob",
    "TextEncoder",
    "TextDecoder",
    "performance",
    "crypto",
    "structuredClone",
    "Blob",
    "File",
    "FileReader",
    "FormData",
    "Headers",
    "Request",
    "Response",
    "Event",
    "CustomEvent",
    "MessageChannel",
    "AbortController",
    "Worker",
    "Image",
    "Intl",
    "WebAssembly",
];

static WORKER_GLOBALS: &[&str] = &[
    "self",
    "location",
    "navigator",
    "console",
    "setTimeout",
    "setInterval",
    "clearTimeout",
    "clearInterval",
    "queueMicrotask",
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "URL",
    "URLSearchParams",
    "btoa",
    "atob",
    "TextEncoder",
    "TextDecoder",
    "performance",
    "crypto",
    "structuredClone",
    "Blob",
    "File",
    "FileReader",
    "FormData",
    "Headers",
    "Request",
    "Response",
    "Event",
    "CustomEvent",
    "MessageChannel",
    "AbortController",
    "Worker",
    "importScripts",
    "Intl",
    "WebAssembly",
];

static NODE_ABSENT: &[&str] = &[
    "window",
    "self",
    "top",
    "parent",
    "frames",
    "document",
    "location",
    "history",
    "screen",
    "alert",
    "confirm",
    "prompt",
    "XMLHttpRequest",
    "requestAnimationFrame",
    "Image",
    "define",
    "angular",
];

/// `NODE_BUILTIN_MODULES`.
pub static NODE_BUILTIN_MODULES: LazyLock<Names> = LazyLock::new(|| {
    names(&[
        "_http_agent",
        "_http_client",
        "_http_common",
        "_http_incoming",
        "_http_outgoing",
        "_http_server",
        "_tls_common",
        "_tls_wrap",
        "assert",
        "assert/strict",
        "async_hooks",
        "buffer",
        "child_process",
        "cluster",
        "console",
        "constants",
        "crypto",
        "dgram",
        "diagnostics_channel",
        "dns",
        "dns/promises",
        "domain",
        "events",
        "fs",
        "fs/promises",
        "http",
        "http2",
        "https",
        "inspector",
        "inspector/promises",
        "module",
        "net",
        "os",
        "path",
        "path/posix",
        "path/win32",
        "perf_hooks",
        "process",
        "punycode",
        "querystring",
        "readline",
        "readline/promises",
        "repl",
        "stream",
        "stream/consumers",
        "stream/promises",
        "stream/web",
        "string_decoder",
        "sys",
        "timers",
        "timers/promises",
        "tls",
        "trace_events",
        "tty",
        "url",
        "util",
        "util/types",
        "v8",
        "vm",
        "wasi",
        "worker_threads",
        "zlib",
        "node:sea",
        "node:sqlite",
        "node:test",
        "node:test/reporters",
    ])
});

/// `NODE_MODULES_THAT_RUN_CODE`.
pub static NODE_MODULES_THAT_RUN_CODE: LazyLock<Names> =
    LazyLock::new(|| names(&["inspector", "inspector/promises", "module", "repl", "vm"]));

/// `node_require_runs_no_code`.
pub fn node_require_runs_no_code(specifier: &str) -> bool {
    let mut name = specifier;
    if let Some(rest) = name.strip_prefix("node:") {
        if NODE_BUILTIN_MODULES.contains(specifier) {
            return true;
        }
        name = rest;
    } else if NODE_BUILTIN_MODULES.contains(&format!("node:{}", name)) {
        return false;
    }
    NODE_BUILTIN_MODULES.contains(name) && !NODE_MODULES_THAT_RUN_CODE.contains(name)
}

static BROWSER_ABSENT: &[&str] = &[
    "global",
    "Buffer",
    "process",
    "require",
    "module",
    "exports",
    "__dirname",
    "__filename",
    "setImmediate",
    "clearImmediate",
    "importScripts",
];

static WORKER_ABSENT_EXTRA: &[&str] = &[
    "window",
    "top",
    "parent",
    "frames",
    "document",
    "history",
    "screen",
    "localStorage",
    "sessionStorage",
    "alert",
    "confirm",
    "prompt",
    "Image",
];

/// `HostPropertyKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HostPropertyKind {
    Value,
    Constant,
    Getter,
    SetterStored,
    SetterOwn,
    SetterThrew,
    SetterUntested,
}

impl HostPropertyKind {
    pub fn value(self) -> &'static str {
        match self {
            HostPropertyKind::Value => "value",
            HostPropertyKind::Constant => "constant",
            HostPropertyKind::Getter => "getter",
            HostPropertyKind::SetterStored => "setter:stored",
            HostPropertyKind::SetterOwn => "setter:own",
            HostPropertyKind::SetterThrew => "setter:threw",
            HostPropertyKind::SetterUntested => "setter:untested",
        }
    }

    pub fn from_value(value: &str) -> Option<HostPropertyKind> {
        Some(match value {
            "value" => HostPropertyKind::Value,
            "constant" => HostPropertyKind::Constant,
            "getter" => HostPropertyKind::Getter,
            "setter:stored" => HostPropertyKind::SetterStored,
            "setter:own" => HostPropertyKind::SetterOwn,
            "setter:threw" => HostPropertyKind::SetterThrew,
            "setter:untested" => HostPropertyKind::SetterUntested,
            _ => return None,
        })
    }

    /// `reads_back_a_store`.
    pub fn reads_back_a_store(self) -> bool {
        self == HostPropertyKind::Value || self == HostPropertyKind::SetterStored
    }
}

/// `_HostGlobals`.
#[derive(Clone, Debug, Default)]
pub struct HostGlobals {
    pub own: IndexMap<String, HostPropertyKind>,
    pub inherited: IndexMap<String, HostPropertyKind>,
}

impl HostGlobals {
    /// The two parts in the order of the named tuple.
    fn parts(&self) -> [&IndexMap<String, HostPropertyKind>; 2] {
        [&self.own, &self.inherited]
    }
}

static JS_GLOBALS_JSON: &[u8] = include_bytes!("../data/js-globals.json");

/// `_load_host_globals`.
fn load_host_globals() -> IndexMap<String, HostGlobals> {
    let data = loads(JS_GLOBALS_JSON).expect("js-globals.json");
    let kinds = |properties: Option<&Json>| -> IndexMap<String, HostPropertyKind> {
        properties
            .and_then(Json::as_object)
            .unwrap_or(&[])
            .iter()
            .map(|(name, kind)| (name.clone(), HostPropertyKind::from_value(kind.as_str().unwrap_or("")).expect("host property kind")))
            .collect()
    };
    data.as_object()
        .unwrap_or(&[])
        .iter()
        .map(|(host, properties)| (host.clone(), HostGlobals { own: kinds(properties.get("own")), inherited: kinds(properties.get("inherited")) }))
        .collect()
}

static TOUCH_EVENT_HANDLERS: &[&str] = &["ontouchstart", "ontouchend", "ontouchmove", "ontouchcancel"];

const OTHER_WORKERS: &str = "other workers";

fn other_worker_globals() -> HostGlobals {
    use HostPropertyKind::*;
    let own: &[(&str, HostPropertyKind)] = &[
        ("ServiceWorkerGlobalScope", Value),
        ("Client", Value),
        ("Clients", Value),
        ("WindowClient", Value),
        ("ExtendableEvent", Value),
        ("ExtendableMessageEvent", Value),
        ("InstallEvent", Value),
        ("FetchEvent", Value),
        ("PushEvent", Value),
        ("PushMessageData", Value),
        ("PushSubscriptionChangeEvent", Value),
        ("NotificationEvent", Value),
        ("SyncEvent", Value),
        ("PeriodicSyncEvent", Value),
        ("BackgroundFetchEvent", Value),
        ("BackgroundFetchUpdateUIEvent", Value),
        ("CanMakePaymentEvent", Value),
        ("PaymentRequestEvent", Value),
        ("AbortPaymentEvent", Value),
        ("ContentIndexEvent", Value),
        ("ExtendableCookieChangeEvent", Value),
        ("clients", Getter),
        ("registration", Getter),
        ("serviceWorker", Getter),
        ("cookieStore", Getter),
        ("skipWaiting", Value),
        ("oninstall", SetterStored),
        ("onactivate", SetterStored),
        ("onfetch", SetterStored),
        ("onmessage", SetterStored),
        ("onmessageerror", SetterStored),
        ("onpush", SetterStored),
        ("onpushsubscriptionchange", SetterStored),
        ("onnotificationclick", SetterStored),
        ("onnotificationclose", SetterStored),
        ("onsync", SetterStored),
        ("onperiodicsync", SetterStored),
        ("onbackgroundfetchsuccess", SetterStored),
        ("onbackgroundfetchfail", SetterStored),
        ("onbackgroundfetchabort", SetterStored),
        ("onbackgroundfetchclick", SetterStored),
        ("oncanmakepayment", SetterStored),
        ("onpaymentrequest", SetterStored),
        ("onabortpayment", SetterStored),
        ("oncontentdelete", SetterStored),
        ("oncookiechange", SetterStored),
        ("SharedWorkerGlobalScope", Value),
        ("name", SetterStored),
        ("close", Value),
        ("onconnect", SetterStored),
    ];
    HostGlobals { own: own.iter().map(|(n, k)| (n.to_string(), *k)).collect(), inherited: IndexMap::new() }
}

/// `_HOST_GLOBALS`: the host data with the touch handlers of a window and the other workers.
pub static HOST_GLOBALS: LazyLock<IndexMap<String, HostGlobals>> = LazyLock::new(|| {
    let mut hosts = load_host_globals();
    if let Some(window) = hosts.get_mut("window") {
        for handler in TOUCH_EVENT_HANDLERS {
            window.own.insert(handler.to_string(), HostPropertyKind::SetterStored);
        }
    }
    hosts.insert(OTHER_WORKERS.to_string(), other_worker_globals());
    hosts
});

/// `_GlobalObjects`.
#[derive(Clone, Debug, Default)]
pub struct GlobalObjects {
    pub held: Names,
    pub held_keeping_their_own_value: Names,
    pub inherited_keeping_their_own_value: Names,
    pub named: Names,
}

fn keeping_their_own_value<'a>(properties: impl Iterator<Item = &'a IndexMap<String, HostPropertyKind>>) -> Names {
    properties.flat_map(|kinds| kinds.iter().filter(|(_, kind)| !kind.reads_back_a_store()).map(|(name, _)| name.clone())).collect()
}

/// `_global_objects_of`.
fn global_objects_of(hosts: &[&str]) -> GlobalObjects {
    let data: Vec<&HostGlobals> = hosts.iter().map(|host| &HOST_GLOBALS[*host]).collect();
    let mut named: Names = data.iter().flat_map(|p| p.parts().into_iter().flat_map(|part| part.keys().cloned())).collect();
    named.extend(OBJECT_PROTOTYPE_MEMBERS.iter().map(|s| s.to_string()));
    GlobalObjects {
        held: data.iter().flat_map(|p| p.own.keys().cloned()).collect(),
        held_keeping_their_own_value: keeping_their_own_value(data.iter().map(|p| &p.own)),
        inherited_keeping_their_own_value: keeping_their_own_value(data.iter().map(|p| &p.inherited)),
        named,
    }
}

/// `_event_handlers`.
fn event_handlers(host: &str) -> Names {
    HOST_GLOBALS[host].parts().into_iter().flat_map(|part| part.keys()).filter(|name| name.starts_with("on")).cloned().collect()
}

static WINDOW_ATTRIBUTES_READ_ON_STORE: &[&str] = &["location", "name", "opener"];

/// `JsEngine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JsEngine {
    V8,
}

impl JsEngine {
    pub fn value(self) -> &'static str {
        "v8"
    }

    /// `function_text`.
    pub fn function_text(self, name: &str) -> String {
        format!("function {}() {{ [native code] }}", name)
    }

    /// `regexp_text`.
    pub fn regexp_text(self, source: &str) -> String {
        let escaped = if source.is_empty() { "(?:)".to_string() } else { source.replace('/', "\\/") };
        format!("/{}/", escaped)
    }

    /// `date_character`.
    pub fn date_character(self, index: i64) -> Option<char> {
        Some(match index {
            3 | 7 | 10 | 15 | 24 => ' ',
            18 | 21 => ':',
            25 => 'G',
            26 => 'M',
            27 => 'T',
            _ => return None,
        })
    }
}

/// `(owner, key) in ENGINE_FUNCTIONS`.
pub fn is_engine_function(owner: Option<&str>, key: &str) -> bool {
    owner == Some("Array") && ITERATOR_METHODS.contains(key)
}

/// `_EnvironmentSpec`.
#[derive(Clone, Debug, Default)]
pub struct EnvironmentSpec {
    pub provided: Names,
    pub mandated: Names,
    pub absent: Names,
    pub engine: Option<JsEngine>,
    pub handlers: Names,
    pub read_on_store: Names,
    pub global_objects: GlobalObjects,
}

/// `COMMONJS_WRAPPER_PARAMETERS`.
pub const COMMONJS_WRAPPER_PARAMETERS: [&str; 5] = ["exports", "require", "module", "__filename", "__dirname"];

/// `FileKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileKind {
    Script,
    Commonjs,
    EsModule,
    CommonjsOrEsModule,
}

impl FileKind {
    pub fn value(self) -> &'static str {
        match self {
            FileKind::Script => "script",
            FileKind::Commonjs => "commonjs",
            FileKind::EsModule => "es-module",
            FileKind::CommonjsOrEsModule => "commonjs-or-es-module",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            FileKind::Script => "script",
            FileKind::Commonjs => "commonjs",
            FileKind::EsModule => "es_module",
            FileKind::CommonjsOrEsModule => "commonjs_or_es_module",
        }
    }

    pub fn scopes_declarations_to_the_file(self) -> bool {
        self != FileKind::Script
    }

    pub fn may_be_an_es_module(self) -> bool {
        self == FileKind::EsModule || self == FileKind::CommonjsOrEsModule
    }

    pub fn may_be_commonjs(self) -> bool {
        self == FileKind::Commonjs || self == FileKind::CommonjsOrEsModule
    }
}

/// `HostEnvironment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum HostEnvironment {
    #[default]
    Universal,
    Node,
    Browser,
    Worker,
}

impl HostEnvironment {
    pub const ALL: [HostEnvironment; 4] = [HostEnvironment::Universal, HostEnvironment::Node, HostEnvironment::Browser, HostEnvironment::Worker];

    pub fn value(self) -> &'static str {
        match self {
            HostEnvironment::Universal => "universal",
            HostEnvironment::Node => "node",
            HostEnvironment::Browser => "browser",
            HostEnvironment::Worker => "worker",
        }
    }

    pub fn name(self) -> &'static str {
        self.value()
    }

    /// `HostEnvironment(value)`.
    pub fn from_value(value: &str) -> Option<HostEnvironment> {
        HostEnvironment::ALL.into_iter().find(|h| h.value() == value)
    }

    fn spec(self) -> &'static EnvironmentSpec {
        &SPECS[self as usize]
    }

    /// `provides`.
    pub fn provides(self, name: &str) -> bool {
        self.spec().provided.contains(name)
    }

    /// `withholds_on_delete`.
    pub fn withholds_on_delete(self, name: &str) -> bool {
        let spec = self.spec();
        spec.provided.contains(name) && !spec.mandated.contains(name)
    }

    /// `presence`.
    pub fn presence(self, name: &str) -> Presence {
        let spec = self.spec();
        if spec.provided.contains(name) {
            Presence::Present
        } else if spec.absent.contains(name) {
            Presence::Absent
        } else {
            Presence::Unknown
        }
    }

    /// `has_function`.
    pub fn has_function(self, owner: Option<&str>, key: &str) -> bool {
        self.engine().is_some() || !is_engine_function(owner, key)
    }

    /// `calls_handler`.
    pub fn calls_handler(self, name: &str) -> bool {
        self.spec().handlers.contains(name)
    }

    /// `reads_stored_value`.
    pub fn reads_stored_value(self, name: &str) -> bool {
        let spec = self.spec();
        spec.handlers.contains(name) || spec.read_on_store.contains(name)
    }

    /// `holds`.
    pub fn holds(self, name: &str) -> bool {
        self.spec().global_objects.held.contains(name)
    }

    /// `keeps_its_own_value`.
    pub fn keeps_its_own_value(self, name: &str) -> bool {
        self.spec().global_objects.held_keeping_their_own_value.contains(name)
    }

    /// `inherits_a_property_keeping_its_own_value`.
    pub fn inherits_a_property_keeping_its_own_value(self, name: &str) -> bool {
        self.spec().global_objects.inherited_keeping_their_own_value.contains(name)
    }

    /// `has_a_global`.
    pub fn has_a_global(self, name: &str) -> bool {
        let spec = self.spec();
        spec.provided.contains(name) || spec.global_objects.named.contains(name)
    }

    /// `engine`.
    pub fn engine(self) -> Option<JsEngine> {
        self.spec().engine
    }
}

/// `typeof_of_global`.
pub fn typeof_of_global(name: &str, environment: HostEnvironment) -> Option<&'static str> {
    if let Some(t) = universal_typeof(name) {
        return Some(t);
    }
    match environment.presence(name) {
        Presence::Absent => Some("undefined"),
        Presence::Present => HOST_CONDITIONAL_TYPEOF.iter().find(|(n, _)| *n == name).map(|(_, t)| *t),
        Presence::Unknown => None,
    }
}

/// `ClockWindow`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ClockWindow {
    pub earliest: f64,
    pub latest: f64,
}

impl ClockWindow {
    /// `comparison`.
    pub fn comparison(&self, comparison: &str, time: f64) -> Option<bool> {
        let compare: fn(f64, f64) -> bool = match comparison {
            "<" => |a, b| a < b,
            "<=" => |a, b| a <= b,
            ">" => |a, b| a > b,
            ">=" => |a, b| a >= b,
            "==" | "===" => |a, b| a == b,
            "!=" | "!==" => |a, b| a != b,
            _ => return None,
        };
        if time.is_nan() || (self.earliest <= time && time <= self.latest) {
            return None;
        }
        Some(compare(self.earliest, time))
    }
}

/// `ASSUMED_CLOCK`.
pub const ASSUMED_CLOCK: ClockWindow = ClockWindow { earliest: 946771200000.0, latest: 4102358400000.0 };

/// `_SPECS`, indexed by `HostEnvironment as usize`.
static SPECS: LazyLock<[EnvironmentSpec; 4]> = LazyLock::new(|| {
    let guaranteed: &Names = &GUARANTEED_GLOBALS;
    let window_handlers = event_handlers("window");
    let worker_handlers = event_handlers("worker");
    let other_handlers = event_handlers(OTHER_WORKERS);
    let read_on_store = names(WINDOW_ATTRIBUTES_READ_ON_STORE);
    let mut worker_absent: Names = names(BROWSER_ABSENT);
    worker_absent.remove("importScripts");
    worker_absent.extend(names(WORKER_ABSENT_EXTRA));
    let universal_handlers: Names = window_handlers.iter().chain(&worker_handlers).chain(&other_handlers).cloned().collect();
    [
        EnvironmentSpec {
            provided: guaranteed.clone(),
            mandated: guaranteed.clone(),
            handlers: universal_handlers,
            read_on_store: read_on_store.clone(),
            global_objects: global_objects_of(&["window", "worker", OTHER_WORKERS, "node"]),
            ..Default::default()
        },
        EnvironmentSpec {
            provided: union(guaranteed, &names(NODE_GLOBALS)),
            mandated: guaranteed.clone(),
            absent: names(NODE_ABSENT),
            engine: Some(JsEngine::V8),
            global_objects: global_objects_of(&["node"]),
            ..Default::default()
        },
        EnvironmentSpec {
            provided: union(guaranteed, &names(BROWSER_GLOBALS)),
            mandated: guaranteed.clone(),
            absent: names(BROWSER_ABSENT),
            handlers: window_handlers,
            read_on_store,
            global_objects: global_objects_of(&["window"]),
            ..Default::default()
        },
        EnvironmentSpec {
            provided: union(guaranteed, &names(WORKER_GLOBALS)),
            mandated: guaranteed.clone(),
            absent: worker_absent,
            handlers: worker_handlers,
            global_objects: global_objects_of(&["worker"]),
            ..Default::default()
        },
    ]
});

/// Every name the environment data mentions (for tests and tools).
pub fn known_names() -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |name: &str| {
        if seen.insert(name.to_string()) {
            all.push(name.to_string());
        }
    };
    for host in HOST_GLOBALS.values() {
        for part in host.parts() {
            part.keys().for_each(|n| add(n));
        }
    }
    for list in [NODE_GLOBALS, BROWSER_GLOBALS, WORKER_GLOBALS, NODE_ABSENT, BROWSER_ABSENT, WORKER_ABSENT_EXTRA, TOUCH_EVENT_HANDLERS] {
        list.iter().for_each(|n| add(n));
    }
    GUARANTEED_GLOBAL_TYPEOF.iter().for_each(|(n, _)| add(n));
    HOST_CONDITIONAL_TYPEOF.iter().for_each(|(n, _)| add(n));
    all
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value as J};

    use super::*;
    use crate::scripts::js::values::test_vectors::{enc_s, f, rows_of, s};

    fn sorted(set: &Names) -> J {
        let mut items: Vec<&String> = set.iter().collect();
        items.sort();
        json!(items)
    }

    #[test]
    fn environment_vectors() {
        let names: Vec<String> =
            rows_of("env-names")[0]["names"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect();
        // every name the Rust data knows is among the names asked
        for name in known_names() {
            assert!(names.contains(&name), "{}", name);
        }
        let mut checks = 0;
        for row in rows_of("env") {
            let host = HostEnvironment::from_value(row["host"].as_str().unwrap()).unwrap();
            assert_eq!(row["engine"], json!(host.engine().map(JsEngine::value)), "{:?}", host);
            let methods: [(&str, fn(HostEnvironment, &str) -> bool); 8] = [
                ("provides", HostEnvironment::provides),
                ("withholds_on_delete", HostEnvironment::withholds_on_delete),
                ("calls_handler", HostEnvironment::calls_handler),
                ("reads_stored_value", HostEnvironment::reads_stored_value),
                ("holds", HostEnvironment::holds),
                ("keeps_its_own_value", HostEnvironment::keeps_its_own_value),
                ("inherits_a_property_keeping_its_own_value", HostEnvironment::inherits_a_property_keeping_its_own_value),
                ("has_a_global", HostEnvironment::has_a_global),
            ];
            for (method, query) in methods {
                let got: Vec<&String> = names.iter().filter(|n| query(host, n)).collect();
                assert_eq!(row[method], json!(got), "{:?} {}", host, method);
                checks += names.len();
            }
            let presence: Vec<J> =
                names.iter().filter(|n| host.presence(n) != Presence::Unknown).map(|n| json!([n, host.presence(n).value()])).collect();
            assert_eq!(row["presence"], json!(presence), "{:?} presence", host);
            let typeofs: Vec<J> = names.iter().filter_map(|n| typeof_of_global(n, host).map(|t| json!([n, t]))).collect();
            assert_eq!(row["typeof"], json!(typeofs), "{:?} typeof", host);
            for item in row["has_function"].as_array().unwrap() {
                assert_eq!(item[2], json!(host.has_function(item[0].as_str(), item[1].as_str().unwrap())), "{:?} {}", host, item);
            }
            checks += 2 * names.len() + 24;
        }
        for item in rows_of("require")[0]["r"].as_array().unwrap() {
            assert_eq!(item[1], json!(node_require_runs_no_code(item[0].as_str().unwrap())), "{}", item);
            checks += 1;
        }
        let engine = &rows_of("engine")[0];
        for item in engine["function_text"].as_array().unwrap() {
            assert_eq!(item[1], json!(JsEngine::V8.function_text(item[0].as_str().unwrap())));
        }
        for item in engine["regexp_text"].as_array().unwrap() {
            assert_eq!(item[1], enc_s(&JsEngine::V8.regexp_text(&s(&item[0]))));
        }
        for item in engine["date_character"].as_array().unwrap() {
            assert_eq!(item[1], json!(JsEngine::V8.date_character(item[0].as_i64().unwrap()).map(String::from)));
        }
        for item in engine["kinds"].as_array().unwrap() {
            assert_eq!(item[1], json!(HostPropertyKind::from_value(item[0].as_str().unwrap()).unwrap().reads_back_a_store()));
        }
        let kinds = [FileKind::Script, FileKind::Commonjs, FileKind::EsModule, FileKind::CommonjsOrEsModule];
        let file_kinds: Vec<J> = kinds
            .iter()
            .map(|k| json!([k.value(), k.scopes_declarations_to_the_file(), k.may_be_an_es_module(), k.may_be_commonjs()]))
            .collect();
        assert_eq!(engine["file_kinds"], json!(file_kinds));
        assert_eq!(engine["wrapper"], json!(COMMONJS_WRAPPER_PARAMETERS));
        assert_eq!(engine["aliases"], sorted(&GLOBAL_OBJECT_ALIASES));
        assert_eq!(engine["same_realm"], sorted(&SAME_REALM_GLOBAL_OBJECT_ALIASES));
        assert_eq!(engine["timers"], sorted(&TIMER_NAMES));
        assert_eq!(engine["sync_eval"], sorted(&SYNC_EVAL_NAMES));
        assert_eq!(engine["string_eval"], sorted(&STRING_EVAL_NAMES));
        assert_eq!(engine["run_code"], sorted(&NODE_MODULES_THAT_RUN_CODE));
        assert_eq!(engine["assumed_clock"], json!([ASSUMED_CLOCK.earliest as i64, ASSUMED_CLOCK.latest as i64]));
        for row in rows_of("clock") {
            let window = ClockWindow { earliest: f(&row["w"][0]), latest: f(&row["w"][1]) };
            assert_eq!(row["r"], json!(window.comparison(row["op"].as_str().unwrap(), f(&row["t"]))), "{}", row);
            checks += 1;
        }
        eprintln!("environment: {} checks passed", checks);
    }
}

// wukong shield: request rules + response hygiene (njs 0.8.x).
// Rules are preloaded from /opt/apps/wukong/conf/shield/rules.json.
var RULES = (typeof wukong_shield_rules === "undefined")
    ? { profiles: {} }
    : wukong_shield_rules;

function compile(list) {
    var out = [];
    for (var i = 0; i < list.length; i++) {
        out.push(new RegExp(list[i], "i"));
    }
    return out;
}

function prepare(p) {
    p.request = p.request || {};
    p.response = p.response || {};
    p.request._paths = compile(p.request.block_paths || []);
    p.request._args = compile(p.request.block_args || []);
    p.response._patterns = compile(p.response.mask_patterns || []);
    return p;
}

// Preloaded objects are read-only; deep-clone before adding compiled regexes.
var PROFILES = JSON.parse(JSON.stringify(RULES.profiles || {}));
for (var name in PROFILES) {
    if (Object.prototype.hasOwnProperty.call(PROFILES, name)) {
        prepare(PROFILES[name]);
    }
}

function profile(r) {
    var name = r.variables.wukong_shield_profile || "";
    if (!name) {
        return null;
    }
    return PROFILES[name] || PROFILES.medium || null;
}

function hv(v) {
    if (v === undefined || v === null) {
        return "";
    }
    if (Array.isArray(v)) {
        return v.join(", ");
    }
    return String(v);
}

function lowerKeys(obj) {
    var out = [];
    for (var k in obj) {
        if (Object.prototype.hasOwnProperty.call(obj, k)) {
            out.push(k.toLowerCase());
        }
    }
    return out;
}

function escapeRe(s) {
    return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function block(r, p, rule) {
    var entry = {
        shield: "block",
        rule: rule,
        profile: r.variables.wukong_shield_profile,
        ip: r.remoteAddress,
        method: r.method,
        uri: r.variables.request_uri,
        ua: hv(r.headersIn["User-Agent"])
    };
    r.log(JSON.stringify(entry));
    var action = p.request.action || "drop";
    if (action === "log") {
        return "";
    }
    return action === "block" ? "block" : "drop";
}

// js_set verdict: returns "", "block" or "drop"; nginx maps it to 403/444.
function verdict(r) {
    try {
        return verdictInner(r);
    } catch (e) {
        r.log("wukong-shield verdict exception: " + e);
        return "";
    }
}

function verdictInner(r) {
    var p = profile(r);
    if (!p) {
        return "";
    }
    var req = p.request;
    var method = r.method || r.variables.request_method || "";
    var uri = r.uri || r.variables.uri || "";
    var raw = r.variables.request_uri || "";
    var raws = r.rawHeadersIn || [];

    if (req.methods && req.methods.length > 0 && req.methods.indexOf(method) < 0) {
        return block(r, p, "method");
    }
    if (req.max_uri_length && uri.length > req.max_uri_length) {
        return block(r, p, "uri_length");
    }
    if (req.max_args && Object.keys(r.args || {}).length > req.max_args) {
        return block(r, p, "args_count");
    }
    if (req.max_headers && raws.length > req.max_headers) {
        return block(r, p, "headers_count");
    }
    for (var i = 0; i < req._paths.length; i++) {
        if (req._paths[i].test(uri)) {
            return block(r, p, "path");
        }
    }
    var ua = hv(r.headersIn["User-Agent"]).toLowerCase();
    var scanners = req.scanner_ua || [];
    for (var j = 0; j < scanners.length; j++) {
        if (ua.indexOf(scanners[j].toLowerCase()) >= 0) {
            return block(r, p, "scanner");
        }
    }
    var args = r.args || {};
    for (var k in args) {
        if (!Object.prototype.hasOwnProperty.call(args, k)) {
            continue;
        }
        var vals = Array.isArray(args[k]) ? args[k] : [args[k]];
        for (var a = 0; a < vals.length; a++) {
            var v = String(vals[a]);
            var decoded = v;
            try {
                decoded = decodeURIComponent(v);
            } catch (e) {
                decoded = v;
            }
            for (var b = 0; b < req._args.length; b++) {
                if (req._args[b].test(v) || req._args[b].test(decoded)) {
                    return block(r, p, "args");
                }
            }
        }
    }

    var hostCount = 0;
    var hasCL = false;
    var hasTE = false;
    for (var h = 0; h < raws.length; h++) {
        var hn = String(raws[h][0]).toLowerCase();
        if (hn === "host") {
            hostCount++;
        } else if (hn === "content-length") {
            hasCL = true;
        } else if (hn === "transfer-encoding") {
            hasTE = true;
        }
    }
    if (req.header_checks && req.header_checks.reject_duplicate_host && hostCount > 1) {
        return block(r, p, "duplicate_host");
    }
    if (req.header_checks && req.header_checks.reject_cl_te_conflict && hasCL && hasTE) {
        return block(r, p, "cl_te_conflict");
    }
    if (req.header_checks && req.header_checks.reject_absolute_uri &&
        (raw.indexOf("http://") === 0 || raw.indexOf("https://") === 0)) {
        return block(r, p, "absolute_uri");
    }
    return "";
}

function rewriteCookie(value, map) {
    var out = value;
    for (var from in map) {
        if (Object.prototype.hasOwnProperty.call(map, from)) {
            var re = new RegExp("(^|;\\s*)" + escapeRe(from) + "=", "gi");
            out = out.replace(re, "$1" + map[from] + "=");
        }
    }
    return out;
}

// js_set: map client-facing cookie names back to backend names.
function cookie(r) {
    var value = hv(r.headersIn["Cookie"]);
    try {
        var p = profile(r);
        if (!p || !p.response || !p.response.cookie_rename || !value) {
            return value;
        }
        // Request direction is the reverse of the response mapping:
        // client-facing wk_sid -> backend JSESSIONID.
        var map = p.response.cookie_rename;
        var out = value;
        for (var from in map) {
            if (Object.prototype.hasOwnProperty.call(map, from)) {
                var re = new RegExp("(^|;\\s*)" + escapeRe(map[from]) + "=", "gi");
                out = out.replace(re, "$1" + from + "=");
            }
        }
        return out;
    } catch (e) {
        r.log("wukong-shield cookie exception: " + e);
        return value;
    }
}

function headerFilter(r) {
    if (r.status === 101) {
        return;
    }
    try {
        headerFilterInner(r);
    } catch (e) {
        r.log("wukong-shield headerFilter exception: " + e);
    }
}

function headerFilterInner(r) {
    var p = profile(r);
    if (!p) {
        return;
    }
    var resp = p.response || {};
    var strip = (resp.strip_headers || []).map(function (x) { return x.toLowerCase(); });
    var keys = [];
    for (var k in r.headersOut) {
        if (Object.prototype.hasOwnProperty.call(r.headersOut, k)) {
            keys.push(k);
        }
    }
    for (var i = 0; i < keys.length; i++) {
        if (strip.indexOf(keys[i].toLowerCase()) >= 0) {
            delete r.headersOut[keys[i]];
        }
    }
    r.headersOut["Server"] = "wukong";

    // Body masking may change the body length; drop Content-Length so nginx
    // uses chunked encoding instead of making the client wait for stale bytes.
    var ct = hv(r.headersOut["Content-Type"]).toLowerCase();
    var textish = ct.indexOf("text/") >= 0 || ct.indexOf("json") >= 0 ||
                  ct.indexOf("xml") >= 0 || ct.indexOf("javascript") >= 0;
    if (textish && r.method !== "HEAD") {
        var clKeys = [];
        for (var ck in r.headersOut) {
            if (Object.prototype.hasOwnProperty.call(r.headersOut, ck) &&
                ck.toLowerCase() === "content-length") {
                clKeys.push(ck);
            }
        }
        for (var ci = 0; ci < clKeys.length; ci++) {
            delete r.headersOut[clKeys[ci]];
        }
    }

    if (!r.headersOut["X-Content-Type-Options"]) {
        r.headersOut["X-Content-Type-Options"] = "nosniff";
    }
    if (!r.headersOut["Referrer-Policy"]) {
        r.headersOut["Referrer-Policy"] = "strict-origin-when-cross-origin";
    }
    if (!r.headersOut["Permissions-Policy"]) {
        r.headersOut["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    }

    if (resp.cookie_rename) {
        var ckKeys = [];
        for (var hk in r.headersOut) {
            if (Object.prototype.hasOwnProperty.call(r.headersOut, hk) &&
                hk.toLowerCase() === "set-cookie") {
                ckKeys.push(hk);
            }
        }
        for (var c = 0; c < ckKeys.length; c++) {
            var key = ckKeys[c];
            var v = r.headersOut[key];
            if (Array.isArray(v)) {
                var arr = [];
                for (var a = 0; a < v.length; a++) {
                    arr.push(rewriteCookie(String(v[a]), resp.cookie_rename));
                }
                r.headersOut[key] = arr;
            } else {
                r.headersOut[key] = rewriteCookie(String(v), resp.cookie_rename);
            }
        }
    }
}

function bodyFilter(r, data, flags) {
    var out = data;
    try {
        out = bodyFilterInner(r, data, flags);
    } catch (e) {
        r.log("wukong-shield bodyFilter exception: " + e);
        out = data;
    }
    r.sendBuffer(out, flags);
}

function bodyFilterInner(r, data, flags) {
    if (r.status === 101 || r.status === 204 || r.status === 304) {
        return data;
    }
    var p = profile(r);
    if (!p) {
        return data;
    }
    var ct = hv(r.headersOut["Content-Type"]).toLowerCase();
    if (ct.indexOf("text/") < 0 && ct.indexOf("json") < 0 &&
        ct.indexOf("xml") < 0 && ct.indexOf("javascript") < 0) {
        return data;
    }
    var resp = p.response || {};
    var pats = resp._patterns || [];
    var repl = resp.mask_replacement || "[redacted]";
    var out = String(data);
    for (var i = 0; i < pats.length; i++) {
        out = out.replace(pats[i], repl);
    }
    return out;
}

export default { verdict, cookie, headerFilter, bodyFilter };

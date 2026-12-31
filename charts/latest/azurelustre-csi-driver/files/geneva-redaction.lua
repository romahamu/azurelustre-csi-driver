-- Forwards complete CRI messages from approved CSI containers. When the end of
-- a credential is ambiguous, the rest of the message is redacted. Names, paths,
-- IP addresses and resource IDs are operational context that Microsoft data
-- classification permits in service logs, while Geneva does not scrub what
-- DGrep returns. Add a message to test/geneva_runtime/cases_test.go with any
-- new credential format.
local REDACTED = "[REDACTED]"
local MAX_MESSAGE = 16384

local function set(...)
    local t = {}
    for _, v in ipairs({...}) do t[v] = true end
    return t
end

-- Key names are compared in lower case without "_", "-" and ".".
local secret_exact = set("sig", "pwd", "sas")
local secret_words = {
    "password", "passwd", "passphrase", "secret", "token", "credential", "apikey", "accountkey",
    "accesskey", "sharedkey", "storagekey", "privatekey", "primarykey", "secondarykey", "masterkey",
    "signingkey", "subscriptionkey", "clientkey", "xmsencryptionkey", "clientassertion",
    "signature", "authorization", "cookie",
}
-- These describe a credential rather than hold it: secretName, tokenFile, ...
local descriptive = {
    "name", "names", "namespace", "file", "path", "dir", "ref", "type", "kind", "id", "ids",
    "length", "size", "ttl", "expiry", "expires", "expiration", "url", "uri", "endpoint",
    "source", "provider", "count", "version", "request", "requests", "class", "audience",
    "audiences", "method", "algorithm", "mode", "scope", "scopes", "error", "err", "reason",
    "status", "state", "format", "policy", "failed", "failure",
}
-- Names that always hold a credential, even after another word and ": ".
local spaced = set(
    "authorization", "proxyauthorization", "cookie", "setcookie", "password", "passwd", "pwd",
    "passphrase", "clientsecret", "clientassertion", "accountkey", "accesskey", "apikey", "xapikey",
    "xauthtoken", "accesstoken", "refreshtoken", "idtoken", "sastoken", "sharedaccesskey",
    "ocpapimsubscriptionkey")
-- An HTTP header value runs to the end of its line: "Cookie: a=1; auth=2".
local headers = set("authorization", "proxyauthorization", "cookie", "setcookie")
local closers = { [")"] = "%(", ["]"] = "%[", ["}"] = "{" }
local placeholders = set(
    "true", "false", "null", "nil", "none", "<nil>", "empty", "***stripped***", "<redacted>",
    "redacted", REDACTED:lower())
local schemes = set(
    "bearer", "basic", "digest", "negotiate", "ntlm", "pop", "token", "sharedkey", "sharedkeylite",
    "sharedaccesssignature")

local function secret_key(key)
    local k = key:lower():gsub("[_%.%-]", "")
    if secret_exact[k] then return k end
    for _, word in ipairs(descriptive) do
        if #k > #word and k:sub(-#word) == word then return end
    end
    for _, word in ipairs(secret_words) do
        if k:find(word, 1, true) then return k end
    end
end

local function placeholder(value)
    return value == "" or placeholders[value:lower()] or value:match("^&?{%s*}$")
        or value:match("^map%[%s*%]$") or value:match("^%[%s*%]$")
end

local function backslashes(text, i)
    local _, e = text:find("^\\*", i)
    return e and math.max(e - i + 1, 0) or 0
end

-- A quote opened after `level` backslashes closes after the same number; JSON
-- inside a quoted log value is escaped one level deeper than the value itself.
local function closes(count, level)
    return count >= level and (count - level) % (2 * level + 2) == 0
end

local function preceding_backslashes(text, i, floor)
    local count = 0
    while i - count - 1 >= floor and text:byte(i - count - 1) == 92 do count = count + 1 end
    return count
end

local function closing_quote(text, from, level, quote)
    local i = from
    while true do
        i = text:find(quote, i, true)
        if not i then return end
        if closes(preceding_backslashes(text, i, from), level) then return i - level end
        i = i + 1
    end
end

-- End of a balanced {...} or [...] value, ignoring brackets inside strings.
local function container_end(text, open)
    local stack, level, inside = {}, nil, false
    for i = open, #text do
        local c = text:byte(i)
        if c == 34 then
            local count = preceding_backslashes(text, i, open)
            level = level or count
            if closes(count, level) then inside = not inside end
        elseif not inside then
            if c == 123 or c == 91 then
                stack[#stack + 1] = c == 123 and 125 or 93
            elseif c == 125 or c == 93 then
                if stack[#stack] ~= c then return end
                stack[#stack] = nil
                if #stack == 0 then return i end
            end
        end
    end
end

-- Drops trailing brackets that the value did not open: "(password=abc)".
local function trim_closers(text, s, e)
    local value, excess = text:sub(s, e), {}
    while e >= s do
        local c = text:sub(e, e)
        local open = closers[c]
        if not open then break end
        if not excess[c] then
            local _, opened = value:gsub(open, "")
            local _, closed = value:gsub("%" .. c, "")
            excess[c] = closed - opened
        end
        if excess[c] <= 0 then break end
        excess[c], e = excess[c] - 1, e - 1
    end
    return e
end

-- A bracket or quote after a value closes something opened before it only if
-- the whole message balances: "[flock password=a] b]" has one "[" for two "]",
-- so the first "]" may belong to the password. Both passes are linear.
local openers = { ["("] = ")", ["["] = "]", ["{"] = "}" }
local function enclosing_ends(text)
    local ends, marks, count = {}, {}, {}
    local i = text:find("[()%[%]{}\"']")
    while i do
        local c = text:sub(i, i)
        marks[#marks + 1] = i
        if openers[c] then
            count[openers[c]] = (count[openers[c]] or 0) + 1
        elseif closers[c] then
            ends[i] = count[c] or 0
            count[c] = math.max(ends[i] - 1, 0)
        else
            count[c] = (count[c] or 0) + 1
            ends[i] = count[c] % 2 == 0
        end
        i = text:find("[()%[%]{}\"']", i + 1)
    end
    local need = {}
    for m = #marks, 1, -1 do
        i = marks[m]
        local c = text:sub(i, i)
        if openers[c] then
            need[openers[c]] = math.max((need[openers[c]] or 0) - 1, 0)
        elseif closers[c] then
            need[c] = (need[c] or 0) + 1
            ends[i] = ends[i] >= need[c]
        else
            ends[i] = ends[i] and count[c] % 2 == 0
        end
    end
    return ends
end

-- Whitespace alone cannot delimit an opaque value (e.g. Go's %v of a
-- mount-option list), not even before a flag, "key=" or key="value".
local function certain_end(text, last, ends, bare)
    local i = last + 1
    if text:find("^%s*$", i) then return true end
    if text:find("^[,;&]", i) then
        return text:find("^%s*$", i + 1) or text:find("^%s*\\*[\"'{%[]", i + 1)
            or text:find("^%s*[%a_][%w_.%-]*%s*[=:]", i + 1)
    end
    if closers[text:sub(i, i)] then return ends(i) end
    return bare and text:find("^[\"']", i) and (i == #text or text:find("^[%s,;&)%]}]", i + 1)) and ends(i)
end

-- Parsers run only after recognizing an assignment. No span means that the
-- value may extend to the end of the message. Text can follow a placeholder in
-- "token: none left", but in "password=true abc" it can be part of the value.
local function value_span(text, v, ends, prose)
    local level = backslashes(text, v)
    local c = text:sub(v + level, v + level)
    if c == '"' or (c == "'" and level == 0) then
        local from = v + level + 1
        local close = closing_quote(text, from, level, c)
        if not close or not certain_end(text, close + level, ends) then return end
        return from, close - 1
    end
    if level > 0 then return end
    local open = text:match("^&?{", v) or text:match("^map%[", v) or text:match("^%[", v)
    if open then
        local e = container_end(text, v + #open - 1)
        if e and (certain_end(text, e, ends) or (prose and placeholder(text:sub(v, e)))) then return v, e end
        return
    end
    local s, e = text:find("^[^%s'\"<>\\]+", v)
    if not s then
        s, e = text:find("^<%a+>", v)
        if s and placeholder(text:sub(s, e)) and (prose or certain_end(text, e, ends, true)) then return s, e end
        return
    end
    -- Only another key ends an unquoted value: "a=1,2;b=3", "sig=a&se=b".
    local cut = text:sub(s, e):find("[,;&][%a_][%w_%.%-]*=")
    if cut then e = s + cut - 2 end
    -- Keep a list separator and the brackets around a pair: "{Password:abc}".
    if e >= s and text:find("^[,;]", e) then
        if not certain_end(text, e - 1, ends, true) then return end
        e = e - 1
    end
    e = trim_closers(text, s, e)
    if e < s then return end
    -- An authorization scheme names the credential that follows it.
    if schemes[text:sub(s, e):lower()] then
        local _, credential = text:find("^[ \t]+[^%s'\"\\]+", e + 1)
        e = credential or e
    end
    if certain_end(text, e, ends, true)
        or (prose and placeholder(text:sub(s, e)) and text:find("^%s", e + 1)) then return s, e end
end

-- The value of a header runs to the end of the line or of its quoted argument:
-- "Cookie: a=1; auth=2", -H 'Authorization: Bearer abc'.
local function header_span(text, v, ends)
    if text:find("^[\"']", v) then return value_span(text, v, ends) end
    local stop, from = #text + 1, v
    while true do
        local i, _, c = text:find("([\r\n\\\"'])", from)
        if not i then break end
        if c == "\\" then return end
        if (c ~= '"' and c ~= "'") or (ends(i) and (i == #text or text:find("^[%s,)%]}]", i + 1))) then
            stop = i
            break
        end
        from = i + 1
    end
    local e = stop - 1
    while e >= v and text:find("^[ \t]", e) do e = e - 1 end
    if e < v then return end
    return v, e
end

-- Go wraps errors as "failed to get token: <cause>", so a value after ": "
-- needs a label: a credential name, an identifier such as client_secret or
-- storageAccountKey, a file path, or a word at the start of the line, after
-- punctuation such as "] " or "{", or after a list bullet. Azure SDK errors
-- start with credential types: "DefaultAzureCredential: ".
local function label(text, s, e, key)
    if spaced[key] then return true end
    local name = text:sub(s, e)
    if name:find("[_%.%-]") or name:find("^%l+%u") then return true end
    -- A file path is a label, a URL is not: "/run/secrets/token: abc".
    local open = s
    while open > 1 and text:find("^[%w_.~/-]", open - 1) do open = open - 1 end
    if open < s and text:find("^~?/", open) and not text:find("^://", open - 1) then return true end
    if key:find("credential", 1, true) then return false end
    local p = s - 1
    while p > 0 and text:find("^[ \t]", p) do p = p - 1 end
    if p == 0 or (p > 1 and text:find("^\\[nrt]", p - 1)) then return true end
    local prev = text:sub(p, p)
    if prev:find("^[%[%]{(,;&|\"']") then return true end
    return (prev == "-" or prev == "*") and (p == 1 or text:find("^[ \t]", p - 1) ~= nil)
end

-- A failed file operation prints its cause after the path, which can end like a
-- credential name: "open /a/token: <cause>". A caller can repeat the path:
-- failed to read token file "/a/token": open /a/token: <cause>.
local file_errors = {
    "no such file or directory", "file does not exist", "permission denied", "operation not permitted",
    "is a directory", "not a directory", "input/output error", "too many open files",
    "too many levels of symbolic links", "read-only file system", "no space left on device",
    "device or resource busy", "stale file handle", "stale nfs file handle",
    "transport endpoint is not connected",
}
local function file_error(text, i)
    local _, at = text:find("^\\*[\"']?: ", i)
    if not at then return end
    local _, operation = text:find("^%l+ /[^%s:]+: ", at + 1)
    at = (operation or at) + 1
    local cause = text:sub(at, at + 63):lower()
    for _, err in ipairs(file_errors) do
        if cause:sub(1, #err) == err and not cause:find("^%w", #err + 1) then return true end
    end
end

-- Return a value position, its parser and whether prose can follow the value,
-- or nothing for prose and comparisons.
local function assignment(text, s, e, key)
    -- A source position in a klog header or a stack trace: "token_source.go:188".
    if text:find("^%.go:%d+%f[%W]", e - 2) or file_error(text, e + 1) then return end
    local j, quoted = e + 1, false
    local count = backslashes(text, j)
    local q = text:sub(j + count, j + count)
    if q == '"' or (q == "'" and count == 0) then
        -- Go prints request errors as: Post "https://host/oauth2/v2.0/token": <cause>.
        local open = s
        while open > 1 and text:find("^[^%s\"']", open - 1) do open = open - 1 end
        if text:find("^%a[%w+.%-]*://", open)
            and not text:find("^:%s*\\*[\"'{%[]", j + count + 1) then return end
        quoted, j = true, j + count + 1
    end
    local _, w1 = text:find("^[ \t]*", j)
    local sep, next2 = text:sub(w1 + 1, w1 + 1), text:sub(w1 + 2, w1 + 3)
    local next1 = next2:sub(1, 1)
    if sep == "=" then
        if next1 == "=" or next1 == "~" then return end
    elseif sep == ":" then
        if next2 == "//" or next1 == ":" or next1 == "=" then return end
    else
        local flag = text:sub(s - 2, s - 1) == "--"
            or (text:sub(s - 1, s - 1) == "-" and (s == 2 or text:find("^[%s\"']", s - 2) ~= nil))
        if quoted or w1 < j or not flag or sep == "" or sep == "-" then return end
        return w1 + 1, value_span, true
    end
    local _, w2 = text:find("^[ \t]*", w1 + 2)
    -- An escaped line break after the colon separates prose the same way a space does.
    if sep == ":" and not quoted and (headers[key] or w1 >= j or w2 >= w1 + 2 or text:find("^\\+[nrt]", w1 + 2)) then
        if not label(text, s, e, key) then return end
        if headers[key] then return w2 + 1, header_span end
    end
    return w2 + 1, value_span, sep == ":"
end

local function redact_pairs(text)
    local out, last, i, balanced = {}, 1, 1, nil
    local function ends(at)
        balanced = balanced or enclosing_ends(text)
        return balanced[at]
    end
    while true do
        local s, e = text:find("[%a_][%w_%.%-]*", i)
        if not s then break end
        i = e + 1
        -- The letter of an escaped "\\n" or "\\t" is not part of the name after it.
        if text:sub(s - 1, s - 1) == "\\" then
            local _, u = text:find("^u%x%x%x%x", s)
            if u then s = u + 1 elseif text:find("^[nrt]", s) then s = s + 1 end
        end
        local key = s <= e and secret_key(text:sub(s, e))
        local start, parse, prose
        if key then start, parse, prose = assignment(text, s, e, key) end
        if start then
            local vs, ve = parse(text, start, ends, prose)
            if not vs then vs, ve = start, #text end
            i = ve + 1
            if not placeholder(text:sub(vs, ve)) then
                out[#out + 1] = text:sub(last, vs - 1)
                out[#out + 1] = REDACTED
                last = i
            end
        end
    end
    out[#out + 1] = text:sub(last)
    return table.concat(out)
end

local BEGIN_KEY = "%-%-%-%-%-BEGIN [%u%d ]*PRIVATE KEY%-%-%-%-%-"
local END_KEY = "%-%-%-%-%-END [%u%d ]*PRIVATE KEY%-%-%-%-%-"

-- The text after a klog header or an entrypoint.sh date. entrypoint.sh uses
-- GNU date -u; its APT helper logs without AM or PM.
local function log_body(text)
    return text:match("^[IWEF]%d%d%d%d %d%d:%d%d:%d%d%.%d%d%d%d%d%d +%d+ [%w_.-]+:%d+%] (.*)$")
        or text:match("^%a%a%a %a%a%a +%d%d? %d%d:%d%d:%d%d [AP]M UTC %d%d%d%d (.+)$")
        or text:match("^%a%a%a %a%a%a +%d%d? %d%d:%d%d:%d%d UTC %d%d%d%d (.+)$")
        or text
end

local function mixed(text)
    return text:find("%u") and text:find("%l") and text:find("%d")
end

-- Whether a message can be part of a PEM body, which is Base64 without spaces.
-- After BEGIN, any message without spaces counts, and so does a long Base64
-- run after other text. Without BEGIN (lost), only a full Base64 line does.
local function key_material(text, open)
    text = log_body(text)
    local s, e = text:find("[^%s\"'|>]"), #text
    while s and e >= s and text:find("^[%s\"',\\]", e) do e = e - 1 end
    local body = s and text:sub(s, e) or ""
    if not open then return #body >= 40 and body:find("^[%w+/]+=*$") and mixed(body) end
    if body == "" then return false end
    if not body:find("%s") or body:find("^Proc%-Type:") or body:find("^DEK%-Info:") then return true end
    for run in body:gmatch("[%w+/=]+") do
        if #run >= 40 then return true end
    end
    local last = body:match("[^%s]+$"):match("[%w+/=]+$")
    return last and #last >= 16 and (last:find("=$") or mixed(last))
end

-- Only an explicit END closes a key: neither elapsed time nor a line count
-- says anything about the end of a multi-message PEM value. Until then, hide
-- just the messages that can be key material, so that a BEGIN without an END
-- does not hide every later diagnostic. When earlier messages are unknown,
-- `open` is "maybe": a key can be open until the first ordinary message.
local function redact_private_keys(text, open)
    local out, pos = {}, 1
    local s, b = text:find(END_KEY), text:find(BEGIN_KEY)
    if s and (not b or s < b) then
        if s > 1 then out[1] = REDACTED end
        pos = s
    elseif open then
        local hide = key_material(text:sub(1, b and b - 1), true)
        if not b then return hide and REDACTED or text, open == true or (hide and open) end
        if hide then out[1], pos = REDACTED, b end
    end
    while true do
        local _, e = text:find(BEGIN_KEY, pos)
        if not e then break end
        out[#out + 1] = text:sub(pos, e)
        s = text:find(END_KEY, e + 1)
        if not s then
            if e < #text then out[#out + 1] = REDACTED end
            return table.concat(out), true
        end
        if s > e + 1 then out[#out + 1] = REDACTED end
        pos = s
    end
    if pos == 1 and key_material(text) then return REDACTED, true end
    out[#out + 1] = text:sub(pos)
    return table.concat(out), false
end

-- Patterns that start with a run such as "%a[%w]*" retry at every character
-- of the run, so a long log line would take quadratic time. These scanners
-- anchor at "://" or "eyJ" instead.
local function has_scheme(text, at)
    local i = at - 1
    while i > 0 and text:find("^[%w+.%-]", i) do
        if text:find("^%a", i) then return true end
        i = i - 1
    end
end

local function redact_url_passwords(text)
    return (text:gsub("()(://[^/%s:@]*:)([^/%s@]+)@", function(at, prefix, password)
        if has_scheme(text, at) and not placeholder(password) then return prefix .. REDACTED .. "@" end
    end))
end

-- A JWT header and payload are base64url JSON objects, so both start "eyJ".
local function redact_jwts(text)
    local out, last, pos = {}, 1, 1
    while true do
        local s = text:find("eyJ", pos, true)
        if not s then break end
        local _, run = text:find("^[%w_%-]+", s)
        local _, e = text:find("^%.eyJ[%w_%-]+%.[%w_%-]*", run + 1)
        if run > s + 2 and e then
            out[#out + 1] = text:sub(last, s - 1)
            out[#out + 1] = REDACTED
            last, pos = e + 1, e + 1
        else
            -- A later "eyJ" in the same run has the same, failing, suffix.
            pos = run + 1
        end
    end
    out[#out + 1] = text:sub(last)
    return table.concat(out)
end

local function redact_text(text)
    text = redact_url_passwords(redact_pairs(text))
    text = text:gsub("([Bb][Ee][Aa][Rr][Ee][Rr]%s+)([%w%-._~+/]+=*)", function(prefix, token)
        -- Leave prose such as "bearer token" readable.
        if #token >= 16 or not token:match("^%a+$") then return prefix .. REDACTED end
    end)
    return redact_jwts(text)
end

local levels = { F = 1, E = 2, W = 3, I = 4 }
local function level_of(container, text)
    local severity = text:match("^([IWEF])%d%d%d%d %d%d:%d%d:%d%d%.%d%d%d%d%d%d +%d+ [%w_.-]+:%d+%] ")
    if severity then return levels[severity] end
    if container == "lustre-loader" or container == "azurelustre" then
        local body = log_body(text)
        if body:match("^Error[: ]") or body == "Cannot find any ethernet network interface" then
            return levels.E
        end
        if body:match("^WARNING:") or body == "LNet module not loaded; deferring recovery to sidecar restart." then
            return levels.W
        end
    end
    return levels.I
end

-- Keep a tab; show other control characters (such as ANSI colors) as \xNN.
local function printable(text)
    return (text:gsub("[%z\1-\8\10-\31\127]", function(c)
        return string.format("\\x%02X", c:byte())
    end))
end

local function bounded(text)
    if #text <= MAX_MESSAGE then return text end
    local cut = MAX_MESSAGE
    -- Do not split a UTF-8 sequence.
    while cut > 0 and text:byte(cut + 1) >= 0x80 and text:byte(cut + 1) < 0xC0 do cut = cut - 1 end
    return text:sub(1, cut) .. " [truncated]"
end

local function dns_name(value)
    return type(value) == "string" and #value <= 253 and value:match("^[a-z0-9][a-z0-9.%-]*$")
end

-- The CRI parser also emits unmatched lines, using read-time. Only accept its
-- parsed stream, fragment flag and RFC3339 time matching the Forward envelope.
local function cri_record(record, timestamp)
    if record.stream ~= "stdout" and record.stream ~= "stderr" then return false end
    local flag = record._p or record.logtag
    if flag ~= "F" and flag ~= "P" then return false end
    if record.logtag and record.logtag ~= flag then return false end
    if type(record.time) ~= "string" or type(timestamp) ~= "table" then return false end
    local wall, rest = record.time:match("^(%d%d%d%d%-%d%d%-%d%dT%d%d:%d%d:%d%d)(.*)$")
    if not wall then return false end
    local fraction, zone = rest:match("^%.(%d+)(.*)$")
    zone = zone or rest
    local offset = 0
    if zone ~= "Z" then
        local sign, hours, mins = zone:match("^([+-])(%d%d):(%d%d)$")
        if not sign or tonumber(hours) > 23 or tonumber(mins) > 59 then return false end
        offset = (tonumber(hours) * 3600 + tonumber(mins) * 60) * (sign == "-" and -1 or 1)
    end
    fraction = fraction or ""
    if #fraction > 9 then return false end
    local nsec = tonumber((fraction .. "000000000"):sub(1, 9))
    -- Fluent Bit can truncate a fractional-second round trip (e.g. 15 ns
    -- becomes 14). Accept that specific result, not an arbitrary 1 ns drift.
    return (timestamp.nsec == nsec or timestamp.nsec == math.floor(nsec / 1e9 * 1e9))
        and os.date("!%Y-%m-%dT%H:%M:%S", timestamp.sec + offset) == wall
end

-- Fluent Bit keeps the FIRST frame's flag and time but the LAST frame's
-- offset. A timeout also emits P, and a restart can leave a bare final F. So
-- check every record against its log file. `offset` is how far the frames of a
-- log are accounted for. Each stream has the start of an unfinished message
-- (`partial`, `first`), whether that start is `known`, and its key state.
local SCAN, MAX_JOIN = 1024 * 1024, 96 * 1024
-- The year keeps an offset inside a timestamp from matching.
local FRAME = "^(%d%d%d%d%-%S+) (std%a+) ([PF]) (.-)\r?$"
local function copy_log(log)
    local copy = {file = log.file, offset = log.offset or 0}
    for _, stream in ipairs({"stdout", "stderr"}) do
        local s = log[stream] or {known = true, key = "maybe"}
        copy[stream] = {known = s.known, partial = s.partial, first = s.first, key = s.key}
    end
    return copy
end

local function read_at(file, offset, size)
    return file:seek("set", offset) and file:read(size) or ""
end

-- Account for the frames before `to` that did not arrive as complete messages:
-- fragments, rejected messages, and everything read before a restart. The log
-- itself thus restores the state, including a private key that is still open.
local function catch_up(log, to)
    local from, pos = log.offset, 1
    if to - from > SCAN then
        from = to - SCAN
        for _, s in ipairs({log.stdout, log.stderr}) do
            s.known, s.partial, s.first, s.key = false, nil, nil, s.key or "maybe"
        end
    end
    local bytes = to > from and read_at(log.file, from, to - from) or ""
    -- A shortened range can start in the middle of a frame.
    if from > log.offset then pos = (bytes:find("\n", 1, true) or #bytes) + 1 end
    for line in bytes:sub(pos):gmatch("([^\n]*)\n") do
        local time, stream, mark, body = line:match(FRAME)
        local s = log[stream]
        if s then
            local text = (s.partial or "") .. body
            if mark == "F" or #text > MAX_JOIN then
                s.key = select(2, redact_private_keys(text, s.key))
                s.known, s.partial, s.first = mark == "F", nil, nil
            else
                s.partial, s.first = text, s.first or time
            end
        end
    end
    log.offset = to
end

-- Return the log as it is after the record, if the record is a complete message
-- in it: the exact same-stream P*F sequence back to a known boundary.
local function accept(log, record, flag, text)
    local offset = record.cri_offset
    if offset < log.offset then return end
    local bytes = read_at(log.file, offset, #text + 128)
    local stop = bytes:find("\n", 1, true)
    if not stop then return end
    local time, stream, mark, body = bytes:sub(1, stop - 1):match(FRAME)
    if mark ~= "F" or stream ~= record.stream or text:sub(#text - #body + 1) ~= body then return end
    -- Another file can have a similar frame here, so change only a copy.
    log = copy_log(log)
    catch_up(log, offset)
    local s = log[stream]
    if not s.known or (s.partial or "") .. body ~= text or (s.first or time) ~= record.time
        or (s.partial and "P" or "F") ~= flag then return end
    log.offset, s.partial, s.first = offset + stop, nil, nil
    return log
end

-- The first line, with its timestamp, identifies a log file.
local function first_line(file)
    return read_at(file, 0, 512):match("^%d[^\n]*")
end

-- After a rotation, Fluent Bit reads the new file while lines of the renamed
-- one, with the same tag, are still queued, so follow both. A renamed file is
-- reachable only through a handle from before the rotation. The new file
-- continues from the renamed one's end, not from its last queued line, so a
-- key that spans both files stays open in the right order.
local function follow_new_file(logs, tag, record)
    -- Open the selected tail file, never a path from the log.
    local name = tag:match("^kube%.var%.log%.containers%.([%w_.%-]+%.log)$")
    local prefix = record.kubernetes_pod_name .. "_" .. record.kubernetes_namespace_name .. "_" .. record.ContainerName .. "-"
    if not name or name:sub(1, #prefix) ~= prefix then return end
    local file = io.open("/var/log/containers/" .. name, "rb")
    if not file then return end
    local older, line = logs.current, first_line(file)
    if not line or (older and line == first_line(older.file)) then
        file:close()
        return
    end
    local log = copy_log(older or {})
    if older then
        catch_up(log, older.file:seek("end"))
        if logs.renamed then logs.renamed.file:close() end
        logs.renamed = older
    end
    log.file, log.offset = file, 0
    logs.current = log
    return true
end

-- An open handle keeps a deleted log on disk, so close those of containers that
-- were silent between two sweeps. The log restores the state if one resumes.
-- Counting sweeps, not seconds, keeps the handles while Fluent Bit is paused.
local SWEEP_SECONDS = 300
local active, idle, swept = {}, {}, os.time()
local function followed_logs(tag)
    if os.time() - swept >= SWEEP_SECONDS then
        for _, logs in pairs(idle) do
            if logs.current then logs.current.file:close() end
            if logs.renamed then logs.renamed.file:close() end
        end
        active, idle, swept = {}, active, os.time()
    end
    active[tag], idle[tag] = active[tag] or idle[tag] or {}, nil
    return active[tag]
end

-- Return the log of a complete message.
local function locate(tag, record, text)
    local flag, logs = record._p or record.logtag, followed_logs(tag)
    local function try(name)
        local log = logs[name] and accept(logs[name], record, flag, text)
        logs[name] = log or logs[name]
        return log
    end
    return try("current") or try("renamed") or (follow_new_file(logs, tag, record) and try("current"))
end

local function validated_message(tag, timestamp, metadata, record)
    local text, offset = record.log, record.cri_offset
    if text == nil then text = record.message end
    if type(text) ~= "string" or (record.log ~= nil and record.message ~= nil)
        or type(offset) ~= "number" or offset < 0
        or record.multiline_truncated or metadata.multiline_truncated
        or not cri_record(record, timestamp) or not dns_name(record.ContainerName)
        or not dns_name(record.kubernetes_pod_name) or not dns_name(record.kubernetes_host) then return end
    local log = locate(tag, record, text)
    if not log then return end
    text = text:gsub("\r?\n$", "")
    local clean, state = nil, log[record.stream]
    clean, state.key = redact_private_keys(text, state.key)
    return text, clean
end

local function output_record(record, text, level)
    return {
        GenevaRedaction = "applied", Message = bounded(printable(text)), Level = level,
        ContainerName = record.ContainerName, PodName = record.kubernetes_pod_name,
        NamespaceName = record.kubernetes_namespace_name, Node = record.kubernetes_host,
    }
end

function redact(tag, timestamp, _, metadata, record)
    local text, clean = validated_message(tag, timestamp, metadata, record)
    if text then
        return 2, timestamp, metadata, output_record(record, redact_text(clean), level_of(record.ContainerName, text))
    end
    return 2, timestamp, metadata, {rejected = true}
end

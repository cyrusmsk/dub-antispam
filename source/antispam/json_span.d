/**
 * Allocation-free JSON scanning.
 *
 * The registry dump is large (hundreds of MB), so the core never builds a DOM.
 * It walks the original text and hands out slices. The same module is compiled
 * for native D and for WebAssembly.
 */
module antispam.json_span;

import antispam.text : Str, ieq, isJsonWs, parseLong;
import antispam.text : trim;

private enum maxDepth = 64;

struct JsonSpan
{
    Str raw;
    bool valid;

    pure nothrow @nogc @safe
    bool isString() const
    {
        return raw.length >= 2 && raw[0] == '"' && raw[$ - 1] == '"';
    }

    pure nothrow @nogc @safe
    bool isObject() const
    {
        return raw.length >= 2 && raw[0] == '{' && raw[$ - 1] == '}';
    }

    pure nothrow @nogc @safe
    bool isArray() const
    {
        return raw.length >= 2 && raw[0] == '[' && raw[$ - 1] == ']';
    }

    /// String contents without the surrounding quotes. Escape sequences are
    /// left untouched: they are not significant for scoring and decoding would
    /// require an allocation or a scratch arena.
    pure nothrow @nogc @safe
    Str stringValue() const
    {
        return isString ? raw[1 .. $ - 1] : raw;
    }

    pure nothrow @nogc @safe
    long longValue() const
    {
        return parseLong(raw);
    }
}

private pure nothrow @nogc @safe
bool skipWs(Str s, ref size_t i)
{
    while (i < s.length && isJsonWs(s[i]))
        ++i;
    return i < s.length;
}

private pure nothrow @nogc @safe
bool skipString(Str s, ref size_t i)
{
    if (i >= s.length || s[i] != '"')
        return false;
    ++i;
    while (i < s.length)
    {
        char c = s[i++];
        if (c == '\\')
        {
            if (i >= s.length)
                return false;
            ++i;
        }
        else if (c == '"')
            return true;
    }
    return false;
}

private pure nothrow @nogc @safe
bool skipValue(Str s, ref size_t i, uint depth = 0)
{
    if (depth > maxDepth)
        return false;
    if (!skipWs(s, i))
        return false;

    char c = s[i];
    if (c == '"')
        return skipString(s, i);

    if (c == '{')
    {
        ++i;
        if (!skipWs(s, i))
            return false;
        if (s[i] == '}')
        {
            ++i;
            return true;
        }
        while (true)
        {
            if (!skipWs(s, i) || !skipString(s, i))
                return false;
            if (!skipWs(s, i) || s[i] != ':')
                return false;
            ++i;
            if (!skipValue(s, i, depth + 1))
                return false;
            if (!skipWs(s, i))
                return false;
            if (s[i] == ',')
            {
                ++i;
                continue;
            }
            if (s[i] == '}')
            {
                ++i;
                return true;
            }
            return false;
        }
    }

    if (c == '[')
    {
        ++i;
        if (!skipWs(s, i))
            return false;
        if (s[i] == ']')
        {
            ++i;
            return true;
        }
        while (true)
        {
            if (!skipValue(s, i, depth + 1))
                return false;
            if (!skipWs(s, i))
                return false;
            if (s[i] == ',')
            {
                ++i;
                continue;
            }
            if (s[i] == ']')
            {
                ++i;
                return true;
            }
            return false;
        }
    }

    // Number, true, false, null.
    size_t start = i;
    while (i < s.length)
    {
        char d = s[i];
        if (isJsonWs(d) || d == ',' || d == ']' || d == '}')
            break;
        ++i;
    }
    return i > start;
}

/**
 * Parse one complete JSON value from `s`. Leading and trailing whitespace is
 * allowed, but trailing non-whitespace is rejected.
 */
pure nothrow @nogc @safe
bool parseRoot(Str s, out JsonSpan outValue)
{
    outValue = JsonSpan.init;
    size_t i = 0;
    if (!skipWs(s, i))
        return false;
    size_t start = i;
    if (!skipValue(s, i))
        return false;
    size_t end = i;
    skipWs(s, i);
    if (i != s.length)
        return false;
    outValue = JsonSpan(s[start .. end], true);
    return true;
}

/// Iterate the members of a JSON object.
struct ObjectCursor
{
    private Str src;
    private size_t pos;
    private bool first;
    private bool done;
    private bool bad;

    pure nothrow @nogc @safe
    this(Str object)
    {
        src = object;
        size_t i = 0;
        if (skipWs(src, i) && i < src.length && src[i] == '{')
        {
            pos = i + 1;
            first = true;
        }
        else
        {
            pos = 0;
            done = true;
            bad = true;
        }
    }

    pure nothrow @nogc @safe
    bool next(out Str key, out JsonSpan value)
    {
        key = null;
        value = JsonSpan.init;
        if (done || bad)
            return false;

        size_t i = pos;
        if (!skipWs(src, i))
        {
            bad = done = true;
            return false;
        }
        if (src[i] == '}')
        {
            pos = i + 1;
            done = true;
            return false;
        }
        if (!first)
        {
            if (src[i] != ',')
            {
                bad = done = true;
                return false;
            }
            ++i;
            if (!skipWs(src, i))
            {
                bad = done = true;
                return false;
            }
        }
        first = false;

        size_t keyStart = i;
        if (!skipString(src, i))
        {
            bad = done = true;
            return false;
        }
        size_t keyEnd = i;
        if (!skipWs(src, i) || i >= src.length || src[i] != ':')
        {
            bad = done = true;
            return false;
        }
        ++i;
        if (!skipWs(src, i))
        {
            bad = done = true;
            return false;
        }
        size_t valueStart = i;
        if (!skipValue(src, i))
        {
            bad = done = true;
            return false;
        }
        key = src[keyStart + 1 .. keyEnd - 1];
        value = JsonSpan(src[valueStart .. i], true);
        pos = i;
        return true;
    }

    pure nothrow @nogc @safe
    bool failed() const
    {
        return bad;
    }
}

/// Iterate the elements of a JSON array.
struct ArrayCursor
{
    private Str src;
    private size_t pos;
    private bool first;
    private bool done;
    private bool bad;

    pure nothrow @nogc @safe
    this(Str array)
    {
        src = array;
        size_t i = 0;
        if (skipWs(src, i) && i < src.length && src[i] == '[')
        {
            pos = i + 1;
            first = true;
        }
        else
        {
            pos = 0;
            done = true;
            bad = true;
        }
    }

    pure nothrow @nogc @safe
    bool next(out JsonSpan value)
    {
        value = JsonSpan.init;
        if (done || bad)
            return false;

        size_t i = pos;
        if (!skipWs(src, i))
        {
            bad = done = true;
            return false;
        }
        if (src[i] == ']')
        {
            pos = i + 1;
            done = true;
            return false;
        }
        if (!first)
        {
            if (src[i] != ',')
            {
                bad = done = true;
                return false;
            }
            ++i;
            if (!skipWs(src, i))
            {
                bad = done = true;
                return false;
            }
        }
        first = false;

        size_t start = i;
        if (!skipValue(src, i))
        {
            bad = done = true;
            return false;
        }
        value = JsonSpan(src[start .. i], true);
        pos = i;
        return true;
    }

    pure nothrow @nogc @safe
    bool failed() const
    {
        return bad;
    }
}

/// Find `key` in a JSON object and return its value span.
pure nothrow @nogc @safe
bool findField(Str object, Str key, out JsonSpan value)
{
    value = JsonSpan.init;
    auto cursor = ObjectCursor(object);
    Str name;
    JsonSpan candidate;

    while (cursor.next(name, candidate))
    {
        if (ieq(name, key))
        {
            value = candidate;
            return true;
        }
    }
    return false;
}

/// Count the elements in a JSON array.
pure nothrow @nogc @safe
size_t arrayLength(Str array)
{
    size_t n = 0;
    auto cursor = ArrayCursor(array);
    JsonSpan item;
    while (cursor.next(item))
        ++n;
    return n;
}

/// Get a single array element by index. Intended for small arrays.
pure nothrow @nogc @safe
bool arrayAt(Str array, size_t index, out JsonSpan value)
{
    value = JsonSpan.init;
    auto cursor = ArrayCursor(array);
    JsonSpan item;
    size_t i = 0;
    while (cursor.next(item))
    {
        if (i == index)
        {
            value = item;
            return true;
        }
        ++i;
    }
    return false;
}

/// Convenience: find a field and require it to be a string.
pure nothrow @nogc @safe
bool findString(Str object, Str key, out Str value)
{
    JsonSpan span;
    value = null;
    if (!findField(object, key, span) || !span.isString)
        return false;
    value = span.stringValue();
    return true;
}

/// Convenience: find a field and require it to be a number.
pure nothrow @nogc @safe
bool findLong(Str object, Str key, out long value)
{
    JsonSpan span;
    value = 0;
    if (!findField(object, key, span))
        return false;
    value = parseLong(trim(span.raw));
    return true;
}

/// Convenience: find a boolean field.
pure nothrow @nogc @safe
bool findBool(Str object, Str key, out bool value)
{
    JsonSpan span;
    value = false;
    if (!findField(object, key, span))
        return false;
    value = ieq(trim(span.raw), "true");
    return true;
}

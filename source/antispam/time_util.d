/**
 * Minimal ISO-8601 parsing for registry timestamps.
 *
 * The dump uses `YYYY-MM-DDTHH:MM:SSZ`. We only need second precision and
 * dates after 1970, so this stays allocation-free and works under `-betterC`.
 */
module antispam.time_util;

import antispam.text : Str, isAsciiDigit, isJsonWs;

pure nothrow @nogc @safe
private int readDigits(Str s, size_t start, size_t count)
{
    if (start + count > s.length)
        return -1;
    int v = 0;
    foreach (i; start .. start + count)
    {
        if (!isAsciiDigit(s[i]))
            return -1;
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

pure nothrow @nogc @safe
private bool isLeapYear(int y)
{
    return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
}

pure nothrow @nogc @safe
private int daysInMonth(int y, int m)
{
    static immutable int[13] days = [
        0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    ];
    if (m < 1 || m > 12)
        return 0;
    if (m == 2 && isLeapYear(y))
        return 29;
    return days[m];
}

/// Return Unix seconds, or 0 when the timestamp cannot be parsed.
pure nothrow @nogc @safe
long parseIso8601(Str timestamp)
{
    Str s = timestamp;
    // Tolerate surrounding whitespace (callers usually pass a JSON string
    // value, which is already trimmed).
    size_t a = 0;
    size_t b = s.length;
    while (a < b && isJsonWs(s[a]))
        ++a;
    while (b > a && isJsonWs(s[b - 1]))
        --b;
    s = s[a .. b];

    if (s.length < 19 || s[4] != '-' || s[7] != '-' || s[10] != 'T' ||
        s[13] != ':' || s[16] != ':')
        return 0;

    int y = readDigits(s, 0, 4);
    int mo = readDigits(s, 5, 2);
    int d = readDigits(s, 8, 2);
    int h = readDigits(s, 11, 2);
    int mi = readDigits(s, 14, 2);
    int sec = readDigits(s, 17, 2);

    if (y < 1970 || mo < 1 || mo > 12 || d < 1 ||
        d > daysInMonth(y, mo) || h < 0 || h > 23 ||
        mi < 0 || mi > 59 || sec < 0 || sec > 60)
        return 0;

    long days = 0;
    foreach (year; 1970 .. y)
        days += isLeapYear(year) ? 366 : 365;
    foreach (month; 1 .. mo)
        days += daysInMonth(y, month);
    days += d - 1;

    return days * 86400 + cast(long) h * 3600 + cast(long) mi * 60 + sec;
}

/// Extract the year from an ISO timestamp without a full conversion.
pure nothrow @nogc @safe
uint parseIsoYear(Str timestamp)
{
    if (timestamp.length < 4)
        return 0;
    int y = readDigits(timestamp, 0, 4);
    return y > 0 ? cast(uint) y : 0;
}

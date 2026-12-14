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

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's
/// days_from_civil). O(1); replaces a loop over every year since 1970.
private pure nothrow @nogc @safe
long daysFromCivil(long y, long m, long d)
{
    y -= m <= 2;
    immutable era = (y >= 0 ? y : y - 399) / 400;
    immutable yoe = y - era * 400; // [0, 399]
    immutable doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    immutable doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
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

    immutable days = daysFromCivil(y, mo, d);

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

unittest
{
    // Hand-derived Unix seconds, not computed with the code under test.
    assert(parseIso8601("1970-01-01T00:00:00Z") == 0);
    assert(parseIso8601("2019-01-01T00:00:00Z") == 1_546_300_800);
    assert(parseIso8601("2020-01-01T00:00:00Z") == 1_577_836_800);
    assert(parseIso8601("2020-01-01T00:00:01Z") == 1_577_836_801);
    assert(parseIso8601("2020-06-15T12:30:45Z") ==
        1_577_836_800 + 166 * 86400 + 12 * 3600 + 30 * 60 + 45);
    assert(parseIso8601("2025-11-28T12:00:00Z") == 1764331200);
    assert(parseIso8601("2025-12-01T00:00:00Z") == 1764547200);
}

unittest
{
    // Leap years: 2020 and 2000 have a 29th of February, 2021 and 2100 do not.
    assert(parseIso8601("2020-02-29T00:00:00Z") > 0);
    assert(parseIso8601("2000-02-29T00:00:00Z") > 0);
    assert(parseIso8601("2021-02-29T00:00:00Z") == 0,
        "2021 is not a leap year");
    assert(parseIso8601("2100-02-29T00:00:00Z") == 0,
        "2100 is not a leap year");
}

unittest
{
    // Malformed input returns 0 rather than a bogus timestamp.
    assert(parseIso8601("") == 0);
    assert(parseIso8601("not a timestamp") == 0);
    assert(parseIso8601("2020-13-01T00:00:00Z") == 0);
    assert(parseIso8601("2020-00-01T00:00:00Z") == 0);
    assert(parseIso8601("2020-01-32T00:00:00Z") == 0);
    assert(parseIso8601("2020-01-01T24:00:00Z") == 0);
    assert(parseIso8601("2020-01-01T00:60:00Z") == 0);
    assert(parseIso8601("1969-12-31T23:59:59Z") == 0, "pre-epoch");
    assert(parseIso8601("2020-01-01") == 0, "too short");
    // Surrounding whitespace is tolerated.
    assert(parseIso8601("  2020-01-01T00:00:00Z  ") == 1_577_836_800);
}

unittest
{
    assert(parseIsoYear("2020-01-01T00:00:00Z") == 2020);
    assert(parseIsoYear("1999") == 1999);
    assert(parseIsoYear("") == 0);
    assert(parseIsoYear("abc") == 0);
}

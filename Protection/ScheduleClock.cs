using System;

namespace WormKiller;

internal static class ScheduleClock
{
    internal static bool Due(DateTime lastUtc, DateTime nowUtc, int hours) =>
        hours > 0 && (lastUtc > nowUtc || nowUtc - lastUtc >= TimeSpan.FromHours(hours));

    internal static TimeSpan UntilNext(DateTime startUtc, DateTime nowUtc)
    {
        var hour = TimeSpan.FromHours(1);
        var elapsed = nowUtc - startUtc;
        return elapsed < TimeSpan.Zero ? hour : hour - TimeSpan.FromTicks(elapsed.Ticks % hour.Ticks);
    }
}
